"""Classical Cryptography Inventory Scanner, CycloneDX 1.6 CBOM Generator, and HTML Reporter."""

from __future__ import annotations

import html
import re
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

SCAN_EXTENSIONS = {
    ".py",
    ".rs",
    ".go",
    ".js",
    ".ts",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".java",
    ".sh",
    ".tf",
    ".pem",
    ".toml",
    ".yaml",
    ".yml",
    ".json",
    ".conf",
    ".ini",
    ".env",
}
SKIP_DIRS = {".git", ".venv", "target", "node_modules", "__pycache__", ".pytest_cache", "dist"}
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class CryptoRule:
    algorithm: str
    severity: str
    pattern: re.Pattern[str]
    primitive: str
    recommendation: str


CRYPTO_RULES: Tuple[CryptoRule, ...] = (
    CryptoRule(
        "MD5",
        "High",
        re.compile(r"\b(?:md5|hashlib\.md5|MD5\.new)\b", re.IGNORECASE),
        "hash",
        "Replace MD5 with SHA-256 or SHA-384 (FIPS 180-4) / SHA3-256 (FIPS 202).",
    ),
    CryptoRule(
        "SHA-1",
        "High",
        re.compile(r"\b(?:sha1|sha-1|hashlib\.sha1)\b", re.IGNORECASE),
        "hash",
        "Replace SHA-1 with SHA-256 / SHA-384 (CNSA 2.0) or SHA3-384.",
    ),
    CryptoRule(
        "DES / 3DES",
        "High",
        re.compile(
            r"\b(?:3des|tripledes|des3|des-ede3|DES\.new|pycryptodome\.cipher\.des)\b",
            re.IGNORECASE,
        ),
        "block-cipher",
        "Replace DES/3DES with AES-256-GCM or ChaCha20-Poly1305.",
    ),
    CryptoRule(
        "RC4",
        "High",
        re.compile(r"\b(?:arc4|rc4)\b", re.IGNORECASE),
        "stream-cipher",
        "Replace RC4 with AES-256-GCM or ChaCha20-Poly1305.",
    ),
    CryptoRule(
        "AES-ECB / Weak Block Cipher",
        "High",
        re.compile(
            r"\b(?:MODE_ECB|modes\.ECB|AES[-_]?(?:128[-_]?)?ECB|Blowfish|RC2|IDEA)\b", re.IGNORECASE
        ),
        "block-cipher",
        "Replace ECB/Blowfish/RC2/IDEA with authenticated AES-256-GCM or ChaCha20-Poly1305.",
    ),
    CryptoRule(
        "RSA",
        "Medium",
        re.compile(
            r"\b(?:rsa\.generate_private_key|RSA\.generate|RS256|RS384|RS512|PS256|PKCS1v15|rsa_pss|crypto/rsa)\b",
            re.IGNORECASE,
        ),
        "pke",
        "Plan hybrid migration to ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204).",
    ),
    CryptoRule(
        "ECDSA / ECDH / EdDSA (Classical)",
        "Medium",
        re.compile(
            r"\b(?:SECP256R1|SECP384R1|SECP521R1|secp256k1|ec\.generate_private_key|ES256|ES384|ES512|X25519PrivateKey|X448|Ed25519|Ed25519PrivateKey|Ed448|Ed448PrivateKey|DSA\.generate)\b"
        ),
        "pke",
        "Adopt Hybrid ML-KEM-1024 + X25519 (Vault profile='ABIR-GUARD-HYBRID') / ML-DSA-87.",
    ),
    CryptoRule(
        "Weak Non-CSPRNG",
        "Medium",
        re.compile(
            r"\b(?:Math\.random|random\.randint|random\.random|random\.choice|rand::thread_rng)\b"
        ),
        "prng",
        "Use OS CSPRNG (secrets / os.urandom / getrandom / crypto.randomBytes) for keys & nonces.",
    ),
)


@dataclass(frozen=True)
class CryptoFinding:
    file: str
    line: int
    algorithm: str
    severity: str
    primitive: str
    snippet: str
    recommendation: str


def scan_text(source_text: str, *, filename: str = "snippet.py") -> List[CryptoFinding]:
    """Scan an in-memory source/config snippet for classical or weak cryptographic patterns."""
    if not isinstance(source_text, str):
        raise ValueError("source_text must be a string")
    if len(source_text.encode("utf-8", errors="ignore")) > MAX_SCAN_FILE_BYTES:
        raise ValueError("Snippet exceeds maximum scan size")
    findings: List[CryptoFinding] = []
    for lineno, raw_line in enumerate(source_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        for rule in CRYPTO_RULES:
            if rule.pattern.search(stripped):
                findings.append(
                    CryptoFinding(
                        file=filename,
                        line=lineno,
                        algorithm=rule.algorithm,
                        severity=rule.severity,
                        primitive=rule.primitive,
                        snippet=stripped[:140],
                        recommendation=rule.recommendation,
                    )
                )
    return findings


def scan_path(root: str | Path) -> List[CryptoFinding]:
    """Scan source and config files under `root` for classical/weak cryptographic primitives."""
    base = Path(root)
    if not base.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")

    files = [base] if base.is_file() else sorted(base.rglob("*"))
    findings: List[CryptoFinding] = []
    for path in files:
        if not path.is_file():
            continue
        rel_path = path if base.is_file() else path.relative_to(base)
        if not base.is_file() and any(part in SKIP_DIRS for part in rel_path.parts):
            continue
        if path.suffix.lower() not in SCAN_EXTENSIONS:
            continue
        try:
            if path.stat().st_size > MAX_SCAN_FILE_BYTES:
                continue
            raw_bytes = path.read_bytes()
            if b"\x00" in raw_bytes[:4096]:
                continue
            text = raw_bytes.decode("utf-8", errors="ignore")
        except OSError:
            continue

        findings.extend(scan_text(text, filename=str(rel_path)))
    return findings


def generate_cbom(
    findings: List[CryptoFinding],
    *,
    target_name: str = "abir-guard-target",
) -> Dict[str, Any]:
    """Generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON object."""
    seen_algs: Dict[str, Tuple[str, str, int]] = {}
    for f in findings:
        prev = seen_algs.get(f.algorithm)
        count = (prev[2] + 1) if prev else 1
        seen_algs[f.algorithm] = (f.primitive, f.severity, count)

    components = []
    for alg, (primitive, severity, count) in sorted(seen_algs.items()):
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto-{alg.lower().replace(' ', '-').replace('/', '-')}",
                "name": alg,
                "properties": [
                    {"name": "abir_guard:severity", "value": severity},
                    {"name": "abir_guard:occurrences", "value": str(count)},
                ],
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": primitive},
                },
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "component": {"type": "application", "name": target_name},
        },
        "components": components,
        "findings": [asdict(f) for f in findings],
    }


def render_html_report(findings: List[CryptoFinding], *, target_name: str = "Scan Target") -> str:
    """Render a standalone, print-to-PDF ready HTML report of cryptographic findings."""
    rows = []
    for f in findings:
        rows.append(
            "<tr>"
            f"<td>{html.escape(f.severity)}</td>"
            f"<td>{html.escape(f.algorithm)}</td>"
            f"<td>{html.escape(f.file)}:{f.line}</td>"
            f"<td><code>{html.escape(f.snippet)}</code></td>"
            f"<td>{html.escape(f.recommendation)}</td>"
            "</tr>"
        )
    body_rows = (
        "\n".join(rows) if rows else "<tr><td colspan='5'>No classical/weak hits found.</td></tr>"
    )
    esc_name = html.escape(target_name)
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>Abir Guard CBOM Report - {esc_name}</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:2rem;}"
        "table{border-collapse:collapse;width:100%;}"
        "th,td{border:1px solid #ccc;padding:8px;text-align:left;font-size:13px;}"
        "th{background:#f5f5f5;}</style></head><body>"
        f"<h1>Abir Guard Cryptographic Inventory Report ({esc_name})</h1>"
        f"<p>Total findings: <strong>{len(findings)}</strong>. "
        "Print via browser to export PDF.</p>"
        "<table><thead><tr><th>Severity</th><th>Algorithm</th><th>Location</th>"
        "<th>Snippet</th><th>Recommended PQC / Hybrid Action</th></tr></thead>"
        f"<tbody>{body_rows}</tbody></table></body></html>\n"
    )
