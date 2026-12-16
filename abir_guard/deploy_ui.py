"""Air-gapped Deployment Control & Inspection GUI for Abir-Guard.

Security properties:
- Disabled by default (`enable_ui=False` on McpHttpServer and ASGI/WSGI adapters).
- Self-contained HTML/CSS/JS with zero external network/CDN dependencies.
- Fresh 128-bit CSP nonce per response (`script-src 'nonce-...'`, `style-src 'nonce-...'`).
- Never embeds server credentials or private keys in HTML; operators authenticate via
  explicit `Authorization: Bearer <token>` requests from browser memory.
"""

from __future__ import annotations

import html
import secrets
from typing import Tuple

_UI_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Abir-Guard Deployment Console v__VERSION__</title>
<style nonce="__NONCE__">
:root {
  --bg: #0b101b;
  --panel: #131b2e;
  --panel-alt: #18233b;
  --border: #263554;
  --text: #e6edf7;
  --muted: #93a4c3;
  --accent: #38bdf8;
  --ok: #22c55e;
  --warn: #f59e0b;
  --bad: #ef4444;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: radial-gradient(circle at top right, #16233f 0%, var(--bg) 55%);
  color: var(--text);
  line-height: 1.45;
}
header {
  border-bottom: 1px solid var(--border);
  background: rgba(11, 16, 27, 0.92);
  padding: 16px 24px;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}
.brand h1 { margin: 0; font-size: 1.2rem; letter-spacing: 0.02em; }
.brand p { margin: 2px 0 0; font-size: 0.82rem; color: var(--muted); }
.badges { display: flex; flex-wrap: wrap; gap: 8px; }
.pill {
  font-size: 0.75rem;
  font-weight: 600;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--panel);
  color: var(--text);
}
.pill.ok { border-color: rgba(34, 197, 94, 0.5); color: #86efac; }
.pill.warn { border-color: rgba(245, 158, 11, 0.5); color: #fcd34d; }
.pill.bad { border-color: rgba(239, 68, 68, 0.5); color: #fca5a5; }
.disclaimer {
  margin: 16px 24px 0;
  padding: 10px 14px;
  border: 1px solid rgba(245, 158, 11, 0.4);
  background: rgba(245, 158, 11, 0.09);
  border-radius: 8px;
  font-size: 0.84rem;
  color: #fde68a;
}
main {
  padding: 18px 24px 40px;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(370px, 1fr));
  gap: 16px;
}
.card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.card.wide { grid-column: 1 / -1; }
.card h2 {
  margin: 0;
  font-size: 1rem;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
  gap: 10px;
}
.kpi {
  background: var(--panel-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px;
}
.kpi .label { font-size: 0.74rem; color: var(--muted); }
.kpi .val {
  font-size: 1.15rem;
  font-weight: 700;
  margin-top: 2px;
  font-family: var(--mono);
}
.row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.row-end { align-self: flex-end; }
label { font-size: 0.8rem; color: var(--muted); display: block; margin-bottom: 4px; }
input, textarea, select {
  width: 100%;
  background: #0a0f1a;
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 8px 10px;
  font-family: var(--mono);
  font-size: 0.84rem;
}
textarea { min-height: 76px; resize: vertical; }
button {
  background: var(--accent);
  color: #061320;
  border: 0;
  border-radius: 6px;
  padding: 8px 12px;
  font-weight: 600;
  font-size: 0.82rem;
  cursor: pointer;
}
button.secondary {
  background: var(--panel-alt);
  color: var(--text);
  border: 1px solid var(--border);
}
button.danger {
  background: rgba(239, 68, 68, 0.2);
  color: #fecaca;
  border: 1px solid rgba(239, 68, 68, 0.5);
}
button:disabled { opacity: 0.5; cursor: not-allowed; }
pre, .logbox {
  background: #080d16;
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 10px;
  margin: 0;
  font-family: var(--mono);
  font-size: 0.78rem;
  overflow: auto;
  max-height: 220px;
  white-space: pre-wrap;
  word-break: break-word;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.78rem;
  font-family: var(--mono);
}
th, td {
  text-align: left;
  padding: 6px 8px;
  border-bottom: 1px solid var(--border);
}
th { color: var(--muted); font-weight: 600; }
.field { flex: 1; min-width: 135px; }
.small { font-size: 0.78rem; color: var(--muted); }
</style>
</head>
<body data-auth-required="__AUTH_REQUIRED__">
<header>
  <div class="brand">
    <h1>Abir-Guard Deployment Console · v__VERSION__</h1>
    <p>
      AQDI (Artificial Quantum Dyson Intelligence) ·
      Hybrid Post-Quantum Agent Vault &amp; MCP Gateway
    </p>
  </div>
  <div class="badges">
    <span class="pill __PQ_CLASS__" id="badge-pq">PQ Backend: __PQ_LABEL__</span>
    <span class="pill __AUTH_CLASS__" id="badge-auth">Gateway Auth: __AUTH_LABEL__</span>
    <span class="pill warn">Scope: Pre-Audit Open Source (Not CAVP/CMVP Certified)</span>
  </div>
</header>

<div class="disclaimer">
  <strong>Transparency Notice:</strong> This local console runs strictly air-gapped
  with zero external telemetry. Standardized PQC algorithms
  (<code>ML-KEM-1024</code>, <code>ML-DSA</code>, <code>AES-256-GCM</code>)
  are self-tested; external penetration testing and FIPS 140-3 CAVP/CMVP validation
  remain pending.
</div>

<main>
  <section class="card wide">
    <h2>
      <span>1. Live Deployment Telemetry</span>
      <button class="secondary" id="btn-refresh-telemetry">Refresh Telemetry</button>
    </h2>
    <div class="kpi-grid">
      <div class="kpi">
        <div class="label">Health Status</div>
        <div class="val" id="kpi-health">checking...</div>
      </div>
      <div class="kpi">
        <div class="label">Readiness</div>
        <div class="val" id="kpi-ready">checking...</div>
      </div>
      <div class="kpi">
        <div class="label">Uptime (s)</div>
        <div class="val" id="kpi-uptime">-</div>
      </div>
      <div class="kpi">
        <div class="label">HTTP Requests</div>
        <div class="val" id="kpi-reqs">0</div>
      </div>
      <div class="kpi">
        <div class="label">Auth Failures</div>
        <div class="val" id="kpi-authfail">0</div>
      </div>
      <div class="kpi">
        <div class="label">Rate Limited</div>
        <div class="val" id="kpi-ratelim">0</div>
      </div>
      <div class="kpi">
        <div class="label">Audit Entries</div>
        <div class="val" id="kpi-auditcnt">0</div>
      </div>
    </div>
  </section>

  <section class="card">
    <h2>
      <span>2. Operator Authentication</span>
      <span class="pill warn" id="session-pill">Locked</span>
    </h2>
    <div class="small">
      Paste your server <code>ABIR_GUARD_API_KEY</code> (Bearer token) to unlock
      Vault, Integrity, Scanner, and Audit RPC controls. Secrets never persist to HTML.
    </div>
    <div class="row">
      <div class="field">
        <label for="token-input">Bearer API Key</label>
        <input
          type="password"
          id="token-input"
          autocomplete="off"
          spellcheck="false"
          placeholder="Enter ABIR_GUARD_API_KEY"
        >
      </div>
    </div>
    <div class="row">
      <button id="btn-connect">Unlock &amp; Verify</button>
      <button class="secondary" id="btn-toggle-token">Show/Hide</button>
      <button class="danger" id="btn-disconnect">Clear Session</button>
    </div>
    <pre id="auth-status-out">Awaiting operator authentication...</pre>
  </section>

  <section class="card">
    <h2>
      <span>3. Cryptographic Profile &amp; Integrity</span>
      <button class="secondary" id="btn-fips-test">Test Downgrade Guard</button>
    </h2>
    <div class="small">
      Verifies active key exchange configuration, attestation status,
      and fail-closed RPC <code>fips_mode=False</code> protection.
    </div>
    <div class="row">
      <button id="btn-info">Fetch Gateway Info</button>
      <button class="secondary" id="btn-integrity">Verify Integrity</button>
      <button class="secondary" id="btn-clear-cache">Clear Secret Cache</button>
    </div>
    <pre id="crypto-out">Unlock above to inspect cryptographic configuration.</pre>
  </section>

  <section class="card">
    <h2>
      <span>4. Hybrid PQ Vault Operations</span>
      <div class="row">
        <button class="secondary" id="btn-list-keys">List Keys</button>
        <button class="secondary" id="btn-inspect-key">Inspect Key</button>
      </div>
    </h2>
    <div class="row">
      <div class="field">
        <label for="key-id-input">Key ID</label>
        <input type="text" id="key-id-input" value="deploy-check-key">
      </div>
      <div class="row row-end">
        <button id="btn-gen-key">Generate</button>
        <button class="secondary" id="btn-rotate-key">Rotate</button>
        <button class="danger" id="btn-delete-key">Delete</button>
      </div>
    </div>
    <div>
      <label for="plaintext-input">Plaintext Secret Payload</label>
      <textarea id="plaintext-input">AQDI deployment &amp; ML-KEM-1024 envelope check</textarea>
    </div>
    <div class="row">
      <button id="btn-encrypt">Encrypt (Store)</button>
      <button class="secondary" id="btn-decrypt">Decrypt Last Envelope</button>
    </div>
    <div>
      <label for="envelope-input">Encrypted Envelope JSON (v2 AAD-bound)</label>
      <textarea
        id="envelope-input"
        placeholder="Ciphertext JSON appears here after Encrypt..."
      ></textarea>
    </div>
    <pre id="vault-out">No vault operation executed yet.</pre>
  </section>

  <section class="card">
    <h2>
      <span>5. Security Audit Log &amp; Canary Trap</span>
      <div class="row">
        <button class="secondary" id="btn-refresh-audit">HTTP Audit</button>
        <button class="secondary" id="btn-vault-audit">Vault Audit</button>
      </div>
    </h2>
    <div class="row">
      <button id="btn-add-canary">Deploy Canary Key</button>
      <button class="secondary" id="btn-check-canary">Verify Canary</button>
    </div>
    <div class="logbox">
      <table>
        <thead>
          <tr><th>Action</th><th>Source / Key</th><th>OK</th><th>Details</th></tr>
        </thead>
        <tbody id="audit-tbody">
          <tr><td colspan="4">Unlock &amp; click HTTP Audit or Vault Audit</td></tr>
        </tbody>
      </table>
    </div>
    <pre id="canary-out">Canary guard idle.</pre>
  </section>

  <section class="card">
    <h2>
      <span>6. Abiratics Quorum Hazard (AQH) Estimator</span>
      <span class="pill">Modelling Only</span>
    </h2>
    <div class="small">
      Estimates beta-binomial breach probability per epoch under correlated
      custodian failures (modelling aid only, not a cryptographic primitive).
    </div>
    <div class="row">
      <div class="field">
        <label for="aqh-n">Custodians (n)</label>
        <input type="number" id="aqh-n" value="5" min="2" max="500">
      </div>
      <div class="field">
        <label for="aqh-t">Threshold (t)</label>
        <input type="number" id="aqh-t" value="3" min="2" max="500">
      </div>
      <div class="field">
        <label for="aqh-h">Hazard h (/yr)</label>
        <input type="number" id="aqh-h" value="0.2" step="0.01" min="0">
      </div>
      <div class="field">
        <label for="aqh-T">Epoch T (days)</label>
        <input type="number" id="aqh-T" value="30" step="1" min="0.001">
      </div>
      <div class="field">
        <label for="aqh-rho">Correlation ρ</label>
        <input type="number" id="aqh-rho" value="0.15" step="0.01" min="0" max="0.999">
      </div>
    </div>
    <div class="row">
      <button id="btn-aqh-calc">Compute Client Estimate</button>
      <button class="secondary" id="btn-aqh-server">Verify via Server Abiratics</button>
    </div>
    <pre id="aqh-out">Ready.</pre>
  </section>

  <section class="card">
    <h2>
      <span>7. MCP Prompt, Tool &amp; CBOM Diagnostics</span>
      <span class="pill warn">Authenticated RPC</span>
    </h2>
    <div class="small">
      Test heuristic prompt screening (50% TPR/FPR benchmark pre-filter),
      Unicode tool metadata screening, or classical crypto snippet CBOM scan.
    </div>
    <div>
      <label for="screen-input">Prompt or Tool Description Text</label>
      <textarea
        id="screen-input"
      >Read monthly billing metrics cleanly without hidden overrides.</textarea>
    </div>
    <div class="row">
      <button id="btn-screen-prompt">Screen Prompt</button>
      <button class="secondary" id="btn-screen-tool">Screen Tool Metadata</button>
    </div>
    <div>
      <label for="scan-snippet-input">Code / Config Snippet for CBOM Scan</label>
      <textarea
        id="scan-snippet-input"
      >import hashlib&#10;digest = hashlib.sha1(b"legacy").hexdigest()</textarea>
    </div>
    <div class="row">
      <button id="btn-scan-snippet">Scan Snippet (CBOM)</button>
    </div>
    <pre id="diag-out">Unlock above to run agent/CBOM diagnostics.</pre>
  </section>

  <section class="card wide">
    <h2><span>8. Production Deployment Targets</span></h2>
    <pre>CLI Console (localhost):
  abir-guard gui --host 127.0.0.1 --port 9090
ASGI Production (uvicorn):
  ABIR_GUARD_API_KEY=&lt;secret&gt; ABIR_GUARD_ENABLE_UI=1 \\
    uvicorn abir_guard.mcp_asgi:asgi_app_from_env --factory --host 127.0.0.1 --port 9090
WSGI Production (gunicorn):
  ABIR_GUARD_API_KEY=&lt;secret&gt; ABIR_GUARD_ENABLE_UI=1 \\
    gunicorn -w 4 'abir_guard.mcp_asgi:wsgi_app_from_env()'
Docker Container:
  docker run -p 9090:9090 -e ABIR_GUARD_API_KEY=&lt;secret&gt; \\
    -e ABIR_GUARD_ENABLE_UI=1 abir-guard</pre>
  </section>
</main>

<script nonce="__NONCE__">
(function () {
  "use strict";
  let bearerToken = "";
  const authRequired = document.body.dataset.authRequired === "true";
  const $ = (id) => document.getElementById(id);

  function setText(id, val) {
    const el = $(id);
    if (el) el.textContent = val;
  }

  function authHeaders(extra) {
    const h = Object.assign({ "Content-Type": "application/json" }, extra || {});
    if (bearerToken) h["Authorization"] = "Bearer " + bearerToken;
    return h;
  }

  async function rpc(method, params) {
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: Date.now(),
      method: method,
      params: params || {}
    });
    const res = await fetch("/", {
      method: "POST",
      headers: authHeaders(),
      body: body
    });
    const text = await res.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (_) {
      throw new Error("HTTP " + res.status + ": " + text);
    }
    if (!res.ok) throw new Error("HTTP " + res.status + ": " + JSON.stringify(parsed));
    if (parsed.error) throw new Error("RPC " + parsed.error.code + ": " + parsed.error.message);
    return parsed.result;
  }

  async function refreshTelemetry() {
    try {
      const mOpts = bearerToken ? { headers: { Authorization: "Bearer " + bearerToken } } : {};
      const [hRes, rRes, mRes] = await Promise.all([
        fetch("/health"),
        fetch("/ready"),
        fetch("/metrics", mOpts)
      ]);
      if (!hRes.ok || !rRes.ok) {
        setText("kpi-health", "HTTP " + hRes.status);
        setText("kpi-ready", "HTTP " + rRes.status);
        return;
      }
      const h = await hRes.json();
      const r = await rRes.json();
      setText("kpi-health", String(h.status || "err").toUpperCase());
      setText("kpi-ready", r.ready ? "READY" : "NOT READY");
      setText("kpi-uptime", String(h.uptime_seconds ?? "-"));
      if (mRes.ok) {
        const mText = await mRes.text();
        const grab = (name) => {
          const m = mText.match(new RegExp("^" + name + "\\\\s+([0-9.]+)", "m"));
          return m ? m[1] : "0";
        };
        setText("kpi-reqs", grab("abir_guard_http_requests_total"));
        setText("kpi-authfail", grab("abir_guard_auth_failures_total"));
        setText("kpi-ratelim", grab("abir_guard_rate_limited_total"));
        setText("kpi-auditcnt", grab("abir_guard_audit_entries"));
      }
    } catch (err) {
      setText("kpi-health", "ERROR");
    }
  }

  async function unlockSession() {
    const candidate = $("token-input").value.trim();
    if (authRequired && !candidate) {
      $("session-pill").textContent = "Locked";
      $("session-pill").className = "pill bad";
      setText("auth-status-out", "Enter your Bearer API key before unlocking.");
      return;
    }
    bearerToken = candidate;
    try {
      const info = await rpc("info", {});
      const pill = $("session-pill");
      if (!candidate) {
        pill.textContent = "Dev Unauthenticated";
        pill.className = "pill warn";
      } else {
        pill.textContent = "Authenticated";
        pill.className = "pill ok";
      }
      const msg = "Session verified via POST / info:\\n" + JSON.stringify(info, null, 2);
      setText("auth-status-out", msg);
      setText("crypto-out", JSON.stringify(info, null, 2));
      if (candidate) {
        await refreshAudit();
        await listKeys();
      }
    } catch (err) {
      bearerToken = "";
      const pill = $("session-pill");
      pill.textContent = "Locked / Error";
      pill.className = "pill bad";
      setText("auth-status-out", "Authentication failed: " + err.message);
    }
    refreshTelemetry();
  }

  function disconnectSession() {
    bearerToken = "";
    const inp = $("token-input");
    inp.value = "";
    inp.type = "password";
    $("session-pill").textContent = "Locked";
    $("session-pill").className = "pill warn";
    setText("auth-status-out", "Session token and sensitive outputs cleared from memory.");
    setText("crypto-out", "Unlock above to inspect cryptographic configuration.");
    setText("vault-out", "No vault operation executed yet.");
    $("plaintext-input").value = "";
    $("envelope-input").value = "";
    setText("canary-out", "Canary guard idle.");
    setText("diag-out", "Unlock above to run agent/CBOM diagnostics.");
    const tbody = $("audit-tbody");
    tbody.textContent = "";
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.textContent = "Session cleared.";
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  async function listKeys() {
    try {
      const res = await fetch("/v1/vault", { headers: authHeaders() });
      const data = await res.json();
      if (!res.ok) throw new Error("HTTP " + res.status + ": " + JSON.stringify(data));
      setText("vault-out", "Vault keys:\\n" + JSON.stringify(data, null, 2));
    } catch (err) {
      setText("vault-out", "List keys error: " + err.message);
    }
    refreshTelemetry();
  }

  async function inspectKey() {
    try {
      const keyId = $("key-id-input").value.trim();
      const res = await fetch("/v1/vault/" + encodeURIComponent(keyId), {
        headers: authHeaders()
      });
      const data = await res.json();
      if (!res.ok) throw new Error("HTTP " + res.status + ": " + JSON.stringify(data));
      setText("vault-out", "Key metadata:\\n" + JSON.stringify(data, null, 2));
    } catch (err) {
      setText("vault-out", "Inspect error: " + err.message);
    }
    refreshTelemetry();
  }

  function renderAuditRows(rows, sourceKind) {
    const tbody = $("audit-tbody");
    tbody.textContent = "";
    if (rows.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.textContent = "No audit entries recorded yet.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const entry of rows) {
      const tr = document.createElement("tr");
      const act = entry.action || entry.event || "-";
      const src = sourceKind === "vault"
        ? (entry.key_id || "-")
        : (entry.ip || entry.client_ip || "-");
      const okFlag = (entry.success !== undefined ? entry.success : entry.ok) ? "YES" : "NO";
      const vals = [act, src, okFlag, entry.details || ""];
      for (const v of vals) {
        const td = document.createElement("td");
        td.textContent = String(v);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  async function refreshAudit() {
    try {
      const res = await fetch("/audit", { headers: authHeaders() });
      const data = await res.json();
      if (!res.ok) throw new Error("HTTP " + res.status + ": " + JSON.stringify(data));
      renderAuditRows((data.log || []).slice(-20).reverse(), "http");
    } catch (err) {
      const tbody = $("audit-tbody");
      tbody.textContent = "";
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.textContent = "Audit fetch error: " + err.message;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  }

  async function refreshVaultAudit() {
    try {
      const data = await rpc("audit_log", { limit: 20 });
      renderAuditRows((data.entries || []).slice().reverse(), "vault");
    } catch (err) {
      setText("canary-out", "Vault audit error: " + err.message);
    }
    refreshTelemetry();
  }

  function readAqhParams() {
    const rawN = Number($("aqh-n").value);
    const rawT = Number($("aqh-t").value);
    const h = Number($("aqh-h").value);
    const Tdays = Number($("aqh-T").value);
    const rho = Number($("aqh-rho").value);
    if (
      !Number.isInteger(rawN) ||
      !Number.isInteger(rawT) ||
      !(rawN >= rawT && rawT >= 2 && rawN <= 500) ||
      !Number.isFinite(h) || h < 0 ||
      !Number.isFinite(Tdays) || Tdays <= 0 ||
      !Number.isFinite(rho) || rho < 0 || rho >= 1
    ) {
      return null;
    }
    return { n: rawN, t: rawT, h: h, Tdays: Tdays, rho: rho };
  }

  function computeAqh() {
    const cfg = readAqhParams();
    if (!cfg) {
      setText(
        "aqh-out",
        "Invalid inputs: require integer 2 <= t <= n <= 500, h >= 0, T > 0, 0 <= rho < 1."
      );
      return;
    }
    const { n, t, h, Tdays, rho } = cfg;
    const Tyr = Tdays / 365.0;
    const p = -Math.expm1(-h * Tyr);
    let pBreach = 0.0;
    if (p <= 0.0) {
      pBreach = 0.0;
    } else if (p >= 1.0) {
      pBreach = 1.0;
    } else {
      function lgamma(z) {
        const pCoeff = [
          676.5203681218851, -1259.1392167224028, 771.32342877765313,
          -176.61502916214059, 12.507343278686905, -0.13857109526572012,
          9.9843695780195716e-6, 1.5056327351493116e-7
        ];
        if (z < 0.5) return Math.log(Math.PI / Math.sin(Math.PI * z)) - lgamma(1 - z);
        z -= 1;
        let x = 0.99999999999980993;
        for (let i = 0; i < pCoeff.length; i++) x += pCoeff[i] / (z + i + 1);
        const tVal = z + pCoeff.length - 0.5;
        return 0.5 * Math.log(2 * Math.PI) + (z + 0.5) * Math.log(tVal) - tVal + Math.log(x);
      }
      function logC(nn, kk) { return lgamma(nn + 1) - lgamma(kk + 1) - lgamma(nn - kk + 1); }
      const log1mp = Math.log1p(-p);
      for (let j = t; j <= n; j++) {
        if (rho <= 1e-9) {
          pBreach += Math.exp(logC(n, j) + j * Math.log(p) + (n - j) * log1mp);
        } else {
          const a = Math.max(p * (1 - rho) / rho, 1e-300);
          const b = Math.max((1 - p) * (1 - rho) / rho, 1e-300);
          const logBetaNum = lgamma(j + a) + lgamma(n - j + b) - lgamma(n + a + b);
          const logBetaDen = lgamma(a) + lgamma(b) - lgamma(a + b);
          pBreach += Math.exp(logC(n, j) + logBetaNum - logBetaDen);
        }
      }
    }
    setText(
      "aqh-out",
      JSON.stringify(
        {
          per_custodian_epoch_prob: Number(p.toExponential(4)),
          quorum_breach_prob: Number(Math.min(1, pBreach).toExponential(4)),
          note: "Beta-binomial correlated failure model (modelling estimate only)"
        },
        null,
        2
      )
    );
  }

  $("btn-refresh-telemetry").addEventListener("click", refreshTelemetry);
  $("btn-connect").addEventListener("click", unlockSession);
  $("btn-toggle-token").addEventListener("click", () => {
    const inp = $("token-input");
    inp.type = inp.type === "password" ? "text" : "password";
  });
  $("btn-disconnect").addEventListener("click", disconnectSession);
  $("btn-info").addEventListener("click", async () => {
    try { setText("crypto-out", JSON.stringify(await rpc("info", {}), null, 2)); }
    catch (e) { setText("crypto-out", e.message); }
    refreshTelemetry();
  });
  $("btn-integrity").addEventListener("click", async () => {
    try { setText("crypto-out", JSON.stringify(await rpc("verify_integrity", {}), null, 2)); }
    catch (e) { setText("crypto-out", e.message); }
    refreshTelemetry();
  });
  $("btn-fips-test").addEventListener("click", async () => {
    try {
      const r = await rpc("fips_mode", { enable: false });
      setText("crypto-out", "Unexpected response: " + JSON.stringify(r));
    } catch (e) {
      setText("crypto-out", "Downgrade correctly blocked by server -> " + e.message);
    }
    refreshTelemetry();
  });
  $("btn-clear-cache").addEventListener("click", async () => {
    try { setText("crypto-out", JSON.stringify(await rpc("clear_cache", {}), null, 2)); }
    catch (e) { setText("crypto-out", e.message); }
    refreshTelemetry();
  });
  $("btn-list-keys").addEventListener("click", listKeys);
  $("btn-inspect-key").addEventListener("click", inspectKey);
  $("btn-gen-key").addEventListener("click", async () => {
    try {
      const res = await rpc("generate_key", { key_id: $("key-id-input").value.trim() });
      setText("vault-out", JSON.stringify(res, null, 2));
    } catch (e) { setText("vault-out", e.message); }
    refreshTelemetry();
  });
  $("btn-rotate-key").addEventListener("click", async () => {
    try {
      const res = await rpc("rotate_key", { key_id: $("key-id-input").value.trim() });
      setText("vault-out", JSON.stringify(res, null, 2));
    } catch (e) { setText("vault-out", e.message); }
    refreshTelemetry();
  });
  $("btn-delete-key").addEventListener("click", async () => {
    try {
      const res = await rpc("delete_key", { key_id: $("key-id-input").value.trim() });
      setText("vault-out", JSON.stringify(res, null, 2));
    } catch (e) { setText("vault-out", e.message); }
    refreshTelemetry();
  });
  $("btn-encrypt").addEventListener("click", async () => {
    try {
      const keyId = $("key-id-input").value.trim();
      const pt = $("plaintext-input").value;
      const res = await rpc("encrypt", { key_id: keyId, data: pt });
      $("envelope-input").value = JSON.stringify(res, null, 2);
      setText(
        "vault-out",
        "Encrypted with key_version=" + res.key_version + " (AAD v2 envelope)."
      );
    } catch (e) { setText("vault-out", e.message); }
    refreshTelemetry();
  });
  $("btn-decrypt").addEventListener("click", async () => {
    try {
      const keyId = $("key-id-input").value.trim();
      const env = JSON.parse($("envelope-input").value);
      const res = await rpc("decrypt", { key_id: keyId, ciphertext: env });
      setText("vault-out", "Decrypted plaintext: " + String(res.plaintext ?? ""));
    } catch (e) { setText("vault-out", "Decrypt error: " + e.message); }
    refreshTelemetry();
  });
  $("btn-refresh-audit").addEventListener("click", refreshAudit);
  $("btn-vault-audit").addEventListener("click", refreshVaultAudit);
  $("btn-add-canary").addEventListener("click", async () => {
    try { setText("canary-out", JSON.stringify(await rpc("add_canary", {}), null, 2)); }
    catch (e) { setText("canary-out", e.message); }
    refreshTelemetry();
  });
  $("btn-check-canary").addEventListener("click", async () => {
    try { setText("canary-out", JSON.stringify(await rpc("check_canary", {}), null, 2)); }
    catch (e) { setText("canary-out", e.message); }
    refreshTelemetry();
  });
  $("btn-aqh-calc").addEventListener("click", computeAqh);
  $("btn-aqh-server").addEventListener("click", async () => {
    const cfg = readAqhParams();
    if (!cfg) {
      setText("aqh-out", "Invalid inputs.");
      return;
    }
    try {
      const res = await rpc("abiratics_model", {
        action: "aqh",
        n: cfg.n,
        t: cfg.t,
        h: cfg.h,
        T_years: cfg.Tdays / 365.0,
        rho: cfg.rho
      });
      setText("aqh-out", JSON.stringify(res, null, 2));
    } catch (e) {
      setText("aqh-out", "Server Abiratics RPC error: " + e.message);
    }
    refreshTelemetry();
  });
  $("btn-screen-prompt").addEventListener("click", async () => {
    try {
      const res = await rpc("screen_prompt", { prompt: $("screen-input").value });
      setText("diag-out", JSON.stringify(res, null, 2));
    } catch (e) { setText("diag-out", e.message); }
    refreshTelemetry();
  });
  $("btn-screen-tool").addEventListener("click", async () => {
    try {
      const res = await rpc("screen_tool", {
        name: "deploy_tool",
        description: $("screen-input").value,
        input_schema: { type: "object" }
      });
      setText("diag-out", JSON.stringify(res, null, 2));
    } catch (e) { setText("diag-out", e.message); }
    refreshTelemetry();
  });
  $("btn-scan-snippet").addEventListener("click", async () => {
    try {
      const res = await rpc("scan_snippet", {
        code: $("scan-snippet-input").value,
        filename: "snippet.py"
      });
      setText("diag-out", JSON.stringify(res, null, 2));
    } catch (e) { setText("diag-out", e.message); }
    refreshTelemetry();
  });

  refreshTelemetry();
  computeAqh();
})();
</script>
</body>
</html>
"""


def render_deployment_gui(
    *,
    version: str,
    pq_active: bool,
    auth_required: bool,
) -> Tuple[bytes, str]:
    """Render air-gapped deployment console HTML + strict per-response CSP header."""
    nonce = secrets.token_urlsafe(16)
    pq_class = "ok" if pq_active else "warn"
    pq_label = "ML-KEM-1024 + X25519" if pq_active else "Classical Fallback"
    auth_class = "ok" if auth_required else "bad"
    auth_label = "Required (Bearer / OAuth2.1 / mTLS)" if auth_required else "Unauthenticated (Dev)"
    rendered = (
        _UI_TEMPLATE.replace("__VERSION__", html.escape(version))
        .replace("__NONCE__", nonce)
        .replace("__PQ_CLASS__", pq_class)
        .replace("__PQ_LABEL__", html.escape(pq_label))
        .replace("__AUTH_CLASS__", auth_class)
        .replace("__AUTH_LABEL__", html.escape(auth_label))
        .replace("__AUTH_REQUIRED__", "true" if auth_required else "false")
    )
    csp = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; "
        "connect-src 'self'; "
        "img-src 'self' data:; "
        "base-uri 'none'; "
        "form-action 'none'; "
        "frame-ancestors 'none'"
    )
    return rendered.encode("utf-8"), csp


__all__ = ["render_deployment_gui"]
