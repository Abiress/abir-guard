# Quick Start: Protecting Individual Files, `.env` Secrets & MCP Configs

**For individuals, developers, and small teams.**

## 1. Initialize a Passphrase-Protected Local Vault

```bash
abir-guard init --dir ~/.abir-guard
```

Abir Guard derives a Key-Encryption Key using **Argon2id (`t=3, m=64 MiB, p=2`)** and prints a one-time **Base32 recovery key**.

> **WARNING:** Write the passphrase and recovery key down offline. Abir Guard cannot recover encrypted files or secrets if both are lost.

## 2. Encrypt & Decrypt `.env`, MCP Configs, or Sensitive Files

```bash
# Protect plaintext .env or MCP config (uses PQ Hybrid ML-KEM-1024 + Argon2id + AES-256-GCM when pqcrypto is installed)
abir-guard protect-file .env .env.abir
abir-guard protect-file mcp_config.json mcp_config.json.abir

# Restore when needed locally (never commit plaintext .env / mcp_config.json)
abir-guard unprotect-file .env.abir .env
```

Add plaintext secret files to `.gitignore`:

```gitignore
.env
*.secret.json
mcp_config.json
```

## 3. Enable Pre-Commit Hook to Block Leaked Keys

Install [`pre-commit`](https://pre-commit.com/) and reference `.pre-commit-hooks.yaml`, or run the CLI scanner manually before commits:

```bash
abir-guard scan-secrets src/ config/ .env
```

It exits nonzero and fails the commit if it finds `BEGIN ... PRIVATE KEY`, AWS `AKIA...` keys, GitHub `ghp_...` tokens, OpenAI/Stripe `sk-...` tokens, Slack `xox...` tokens, or PyPI `pypi-...` tokens.

## 4. Scan Any Codebase for Legacy Classical Cryptography

```bash
abir-guard scan ./my_project --cbom cbom.json --html cbom_report.html
```
