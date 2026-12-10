# Securing MCP Servers and AI Tool Credentials

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari

Model Context Protocol (MCP) gateways expose stateful encryption, keygen, and audit endpoints to tool-calling agents. Without strict access boundaries, secret keys leak in JSON responses, unauthenticated `0.0.0.0` listeners expose LAN/WAN access, and negative `Content-Length` headers crash handlers.

Abir Guard (`mcp_gateway.rs`, `mcp_http.py`) enforces `jsonrpc == "2.0"`, key-ID regex sanitization (`^[a-zA-Z0-9_-]{1,64}$`), Bearer/API-key token gates on public interfaces, isolated per-server audit state, and zero secret-key return in `generate_key`.
