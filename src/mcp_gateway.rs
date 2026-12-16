use serde::{Deserialize, Serialize};
use std::sync::Mutex;

use crate::quantum_kernel::Vault;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpRequest {
    pub jsonrpc: String,
    pub id: Option<serde_json::Value>,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpResponse {
    pub jsonrpc: String,
    pub id: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<McpError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl std::fmt::Display for McpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (code {})", self.message, self.code)
    }
}

impl McpError {
    pub fn parse_error(msg: &str) -> Self {
        Self {
            code: -32700,
            message: msg.to_string(),
            data: None,
        }
    }

    pub fn invalid_request(msg: &str) -> Self {
        Self {
            code: -32600,
            message: msg.to_string(),
            data: None,
        }
    }

    pub fn method_not_found(method: &str) -> Self {
        Self {
            code: -32601,
            message: format!("Method not found: {}", method),
            data: None,
        }
    }

    pub fn invalid_params(msg: &str) -> Self {
        Self {
            code: -32602,
            message: msg.to_string(),
            data: None,
        }
    }

    pub fn internal_error(msg: &str) -> Self {
        Self {
            code: -32603,
            message: msg.to_string(),
            data: None,
        }
    }
}

pub struct McpServer {
    vault: Vault,
    request_count: Mutex<u64>,
}

impl McpServer {
    pub fn new() -> Self {
        Self {
            vault: Vault::new(),
            request_count: Mutex::new(0),
        }
    }

    pub fn handle(&self, request: McpRequest) -> McpResponse {
        {
            let mut count = self.request_count.lock().unwrap_or_else(|e| e.into_inner());
            *count = count.saturating_add(1);
        }

        if request.jsonrpc != "2.0" {
            return McpResponse {
                jsonrpc: "2.0".to_string(),
                id: request.id,
                result: None,
                error: Some(McpError::invalid_request("jsonrpc must be '2.0'")),
            };
        }

        let result = match request.method.as_str() {
            "generate_key" => self.handle_generate_key(&request),
            "encrypt" => self.handle_encrypt(&request),
            "decrypt" => self.handle_decrypt(&request),
            "list_keys" => self.handle_list_keys(&request),
            "delete_key" => self.handle_delete_key(&request),
            "clear_cache" => self.handle_clear_cache(&request),
            "info" => self.handle_info(&request),
            _ => Err(McpError::method_not_found(&request.method)),
        };

        match result {
            Ok(value) => McpResponse {
                jsonrpc: "2.0".to_string(),
                id: request.id,
                result: Some(value),
                error: None,
            },
            Err(e) => McpResponse {
                jsonrpc: "2.0".to_string(),
                id: request.id,
                result: None,
                error: Some(e),
            },
        }
    }

    fn handle_generate_key(&self, req: &McpRequest) -> Result<serde_json::Value, McpError> {
        let key_id = req
            .params
            .get("key_id")
            .and_then(|v| v.as_str())
            .ok_or(McpError::invalid_params("key_id required"))?;
        validate_mcp_key_id(key_id)?;

        let (pub_key, _sec_key) = self.vault.generate_keypair(key_id);

        Ok(serde_json::json!({
            "key_id": key_id,
            "public_key": pub_key,
            "generated": true
        }))
    }

    fn handle_encrypt(&self, req: &McpRequest) -> Result<serde_json::Value, McpError> {
        let key_id = req
            .params
            .get("key_id")
            .and_then(|v| v.as_str())
            .ok_or(McpError::invalid_params("key_id required"))?;
        validate_mcp_key_id(key_id)?;

        let data = req
            .params
            .get("data")
            .and_then(|v| v.as_str())
            .ok_or(McpError::invalid_params("data required"))?;
        if data.len() > 1024 * 1024 {
            return Err(McpError::invalid_params("data too large (max 1MB)"));
        }

        let ct = self
            .vault
            .store(key_id.as_bytes(), data.as_bytes())
            .map_err(|e| McpError::internal_error(&e))?;

        Ok(serde_json::json!({
            "nonce": ct.nonce,
            "ciphertext": ct.ciphertext,
            "key_id": key_id
        }))
    }

    fn handle_decrypt(&self, req: &McpRequest) -> Result<serde_json::Value, McpError> {
        let key_id = req
            .params
            .get("key_id")
            .and_then(|v| v.as_str())
            .ok_or(McpError::invalid_params("key_id required"))?;
        validate_mcp_key_id(key_id)?;

        let nonce = req
            .params
            .get("nonce")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or(McpError::invalid_params("nonce required"))?;

        let ciphertext = req
            .params
            .get("ciphertext")
            .and_then(|v| v.as_str())
            .map(|s| crate::quantum_kernel::Ciphertext {
                nonce: nonce.to_string(),
                ciphertext: s.to_string(),
                key_id: key_id.to_string(),
            })
            .ok_or(McpError::invalid_params("ciphertext required"))?;

        let plain = self
            .vault
            .retrieve(key_id.as_bytes(), &ciphertext)
            .map_err(|e| McpError::internal_error(&e))?;

        let text = String::from_utf8(plain)
            .map_err(|e| McpError::internal_error(&format!("Invalid UTF-8 plaintext: {}", e)))?;

        Ok(serde_json::json!({
            "plaintext": text
        }))
    }

    fn handle_list_keys(&self, _req: &McpRequest) -> Result<serde_json::Value, McpError> {
        Ok(serde_json::json!({
            "keys": self.vault.list_keypairs()
        }))
    }

    fn handle_delete_key(&self, req: &McpRequest) -> Result<serde_json::Value, McpError> {
        let key_id = req
            .params
            .get("key_id")
            .and_then(|v| v.as_str())
            .ok_or(McpError::invalid_params("key_id required"))?;
        validate_mcp_key_id(key_id)?;

        self.vault.remove_keypair(key_id);

        Ok(serde_json::json!({
            "deleted": true,
            "key_id": key_id
        }))
    }

    fn handle_clear_cache(&self, _req: &McpRequest) -> Result<serde_json::Value, McpError> {
        Ok(serde_json::json!({
            "cleared": false,
            "reason": "Zero-copy Vault stores no plaintext key cache"
        }))
    }

    fn handle_info(&self, _req: &McpRequest) -> Result<serde_json::Value, McpError> {
        Ok(serde_json::json!({
            "name": "Abir-Guard",
            "version": env!("CARGO_PKG_VERSION"),
            "mcp_version": "1.0"
        }))
    }
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new()
    }
}

pub fn parse_request(line: &str) -> Result<McpRequest, McpError> {
    serde_json::from_str(line).map_err(|e| McpError::invalid_request(&e.to_string()))
}

/// Process a JSON-RPC 2.0 request line, honoring notifications (`id: None` -> `None`)
/// and returning standard `-32700` parse errors on malformed JSON.
pub fn handle_json_line(server: &McpServer, line: &str) -> Option<McpResponse> {
    match serde_json::from_str::<serde_json::Value>(line) {
        Err(e) => Some(McpResponse {
            jsonrpc: "2.0".to_string(),
            id: None,
            result: None,
            error: Some(McpError::parse_error(&format!("Parse error: {}", e))),
        }),
        Ok(val) => match serde_json::from_value::<McpRequest>(val) {
            Err(e) => Some(McpResponse {
                jsonrpc: "2.0".to_string(),
                id: None,
                result: None,
                error: Some(McpError::invalid_request(&e.to_string())),
            }),
            Ok(req) => {
                let is_notification = req.id.is_none();
                let resp = server.handle(req);
                if is_notification {
                    None
                } else {
                    Some(resp)
                }
            }
        },
    }
}

fn validate_mcp_key_id(key_id: &str) -> Result<(), McpError> {
    if key_id.is_empty() || key_id.len() > 64 {
        return Err(McpError::invalid_params("key_id must be 1..=64 chars"));
    }
    if key_id.starts_with("__")
        || key_id.contains(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
    {
        return Err(McpError::invalid_params(
            "key_id must be ASCII alphanumeric, hyphens, or underscores and cannot start with __",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp() {
        let server = McpServer::new();

        let req = McpRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(1)),
            method: "generate_key".to_string(),
            params: serde_json::json!({"key_id": "test"}),
        };

        let resp = server.handle(req);
        assert!(resp.error.is_none());
        let res = resp.result.unwrap();
        // Regression check: public_key must be a string, never an array leaking secret_key
        assert!(res["public_key"].is_string());
    }

    #[test]
    fn test_mcp_decrypt_missing_nonce_does_not_panic() {
        let server = McpServer::new();
        server.handle(McpRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(1)),
            method: "generate_key".to_string(),
            params: serde_json::json!({"key_id": "k1"}),
        });

        let resp = server.handle(McpRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(2)),
            method: "decrypt".to_string(),
            params: serde_json::json!({"key_id": "k1", "ciphertext": "AAAA"}),
        });
        assert!(resp.error.is_some());
    }

    #[test]
    fn test_mcp_rejects_invalid_key_id() {
        let server = McpServer::new();
        let resp = server.handle(McpRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(1)),
            method: "generate_key".to_string(),
            params: serde_json::json!({"key_id": "../etc/passwd"}),
        });
        assert!(resp.error.is_some());

        let del_resp = server.handle(McpRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(2)),
            method: "delete_key".to_string(),
            params: serde_json::json!({"key_id": "__system_reserved"}),
        });
        assert!(del_resp.error.is_some());
    }

    #[test]
    fn test_handle_json_line_parse_error_and_notification() {
        let server = McpServer::new();
        let bad = handle_json_line(&server, "{not json").expect("parse error response");
        assert_eq!(bad.error.unwrap().code, -32700);

        let notif = handle_json_line(&server, r#"{"jsonrpc":"2.0","method":"info"}"#);
        assert!(notif.is_none());
    }
}
