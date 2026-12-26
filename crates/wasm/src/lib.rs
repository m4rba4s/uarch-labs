//! Single wasm-bindgen JSON envelope entrypoint for all three labs (Stage 0 stub).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_bindgen::prelude::wasm_bindgen;

#[derive(Debug, Deserialize)]
struct Request {
    id: u64,
    lab: String,
    op: String,
    #[serde(default)]
    #[allow(dead_code)]
    payload: Value,
}

#[derive(Debug, Serialize)]
struct Response<T: Serialize> {
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct PingData {
    labs: Vec<&'static str>,
}

fn dispatch_inner(req_json: &str) -> String {
    let req: Request = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(err) => {
            let resp: Response<()> = Response {
                id: 0,
                ok: false,
                data: None,
                error: Some(format!("invalid request json: {err}")),
            };
            return serde_json::to_string(&resp)
                .unwrap_or_else(|_| r#"{"id":0,"ok":false,"error":"serialization failed"}"#.to_string());
        }
    };

    let resp = match (req.lab.as_str(), req.op.as_str()) {
        ("system", "ping") => Response {
            id: req.id,
            ok: true,
            data: Some(PingData {
                labs: vec![glitch_core::LAB_ID, barrier_core::LAB_ID, jit_core::LAB_ID],
            }),
            error: None,
        },
        _ => Response {
            id: req.id,
            ok: false,
            data: None,
            error: Some(format!("not implemented: {}:{}", req.lab, req.op)),
        },
    };

    serde_json::to_string(&resp)
        .unwrap_or_else(|_| r#"{"id":0,"ok":false,"error":"serialization failed"}"#.to_string())
}

#[wasm_bindgen]
pub fn dispatch(req_json: &str) -> String {
    dispatch_inner(req_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_returns_three_labs() {
        let out = dispatch_inner(r#"{"id":7,"lab":"system","op":"ping","payload":{}}"#);
        let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
        assert_eq!(v["id"], 7);
        assert_eq!(v["ok"], true);
        assert_eq!(v["data"]["labs"], serde_json::json!(["glitch", "barrier", "jit"]));
    }

    #[test]
    fn invalid_json_does_not_panic() {
        let out = dispatch_inner("{not-json");
        let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().is_some());
    }

    #[test]
    fn unknown_op_returns_error() {
        let out = dispatch_inner(r#"{"id":2,"lab":"glitch","op":"check","payload":{}}"#);
        let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
        assert_eq!(v["id"], 2);
        assert_eq!(v["ok"], false);
    }
}
