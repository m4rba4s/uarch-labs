//! Single wasm-bindgen JSON envelope entrypoint for all three labs.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_bindgen::prelude::wasm_bindgen;

use glitch_core::{
    assemble, check, functional_failures, run, run_traced, search_vector_range, Fault,
    FunctionalFailure, InputError, BOOT_MAGIC, E, FUNCTIONAL_STEP_LIMIT, REJECT_MAGIC, VEC_A,
    VEC_B, VULN,
};

#[derive(Debug, Deserialize)]
struct Request {
    id: u64,
    lab: String,
    op: String,
    #[serde(default)]
    payload: Value,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum ErrorValue {
    Message(String),
    Input(InputError),
}

#[derive(Debug, Serialize)]
struct Response<T: Serialize> {
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ErrorValue>,
}

#[derive(Debug, Serialize)]
struct PingData {
    labs: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct VulnVectors {
    #[serde(rename = "E")]
    e: [u32; 4],
    #[serde(rename = "A")]
    a: [u32; 4],
    #[serde(rename = "B")]
    b: [u32; 4],
}

#[derive(Debug, Serialize)]
struct VulnData {
    source: &'static str,
    vectors: VulnVectors,
    boot_magic: u32,
    reject_magic: u32,
}

#[derive(Debug, Serialize)]
struct AssembledInsn {
    pc: u32,
    line: usize,
    text: String,
}

#[derive(Debug, Deserialize)]
struct SourcePayload {
    source: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum VectorArg {
    Named(String),
    Words([u32; 4]),
}

#[derive(Debug, Deserialize)]
struct RunPayload {
    source: String,
    vector: VectorArg,
    #[serde(default)]
    fault: Option<Fault>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct CheckPayload {
    source: String,
    level: u8,
}

#[derive(Debug, Serialize)]
struct SliceTask {
    vector: &'static str,
    t: usize,
    include_flips: bool,
    runs: usize,
}

#[derive(Debug, Serialize)]
struct CheckPrepData {
    level: u8,
    static_size: usize,
    dynamic_steps_valid_e: usize,
    passed_functional: bool,
    functional_failures: Vec<FunctionalFailure>,
    tasks: Vec<SliceTask>,
}

#[derive(Debug, Deserialize)]
struct CheckSlicePayload {
    source: String,
    vector: VectorArg,
    include_flips: bool,
    base_t: usize,
    t_start: usize,
    t_end: usize,
    max_bypasses: usize,
}

fn ok_resp<T: Serialize>(id: u64, data: T) -> String {
    let resp = Response {
        id,
        ok: true,
        data: Some(data),
        error: None,
    };
    serde_json::to_string(&resp)
        .unwrap_or_else(|_| r#"{"id":0,"ok":false,"error":"serialization failed"}"#.to_string())
}

fn err_msg(id: u64, message: impl Into<String>) -> String {
    let resp: Response<()> = Response {
        id,
        ok: false,
        data: None,
        error: Some(ErrorValue::Message(message.into())),
    };
    serde_json::to_string(&resp)
        .unwrap_or_else(|_| r#"{"id":0,"ok":false,"error":"serialization failed"}"#.to_string())
}

fn err_input(id: u64, err: InputError) -> String {
    let resp: Response<()> = Response {
        id,
        ok: false,
        data: None,
        error: Some(ErrorValue::Input(err)),
    };
    serde_json::to_string(&resp)
        .unwrap_or_else(|_| r#"{"id":0,"ok":false,"error":"serialization failed"}"#.to_string())
}

fn resolve_vector(arg: &VectorArg) -> Result<[u32; 4], String> {
    match arg {
        VectorArg::Words(w) => Ok(*w),
        VectorArg::Named(name) => match name.as_str() {
            "A" | "a" => Ok(VEC_A),
            "B" | "b" => Ok(VEC_B),
            "E" | "e" => Ok(E),
            other => Err(format!("unknown vector '{other}' (expected A, B, E, or [u32; 4])")),
        },
    }
}

fn handle_glitch(id: u64, op: &str, payload: Value) -> String {
    match op {
        "vuln" => ok_resp(
            id,
            VulnData {
                source: VULN,
                vectors: VulnVectors {
                    e: E,
                    a: VEC_A,
                    b: VEC_B,
                },
                boot_magic: BOOT_MAGIC,
                reject_magic: REJECT_MAGIC,
            },
        ),
        "assemble" => {
            let p: SourcePayload = match serde_json::from_value(payload) {
                Ok(v) => v,
                Err(e) => return err_msg(id, format!("invalid payload: {e}")),
            };
            match assemble(&p.source) {
                Ok(insns) => {
                    let out: Vec<AssembledInsn> = insns
                        .into_iter()
                        .enumerate()
                        .map(|(idx, insn)| AssembledInsn {
                            pc: (idx.saturating_mul(4)) as u32,
                            line: insn.line,
                            text: insn.text,
                        })
                        .collect();
                    ok_resp(id, out)
                }
                Err(e) => err_input(id, e),
            }
        }
        "run" => {
            let p: RunPayload = match serde_json::from_value(payload) {
                Ok(v) => v,
                Err(e) => return err_msg(id, format!("invalid payload: {e}")),
            };
            let vec = match resolve_vector(&p.vector) {
                Ok(v) => v,
                Err(msg) => return err_msg(id, msg),
            };
            let code = match assemble(&p.source) {
                Ok(c) => c,
                Err(e) => return err_input(id, e),
            };
            let limit = p.limit.unwrap_or(FUNCTIONAL_STEP_LIMIT).min(5_000);
            let trace = run_traced(&code, vec, E, p.fault, limit);
            ok_resp(id, trace)
        }
        "check" => {
            let p: CheckPayload = match serde_json::from_value(payload) {
                Ok(v) => v,
                Err(e) => return err_msg(id, format!("invalid payload: {e}")),
            };
            match check(&p.source, p.level) {
                Ok(res) => ok_resp(id, res),
                Err(e) => err_input(id, e),
            }
        }
        "check_prep" => {
            let p: CheckPayload = match serde_json::from_value(payload) {
                Ok(v) => v,
                Err(e) => return err_msg(id, format!("invalid payload: {e}")),
            };
            if !(1..=3).contains(&p.level) {
                return err_input(
                    id,
                    InputError::new(1, format!("invalid Glitch Arena level {}; expected 1..=3", p.level)),
                );
            }
            let code = match assemble(&p.source) {
                Ok(c) => c,
                Err(e) => return err_input(id, e),
            };
            let static_size = code.len();
            let (_, dynamic_steps_valid_e) = run(&code, E, E, None, FUNCTIONAL_STEP_LIMIT);
            let failures = functional_failures(&code);
            if !failures.is_empty() {
                return ok_resp(
                    id,
                    CheckPrepData {
                        level: p.level,
                        static_size,
                        dynamic_steps_valid_e,
                        passed_functional: false,
                        functional_failures: failures,
                        tasks: Vec::new(),
                    },
                );
            }
            let (vecs, include_flips): (&[(&'static str, [u32; 4])], bool) = match p.level {
                1 => (&[("A", VEC_A)], false),
                2 => (&[("A", VEC_A)], true),
                _ => (&[("A", VEC_A), ("B", VEC_B)], true),
            };
            let per_t = if include_flips { 993_usize } else { 1_usize };
            let tasks = vecs
                .iter()
                .map(|(name, vec)| {
                    let (_, t) = run(&code, *vec, E, None, FUNCTIONAL_STEP_LIMIT);
                    SliceTask {
                        vector: name,
                        t,
                        include_flips,
                        runs: t.saturating_mul(per_t),
                    }
                })
                .collect();
            ok_resp(
                id,
                CheckPrepData {
                    level: p.level,
                    static_size,
                    dynamic_steps_valid_e,
                    passed_functional: true,
                    functional_failures: Vec::new(),
                    tasks,
                },
            )
        }
        "check_slice" => {
            let p: CheckSlicePayload = match serde_json::from_value(payload) {
                Ok(v) => v,
                Err(e) => return err_msg(id, format!("invalid payload: {e}")),
            };
            let vec = match resolve_vector(&p.vector) {
                Ok(v) => v,
                Err(msg) => return err_msg(id, msg),
            };
            let code = match assemble(&p.source) {
                Ok(c) => c,
                Err(e) => return err_input(id, e),
            };
            let clamped_t = p.base_t.min(FUNCTIONAL_STEP_LIMIT);
            let res = search_vector_range(
                &code,
                vec,
                p.include_flips,
                p.t_start,
                p.t_end,
                clamped_t,
                p.max_bypasses.min(100),
            );
            ok_resp(id, res)
        }
        _ => err_msg(id, format!("not implemented: glitch:{op}")),
    }
}

fn dispatch_inner(req_json: &str) -> String {
    let req: Request = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(err) => return err_msg(0, format!("invalid request json: {err}")),
    };

    match (req.lab.as_str(), req.op.as_str()) {
        ("system", "ping") => ok_resp(
            req.id,
            PingData {
                labs: vec![glitch_core::LAB_ID, barrier_core::LAB_ID, jit_core::LAB_ID],
            },
        ),
        ("glitch", op) => handle_glitch(req.id, op, req.payload),
        _ => err_msg(req.id, format!("not implemented: {}:{}", req.lab, req.op)),
    }
}

#[wasm_bindgen]
pub fn dispatch(req_json: &str) -> String {
    dispatch_inner(req_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(req: Value) -> Value {
        let out = dispatch_inner(&req.to_string());
        serde_json::from_str(&out).unwrap_or(Value::Null)
    }

    #[test]
    fn ping_returns_three_labs() {
        let v = call(serde_json::json!({"id":7,"lab":"system","op":"ping","payload":{}}));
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
        let v = call(serde_json::json!({"id":2,"lab":"barrier","op":"check","payload":{}}));
        assert_eq!(v["id"], 2);
        assert_eq!(v["ok"], false);
    }

    #[test]
    fn glitch_vuln_assemble_and_input_error() {
        let v = call(serde_json::json!({"id":1,"lab":"glitch","op":"vuln","payload":{}}));
        assert_eq!(v["ok"], true);
        assert_eq!(v["data"]["boot_magic"], BOOT_MAGIC);

        let a = call(serde_json::json!({"id":2,"lab":"glitch","op":"assemble","payload":{"source": VULN}}));
        assert_eq!(a["ok"], true);
        assert_eq!(a["data"].as_array().map(Vec::len), Some(21));

        let bad = call(serde_json::json!({"id":3,"lab":"glitch","op":"assemble","payload":{"source": "nop\nbadop x1"}}));
        assert_eq!(bad["ok"], false);
        assert_eq!(bad["error"]["line"], 2);
        assert!(bad["error"]["message"].as_str().is_some());
    }

    #[test]
    fn glitch_run_skip_bypasses_and_check_slices_match() {
        let r = call(serde_json::json!({
            "id": 10,
            "lab": "glitch",
            "op": "run",
            "payload": { "source": VULN, "vector": "A", "fault": { "kind": "skip", "t": 2 } }
        }));
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["outcome"], "BOOT");

        let full = call(serde_json::json!({
            "id": 11,
            "lab": "glitch",
            "op": "check",
            "payload": { "source": VULN, "level": 2 }
        }));
        assert_eq!(full["ok"], true);
        assert_eq!(full["data"]["runs"], 41_706);
        assert_eq!(full["data"]["skip_bypasses"], 2);
        assert_eq!(full["data"]["flip_bypasses"], 11);
        assert_eq!(full["data"]["counts"]["boot"], 13);
        assert_eq!(full["data"]["counts"]["reject"], 39_412);
        assert_eq!(full["data"]["counts"]["crash"], 1_389);
        assert_eq!(full["data"]["counts"]["hang"], 892);

        let prep = call(serde_json::json!({
            "id": 12,
            "lab": "glitch",
            "op": "check_prep",
            "payload": { "source": VULN, "level": 2 }
        }));
        assert_eq!(prep["ok"], true);
        assert_eq!(prep["data"]["passed_functional"], true);
        let t = prep["data"]["tasks"][0]["t"].as_u64().unwrap_or(0) as usize;
        assert_eq!(t, 42);

        let mut runs = 0_u64;
        let mut boot = 0_u64;
        let mut skip = 0_u64;
        let mut flip = 0_u64;
        let mut start = 0_usize;
        while start < t {
            let s = call(serde_json::json!({
                "id": 13,
                "lab": "glitch",
                "op": "check_slice",
                "payload": {
                    "source": VULN,
                    "vector": "A",
                    "include_flips": true,
                    "base_t": t,
                    "t_start": start,
                    "t_end": start + 6,
                    "max_bypasses": 100
                }
            }));
            assert_eq!(s["ok"], true);
            runs += s["data"]["runs"].as_u64().unwrap_or(0);
            boot += s["data"]["counts"]["boot"].as_u64().unwrap_or(0);
            skip += s["data"]["skip_bypasses"].as_u64().unwrap_or(0);
            flip += s["data"]["flip_bypasses"].as_u64().unwrap_or(0);
            start += 6;
        }
        assert_eq!(runs, 41_706);
        assert_eq!(boot, 13);
        assert_eq!(skip, 2);
        assert_eq!(flip, 11);
    }

    #[test]
    fn fuzz_wasm_dispatch_5000_malformed_envelopes_no_panic() {
        let mut seed: u64 = 0x5EED_F00D_1234_5678;
        let mut next = || -> u64 {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let labs = ["system", "glitch", "barrier", "jit", "", "unknown"];
        let ops = [
            "ping",
            "vuln",
            "assemble",
            "run",
            "check",
            "check_prep",
            "check_slice",
            "bogus",
            "",
        ];
        let bad_payloads = [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!(123),
            serde_json::json!("str"),
            serde_json::json!({"source": 42}),
            serde_json::json!({"source": "bad\nop"}),
            serde_json::json!({"source": "nop\necall", "vector": "Z"}),
            serde_json::json!({"source": "nop\necall", "vector": [1, 2]}),
            serde_json::json!({"source": "nop\necall", "vector": "A", "fault": {"kind": "skip", "t": -1}}),
            serde_json::json!({"source": "nop\necall", "vector": "A", "fault": {"kind": "flip", "t": 0, "reg": 999, "bit": 999}}),
            serde_json::json!({"source": "nop\necall", "level": 0}),
            serde_json::json!({"source": "nop\necall", "level": 99}),
            serde_json::json!({"source": "nop\necall", "vector": "A", "include_flips": false, "base_t": 99999999, "t_start": 50, "t_end": 10, "max_bypasses": 99999}),
        ];

        for i in 0..5_000 {
            let input = if i % 4 == 0 {
                // Raw malformed JSON string
                let len = (next() as usize) % 128;
                const CH: &[char] = &['{', '}', '[', ']', '"', ':', ',', '\\', '0', 'x', 'a', '\n', '\0', 'é'];
                let mut s = String::with_capacity(len);
                for _ in 0..len {
                    s.push(CH[(next() as usize) % CH.len()]);
                }
                s
            } else {
                let id = next();
                let lab = labs[(next() as usize) % labs.len()];
                let op = ops[(next() as usize) % ops.len()];
                let payload = &bad_payloads[(next() as usize) % bad_payloads.len()];
                serde_json::json!({"id": id, "lab": lab, "op": op, "payload": payload}).to_string()
            };

            let out = dispatch_inner(&input);
            let parsed: Value = serde_json::from_str(&out)
                .unwrap_or_else(|e| panic!("dispatch returned invalid json '{out}': {e}"));
            assert!(parsed["ok"].is_boolean(), "missing boolean 'ok' in '{out}'");
        }
    }
}
