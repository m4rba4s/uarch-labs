//! Single wasm-bindgen JSON envelope entrypoint for all three labs.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_bindgen::prelude::wasm_bindgen;

use barrier_core::{
    check_level, level_spec, run_litmus_suite, InputError as BarrierInputError, LevelId, LevelSpec,
    Model, ThreadAnnotations, ACQ_COST, DEFAULT_MAX_STATES, REL_COST,
};
use glitch_core::{
    assemble, check, functional_failures, run, run_traced, search_vector_range, Fault,
    FunctionalFailure, InputError, BOOT_MAGIC, E, FUNCTIONAL_STEP_LIMIT, REJECT_MAGIC, VEC_A,
    VEC_B, VULN,
};
use jit_core::{
    mutant_spec, t86::MAX_RULE_LINES, validate_rule, verify_attack, verify_fix_range,
    InputError as JitInputError, JitExecOutcome, LevelId as JitLevelId, MutantSpec, OutcomeReport,
    RuleFailure, BPF2T, INIT as JIT_INIT, MAX_BPF_INSNS, TNAMES,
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
    BarrierInput(BarrierInputError),
    JitInput(JitInputError),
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

#[derive(Debug, Serialize)]
struct BarrierCosts {
    st: u32,
    ld: u32,
    sy: u32,
    acq: u32,
    rel: u32,
}

#[derive(Debug, Serialize)]
struct BarrierLevelsData {
    levels: Vec<LevelSpec>,
    costs: BarrierCosts,
    models: Vec<&'static str>,
    max_states: usize,
}

#[derive(Debug, Deserialize)]
struct BarrierCheckPayload {
    level: String,
    model: Model,
    #[serde(default)]
    annotations: Option<Vec<ThreadAnnotations>>,
    #[serde(default)]
    max_states: Option<usize>,
}

fn err_barrier_input(id: u64, err: BarrierInputError) -> String {
    let resp: Response<()> = Response {
        id,
        ok: false,
        data: None,
        error: Some(ErrorValue::BarrierInput(err)),
    };
    serde_json::to_string(&resp)
        .unwrap_or_else(|_| r#"{"id":0,"ok":false,"error":"serialization failed"}"#.to_string())
}

fn handle_barrier(id: u64, op: &str, payload: Value) -> String {
    match op {
        "levels" => ok_resp(
            id,
            BarrierLevelsData {
                levels: LevelId::ALL.into_iter().map(level_spec).collect(),
                costs: BarrierCosts {
                    st: 3,
                    ld: 3,
                    sy: 6,
                    acq: ACQ_COST,
                    rel: REL_COST,
                },
                models: vec!["SC", "TSO", "WEAK"],
                max_states: DEFAULT_MAX_STATES,
            },
        ),
        "litmus" => ok_resp(id, run_litmus_suite()),
        "check" => {
            let p: BarrierCheckPayload = match serde_json::from_value(payload) {
                Ok(v) => v,
                Err(e) => return err_msg(id, format!("invalid payload: {e}")),
            };
            let Some(level) = LevelId::from_str_id(&p.level) else {
                return err_barrier_input(
                    id,
                    BarrierInputError::new(
                        1,
                        format!(
                            "unknown Barrier Golf level '{}'; expected MP, SB, RING, or SEQLOCK",
                            p.level
                        ),
                    ),
                );
            };
            let max_states = p.max_states.unwrap_or(DEFAULT_MAX_STATES).min(DEFAULT_MAX_STATES);
            match check_level(p.model, level, p.annotations.as_deref(), max_states) {
                Ok(res) => ok_resp(id, res),
                Err(e) => err_barrier_input(id, e),
            }
        }
        _ => err_msg(id, format!("not implemented: barrier:{op}")),
    }
}

fn hex64(v: u64) -> String {
    format!("0x{v:016x}")
}

fn hex_regs(regs: [u64; 11]) -> [String; 11] {
    std::array::from_fn(|i| hex64(regs[i]))
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "lowercase")]
enum JitOutcomeWire {
    Regs(Box<[String; 11]>),
    Trap(String),
}

impl From<JitExecOutcome> for JitOutcomeWire {
    fn from(o: JitExecOutcome) -> Self {
        match o {
            JitExecOutcome::Regs(r) => Self::Regs(Box::new(hex_regs(r))),
            JitExecOutcome::Trap(t) => Self::Trap(t),
        }
    }
}

#[derive(Debug, Serialize)]
struct OutcomeReportWire {
    interp_regs: [String; 11],
    jit_outcome: JitOutcomeWire,
    diverged: bool,
    diff_regs: Vec<u8>,
    t86_disasm: Vec<String>,
}

impl From<OutcomeReport> for OutcomeReportWire {
    fn from(r: OutcomeReport) -> Self {
        Self {
            interp_regs: hex_regs(r.interp_regs),
            jit_outcome: r.jit_outcome.into(),
            diverged: r.diverged,
            diff_regs: r.diff_regs,
            t86_disasm: r.t86_disasm,
        }
    }
}

#[derive(Debug, Serialize)]
struct AttackReportWire {
    level: JitLevelId,
    rule_key: String,
    bpf_insns: Vec<String>,
    good_report: OutcomeReportWire,
    mutant_report: OutcomeReportWire,
    passed: bool,
}

#[derive(Debug, Serialize)]
struct RuleFailureWire {
    bpf_text: String,
    init_regs: [String; 11],
    interp_regs: [String; 11],
    jit_outcome: JitOutcomeWire,
    diff_regs: Vec<u8>,
}

impl From<RuleFailure> for RuleFailureWire {
    fn from(f: RuleFailure) -> Self {
        Self {
            bpf_text: f.bpf_text,
            init_regs: hex_regs(f.init_regs),
            interp_regs: hex_regs(f.interp_regs),
            jit_outcome: f.jit_outcome.into(),
            diff_regs: f.diff_regs,
        }
    }
}

#[derive(Debug, Serialize)]
struct FixSliceWire {
    level: JitLevelId,
    rule_key: String,
    total: usize,
    failing: usize,
    passed: bool,
    first_failure: Option<RuleFailureWire>,
}

#[derive(Debug, Serialize)]
struct RegMapEntry {
    bpf: String,
    t86: &'static str,
}

#[derive(Debug, Serialize)]
struct JitLevelsData {
    levels: Vec<MutantSpec>,
    init_regs: [String; 11],
    reg_map: Vec<RegMapEntry>,
    max_bpf_insns: usize,
    max_rule_lines: usize,
}

#[derive(Debug, Deserialize)]
struct JitAttackPayload {
    level: String,
    source: String,
}

#[derive(Debug, Deserialize)]
struct JitFixValidatePayload {
    level: String,
    rule_lines: Vec<String>,
}

#[derive(Debug, Serialize)]
struct JitFixValidateData {
    level: JitLevelId,
    rule_key: &'static str,
    total_slices: usize,
}

#[derive(Debug, Deserialize)]
struct JitFixSlicePayload {
    level: String,
    rule_lines: Vec<String>,
    d_start: usize,
    d_end: usize,
    #[serde(default)]
    stop_first: bool,
}

#[derive(Debug, Deserialize)]
struct JitFixFullPayload {
    level: String,
    rule_lines: Vec<String>,
    #[serde(default)]
    stop_first: bool,
}

fn err_jit_input(id: u64, err: JitInputError) -> String {
    let resp: Response<()> = Response {
        id,
        ok: false,
        data: None,
        error: Some(ErrorValue::JitInput(err)),
    };
    serde_json::to_string(&resp)
        .unwrap_or_else(|_| r#"{"id":0,"ok":false,"error":"serialization failed"}"#.to_string())
}

fn parse_jit_level(id: u64, raw: &str) -> Result<JitLevelId, String> {
    JitLevelId::from_str_id(raw).ok_or_else(|| {
        err_jit_input(
            id,
            JitInputError::new(
                1,
                format!("unknown JIT Liar level '{raw}'; expected L1..L8"),
            ),
        )
    })
}

fn handle_jit(id: u64, op: &str, payload: Value) -> String {
    match op {
        "levels" => {
            let reg_map = BPF2T
                .iter()
                .enumerate()
                .map(|(i, &ti)| RegMapEntry {
                    bpf: format!("r{i}"),
                    t86: TNAMES.get(usize::from(ti)).copied().unwrap_or("?"),
                })
                .collect();
            ok_resp(
                id,
                JitLevelsData {
                    levels: JitLevelId::ALL.into_iter().map(mutant_spec).collect(),
                    init_regs: hex_regs(JIT_INIT),
                    reg_map,
                    max_bpf_insns: MAX_BPF_INSNS,
                    max_rule_lines: MAX_RULE_LINES,
                },
            )
        }
        "attack" => {
            let p: JitAttackPayload = match serde_json::from_value(payload) {
                Ok(v) => v,
                Err(e) => return err_msg(id, format!("invalid payload: {e}")),
            };
            let level = match parse_jit_level(id, &p.level) {
                Ok(l) => l,
                Err(resp) => return resp,
            };
            match verify_attack(level, &p.source) {
                Ok(rep) => ok_resp(
                    id,
                    AttackReportWire {
                        level: rep.level,
                        rule_key: rep.rule_key,
                        bpf_insns: rep.bpf_insns,
                        good_report: rep.good_report.into(),
                        mutant_report: rep.mutant_report.into(),
                        passed: rep.passed,
                    },
                ),
                Err(e) => err_jit_input(id, e),
            }
        }
        "fix_validate" => {
            let p: JitFixValidatePayload = match serde_json::from_value(payload) {
                Ok(v) => v,
                Err(e) => return err_msg(id, format!("invalid payload: {e}")),
            };
            let level = match parse_jit_level(id, &p.level) {
                Ok(l) => l,
                Err(resp) => return resp,
            };
            let spec = mutant_spec(level);
            match validate_rule(spec.rule_key, &p.rule_lines) {
                Ok(()) => ok_resp(
                    id,
                    JitFixValidateData {
                        level,
                        rule_key: spec.rule_key,
                        total_slices: 10,
                    },
                ),
                Err(e) => err_jit_input(id, e),
            }
        }
        "fix_slice" => {
            let p: JitFixSlicePayload = match serde_json::from_value(payload) {
                Ok(v) => v,
                Err(e) => return err_msg(id, format!("invalid payload: {e}")),
            };
            let level = match parse_jit_level(id, &p.level) {
                Ok(l) => l,
                Err(resp) => return resp,
            };
            match verify_fix_range(level, &p.rule_lines, p.d_start, p.d_end, p.stop_first) {
                Ok(res) => ok_resp(
                    id,
                    FixSliceWire {
                        level,
                        rule_key: res.rule_key,
                        total: res.total,
                        failing: res.failing,
                        passed: res.failing == 0,
                        first_failure: res.first_failure.map(Into::into),
                    },
                ),
                Err(e) => err_jit_input(id, e),
            }
        }
        "fix" => {
            let p: JitFixFullPayload = match serde_json::from_value(payload) {
                Ok(v) => v,
                Err(e) => return err_msg(id, format!("invalid payload: {e}")),
            };
            let level = match parse_jit_level(id, &p.level) {
                Ok(l) => l,
                Err(resp) => return resp,
            };
            match verify_fix_range(level, &p.rule_lines, 0, 10, p.stop_first) {
                Ok(res) => ok_resp(
                    id,
                    FixSliceWire {
                        level,
                        rule_key: res.rule_key,
                        total: res.total,
                        failing: res.failing,
                        passed: res.failing == 0,
                        first_failure: res.first_failure.map(Into::into),
                    },
                ),
                Err(e) => err_jit_input(id, e),
            }
        }
        _ => err_msg(id, format!("not implemented: jit:{op}")),
    }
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
        ("barrier", op) => handle_barrier(req.id, op, req.payload),
        ("jit", op) => handle_jit(req.id, op, req.payload),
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
        let v = call(serde_json::json!({"id":2,"lab":"jit","op":"bogus","payload":{}}));
        assert_eq!(v["id"], 2);
        assert_eq!(v["ok"], false);
        let v2 = call(serde_json::json!({"id":3,"lab":"barrier","op":"bogus","payload":{}}));
        assert_eq!(v2["id"], 3);
        assert_eq!(v2["ok"], false);
    }

    #[test]
    fn jit_levels_attack_fix_and_static_validation() {
        let lv = call(serde_json::json!({"id":40,"lab":"jit","op":"levels","payload":{}}));
        assert_eq!(lv["ok"], true);
        assert_eq!(lv["data"]["levels"].as_array().map(Vec::len), Some(8));
        assert_eq!(lv["data"]["init_regs"].as_array().map(Vec::len), Some(11));
        assert_eq!(lv["data"]["reg_map"].as_array().map(Vec::len), Some(11));

        let a1 = call(serde_json::json!({
            "id": 41, "lab": "jit", "op": "attack",
            "payload": { "level": "L1", "source": "mov32 r0, -1" }
        }));
        assert_eq!(a1["ok"], true);
        assert_eq!(a1["data"]["passed"], true);
        assert_eq!(a1["data"]["mutant_report"]["interp_regs"][0], "0x00000000ffffffff");
        assert_eq!(a1["data"]["mutant_report"]["jit_outcome"]["value"][0], "0xffffffffffffffff");

        let a8 = call(serde_json::json!({
            "id": 42, "lab": "jit", "op": "attack",
            "payload": { "level": "L8", "source": "lddw r0, 0x8000000000000000; mov r1, -1; sdiv r0, r1" }
        }));
        assert_eq!(a8["ok"], true);
        assert_eq!(a8["data"]["passed"], true);
        assert_eq!(a8["data"]["mutant_report"]["interp_regs"][0], "0x8000000000000000");
        assert_eq!(a8["data"]["mutant_report"]["jit_outcome"]["kind"], "trap");
        assert_eq!(a8["data"]["mutant_report"]["jit_outcome"]["value"], "DE");

        let bad_r10 = call(serde_json::json!({
            "id": 43, "lab": "jit", "op": "attack",
            "payload": { "level": "L1", "source": "mov r10, 1" }
        }));
        assert_eq!(bad_r10["ok"], false);
        assert_eq!(bad_r10["error"]["line"], 1);

        let bad_loop = call(serde_json::json!({
            "id": 44, "lab": "jit", "op": "fix_validate",
            "payload": { "level": "L1", "rule_lines": ["L:", "jmp L"] }
        }));
        assert_eq!(bad_loop["ok"], false);
        assert!(bad_loop["error"]["message"].as_str().unwrap_or("").contains("forward-only"));

        let f1 = call(serde_json::json!({
            "id": 45, "lab": "jit", "op": "fix",
            "payload": { "level": "L1", "rule_lines": ["mov32 {dst}, {src}"] }
        }));
        assert_eq!(f1["ok"], true);
        assert_eq!(f1["data"]["passed"], true);
        assert_eq!(f1["data"]["total"], 54_720);
        assert_eq!(f1["data"]["failing"], 0);

        let l8_body = mutant_spec(JitLevelId::L8).mutated_body;
        let mut total = 0_u64;
        let mut failing = 0_u64;
        for d_start in (0..10).step_by(2) {
            let sl = call(serde_json::json!({
                "id": 46, "lab": "jit", "op": "fix_slice",
                "payload": {
                    "level": "L8",
                    "rule_lines": l8_body,
                    "d_start": d_start,
                    "d_end": d_start + 2,
                    "stop_first": false
                }
            }));
            assert_eq!(sl["ok"], true);
            total += sl["data"]["total"].as_u64().unwrap_or(0);
            failing += sl["data"]["failing"].as_u64().unwrap_or(0);
        }
        assert_eq!(total, 54_720);
        assert_eq!(failing, 100);
    }

    #[test]
    fn barrier_levels_litmus_and_check_match_oracle() {
        let lv = call(serde_json::json!({"id":20,"lab":"barrier","op":"levels","payload":{}}));
        assert_eq!(lv["ok"], true);
        assert_eq!(lv["data"]["levels"].as_array().map(Vec::len), Some(4));
        assert_eq!(
            lv["data"]["costs"],
            serde_json::json!({"st":3,"ld":3,"sy":6,"acq":2,"rel":2})
        );

        let lit = call(serde_json::json!({"id":21,"lab":"barrier","op":"litmus","payload":{}}));
        assert_eq!(lit["ok"], true);
        let arr = lit["data"].as_array().expect("litmus array");
        assert_eq!(arr.len(), 16);
        assert!(arr.iter().all(|r| r["passed"] == true));

        let mp_bad = call(serde_json::json!({
            "id": 22, "lab": "barrier", "op": "check",
            "payload": { "level": "MP", "model": "WEAK" }
        }));
        assert_eq!(mp_bad["ok"], true);
        assert_eq!(mp_bad["data"]["states_explored"], 40);
        assert_eq!(mp_bad["data"]["outcomes"], 3);
        assert_eq!(mp_bad["data"]["violated"], true);
        assert_eq!(
            mp_bad["data"]["counterexample"]["trace"].as_array().map(Vec::len),
            Some(5)
        );

        let seq_bad = call(serde_json::json!({
            "id": 23, "lab": "barrier", "op": "check",
            "payload": { "level": "SEQLOCK", "model": "WEAK" }
        }));
        assert_eq!(seq_bad["ok"], true);
        assert_eq!(seq_bad["data"]["states_explored"], 1050);
        assert_eq!(seq_bad["data"]["outcomes"], 9);
        assert_eq!(seq_bad["data"]["violated"], true);
        assert_eq!(
            seq_bad["data"]["counterexample"]["trace"].as_array().map(Vec::len),
            Some(10)
        );

        let mp_ok = call(serde_json::json!({
            "id": 24, "lab": "barrier", "op": "check",
            "payload": {
                "level": "MP", "model": "WEAK",
                "annotations": [
                    { "fences": {}, "acq_rel": [1] },
                    { "fences": {}, "acq_rel": [0] }
                ]
            }
        }));
        assert_eq!(mp_ok["ok"], true);
        assert_eq!(mp_ok["data"]["passed"], true);
        assert_eq!(mp_ok["data"]["cost"], 4);

        let sb_ok = call(serde_json::json!({
            "id": 25, "lab": "barrier", "op": "check",
            "payload": {
                "level": "SB", "model": "TSO",
                "annotations": [
                    { "fences": { "1": "sy" }, "acq_rel": [] },
                    { "fences": { "1": "sy" }, "acq_rel": [] }
                ]
            }
        }));
        assert_eq!(sb_ok["ok"], true);
        assert_eq!(sb_ok["data"]["passed"], true);
        assert_eq!(sb_ok["data"]["cost"], 12);

        let seq_ok = call(serde_json::json!({
            "id": 26, "lab": "barrier", "op": "check",
            "payload": {
                "level": "SEQLOCK", "model": "WEAK",
                "annotations": [
                    { "fences": { "1": "st" }, "acq_rel": [3] },
                    { "fences": { "4": "ld" }, "acq_rel": [0] }
                ]
            }
        }));
        assert_eq!(seq_ok["ok"], true);
        assert_eq!(seq_ok["data"]["passed"], true);
        assert_eq!(seq_ok["data"]["cost"], 10);

        let bad_gap = call(serde_json::json!({
            "id": 27, "lab": "barrier", "op": "check",
            "payload": {
                "level": "MP", "model": "WEAK",
                "annotations": [
                    { "fences": { "0": "sy" }, "acq_rel": [] },
                    { "fences": {}, "acq_rel": [] }
                ]
            }
        }));
        assert_eq!(bad_gap["ok"], false);
        assert!(bad_gap["error"]["line"].as_u64().is_some());

        let bad_req = call(serde_json::json!({
            "id": 28, "lab": "barrier", "op": "check",
            "payload": {
                "level": "MP", "model": "WEAK",
                "annotations": [
                    { "fences": {}, "acq_rel": [] },
                    { "fences": {}, "acq_rel": [1] }
                ]
            }
        }));
        assert_eq!(bad_req["ok"], false);
        assert!(bad_req["error"]["line"].as_u64().is_some());

        let bad_lvl = call(serde_json::json!({
            "id": 29, "lab": "barrier", "op": "check",
            "payload": { "level": "BAD", "model": "WEAK" }
        }));
        assert_eq!(bad_lvl["ok"], false);
        assert!(bad_lvl["error"]["line"].as_u64().is_some());

        let trunc = call(serde_json::json!({
            "id": 30, "lab": "barrier", "op": "check",
            "payload": { "level": "SEQLOCK", "model": "WEAK", "max_states": 10 }
        }));
        assert_eq!(trunc["ok"], true);
        assert_eq!(trunc["data"]["truncated"], true);
        assert_eq!(trunc["data"]["passed"], false);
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
            "levels",
            "litmus",
            "attack",
            "fix_validate",
            "fix_slice",
            "fix",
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
            serde_json::json!({"level": "NOPE", "model": "WEAK"}),
            serde_json::json!({"level": "MP", "model": "INVALID"}),
            serde_json::json!({"level": "MP", "model": "WEAK", "annotations": [{"fences": {"abc": "sy"}, "acq_rel": []}, {"fences": {}, "acq_rel": []}]}),
            serde_json::json!({"level": "MP", "model": "WEAK", "annotations": [{"fences": {"99": "sy"}, "acq_rel": [99]}]}),
            serde_json::json!({"level": "SEQLOCK", "model": "WEAK", "max_states": 0}),
            serde_json::json!({"level": "MP", "model": "SC", "max_states": 999999999}),
            serde_json::json!({"level": "L99", "source": "mov r0, 1"}),
            serde_json::json!({"level": "L1", "source": "mov r10, 1"}),
            serde_json::json!({"level": "L1", "rule_lines": ["L:", "jmp L"]}),
            serde_json::json!({"level": "L1", "rule_lines": ["mov64 rax, rax"], "d_start": 20, "d_end": 100}),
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
