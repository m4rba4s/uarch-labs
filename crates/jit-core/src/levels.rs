//! JIT Liar levels `L1–L8`, differential outcome checker, and 1.79M-case rule corpus engine.

use serde::{Deserialize, Serialize};

use crate::bpf::{interp, parse_bpf, BpfInsn, BpfOp, InputError};
use crate::t86::{default_rules, execute, lower, validate_rule, RuleSet};

pub const INIT: [u64; 11] = [
    0x1111_1111_1111_1111,
    0x2222_2222_2222_2222,
    0x3333_3333_3333_3333,
    0x4444_4444_4444_4444,
    0x5555_5555_5555_5555,
    0x6666_6666_6666_6666,
    0x7777_7777_7777_7777,
    0x8888_8888_8888_8888,
    0x9999_9999_9999_9999,
    0xAAAA_AAAA_AAAA_AAAA,
    0x0000_0000_7FFF_0000,
];

pub const VALS: [u64; 24] = [
    0,
    1,
    2,
    3,
    7,
    31,
    32,
    33,
    63,
    64,
    0x7F,
    0x80,
    0xFF,
    0x7FFF,
    0x8000,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFF,
    0x1_0000_0000,
    0x1_0000_0005,
    0x7FFF_FFFF_FFFF_FFFF,
    0x8000_0000_0000_0000,
    0xFFFF_FFFF_8000_0000,
    u64::MAX,
];

pub const IMMS: [i32; 11] = [
    0,
    1,
    -1,
    31,
    32,
    63,
    64,
    i32::MAX,
    i32::MIN,
    0x80,
    0x8000,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LevelId {
    L1,
    L2,
    L3,
    L4,
    L5,
    L6,
    L7,
    L8,
}

impl LevelId {
    pub const ALL: [LevelId; 8] = [
        LevelId::L1,
        LevelId::L2,
        LevelId::L3,
        LevelId::L4,
        LevelId::L5,
        LevelId::L6,
        LevelId::L7,
        LevelId::L8,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            LevelId::L1 => "L1",
            LevelId::L2 => "L2",
            LevelId::L3 => "L3",
            LevelId::L4 => "L4",
            LevelId::L5 => "L5",
            LevelId::L6 => "L6",
            LevelId::L7 => "L7",
            LevelId::L8 => "L8",
        }
    }

    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.to_ascii_uppercase().as_str() {
            "L1" => Some(LevelId::L1),
            "L2" => Some(LevelId::L2),
            "L3" => Some(LevelId::L3),
            "L4" => Some(LevelId::L4),
            "L5" => Some(LevelId::L5),
            "L6" => Some(LevelId::L6),
            "L7" => Some(LevelId::L7),
            "L8" => Some(LevelId::L8),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutantSpec {
    pub id: LevelId,
    pub title: &'static str,
    pub description: &'static str,
    pub rule_key: &'static str,
    pub mutated_body: Vec<String>,
    #[cfg(any(test, feature = "oracle-solutions"))]
    pub witness: &'static str,
}

fn mutant_body(level: LevelId) -> Vec<String> {
    let base = default_rules();
    match level {
        LevelId::L1 => vec!["mov64 {dst}, {src}".to_owned()],
        LevelId::L2 => {
            let mut r = base.get("arsh.32").cloned().unwrap_or_default();
            if let Some(s) = r.get_mut(4) {
                *s = "sar64 r11".to_owned();
            }
            if let Some(s) = r.get_mut(6) {
                *s = "mov32 {dst}, r11".to_owned();
            }
            r
        }
        LevelId::L3 => vec!["mov64 rcx, {src}".to_owned(), "shl64 {dst}".to_owned()],
        LevelId::L4 => base
            .get("div.64")
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|l| l != "mov64 r11, rdx" && l != "mov64 rdx, r11")
            .collect(),
        LevelId::L5 => base
            .get("mod.32")
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|l| l != "mov32 {dst}, {dst}")
            .collect(),
        LevelId::L6 => vec!["movsx8_64 {dst}, {src}".to_owned()],
        LevelId::L7 => base
            .get("div.32")
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|l| l.replace("cmpi32 r10, 0", "cmpi64 r10, 0"))
            .collect(),
        LevelId::L8 => {
            let r = base.get("sdiv.64").cloned().unwrap_or_default();
            let i = r.iter().position(|l| l == "cmpi64 r10, -1").unwrap_or(0);
            let j = r.iter().position(|l| l == "GO:").unwrap_or(r.len().saturating_sub(1));
            let mut out = Vec::with_capacity(r.len());
            out.extend_from_slice(&r[..i]);
            if j < r.len() {
                out.extend_from_slice(&r[j + 1..]);
            }
            out
        }
    }
}

pub fn mutant_spec(level: LevelId) -> MutantSpec {
    let (title, description, rule_key) = match level {
        LevelId::L1 => (
            "L1 — Missing 32-bit Zero-Extension",
            "mov.32 uses mov64 instead of mov32, leaking upper 32 bits.",
            "mov.32",
        ),
        LevelId::L2 => (
            "L2 — 64-bit Arithmetic Shift on 32-bit Value",
            "arsh.32 emits sar64 instead of sar32, failing to propagate the 32-bit sign bit.",
            "arsh.32",
        ),
        LevelId::L3 => (
            "L3 — Clobbered RCX (BPF r4)",
            "lsh.64 overwrites rcx (mapped to BPF r4) without saving/restoring it.",
            "lsh.64",
        ),
        LevelId::L4 => (
            "L4 — Clobbered RDX (BPF r3)",
            "div.64 fails to save/restore rdx (mapped to BPF r3) across div64.",
            "div.64",
        ),
        LevelId::L5 => (
            "L5 — Dirty Upper Bits on mod32 by Zero",
            "mod.32 omits mov32 {dst}, {dst} on the zero-divisor path.",
            "mod.32",
        ),
        LevelId::L6 => (
            "L6 — Wrong Width on movsx8_32",
            "movsx8_32.32 emits movsx8_64 instead of zero-extending to 32 bits.",
            "movsx8_32.32",
        ),
        LevelId::L7 => (
            "L7 — 64-bit Zero Check in div32",
            "div.32 checks cmpi64 r10, 0 instead of cmpi32 r10, 0, trapping when low 32 bits are 0.",
            "div.32",
        ),
        LevelId::L8 => (
            "L8 — Missing INT64_MIN / -1 Guard",
            "sdiv.64 omits the -1 divisor guard, triggering #DE on INT64_MIN / -1.",
            "sdiv.64",
        ),
    };

    MutantSpec {
        id: level,
        title,
        description,
        rule_key,
        mutated_body: mutant_body(level),
        #[cfg(any(test, feature = "oracle-solutions"))]
        witness: match level {
            LevelId::L1 => "mov32 r0, -1",
            LevelId::L2 => "mov32 r0, -2147483648; arsh32 r0, 1",
            LevelId::L3 => "mov r1, 1; mov r2, 3; mov r4, 7; lsh r1, r2",
            LevelId::L4 => "mov r3, 99; mov r0, 10; mov r1, 2; div r0, r1",
            LevelId::L5 => "lddw r0, 0x100000005; mov r1, 0; mod32 r0, r1",
            LevelId::L6 => "mov r1, 0x80; movsx8_32 r0, r1",
            LevelId::L7 => "lddw r1, 0x100000000; mov r0, 7; div32 r0, r1",
            LevelId::L8 => "lddw r0, 0x8000000000000000; mov r1, -1; sdiv r0, r1",
        },
    }
}

pub fn mutant_rules(level: LevelId) -> RuleSet {
    let spec = mutant_spec(level);
    let mut rules = default_rules();
    rules.insert(spec.rule_key.to_owned(), spec.mutated_body);
    rules
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "lowercase")]
pub enum JitExecOutcome {
    Regs([u64; 11]),
    Trap(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeReport {
    pub interp_regs: [u64; 11],
    pub jit_outcome: JitExecOutcome,
    pub diverged: bool,
    pub diff_regs: Vec<u8>,
    pub t86_disasm: Vec<String>,
}

pub fn evaluate_program(
    prog: &[BpfInsn],
    rules: &RuleSet,
    init_regs: [u64; 11],
) -> Result<OutcomeReport, InputError> {
    let expected = interp(prog, init_regs);
    let code = lower(prog, rules)?;
    let t86_disasm = code.iter().map(|ins| ins.format_text()).collect();
    match execute(&code, init_regs) {
        Ok(got) => {
            let mut diff_regs = Vec::new();
            for i in 0..11 {
                if expected[i] != got[i] {
                    diff_regs.push(i as u8);
                }
            }
            let diverged = !diff_regs.is_empty();
            Ok(OutcomeReport {
                interp_regs: expected,
                jit_outcome: JitExecOutcome::Regs(got),
                diverged,
                diff_regs,
                t86_disasm,
            })
        }
        Err(trap) => Ok(OutcomeReport {
            interp_regs: expected,
            jit_outcome: JitExecOutcome::Trap(trap.as_str().to_owned()),
            diverged: true,
            diff_regs: Vec::new(),
            t86_disasm,
        }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleFailure {
    pub bpf_text: String,
    pub init_regs: [u64; 11],
    pub interp_regs: [u64; 11],
    pub jit_outcome: JitExecOutcome,
    pub diff_regs: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCheckResult {
    pub rule_key: String,
    pub total: usize,
    pub failing: usize,
    pub first_failure: Option<RuleFailure>,
}

fn parse_rule_key(key: &str) -> Result<(BpfOp, u8), InputError> {
    let Some((op_str, w_str)) = key.rsplit_once('.') else {
        return Err(InputError::new(1, format!("invalid rule key '{key}'")));
    };
    let width = w_str
        .parse::<u8>()
        .map_err(|_| InputError::new(1, format!("invalid width in rule key '{key}'")))?;
    if width != 32 && width != 64 {
        return Err(InputError::new(
            1,
            format!("unsupported width {width} in rule key '{key}'"),
        ));
    }
    let op = if let Some((mop, _, mw)) = BpfOp::movsx_spec(op_str) {
        if mw != width {
            return Err(InputError::new(
                1,
                format!("movsx rule '{key}' must have width {mw}"),
            ));
        }
        mop
    } else {
        BpfOp::from_alu_name(op_str)
            .ok_or_else(|| InputError::new(1, format!("unknown op in rule key '{key}'")))?
    };
    Ok((op, width))
}

/// Exhaustively check one rule over dst register slice `d_start..d_end.min(10)`.
pub fn check_rule_range(
    rule_key: &str,
    rules: &RuleSet,
    d_start: usize,
    d_end: usize,
    stop_first: bool,
) -> Result<RuleCheckResult, InputError> {
    let (op, width) = parse_rule_key(rule_key)?;
    if let Some(lines) = rules.get(rule_key) {
        validate_rule(rule_key, lines)?;
    } else {
        return Err(InputError::new(1, format!("missing rule '{rule_key}'")));
    }

    let is_movsx = op.movsx_from_bits().is_some();
    let end = d_end.min(10);
    let start = d_start.min(end);
    let mut total = 0_usize;
    let mut failing = 0_usize;
    let mut first_failure: Option<RuleFailure> = None;

    let mut check_one = |insn: &BpfInsn,
                         code: &[crate::t86::T86Insn],
                         regs: [u64; 11]|
     -> bool {
        total += 1;
        let expected = interp(std::slice::from_ref(insn), regs);
        match execute(code, regs) {
            Ok(got) => {
                if expected != got {
                    failing += 1;
                    if first_failure.is_none() {
                        let diff_regs: Vec<u8> = (0..11)
                            .filter(|&i| expected[i] != got[i])
                            .map(|i| i as u8)
                            .collect();
                        first_failure = Some(RuleFailure {
                            bpf_text: insn.format_text(),
                            init_regs: regs,
                            interp_regs: expected,
                            jit_outcome: JitExecOutcome::Regs(got),
                            diff_regs,
                        });
                    }
                    return stop_first;
                }
            }
            Err(trap) => {
                failing += 1;
                if first_failure.is_none() {
                    first_failure = Some(RuleFailure {
                        bpf_text: insn.format_text(),
                        init_regs: regs,
                        interp_regs: expected,
                        jit_outcome: JitExecOutcome::Trap(trap.as_str().to_owned()),
                        diff_regs: Vec::new(),
                    });
                }
                return stop_first;
            }
        }
        false
    };

    'outer: for d in start..end {
        if op == BpfOp::Neg {
            let insn = BpfInsn {
                op,
                width,
                dst: d as u8,
                src: None,
                imm: None,
                line: 1,
            };
            let code = lower(std::slice::from_ref(&insn), rules)?;
            for &x in &VALS {
                let mut regs = INIT;
                regs[d] = x;
                if check_one(&insn, &code, regs) {
                    break 'outer;
                }
            }
            continue;
        }

        for s in 0..10_usize {
            let insn = BpfInsn {
                op,
                width,
                dst: d as u8,
                src: Some(s as u8),
                imm: None,
                line: 1,
            };
            let code = lower(std::slice::from_ref(&insn), rules)?;
            for &x in &VALS {
                if d == s {
                    let mut regs = INIT;
                    regs[d] = x;
                    if check_one(&insn, &code, regs) {
                        break 'outer;
                    }
                } else {
                    for &y in &VALS {
                        let mut regs = INIT;
                        regs[d] = x;
                        regs[s] = y;
                        if check_one(&insn, &code, regs) {
                            break 'outer;
                        }
                    }
                }
            }
        }

        if !is_movsx {
            for &imm in &IMMS {
                let insn = BpfInsn {
                    op,
                    width,
                    dst: d as u8,
                    src: None,
                    imm: Some(imm as i64 as u64),
                    line: 1,
                };
                let code = lower(std::slice::from_ref(&insn), rules)?;
                for &x in &VALS {
                    let mut regs = INIT;
                    regs[d] = x;
                    if check_one(&insn, &code, regs) {
                        break 'outer;
                    }
                }
            }
        }
    }

    Ok(RuleCheckResult {
        rule_key: rule_key.to_owned(),
        total,
        failing,
        first_failure,
    })
}

pub fn check_rule(
    rule_key: &str,
    rules: &RuleSet,
    stop_first: bool,
) -> Result<RuleCheckResult, InputError> {
    check_rule_range(rule_key, rules, 0, 10, stop_first)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackReport {
    pub level: LevelId,
    pub rule_key: String,
    pub bpf_insns: Vec<String>,
    pub good_report: OutcomeReport,
    pub mutant_report: OutcomeReport,
    pub passed: bool,
}

/// Red mode: user submits an eBPF program to expose the divergence in `level`'s mutated JIT.
pub fn verify_attack(level: LevelId, bpf_src: &str) -> Result<AttackReport, InputError> {
    let prog = parse_bpf(bpf_src)?;
    let spec = mutant_spec(level);
    let good = default_rules();
    let mut bad = good.clone();
    bad.insert(spec.rule_key.to_owned(), spec.mutated_body);

    let good_report = evaluate_program(&prog, &good, INIT)?;
    let mutant_report = evaluate_program(&prog, &bad, INIT)?;
    let passed = !good_report.diverged && mutant_report.diverged;

    Ok(AttackReport {
        level,
        rule_key: spec.rule_key.to_owned(),
        bpf_insns: prog.iter().map(BpfInsn::format_text).collect(),
        good_report,
        mutant_report,
        passed,
    })
}

/// Blue mode: validate and sweep a player-edited rule body for `level`.
pub fn verify_fix_range(
    level: LevelId,
    rule_lines: &[String],
    d_start: usize,
    d_end: usize,
    stop_first: bool,
) -> Result<RuleCheckResult, InputError> {
    let spec = mutant_spec(level);
    validate_rule(spec.rule_key, rule_lines)?;
    let mut rules = default_rules();
    rules.insert(spec.rule_key.to_owned(), rule_lines.to_vec());
    check_rule_range(spec.rule_key, &rules, d_start, d_end, stop_first)
}
