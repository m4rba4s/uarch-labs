//! Virtual T86 target machine, 35 JIT lowering rules, static forward-only rule verifier, and VM.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::bpf::{sign_extend, BpfInsn, BpfOp, InputError};

pub const NUM_TREGS: usize = 14;
pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const R11: u8 = 10;

pub const TNAMES: [&str; NUM_TREGS] = [
    "rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r13", "r14", "r15",
];

/// Mapping from BPF register `r0..r10` to T86 register index.
pub const BPF2T: [u8; 11] = [0, 6, 5, 2, 1, 7, 3, 11, 12, 13, 4];

pub const POISON: u64 = 0xDEAD_BEEF_CAFE_F00D;
pub const STEP_LIMIT: usize = 10_000;
pub const MAX_RULE_LINES: usize = 64;

pub type RuleSet = BTreeMap<String, Vec<String>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trap {
    De,
    Hang,
    Trap,
    BadOp,
}

impl Trap {
    pub fn as_str(self) -> &'static str {
        match self {
            Trap::De => "DE",
            Trap::Hang => "HANG",
            Trap::Trap => "TRAP",
            Trap::BadOp => "BADOP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum T86Insn {
    Mov64(u8, u8),
    Mov32(u8, u8),
    Movi64(u8, u64),
    Movi32(u8, u64),
    Add64(u8, u8),
    Add32(u8, u8),
    Sub64(u8, u8),
    Sub32(u8, u8),
    Mul64(u8, u8),
    Mul32(u8, u8),
    Or64(u8, u8),
    Or32(u8, u8),
    And64(u8, u8),
    And32(u8, u8),
    Xor64(u8, u8),
    Xor32(u8, u8),
    Neg64(u8),
    Neg32(u8),
    Shl64(u8),
    Shl32(u8),
    Shr64(u8),
    Shr32(u8),
    Sar64(u8),
    Sar32(u8),
    Cmpi64(u8, u64),
    Cmpi32(u8, u64),
    Div64(u8),
    Div32(u8),
    Idiv64(u8),
    Idiv32(u8),
    Movsx {
        dst: u8,
        src: u8,
        from_bits: u8,
        to_bits: u8,
    },
    Cqo,
    Cdq,
    Jmp(usize),
    Jne(usize),
    Jeq(usize),
    Trap,
}

fn treg_name(idx: u8) -> &'static str {
    TNAMES.get(usize::from(idx)).copied().unwrap_or("?")
}

impl T86Insn {
    pub fn format_text(&self) -> String {
        match *self {
            T86Insn::Mov64(a, b) => format!("mov64 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Mov32(a, b) => format!("mov32 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Movi64(a, imm) => format!("movi64 {}, 0x{imm:x}", treg_name(a)),
            T86Insn::Movi32(a, imm) => format!("movi32 {}, 0x{imm:x}", treg_name(a)),
            T86Insn::Add64(a, b) => format!("add64 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Add32(a, b) => format!("add32 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Sub64(a, b) => format!("sub64 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Sub32(a, b) => format!("sub32 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Mul64(a, b) => format!("mul64 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Mul32(a, b) => format!("mul32 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Or64(a, b) => format!("or64 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Or32(a, b) => format!("or32 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::And64(a, b) => format!("and64 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::And32(a, b) => format!("and32 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Xor64(a, b) => format!("xor64 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Xor32(a, b) => format!("xor32 {}, {}", treg_name(a), treg_name(b)),
            T86Insn::Neg64(a) => format!("neg64 {}", treg_name(a)),
            T86Insn::Neg32(a) => format!("neg32 {}", treg_name(a)),
            T86Insn::Shl64(a) => format!("shl64 {}", treg_name(a)),
            T86Insn::Shl32(a) => format!("shl32 {}", treg_name(a)),
            T86Insn::Shr64(a) => format!("shr64 {}", treg_name(a)),
            T86Insn::Shr32(a) => format!("shr32 {}", treg_name(a)),
            T86Insn::Sar64(a) => format!("sar64 {}", treg_name(a)),
            T86Insn::Sar32(a) => format!("sar32 {}", treg_name(a)),
            T86Insn::Cmpi64(a, imm) => format!("cmpi64 {}, {}", treg_name(a), imm as i64),
            T86Insn::Cmpi32(a, imm) => format!("cmpi32 {}, {}", treg_name(a), imm as i64),
            T86Insn::Div64(a) => format!("div64 {}", treg_name(a)),
            T86Insn::Div32(a) => format!("div32 {}", treg_name(a)),
            T86Insn::Idiv64(a) => format!("idiv64 {}", treg_name(a)),
            T86Insn::Idiv32(a) => format!("idiv32 {}", treg_name(a)),
            T86Insn::Movsx {
                dst,
                src,
                from_bits,
                to_bits,
            } => format!("movsx{from_bits}_{to_bits} {}, {}", treg_name(dst), treg_name(src)),
            T86Insn::Cqo => "cqo".to_owned(),
            T86Insn::Cdq => "cdq".to_owned(),
            T86Insn::Jmp(tgt) => format!("jmp #{tgt}"),
            T86Insn::Jne(tgt) => format!("jne #{tgt}"),
            T86Insn::Jeq(tgt) => format!("jeq #{tgt}"),
            T86Insn::Trap => "trap".to_owned(),
        }
    }
}

fn parse_treg(tok: &str) -> Option<u8> {
    TNAMES
        .iter()
        .position(|n| *n == tok)
        .and_then(|p| u8::try_from(p).ok())
}

fn parse_imm_u64(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    if rest.is_empty() {
        return None;
    }
    let (radix, digits) = if let Some(r) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        (16, r)
    } else if let Some(r) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
        (2, r)
    } else if let Some(r) = rest.strip_prefix("0o").or_else(|| rest.strip_prefix("0O")) {
        (8, r)
    } else {
        (10, rest)
    };
    if digits.is_empty() {
        return None;
    }
    let mag = u64::from_str_radix(digits, radix).ok()?;
    if neg {
        Some(mag.wrapping_neg())
    } else {
        Some(mag)
    }
}

fn valid_label(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_movsx_op(op: &str) -> Option<(u8, u8)> {
    let rest = op.strip_prefix("movsx")?;
    let (s_str, w_str) = rest.split_once('_')?;
    let from_bits = s_str.parse::<u8>().ok()?;
    let to_bits = w_str.parse::<u8>().ok()?;
    if matches!((from_bits, to_bits), (8 | 16 | 32, 32 | 64)) {
        Some((from_bits, to_bits))
    } else {
        None
    }
}

fn div_rule(width: u8, signed: bool, rem: bool) -> Vec<String> {
    let ext = if signed {
        if width == 64 {
            "cqo"
        } else {
            "cdq"
        }
        .to_owned()
    } else {
        "movi64 rdx, 0".to_owned()
    };
    let div_mn = format!("{}{width}", if signed { "idiv" } else { "div" });
    let zero = if rem {
        format!("mov{width} {{dst}}, {{dst}}")
    } else {
        "movi64 {dst}, 0".to_owned()
    };

    let mut p = vec![
        "mov64 r10, {src}".to_owned(),
        format!("cmpi{width} r10, 0"),
        "jne NZ".to_owned(),
        zero,
        "jmp END".to_owned(),
        "NZ:".to_owned(),
    ];
    if signed {
        let minus1 = if rem {
            "movi64 {dst}, 0".to_owned()
        } else {
            format!("neg{width} {{dst}}")
        };
        p.push(format!("cmpi{width} r10, -1"));
        p.push("jne GO".to_owned());
        p.push(minus1);
        p.push("jmp END".to_owned());
        p.push("GO:".to_owned());
    }
    p.push("mov64 r9, rax".to_owned());
    p.push("mov64 r11, rdx".to_owned());
    p.push("mov64 rax, {dst}".to_owned());
    p.push(ext);
    p.push(format!("{div_mn} r10"));
    p.push(format!("mov64 r10, {}", if rem { "rdx" } else { "rax" }));
    p.push("mov64 rax, r9".to_owned());
    p.push("mov64 rdx, r11".to_owned());
    p.push(format!("mov{width} {{dst}}, r10"));
    p.push("END:".to_owned());
    p
}

fn shift_rule(width: u8, mn: &str) -> Vec<String> {
    vec![
        "mov64 r10, {src}".to_owned(),
        "mov64 r9, rcx".to_owned(),
        "mov64 r11, {dst}".to_owned(),
        "mov64 rcx, r10".to_owned(),
        format!("{mn}{width} r11"),
        "mov64 rcx, r9".to_owned(),
        "mov64 {dst}, r11".to_owned(),
    ]
}

/// All 35 canonical lowering rules matching `reference/jit_rules.json` verbatim.
pub fn default_rules() -> RuleSet {
    let mut rules = BTreeMap::new();
    for width in [64_u8, 32_u8] {
        for op in ["add", "sub", "mul", "or", "and", "xor", "mov"] {
            rules.insert(
                format!("{op}.{width}"),
                vec![format!("{op}{width} {{dst}}, {{src}}")],
            );
        }
        rules.insert(format!("neg.{width}"), vec![format!("neg{width} {{dst}}")]);
        for (op, mn) in [("lsh", "shl"), ("rsh", "shr"), ("arsh", "sar")] {
            rules.insert(format!("{op}.{width}"), shift_rule(width, mn));
        }
        rules.insert(format!("div.{width}"), div_rule(width, false, false));
        rules.insert(format!("mod.{width}"), div_rule(width, false, true));
        rules.insert(format!("sdiv.{width}"), div_rule(width, true, false));
        rules.insert(format!("smod.{width}"), div_rule(width, true, true));
    }
    for (name, from_bits, width) in [
        ("movsx8", 8_u8, 64_u8),
        ("movsx16", 16, 64),
        ("movsx32", 32, 64),
        ("movsx8_32", 8, 32),
        ("movsx16_32", 16, 32),
    ] {
        rules.insert(
            format!("{name}.{width}"),
            vec![format!("movsx{from_bits}_{width} {{dst}}, {{src}}")],
        );
    }
    rules
}

fn parse_t86_insn(
    op: &str,
    args: &[&str],
    labels: &BTreeMap<String, usize>,
    base_pc: usize,
    cur_idx: usize,
    line_no: usize,
    require_forward: bool,
) -> Result<T86Insn, InputError> {
    let need_reg = |i: usize| -> Result<u8, InputError> {
        let tok = args
            .get(i)
            .copied()
            .ok_or_else(|| InputError::new(line_no, format!("missing operand {i} for '{op}'")))?;
        parse_treg(tok).ok_or_else(|| InputError::new(line_no, format!("invalid T86 register '{tok}'")))
    };
    let need_imm = |i: usize| -> Result<u64, InputError> {
        let tok = args
            .get(i)
            .copied()
            .ok_or_else(|| InputError::new(line_no, format!("missing immediate for '{op}'")))?;
        parse_imm_u64(tok).ok_or_else(|| InputError::new(line_no, format!("invalid immediate '{tok}'")))
    };
    let exact = |n: usize| -> Result<(), InputError> {
        if args.len() != n {
            return Err(InputError::new(
                line_no,
                format!("'{op}' expects {n} operand(s), got {}", args.len()),
            ));
        }
        Ok(())
    };

    if matches!(op, "jmp" | "jne" | "jeq") {
        exact(1)?;
        let lab = args[0];
        let Some(&target_rel) = labels.get(lab) else {
            return Err(InputError::new(line_no, format!("undefined label '{lab}'")));
        };
        if require_forward && target_rel <= cur_idx {
            return Err(InputError::new(
                line_no,
                format!("backward or self jump to '{lab}' is forbidden (rules must be forward-only)"),
            ));
        }
        let target = base_pc.saturating_add(target_rel);
        return Ok(match op {
            "jmp" => T86Insn::Jmp(target),
            "jne" => T86Insn::Jne(target),
            _ => T86Insn::Jeq(target),
        });
    }

    if let Some((from_bits, to_bits)) = parse_movsx_op(op) {
        exact(2)?;
        return Ok(T86Insn::Movsx {
            dst: need_reg(0)?,
            src: need_reg(1)?,
            from_bits,
            to_bits,
        });
    }

    Ok(match op {
        "cqo" => {
            exact(0)?;
            T86Insn::Cqo
        }
        "cdq" => {
            exact(0)?;
            T86Insn::Cdq
        }
        "trap" => {
            exact(0)?;
            T86Insn::Trap
        }
        "mov64" => { exact(2)?; T86Insn::Mov64(need_reg(0)?, need_reg(1)?) }
        "mov32" => { exact(2)?; T86Insn::Mov32(need_reg(0)?, need_reg(1)?) }
        "movi64" => { exact(2)?; T86Insn::Movi64(need_reg(0)?, need_imm(1)?) }
        "movi32" => { exact(2)?; T86Insn::Movi32(need_reg(0)?, need_imm(1)?) }
        "add64" => { exact(2)?; T86Insn::Add64(need_reg(0)?, need_reg(1)?) }
        "add32" => { exact(2)?; T86Insn::Add32(need_reg(0)?, need_reg(1)?) }
        "sub64" => { exact(2)?; T86Insn::Sub64(need_reg(0)?, need_reg(1)?) }
        "sub32" => { exact(2)?; T86Insn::Sub32(need_reg(0)?, need_reg(1)?) }
        "mul64" => { exact(2)?; T86Insn::Mul64(need_reg(0)?, need_reg(1)?) }
        "mul32" => { exact(2)?; T86Insn::Mul32(need_reg(0)?, need_reg(1)?) }
        "or64" => { exact(2)?; T86Insn::Or64(need_reg(0)?, need_reg(1)?) }
        "or32" => { exact(2)?; T86Insn::Or32(need_reg(0)?, need_reg(1)?) }
        "and64" => { exact(2)?; T86Insn::And64(need_reg(0)?, need_reg(1)?) }
        "and32" => { exact(2)?; T86Insn::And32(need_reg(0)?, need_reg(1)?) }
        "xor64" => { exact(2)?; T86Insn::Xor64(need_reg(0)?, need_reg(1)?) }
        "xor32" => { exact(2)?; T86Insn::Xor32(need_reg(0)?, need_reg(1)?) }
        "neg64" => { exact(1)?; T86Insn::Neg64(need_reg(0)?) }
        "neg32" => { exact(1)?; T86Insn::Neg32(need_reg(0)?) }
        "shl64" => { exact(1)?; T86Insn::Shl64(need_reg(0)?) }
        "shl32" => { exact(1)?; T86Insn::Shl32(need_reg(0)?) }
        "shr64" => { exact(1)?; T86Insn::Shr64(need_reg(0)?) }
        "shr32" => { exact(1)?; T86Insn::Shr32(need_reg(0)?) }
        "sar64" => { exact(1)?; T86Insn::Sar64(need_reg(0)?) }
        "sar32" => { exact(1)?; T86Insn::Sar32(need_reg(0)?) }
        "cmpi64" => { exact(2)?; T86Insn::Cmpi64(need_reg(0)?, need_imm(1)?) }
        "cmpi32" => { exact(2)?; T86Insn::Cmpi32(need_reg(0)?, need_imm(1)?) }
        "div64" => { exact(1)?; T86Insn::Div64(need_reg(0)?) }
        "div32" => { exact(1)?; T86Insn::Div32(need_reg(0)?) }
        "idiv64" => { exact(1)?; T86Insn::Idiv64(need_reg(0)?) }
        "idiv32" => { exact(1)?; T86Insn::Idiv32(need_reg(0)?) }
        other => {
            return Err(InputError::new(
                line_no,
                format!("unknown T86 opcode '{other}'"),
            ));
        }
    })
}

fn compile_rule_lines(
    lines: &[String],
    dst_reg: &str,
    src_reg: Option<&str>,
    base_pc: usize,
    require_forward: bool,
) -> Result<Vec<T86Insn>, InputError> {
    if lines.is_empty() {
        return Err(InputError::new(1, "rule body is empty"));
    }
    if lines.len() > MAX_RULE_LINES {
        return Err(InputError::new(
            lines.len(),
            format!("rule exceeds {MAX_RULE_LINES} lines"),
        ));
    }

    let mut labels: BTreeMap<String, usize> = BTreeMap::new();
    let mut body: Vec<(usize, String)> = Vec::new();

    for (idx, raw) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(lab_raw) = trimmed.strip_suffix(':') {
            let lab = lab_raw.trim();
            if !valid_label(lab) {
                return Err(InputError::new(line_no, format!("invalid label '{lab}'")));
            }
            if labels.contains_key(lab) {
                return Err(InputError::new(line_no, format!("duplicate label '{lab}'")));
            }
            labels.insert(lab.to_owned(), body.len());
            continue;
        }
        if trimmed.contains("{src}") && src_reg.is_none() {
            return Err(InputError::new(
                line_no,
                "'{src}' placeholder is not available for unary rule",
            ));
        }
        let expanded = trimmed
            .replace("{dst}", dst_reg)
            .replace("{src}", src_reg.unwrap_or("?"));
        body.push((line_no, expanded));
    }

    if body.is_empty() {
        return Err(InputError::new(1, "rule has no instructions"));
    }

    let mut out = Vec::with_capacity(body.len());
    for (cur_idx, (line_no, text)) in body.iter().enumerate() {
        let parts: Vec<&str> = text
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|p| !p.is_empty())
            .collect();
        let Some((&op, args)) = parts.split_first() else {
            continue;
        };
        out.push(parse_t86_insn(
            op,
            args,
            &labels,
            base_pc,
            cur_idx,
            *line_no,
            require_forward,
        )?);
    }
    Ok(out)
}

/// Statically validate a rule template (syntax, registers, labels, and strictly forward jumps).
pub fn validate_rule(key: &str, lines: &[String]) -> Result<(), InputError> {
    let is_unary = key.starts_with("neg.");
    let src = if is_unary { None } else { Some("rdi") };
    let _ = compile_rule_lines(lines, "rax", src, 0, true)?;
    Ok(())
}

/// Lower a parsed eBPF program to T86 instructions using `rules`.
pub fn lower(prog: &[BpfInsn], rules: &RuleSet) -> Result<Vec<T86Insn>, InputError> {
    let mut out = Vec::new();
    for insn in prog {
        let d_treg = BPF2T
            .get(usize::from(insn.dst))
            .copied()
            .ok_or_else(|| InputError::new(insn.line, "invalid dst register"))?;
        if insn.op == BpfOp::Lddw {
            out.push(T86Insn::Movi64(d_treg, insn.imm.unwrap_or(0)));
            continue;
        }
        let src_name: Option<&str> = if insn.op == BpfOp::Neg {
            None
        } else if let Some(s) = insn.src {
            let s_treg = BPF2T
                .get(usize::from(s))
                .copied()
                .ok_or_else(|| InputError::new(insn.line, "invalid src register"))?;
            Some(treg_name(s_treg))
        } else {
            out.push(T86Insn::Movi64(R11, insn.imm.unwrap_or(0)));
            Some("r11")
        };

        let key = insn.op.rule_key(insn.width);
        let Some(lines) = rules.get(&key) else {
            return Err(InputError::new(
                insn.line,
                format!("missing JIT rule '{key}'"),
            ));
        };
        let compiled = compile_rule_lines(lines, treg_name(d_treg), src_name, out.len(), true)
            .map_err(|e| InputError::new(insn.line, format!("rule '{key}' line {}: {}", e.line, e.message)))?;
        out.extend(compiled);
    }
    Ok(out)
}

/// Execute lowered T86 instructions with POISON-initialized scratch registers.
pub fn execute(code: &[T86Insn], init_regs: [u64; 11]) -> Result<[u64; 11], Trap> {
    let mut t = [POISON; NUM_TREGS];
    for (i, &val) in init_regs.iter().enumerate() {
        t[usize::from(BPF2T[i])] = val;
    }

    let mut pc = 0_usize;
    let mut zf = false;
    let mut steps = 0_usize;

    while let Some(&ins) = code.get(pc) {
        steps += 1;
        if steps > STEP_LIMIT {
            return Err(Trap::Hang);
        }
        pc += 1;

        match ins {
            T86Insn::Jne(tgt) => {
                if !zf {
                    pc = tgt;
                }
            }
            T86Insn::Jeq(tgt) => {
                if zf {
                    pc = tgt;
                }
            }
            T86Insn::Jmp(tgt) => {
                pc = tgt;
            }
            T86Insn::Cqo => {
                t[usize::from(RDX)] = if (t[usize::from(RAX)] >> 63) != 0 {
                    u64::MAX
                } else {
                    0
                };
            }
            T86Insn::Cdq => {
                t[usize::from(RDX)] = if ((t[usize::from(RAX)] >> 31) & 1) != 0 {
                    0xFFFF_FFFF
                } else {
                    0
                };
            }
            T86Insn::Trap => return Err(Trap::Trap),
            T86Insn::Mov64(a, b) => t[usize::from(a)] = t[usize::from(b)],
            T86Insn::Mov32(a, b) => t[usize::from(a)] = t[usize::from(b)] & 0xFFFF_FFFF,
            T86Insn::Movi64(a, imm) => t[usize::from(a)] = imm,
            T86Insn::Movi32(a, imm) => t[usize::from(a)] = imm & 0xFFFF_FFFF,
            T86Insn::Add64(a, b) => {
                t[usize::from(a)] = t[usize::from(a)].wrapping_add(t[usize::from(b)]);
            }
            T86Insn::Add32(a, b) => {
                t[usize::from(a)] = (t[usize::from(a)] as u32).wrapping_add(t[usize::from(b)] as u32) as u64;
            }
            T86Insn::Sub64(a, b) => {
                t[usize::from(a)] = t[usize::from(a)].wrapping_sub(t[usize::from(b)]);
            }
            T86Insn::Sub32(a, b) => {
                t[usize::from(a)] = (t[usize::from(a)] as u32).wrapping_sub(t[usize::from(b)] as u32) as u64;
            }
            T86Insn::Mul64(a, b) => {
                t[usize::from(a)] = t[usize::from(a)].wrapping_mul(t[usize::from(b)]);
            }
            T86Insn::Mul32(a, b) => {
                t[usize::from(a)] = (t[usize::from(a)] as u32).wrapping_mul(t[usize::from(b)] as u32) as u64;
            }
            T86Insn::Or64(a, b) => t[usize::from(a)] |= t[usize::from(b)],
            T86Insn::Or32(a, b) => {
                t[usize::from(a)] = (t[usize::from(a)] | t[usize::from(b)]) & 0xFFFF_FFFF;
            }
            T86Insn::And64(a, b) => t[usize::from(a)] &= t[usize::from(b)],
            T86Insn::And32(a, b) => {
                t[usize::from(a)] = (t[usize::from(a)] & t[usize::from(b)]) & 0xFFFF_FFFF;
            }
            T86Insn::Xor64(a, b) => t[usize::from(a)] ^= t[usize::from(b)],
            T86Insn::Xor32(a, b) => {
                t[usize::from(a)] = (t[usize::from(a)] ^ t[usize::from(b)]) & 0xFFFF_FFFF;
            }
            T86Insn::Neg64(a) => t[usize::from(a)] = t[usize::from(a)].wrapping_neg(),
            T86Insn::Neg32(a) => {
                t[usize::from(a)] = (t[usize::from(a)] as u32).wrapping_neg() as u64;
            }
            T86Insn::Shl64(a) => {
                let sh = (t[usize::from(RCX)] as u32) & 63;
                t[usize::from(a)] = t[usize::from(a)].wrapping_shl(sh);
            }
            T86Insn::Shl32(a) => {
                let sh = (t[usize::from(RCX)] as u32) & 31;
                t[usize::from(a)] = (t[usize::from(a)] as u32).wrapping_shl(sh) as u64;
            }
            T86Insn::Shr64(a) => {
                let sh = (t[usize::from(RCX)] as u32) & 63;
                t[usize::from(a)] = t[usize::from(a)].wrapping_shr(sh);
            }
            T86Insn::Shr32(a) => {
                let sh = (t[usize::from(RCX)] as u32) & 31;
                t[usize::from(a)] = (t[usize::from(a)] as u32).wrapping_shr(sh) as u64;
            }
            T86Insn::Sar64(a) => {
                let sh = (t[usize::from(RCX)] as u32) & 63;
                t[usize::from(a)] = ((t[usize::from(a)] as i64).wrapping_shr(sh)) as u64;
            }
            T86Insn::Sar32(a) => {
                let sh = (t[usize::from(RCX)] as u32) & 31;
                t[usize::from(a)] = ((t[usize::from(a)] as i32).wrapping_shr(sh)) as u32 as u64;
            }
            T86Insn::Cmpi64(a, imm) => {
                zf = t[usize::from(a)] == imm;
            }
            T86Insn::Cmpi32(a, imm) => {
                zf = (t[usize::from(a)] & 0xFFFF_FFFF) == (imm & 0xFFFF_FFFF);
            }
            T86Insn::Div64(a) => {
                let d = t[usize::from(a)] as u128;
                if d == 0 {
                    return Err(Trap::De);
                }
                let n = ((t[usize::from(RDX)] as u128) << 64) | (t[usize::from(RAX)] as u128);
                let q = n / d;
                if q > (u64::MAX as u128) {
                    return Err(Trap::De);
                }
                t[usize::from(RAX)] = q as u64;
                t[usize::from(RDX)] = (n - q * d) as u64;
            }
            T86Insn::Div32(a) => {
                let d = (t[usize::from(a)] as u32) as u64;
                if d == 0 {
                    return Err(Trap::De);
                }
                let n = (((t[usize::from(RDX)] as u32) as u64) << 32)
                    | ((t[usize::from(RAX)] as u32) as u64);
                let q = n / d;
                if q > (u32::MAX as u64) {
                    return Err(Trap::De);
                }
                t[usize::from(RAX)] = q;
                t[usize::from(RDX)] = n - q * d;
            }
            T86Insn::Idiv64(a) => {
                let d = (t[usize::from(a)] as i64) as i128;
                if d == 0 {
                    return Err(Trap::De);
                }
                let n = (((t[usize::from(RDX)] as u128) << 64) | (t[usize::from(RAX)] as u128)) as i128;
                if n == i128::MIN && d == -1 {
                    return Err(Trap::De);
                }
                let q = n / d;
                if q < (i64::MIN as i128) || q > (i64::MAX as i128) {
                    return Err(Trap::De);
                }
                let r = n - q * d;
                t[usize::from(RAX)] = q as i64 as u64;
                t[usize::from(RDX)] = r as i64 as u64;
            }
            T86Insn::Idiv32(a) => {
                let d = (t[usize::from(a)] as i32) as i64;
                if d == 0 {
                    return Err(Trap::De);
                }
                let n = ((((t[usize::from(RDX)] as u32) as u64) << 32)
                    | ((t[usize::from(RAX)] as u32) as u64)) as i64;
                if n == i64::MIN && d == -1 {
                    return Err(Trap::De);
                }
                let q = n / d;
                if q < (i32::MIN as i64) || q > (i32::MAX as i64) {
                    return Err(Trap::De);
                }
                let r = n - q * d;
                t[usize::from(RAX)] = (q as i32) as u32 as u64;
                t[usize::from(RDX)] = (r as i32) as u32 as u64;
            }
            T86Insn::Movsx {
                dst,
                src,
                from_bits,
                to_bits,
            } => {
                let mask = if to_bits == 32 {
                    0xFFFF_FFFF_u64
                } else {
                    u64::MAX
                };
                t[usize::from(dst)] = sign_extend(t[usize::from(src)], from_bits) & mask;
            }
        }
    }

    let mut out = [0_u64; 11];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = t[usize::from(BPF2T[i])];
    }
    Ok(out)
}
