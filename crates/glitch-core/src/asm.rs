//! Deterministic assembler with normative pseudo-instruction expansion for Glitch Arena.

use std::collections::BTreeMap;

use crate::isa::{parse_reg, InputError, Insn, Op, MAX_INSTRUCTIONS};

struct RawInsn {
    line: usize,
    op: String,
    args: Vec<String>,
}

fn parse_i64_literal(raw: &str) -> Option<i64> {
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
        if mag == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else {
            i64::try_from(mag).ok().map(|v| -v)
        }
    } else {
        i64::try_from(mag).ok()
    }
}

fn parse_u32_literal(raw: &str) -> Option<u32> {
    let v = parse_i64_literal(raw)?;
    if v < (i32::MIN as i64) || v > (u32::MAX as i64) {
        return None;
    }
    Some(v as u32)
}

fn split_operands(s: &str) -> Vec<String> {
    s.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|part| !part.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn need_arg(args: &[String], idx: usize, line: usize, op: &str) -> Result<String, InputError> {
    args.get(idx)
        .cloned()
        .ok_or_else(|| InputError::new(line, format!("missing operand {idx} for '{op}'")))
}

fn need_reg(args: &[String], idx: usize, line: usize, op: &str) -> Result<u8, InputError> {
    let tok = need_arg(args, idx, line, op)?;
    parse_reg(&tok).ok_or_else(|| InputError::new(line, format!("invalid register '{tok}'")))
}

fn check_exact_args(args: &[String], expected: usize, line: usize, op: &str) -> Result<(), InputError> {
    if args.len() != expected {
        return Err(InputError::new(
            line,
            format!("'{op}' expects {expected} operand(s), got {}", args.len()),
        ));
    }
    Ok(())
}

fn parse_mem_operand(tok: &str, line: usize) -> Result<(i32, u8), InputError> {
    let open = tok
        .find('(')
        .ok_or_else(|| InputError::new(line, format!("expected off(reg), got '{tok}'")))?;
    let close = tok
        .strip_suffix(')')
        .ok_or_else(|| InputError::new(line, format!("missing ')' in '{tok}'")))?;
    if open >= close.len() {
        return Err(InputError::new(line, format!("malformed memory operand '{tok}'")));
    }
    let off_str = &close[..open];
    let reg_str = &close[open + 1..];
    if reg_str.contains('(') || reg_str.contains(')') {
        return Err(InputError::new(line, format!("malformed memory operand '{tok}'")));
    }
    let off_i64 = parse_i64_literal(off_str)
        .ok_or_else(|| InputError::new(line, format!("invalid memory offset '{off_str}'")))?;
    if !(-2048..=2047).contains(&off_i64) {
        return Err(InputError::new(
            line,
            format!("memory offset {off_i64} out of range (-2048..=2047)"),
        ));
    }
    let rs1 = parse_reg(reg_str)
        .ok_or_else(|| InputError::new(line, format!("invalid base register '{reg_str}'")))?;
    Ok((off_i64 as i32, rs1))
}

fn valid_label(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn resolve_label(
    labels: &BTreeMap<String, usize>,
    name: &str,
    line: usize,
) -> Result<i32, InputError> {
    let idx = labels
        .get(name)
        .copied()
        .ok_or_else(|| InputError::new(line, format!("undefined label '{name}'")))?;
    i32::try_from(idx.saturating_mul(4))
        .map_err(|_| InputError::new(line, format!("label target overflow for '{name}'")))
}

fn push_raw(expanded: &mut Vec<RawInsn>, raw: RawInsn) -> Result<(), InputError> {
    if expanded.len() >= MAX_INSTRUCTIONS {
        return Err(InputError::new(
            raw.line,
            format!("program exceeds {MAX_INSTRUCTIONS} instructions after pseudo-op expansion"),
        ));
    }
    expanded.push(raw);
    Ok(())
}

/// Assemble source text into expanded instructions, preserving 1-based line numbers.
pub fn assemble(source: &str) -> Result<Vec<Insn>, InputError> {
    let mut labels: BTreeMap<String, usize> = BTreeMap::new();
    let mut expanded: Vec<RawInsn> = Vec::new();

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let mut rest = raw_line.split('#').next().unwrap_or("").trim();

        while let Some((lab_raw, after)) = rest.split_once(':') {
            let lab = lab_raw.trim();
            if !valid_label(lab) {
                return Err(InputError::new(line_no, format!("invalid label '{lab}'")));
            }
            if labels.contains_key(lab) {
                return Err(InputError::new(line_no, format!("duplicate label '{lab}'")));
            }
            labels.insert(lab.to_owned(), expanded.len());
            rest = after.trim();
        }

        if rest.is_empty() {
            continue;
        }

        let tokens = split_operands(rest);
        let Some((op_str, arg_slice)) = tokens.split_first() else {
            continue;
        };
        let op = op_str.as_str();
        let args = arg_slice.to_vec();

        match op {
            "li" => {
                check_exact_args(&args, 2, line_no, op)?;
                let rd = need_arg(&args, 0, line_no, op)?;
                let imm_tok = need_arg(&args, 1, line_no, op)?;
                let v = parse_u32_literal(&imm_tok)
                    .ok_or_else(|| InputError::new(line_no, format!("invalid immediate '{imm_tok}'")))?;
                let sv = v as i32;
                if (-2048..=2047).contains(&sv) {
                    push_raw(
                        &mut expanded,
                        RawInsn {
                            line: line_no,
                            op: "addi".to_owned(),
                            args: vec![rd, "x0".to_owned(), sv.to_string()],
                        },
                    )?;
                } else {
                    let hi = (v.wrapping_add(0x800) >> 12) & 0x000F_FFFF;
                    let lo = (((v & 0x0FFF) as i32) ^ 0x0800) - 0x0800;
                    push_raw(
                        &mut expanded,
                        RawInsn {
                            line: line_no,
                            op: "lui".to_owned(),
                            args: vec![rd.clone(), hi.to_string()],
                        },
                    )?;
                    if lo != 0 {
                        push_raw(
                            &mut expanded,
                            RawInsn {
                                line: line_no,
                                op: "addi".to_owned(),
                                args: vec![rd.clone(), rd, lo.to_string()],
                            },
                        )?;
                    }
                }
            }
            "mv" => {
                check_exact_args(&args, 2, line_no, op)?;
                push_raw(
                    &mut expanded,
                    RawInsn {
                        line: line_no,
                        op: "addi".to_owned(),
                        args: vec![args[0].clone(), args[1].clone(), "0".to_owned()],
                    },
                )?;
            }
            "j" => {
                check_exact_args(&args, 1, line_no, op)?;
                push_raw(
                    &mut expanded,
                    RawInsn {
                        line: line_no,
                        op: "jal".to_owned(),
                        args: vec!["x0".to_owned(), args[0].clone()],
                    },
                )?;
            }
            "beqz" => {
                check_exact_args(&args, 2, line_no, op)?;
                push_raw(
                    &mut expanded,
                    RawInsn {
                        line: line_no,
                        op: "beq".to_owned(),
                        args: vec![args[0].clone(), "x0".to_owned(), args[1].clone()],
                    },
                )?;
            }
            "bnez" => {
                check_exact_args(&args, 2, line_no, op)?;
                push_raw(
                    &mut expanded,
                    RawInsn {
                        line: line_no,
                        op: "bne".to_owned(),
                        args: vec![args[0].clone(), "x0".to_owned(), args[1].clone()],
                    },
                )?;
            }
            "nop" => {
                check_exact_args(&args, 0, line_no, op)?;
                push_raw(
                    &mut expanded,
                    RawInsn {
                        line: line_no,
                        op: "addi".to_owned(),
                        args: vec!["x0".to_owned(), "x0".to_owned(), "0".to_owned()],
                    },
                )?;
            }
            _ => {
                push_raw(
                    &mut expanded,
                    RawInsn {
                        line: line_no,
                        op: op.to_owned(),
                        args,
                    },
                )?;
            }
        }
    }

    if expanded.is_empty() {
        return Err(InputError::new(1, "program has no instructions"));
    }

    let mut code = Vec::with_capacity(expanded.len());
    for raw in expanded {
        let op_name = raw.op.as_str();
        let line = raw.line;
        let args = &raw.args;
        let text = if args.is_empty() {
            op_name.to_owned()
        } else {
            format!("{op_name} {}", args.join(", "))
        };

        let insn = match op_name {
            "add" | "sub" | "and" | "or" | "xor" | "sll" | "srl" | "sra" | "slt" | "sltu" => {
                check_exact_args(args, 3, line, op_name)?;
                let rd = need_reg(args, 0, line, op_name)?;
                let rs1 = need_reg(args, 1, line, op_name)?;
                let rs2 = need_reg(args, 2, line, op_name)?;
                let op = match op_name {
                    "add" => Op::Add,
                    "sub" => Op::Sub,
                    "and" => Op::And,
                    "or" => Op::Or,
                    "xor" => Op::Xor,
                    "sll" => Op::Sll,
                    "srl" => Op::Srl,
                    "sra" => Op::Sra,
                    "slt" => Op::Slt,
                    _ => Op::Sltu,
                };
                Insn {
                    op,
                    rd,
                    rs1,
                    imm: i32::from(rs2),
                    line,
                    text,
                }
            }
            "addi" | "andi" | "ori" | "xori" | "slti" | "sltiu" | "slli" | "srli" | "srai" => {
                check_exact_args(args, 3, line, op_name)?;
                let rd = need_reg(args, 0, line, op_name)?;
                let rs1 = need_reg(args, 1, line, op_name)?;
                let imm_tok = need_arg(args, 2, line, op_name)?;
                let imm_i64 = parse_i64_literal(&imm_tok)
                    .ok_or_else(|| InputError::new(line, format!("invalid immediate '{imm_tok}'")))?;
                let (lo, hi) = match op_name {
                    "slli" | "srli" | "srai" => (0_i64, 31_i64),
                    _ => (-2048_i64, 2047_i64),
                };
                if !(lo..=hi).contains(&imm_i64) {
                    return Err(InputError::new(
                        line,
                        format!("immediate {imm_i64} out of range for '{op_name}' ({lo}..={hi})"),
                    ));
                }
                let op = match op_name {
                    "addi" => Op::Addi,
                    "andi" => Op::Andi,
                    "ori" => Op::Ori,
                    "xori" => Op::Xori,
                    "slti" => Op::Slti,
                    "sltiu" => Op::Sltiu,
                    "slli" => Op::Slli,
                    "srli" => Op::Srli,
                    _ => Op::Srai,
                };
                Insn {
                    op,
                    rd,
                    rs1,
                    imm: imm_i64 as i32,
                    line,
                    text,
                }
            }
            "lui" => {
                check_exact_args(args, 2, line, op_name)?;
                let rd = need_reg(args, 0, line, op_name)?;
                let imm_tok = need_arg(args, 1, line, op_name)?;
                let imm_i64 = parse_i64_literal(&imm_tok)
                    .ok_or_else(|| InputError::new(line, format!("invalid immediate '{imm_tok}'")))?;
                if !(0..=0x000F_FFFF).contains(&imm_i64) {
                    return Err(InputError::new(
                        line,
                        format!("lui immediate {imm_i64} out of range (0..=1048575)"),
                    ));
                }
                Insn {
                    op: Op::Lui,
                    rd,
                    rs1: 0,
                    imm: imm_i64 as i32,
                    line,
                    text,
                }
            }
            "lw" | "sw" => {
                check_exact_args(args, 2, line, op_name)?;
                let rd = need_reg(args, 0, line, op_name)?;
                let mem_tok = need_arg(args, 1, line, op_name)?;
                let (off, rs1) = parse_mem_operand(&mem_tok, line)?;
                Insn {
                    op: if op_name == "lw" { Op::Lw } else { Op::Sw },
                    rd,
                    rs1,
                    imm: off,
                    line,
                    text,
                }
            }
            "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" => {
                check_exact_args(args, 3, line, op_name)?;
                let rs_a = need_reg(args, 0, line, op_name)?;
                let rs_b = need_reg(args, 1, line, op_name)?;
                let lab = need_arg(args, 2, line, op_name)?;
                let target = resolve_label(&labels, &lab, line)?;
                let op = match op_name {
                    "beq" => Op::Beq,
                    "bne" => Op::Bne,
                    "blt" => Op::Blt,
                    "bge" => Op::Bge,
                    "bltu" => Op::Bltu,
                    _ => Op::Bgeu,
                };
                Insn {
                    op,
                    rd: rs_a,
                    rs1: rs_b,
                    imm: target,
                    line,
                    text,
                }
            }
            "jal" => {
                check_exact_args(args, 2, line, op_name)?;
                let rd = need_reg(args, 0, line, op_name)?;
                let lab = need_arg(args, 1, line, op_name)?;
                let target = resolve_label(&labels, &lab, line)?;
                Insn {
                    op: Op::Jal,
                    rd,
                    rs1: 0,
                    imm: target,
                    line,
                    text,
                }
            }
            "jalr" => {
                check_exact_args(args, 3, line, op_name)?;
                let rd = need_reg(args, 0, line, op_name)?;
                let rs1 = need_reg(args, 1, line, op_name)?;
                let imm_tok = need_arg(args, 2, line, op_name)?;
                let imm_i64 = parse_i64_literal(&imm_tok)
                    .ok_or_else(|| InputError::new(line, format!("invalid immediate '{imm_tok}'")))?;
                if !(-2048..=2047).contains(&imm_i64) {
                    return Err(InputError::new(
                        line,
                        format!("jalr immediate {imm_i64} out of range (-2048..=2047)"),
                    ));
                }
                Insn {
                    op: Op::Jalr,
                    rd,
                    rs1,
                    imm: imm_i64 as i32,
                    line,
                    text,
                }
            }
            "ecall" => {
                check_exact_args(args, 0, line, op_name)?;
                Insn {
                    op: Op::Ecall,
                    rd: 0,
                    rs1: 0,
                    imm: 0,
                    line,
                    text,
                }
            }
            other => {
                return Err(InputError::new(line, format!("unknown instruction '{other}'")));
            }
        };
        code.push(insn);
    }

    Ok(code)
}
