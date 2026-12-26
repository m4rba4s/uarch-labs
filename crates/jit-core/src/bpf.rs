//! eBPF ALU/MOVSX subset parser and deterministic reference interpreter.

use serde::{Deserialize, Serialize};

pub const MAX_BPF_INSNS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputError {
    pub line: usize,
    pub message: String,
}

impl InputError {
    pub fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BpfOp {
    Lddw,
    Add,
    Sub,
    Mul,
    Div,
    Sdiv,
    Mod,
    Smod,
    Or,
    And,
    Xor,
    Lsh,
    Rsh,
    Arsh,
    Neg,
    Mov,
    Movsx8,
    Movsx16,
    Movsx32,
    Movsx8_32,
    Movsx16_32,
}

impl BpfOp {
    pub fn as_str(self) -> &'static str {
        match self {
            BpfOp::Lddw => "lddw",
            BpfOp::Add => "add",
            BpfOp::Sub => "sub",
            BpfOp::Mul => "mul",
            BpfOp::Div => "div",
            BpfOp::Sdiv => "sdiv",
            BpfOp::Mod => "mod",
            BpfOp::Smod => "smod",
            BpfOp::Or => "or",
            BpfOp::And => "and",
            BpfOp::Xor => "xor",
            BpfOp::Lsh => "lsh",
            BpfOp::Rsh => "rsh",
            BpfOp::Arsh => "arsh",
            BpfOp::Neg => "neg",
            BpfOp::Mov => "mov",
            BpfOp::Movsx8 => "movsx8",
            BpfOp::Movsx16 => "movsx16",
            BpfOp::Movsx32 => "movsx32",
            BpfOp::Movsx8_32 => "movsx8_32",
            BpfOp::Movsx16_32 => "movsx16_32",
        }
    }

    pub fn from_alu_name(name: &str) -> Option<Self> {
        match name {
            "add" => Some(BpfOp::Add),
            "sub" => Some(BpfOp::Sub),
            "mul" => Some(BpfOp::Mul),
            "div" => Some(BpfOp::Div),
            "sdiv" => Some(BpfOp::Sdiv),
            "mod" => Some(BpfOp::Mod),
            "smod" => Some(BpfOp::Smod),
            "or" => Some(BpfOp::Or),
            "and" => Some(BpfOp::And),
            "xor" => Some(BpfOp::Xor),
            "lsh" => Some(BpfOp::Lsh),
            "rsh" => Some(BpfOp::Rsh),
            "arsh" => Some(BpfOp::Arsh),
            "neg" => Some(BpfOp::Neg),
            "mov" => Some(BpfOp::Mov),
            _ => None,
        }
    }

    pub fn movsx_spec(name: &str) -> Option<(Self, u8, u8)> {
        match name {
            "movsx8" => Some((BpfOp::Movsx8, 8, 64)),
            "movsx16" => Some((BpfOp::Movsx16, 16, 64)),
            "movsx32" => Some((BpfOp::Movsx32, 32, 64)),
            "movsx8_32" => Some((BpfOp::Movsx8_32, 8, 32)),
            "movsx16_32" => Some((BpfOp::Movsx16_32, 16, 32)),
            _ => None,
        }
    }

    pub fn movsx_from_bits(self) -> Option<u8> {
        match self {
            BpfOp::Movsx8 | BpfOp::Movsx8_32 => Some(8),
            BpfOp::Movsx16 | BpfOp::Movsx16_32 => Some(16),
            BpfOp::Movsx32 => Some(32),
            _ => None,
        }
    }

    pub fn rule_key(self, width: u8) -> String {
        format!("{}.{width}", self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfInsn {
    pub op: BpfOp,
    pub width: u8,
    pub dst: u8,
    pub src: Option<u8>,
    pub imm: Option<u64>,
    pub line: usize,
}

impl BpfInsn {
    pub fn format_text(&self) -> String {
        let mn = if self.width == 32 && self.op.movsx_from_bits().is_none() {
            format!("{}32", self.op.as_str())
        } else {
            self.op.as_str().to_owned()
        };
        if self.op == BpfOp::Neg {
            return format!("{mn} r{}", self.dst);
        }
        if let Some(s) = self.src {
            format!("{mn} r{}, r{s}", self.dst)
        } else if let Some(imm) = self.imm {
            if self.op == BpfOp::Lddw {
                format!("lddw r{}, 0x{imm:x}", self.dst)
            } else {
                format!("{mn} r{}, {}", self.dst, imm as i64)
            }
        } else {
            format!("{mn} r{}", self.dst)
        }
    }
}

fn parse_i128_literal(raw: &str) -> Option<i128> {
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
    let mag = u128::from_str_radix(digits, radix).ok()?;
    if neg {
        if mag == (i128::MAX as u128) + 1 {
            Some(i128::MIN)
        } else {
            i128::try_from(mag).ok().map(|v| -v)
        }
    } else {
        i128::try_from(mag).ok()
    }
}

fn parse_bpf_reg(tok: &str) -> Option<u8> {
    let rest = tok.strip_prefix('r')?;
    let n = rest.parse::<u8>().ok()?;
    if n <= 10 {
        Some(n)
    } else {
        None
    }
}

/// Sign-extend the lowest `bits` (8, 16, 32, or 64) of `val` into `u64`.
#[inline]
pub fn sign_extend(val: u64, bits: u8) -> u64 {
    match bits {
        8 => (val as u8 as i8) as i64 as u64,
        16 => (val as u16 as i16) as i64 as u64,
        32 => (val as u32 as i32) as i64 as u64,
        _ => val,
    }
}

/// Parse eBPF subset source (`;`- and newline-separated, `#` comments, `exit` terminates).
pub fn parse_bpf(src: &str) -> Result<Vec<BpfInsn>, InputError> {
    let mut out = Vec::new();
    let mut stopped = false;

    for (line_idx, raw_line) in src.lines().enumerate() {
        let line_no = line_idx + 1;
        let uncommented = raw_line.split('#').next().unwrap_or("");
        for stmt in uncommented.split(';') {
            let trimmed = stmt.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter(|p| !p.is_empty())
                .collect();
            let Some((&op_tok, args)) = parts.split_first() else {
                continue;
            };
            if op_tok == "exit" {
                stopped = true;
                break;
            }
            if out.len() >= MAX_BPF_INSNS {
                return Err(InputError::new(
                    line_no,
                    format!("program exceeds {MAX_BPF_INSNS} instructions"),
                ));
            }
            let Some(&dst_tok) = args.first() else {
                return Err(InputError::new(
                    line_no,
                    format!("missing destination register for '{op_tok}'"),
                ));
            };
            let Some(dst) = parse_bpf_reg(dst_tok) else {
                return Err(InputError::new(
                    line_no,
                    format!("invalid destination register '{dst_tok}'"),
                ));
            };
            if dst > 9 {
                return Err(InputError::new(line_no, "r10 is read-only"));
            }

            if op_tok == "lddw" {
                if args.len() != 2 {
                    return Err(InputError::new(line_no, "'lddw' expects 2 operands"));
                }
                let val = parse_i128_literal(args[1])
                    .ok_or_else(|| InputError::new(line_no, format!("invalid lddw immediate '{}'", args[1])))?;
                let masked = if val < (i64::MIN as i128) || val > (u64::MAX as i128) {
                    return Err(InputError::new(
                        line_no,
                        format!("lddw immediate {} out of 64-bit range", args[1]),
                    ));
                } else {
                    val as i64 as u64
                };
                out.push(BpfInsn {
                    op: BpfOp::Lddw,
                    width: 64,
                    dst,
                    src: None,
                    imm: Some(masked),
                    line: line_no,
                });
                continue;
            }

            if let Some((mop, _, width)) = BpfOp::movsx_spec(op_tok) {
                if args.len() != 2 {
                    return Err(InputError::new(
                        line_no,
                        format!("'{op_tok}' expects 2 operands"),
                    ));
                }
                let Some(src) = parse_bpf_reg(args[1]) else {
                    return Err(InputError::new(
                        line_no,
                        format!("invalid source register '{}'", args[1]),
                    ));
                };
                out.push(BpfInsn {
                    op: mop,
                    width,
                    dst,
                    src: Some(src),
                    imm: None,
                    line: line_no,
                });
                continue;
            }

            let (base_name, width) = if let Some(b) = op_tok.strip_suffix("32") {
                (b, 32_u8)
            } else {
                (op_tok, 64_u8)
            };
            let Some(op) = BpfOp::from_alu_name(base_name) else {
                return Err(InputError::new(
                    line_no,
                    format!("unknown eBPF instruction '{op_tok}'"),
                ));
            };

            if op == BpfOp::Neg {
                if args.len() != 1 {
                    return Err(InputError::new(line_no, format!("'{op_tok}' expects 1 operand")));
                }
                out.push(BpfInsn {
                    op,
                    width,
                    dst,
                    src: None,
                    imm: None,
                    line: line_no,
                });
                continue;
            }

            if args.len() != 2 {
                return Err(InputError::new(
                    line_no,
                    format!("'{op_tok}' expects 2 operands"),
                ));
            }
            if args[1].starts_with('r') {
                let Some(src) = parse_bpf_reg(args[1]) else {
                    return Err(InputError::new(
                        line_no,
                        format!("invalid source register '{}'", args[1]),
                    ));
                };
                out.push(BpfInsn {
                    op,
                    width,
                    dst,
                    src: Some(src),
                    imm: None,
                    line: line_no,
                });
            } else {
                let v = parse_i128_literal(args[1]).ok_or_else(|| {
                    InputError::new(line_no, format!("invalid immediate '{}'", args[1]))
                })?;
                if v < (i32::MIN as i128) || v > (i32::MAX as i128) {
                    return Err(InputError::new(
                        line_no,
                        format!("immediate {v} out of signed 32-bit range (-2^31..2^31)"),
                    ));
                }
                out.push(BpfInsn {
                    op,
                    width,
                    dst,
                    src: None,
                    imm: Some(v as i64 as u64),
                    line: line_no,
                });
            }
        }
        if stopped {
            break;
        }
    }

    if out.is_empty() {
        return Err(InputError::new(1, "program has no instructions"));
    }
    Ok(out)
}

/// Deterministic reference eBPF subset interpreter (exact match to `reference/jit.py::interp`).
pub fn interp(prog: &[BpfInsn], init_regs: [u64; 11]) -> [u64; 11] {
    let mut r = init_regs;
    for insn in prog {
        let d = usize::from(insn.dst);
        if d >= 11 {
            continue;
        }
        if insn.op == BpfOp::Lddw {
            r[d] = insn.imm.unwrap_or(0);
            continue;
        }
        let m = if insn.width == 32 {
            0xFFFF_FFFF_u64
        } else {
            u64::MAX
        };
        let raw_src = match insn.src {
            Some(s) => r.get(usize::from(s)).copied().unwrap_or(0),
            None => insn.imm.unwrap_or(0),
        };
        let src = raw_src & m;
        let x = r[d] & m;
        let sh = (src as u32) & (u32::from(insn.width) - 1);

        let v = if let Some(from_bits) = insn.op.movsx_from_bits() {
            sign_extend(src, from_bits)
        } else {
            match insn.op {
                BpfOp::Add => x.wrapping_add(src),
                BpfOp::Sub => x.wrapping_sub(src),
                BpfOp::Mul => x.wrapping_mul(src),
                BpfOp::Div => x.checked_div(src).unwrap_or(0),
                BpfOp::Mod => x.checked_rem(src).unwrap_or(x),
                BpfOp::Sdiv => {
                    if insn.width == 32 {
                        let a = x as i32;
                        let b = src as i32;
                        if b == 0 {
                            0
                        } else {
                            a.wrapping_div(b) as u32 as u64
                        }
                    } else {
                        let a = x as i64;
                        let b = src as i64;
                        if b == 0 {
                            0
                        } else {
                            a.wrapping_div(b) as u64
                        }
                    }
                }
                BpfOp::Smod => {
                    if insn.width == 32 {
                        let a = x as i32;
                        let b = src as i32;
                        if b == 0 {
                            x
                        } else {
                            a.wrapping_rem(b) as u32 as u64
                        }
                    } else {
                        let a = x as i64;
                        let b = src as i64;
                        if b == 0 {
                            x
                        } else {
                            a.wrapping_rem(b) as u64
                        }
                    }
                }
                BpfOp::Or => x | src,
                BpfOp::And => x & src,
                BpfOp::Xor => x ^ src,
                BpfOp::Lsh => x.wrapping_shl(sh),
                BpfOp::Rsh => x.wrapping_shr(sh),
                BpfOp::Arsh => {
                    if insn.width == 32 {
                        ((x as i32).wrapping_shr(sh)) as u32 as u64
                    } else {
                        ((x as i64).wrapping_shr(sh)) as u64
                    }
                }
                BpfOp::Neg => x.wrapping_neg(),
                BpfOp::Mov => src,
                _ => x,
            }
        };
        r[d] = v & m;
    }
    r
}
