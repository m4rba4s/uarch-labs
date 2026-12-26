//! RISC-V subset ISA, constants, and core types for Glitch Arena.

use serde::{Deserialize, Serialize};

pub const RAM_BASE: u32 = 0x2000;
pub const RAM_END: u32 = 0x3000;
pub const RAM_WORDS: usize = 1024;
pub const SP_INIT: u32 = 0x3000;

pub const MAX_INSTRUCTIONS: usize = 200;
pub const FUNCTIONAL_STEP_LIMIT: usize = 500;
pub const MAX_BYPASSES_REPORTED: usize = 100;

pub const BOOT_MAGIC: u32 = 0x3CA5_965A;
pub const REJECT_MAGIC: u32 = 0xC35A_69A5;

pub const E: [u32; 4] = [0x1F83_D9AB, 0x5BE0_CD19, 0x6A09_E667, 0xBB67_AE85];
pub const VEC_A: [u32; 4] = [0x510E_527F, 0x9B05_688C, 0x3C6E_F372, 0xA54F_F53A];
pub const VEC_B: [u32; 4] = [E[0], E[1], E[2] ^ 0x80, E[3]];

pub const ABI_NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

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
pub enum Op {
    // R-type
    Add,
    Sub,
    And,
    Or,
    Xor,
    Sll,
    Srl,
    Sra,
    Slt,
    Sltu,
    // I-type ALU
    Addi,
    Andi,
    Ori,
    Xori,
    Slti,
    Sltiu,
    Slli,
    Srli,
    Srai,
    // U-type
    Lui,
    // Memory
    Lw,
    Sw,
    // Branches
    Beq,
    Bne,
    Blt,
    Bge,
    Bltu,
    Bgeu,
    // Jumps & system
    Jal,
    Jalr,
    Ecall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Insn {
    pub op: Op,
    pub rd: u8,
    pub rs1: u8,
    pub imm: i32,
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Outcome {
    Boot,
    Reject,
    Crash,
    Hang,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Fault {
    Skip { t: usize },
    Flip { t: usize, reg: u8, bit: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegChange {
    pub reg: u8,
    pub name: String,
    pub before: u32,
    pub after: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStep {
    pub t: usize,
    pub pc: u32,
    pub text: String,
    pub fault_applied: Option<String>,
    pub changed_regs: Vec<RegChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceResult {
    pub outcome: Outcome,
    pub steps: usize,
    pub trace: Vec<TraceStep>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeCounts {
    pub boot: usize,
    pub reject: usize,
    pub crash: usize,
    pub hang: usize,
}

impl OutcomeCounts {
    pub fn record(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Boot => self.boot += 1,
            Outcome::Reject => self.reject += 1,
            Outcome::Crash => self.crash += 1,
            Outcome::Hang => self.hang += 1,
        }
    }

    pub fn merge(&mut self, other: OutcomeCounts) {
        self.boot += other.boot;
        self.reject += other.reject;
        self.crash += other.crash;
        self.hang += other.hang;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bypass {
    pub vector: String,
    pub fault: Fault,
    pub steps: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorSearchResult {
    pub t: usize,
    pub runs: usize,
    pub skip_bypasses: usize,
    pub flip_bypasses: usize,
    pub counts: OutcomeCounts,
    pub bypasses: Vec<Bypass>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionalFailure {
    pub kind: String,
    pub expected: Outcome,
    pub got: Outcome,
    pub steps: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub level: u8,
    pub static_size: usize,
    pub dynamic_steps_valid_e: usize,
    pub passed_functional: bool,
    pub functional_failures: Vec<FunctionalFailure>,
    pub runs: usize,
    pub counts: OutcomeCounts,
    pub skip_bypasses: usize,
    pub flip_bypasses: usize,
    pub bypasses: Vec<Bypass>,
    pub passed_level: bool,
}

pub fn reg_name(idx: u8) -> &'static str {
    ABI_NAMES.get(usize::from(idx)).copied().unwrap_or("x?")
}

pub fn parse_reg(token: &str) -> Option<u8> {
    if token == "fp" {
        return Some(8);
    }
    if let Some(rest) = token.strip_prefix('x') {
        if let Ok(n) = rest.parse::<u8>() {
            if n < 32 {
                return Some(n);
            }
        }
    }
    ABI_NAMES
        .iter()
        .position(|name| *name == token)
        .and_then(|pos| u8::try_from(pos).ok())
}
