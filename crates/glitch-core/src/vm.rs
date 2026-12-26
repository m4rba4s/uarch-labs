//! Deterministic execution engine for Glitch Arena (fast sweep path + traced path).

use crate::isa::{
    reg_name, Fault, Insn, Op, Outcome, RegChange, TraceResult, TraceStep, BOOT_MAGIC, RAM_BASE,
    RAM_END, RAM_WORDS, REJECT_MAGIC, SP_INIT,
};

#[inline]
fn read_reg(regs: &[u32; 32], idx: u8) -> u32 {
    regs.get(usize::from(idx)).copied().unwrap_or(0)
}

#[inline]
fn write_reg(regs: &mut [u32; 32], idx: u8, val: u32) {
    if idx != 0 {
        if let Some(slot) = regs.get_mut(usize::from(idx)) {
            *slot = val;
        }
    }
}

#[inline]
fn exec_step(
    code: &[Insn],
    regs: &mut [u32; 32],
    mem: &mut [u32; RAM_WORDS],
    pc: usize,
    fault: Option<Fault>,
    t: usize,
) -> StepOutcome {
    let n = code.len().saturating_mul(4);
    if !pc.is_multiple_of(4) || pc >= n {
        return StepOutcome::Finished {
            outcome: Outcome::Crash,
            steps: t,
            fault_label: None,
        };
    }

    let mut fault_label = None;
    if let Some(f) = fault {
        match f {
            Fault::Skip { t: ft } if ft == t => {
                return StepOutcome::Continue {
                    next_pc: pc.saturating_add(4),
                    fault_label: Some(format!("SKIP @ t={t}")),
                };
            }
            Fault::Flip { t: ft, reg, bit }
                if ft == t && reg != 0 && reg < 32 && bit < 32 =>
            {
                let prev = read_reg(regs, reg);
                write_reg(regs, reg, prev ^ (1_u32 << bit));
                fault_label = Some(format!("FLIP {} bit {bit} @ t={t}", reg_name(reg)));
            }
            _ => {}
        }
    }

    let Some(insn) = code.get(pc >> 2) else {
        return StepOutcome::Finished {
            outcome: Outcome::Crash,
            steps: t,
            fault_label,
        };
    };

    let mut next_pc = pc.saturating_add(4);
    let next_t = t.saturating_add(1);
    let rs1_val = read_reg(regs, insn.rs1);
    let rd_val = read_reg(regs, insn.rd);
    let mut wb: Option<u32> = None;

    match insn.op {
        Op::Add => wb = Some(rs1_val.wrapping_add(read_reg(regs, insn.imm as u8))),
        Op::Sub => wb = Some(rs1_val.wrapping_sub(read_reg(regs, insn.imm as u8))),
        Op::And => wb = Some(rs1_val & read_reg(regs, insn.imm as u8)),
        Op::Or => wb = Some(rs1_val | read_reg(regs, insn.imm as u8)),
        Op::Xor => wb = Some(rs1_val ^ read_reg(regs, insn.imm as u8)),
        Op::Sll => wb = Some(rs1_val.wrapping_shl(read_reg(regs, insn.imm as u8) & 31)),
        Op::Srl => wb = Some(rs1_val.wrapping_shr(read_reg(regs, insn.imm as u8) & 31)),
        Op::Sra => wb = Some(((rs1_val as i32).wrapping_shr(read_reg(regs, insn.imm as u8) & 31)) as u32),
        Op::Slt => {
            let rhs = read_reg(regs, insn.imm as u8) as i32;
            wb = Some(u32::from((rs1_val as i32) < rhs));
        }
        Op::Sltu => {
            let rhs = read_reg(regs, insn.imm as u8);
            wb = Some(u32::from(rs1_val < rhs));
        }
        Op::Addi => wb = Some(rs1_val.wrapping_add(insn.imm as u32)),
        Op::Andi => wb = Some(rs1_val & (insn.imm as u32)),
        Op::Ori => wb = Some(rs1_val | (insn.imm as u32)),
        Op::Xori => wb = Some(rs1_val ^ (insn.imm as u32)),
        Op::Slti => wb = Some(u32::from((rs1_val as i32) < insn.imm)),
        Op::Sltiu => wb = Some(u32::from(rs1_val < (insn.imm as u32))),
        Op::Slli => wb = Some(rs1_val.wrapping_shl((insn.imm as u32) & 31)),
        Op::Srli => wb = Some(rs1_val.wrapping_shr((insn.imm as u32) & 31)),
        Op::Srai => wb = Some(((rs1_val as i32).wrapping_shr((insn.imm as u32) & 31)) as u32),
        Op::Lui => wb = Some((insn.imm as u32).wrapping_shl(12)),
        Op::Lw | Op::Sw => {
            let addr = rs1_val.wrapping_add(insn.imm as u32);
            if !addr.is_multiple_of(4) || !(RAM_BASE..RAM_END).contains(&addr) {
                return StepOutcome::Finished {
                    outcome: Outcome::Crash,
                    steps: next_t,
                    fault_label,
                };
            }
            let word_idx = ((addr - RAM_BASE) >> 2) as usize;
            if let Some(cell) = mem.get_mut(word_idx) {
                if insn.op == Op::Lw {
                    wb = Some(*cell);
                } else {
                    *cell = rd_val;
                }
            } else {
                return StepOutcome::Finished {
                    outcome: Outcome::Crash,
                    steps: next_t,
                    fault_label,
                };
            }
        }
        Op::Beq => {
            if rd_val == rs1_val {
                next_pc = insn.imm.max(0) as usize;
            }
        }
        Op::Bne => {
            if rd_val != rs1_val {
                next_pc = insn.imm.max(0) as usize;
            }
        }
        Op::Blt => {
            if (rd_val as i32) < (rs1_val as i32) {
                next_pc = insn.imm.max(0) as usize;
            }
        }
        Op::Bge => {
            if (rd_val as i32) >= (rs1_val as i32) {
                next_pc = insn.imm.max(0) as usize;
            }
        }
        Op::Bltu => {
            if rd_val < rs1_val {
                next_pc = insn.imm.max(0) as usize;
            }
        }
        Op::Bgeu => {
            if rd_val >= rs1_val {
                next_pc = insn.imm.max(0) as usize;
            }
        }
        Op::Jal => {
            wb = Some(pc.saturating_add(4) as u32);
            next_pc = insn.imm.max(0) as usize;
        }
        Op::Jalr => {
            wb = Some(pc.saturating_add(4) as u32);
            next_pc = (rs1_val.wrapping_add(insn.imm as u32) & !1) as usize;
        }
        Op::Ecall => {
            let a0 = read_reg(regs, 10);
            let outcome = if a0 == BOOT_MAGIC {
                Outcome::Boot
            } else if a0 == REJECT_MAGIC {
                Outcome::Reject
            } else {
                Outcome::Crash
            };
            return StepOutcome::Finished {
                outcome,
                steps: next_t,
                fault_label,
            };
        }
    }

    if let Some(val) = wb {
        write_reg(regs, insn.rd, val);
    }

    StepOutcome::Continue {
        next_pc,
        fault_label,
    }
}

enum StepOutcome {
    Continue {
        next_pc: usize,
        fault_label: Option<String>,
    },
    Finished {
        outcome: Outcome,
        steps: usize,
        fault_label: Option<String>,
    },
}

fn init_machine(computed: [u32; 4], expected: [u32; 4]) -> ([u32; 32], [u32; RAM_WORDS]) {
    let mut regs = [0_u32; 32];
    regs[2] = SP_INIT;
    let mut mem = [0_u32; RAM_WORDS];
    mem[0..4].copy_from_slice(&computed);
    mem[4..8].copy_from_slice(&expected);
    (regs, mem)
}

/// Fast zero-allocation execution used during exhaustive fault sweeps.
pub fn run(
    code: &[Insn],
    computed: [u32; 4],
    expected: [u32; 4],
    fault: Option<Fault>,
    limit: usize,
) -> (Outcome, usize) {
    let (mut regs, mut mem) = init_machine(computed, expected);
    let mut pc = 0_usize;
    let mut t = 0_usize;

    while t < limit {
        match exec_step(code, &mut regs, &mut mem, pc, fault, t) {
            StepOutcome::Continue { next_pc, .. } => {
                pc = next_pc;
                t += 1;
            }
            StepOutcome::Finished { outcome, steps, .. } => {
                return (outcome, steps);
            }
        }
    }
    (Outcome::Hang, t)
}

/// Traced execution recording `{ t, pc, text, changed_regs }` per step.
pub fn run_traced(
    code: &[Insn],
    computed: [u32; 4],
    expected: [u32; 4],
    fault: Option<Fault>,
    limit: usize,
) -> TraceResult {
    let (mut regs, mut mem) = init_machine(computed, expected);
    let mut pc = 0_usize;
    let mut t = 0_usize;
    let mut trace = Vec::new();

    while t < limit {
        let before = regs;
        let text = code
            .get(pc >> 2)
            .map(|i| i.text.clone())
            .unwrap_or_else(|| "<invalid pc>".to_owned());
        let step_pc = pc as u32;

        match exec_step(code, &mut regs, &mut mem, pc, fault, t) {
            StepOutcome::Continue {
                next_pc,
                fault_label,
            } => {
                trace.push(TraceStep {
                    t,
                    pc: step_pc,
                    text,
                    fault_applied: fault_label,
                    changed_regs: diff_regs(&before, &regs),
                });
                pc = next_pc;
                t += 1;
            }
            StepOutcome::Finished {
                outcome,
                steps,
                fault_label,
            } => {
                trace.push(TraceStep {
                    t,
                    pc: step_pc,
                    text,
                    fault_applied: fault_label,
                    changed_regs: diff_regs(&before, &regs),
                });
                return TraceResult {
                    outcome,
                    steps,
                    trace,
                };
            }
        }
    }

    TraceResult {
        outcome: Outcome::Hang,
        steps: t,
        trace,
    }
}

fn diff_regs(before: &[u32; 32], after: &[u32; 32]) -> Vec<RegChange> {
    let mut changes = Vec::new();
    for reg in 0_u8..32 {
        let b = read_reg(before, reg);
        let a = read_reg(after, reg);
        if b != a {
            changes.push(RegChange {
                reg,
                name: reg_name(reg).to_owned(),
                before: b,
                after: a,
            });
        }
    }
    changes
}
