//! Compact parent-pointer BFS state-space explorer for `SC` / `TSO` / `WEAK`.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::model::{ordered, CompiledOp, HighOp, InputError, Model, Operand, ValueRef};

pub const DEFAULT_MAX_STATES: usize = 2_000_000;
pub const MAX_THREADS: usize = 4;
pub const MAX_OPS_PER_THREAD: usize = 32;
pub const MAX_REG_SLOTS: usize = 12;
pub const MAX_ADDRS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct StateKey {
    done: [u32; MAX_THREADS],
    cut: [u8; MAX_THREADS],
    reg_set: u16,
    regs: [i32; MAX_REG_SLOTS],
    mem: [i32; MAX_ADDRS],
}

#[derive(Debug, Clone)]
struct BfsNode {
    key: StateKey,
    parent: Option<u32>,
    thread: u8,
    op_idx: u8,
    aborted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CanonicalOutcome {
    pub aborted: [bool; MAX_THREADS],
    pub regs: Vec<(u8, i32)>,
    pub mem: Vec<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEvent {
    pub step: usize,
    pub thread: usize,
    pub op_idx: usize,
    pub op_text: String,
    pub aborted_thread: bool,
    pub mem_snapshot: BTreeMap<String, i32>,
}

#[derive(Debug, Clone)]
pub struct CompiledProgram {
    pub(crate) num_threads: usize,
    pub(crate) addrs: Vec<String>,
    addr_index: BTreeMap<String, u8>,
    /// Sorted `(thread_idx, reg_name)` pairs assigned compact slot IDs `0..reg_slots.len()`.
    pub(crate) reg_slots: Vec<(usize, String)>,
    reg_index: BTreeMap<(usize, String), u8>,
    pub(crate) ops: Vec<Vec<CompiledOp>>,
    pub(crate) op_texts: Vec<Vec<String>>,
    pub(crate) need: Vec<Vec<u32>>,
    init_mem: [i32; MAX_ADDRS],
}

impl CompiledProgram {
    pub fn compile(
        model: Model,
        threads: &[Vec<HighOp>],
        init: &BTreeMap<String, i32>,
    ) -> Result<Self, InputError> {
        if threads.is_empty() || threads.len() > MAX_THREADS {
            return Err(InputError::new(
                1,
                format!(
                    "invalid thread count {} (expected 1..={MAX_THREADS})",
                    threads.len()
                ),
            ));
        }
        if init.len() > MAX_ADDRS {
            return Err(InputError::new(
                1,
                format!("too many memory addresses {} (max {MAX_ADDRS})", init.len()),
            ));
        }

        let addrs: Vec<String> = init.keys().cloned().collect();
        let mut addr_index = BTreeMap::new();
        let mut init_mem = [0_i32; MAX_ADDRS];
        for (idx, addr) in addrs.iter().enumerate() {
            addr_index.insert(addr.clone(), idx as u8);
            init_mem[idx] = init.get(addr).copied().unwrap_or(0);
        }

        let mut reg_set: BTreeSet<(usize, String)> = BTreeSet::new();
        for (t_idx, prog) in threads.iter().enumerate() {
            if prog.len() > MAX_OPS_PER_THREAD {
                return Err(InputError::new(
                    1,
                    format!(
                        "thread T{t_idx} has {} ops (max {MAX_OPS_PER_THREAD})",
                        prog.len()
                    ),
                ));
            }
            for op in prog {
                match op {
                    HighOp::Load { reg, addr, .. } => {
                        if !addr_index.contains_key(addr) {
                            return Err(InputError::new(
                                1,
                                format!("thread T{t_idx}: unknown address '{addr}'"),
                            ));
                        }
                        reg_set.insert((t_idx, reg.clone()));
                    }
                    HighOp::Store { addr, val, .. } => {
                        if !addr_index.contains_key(addr) {
                            return Err(InputError::new(
                                1,
                                format!("thread T{t_idx}: unknown address '{addr}'"),
                            ));
                        }
                        if let ValueRef::Reg(r) = val {
                            reg_set.insert((t_idx, r.clone()));
                        }
                    }
                    HighOp::Req { reg, rhs, .. } => {
                        reg_set.insert((t_idx, reg.clone()));
                        if let ValueRef::Reg(r) = rhs {
                            reg_set.insert((t_idx, r.clone()));
                        }
                    }
                    HighOp::Fence { .. } => {}
                }
            }
        }

        if reg_set.len() > MAX_REG_SLOTS {
            return Err(InputError::new(
                1,
                format!(
                    "program uses {} thread-register slots (max {MAX_REG_SLOTS})",
                    reg_set.len()
                ),
            ));
        }

        let reg_slots: Vec<(usize, String)> = reg_set.into_iter().collect();
        let mut reg_index = BTreeMap::new();
        for (slot, pair) in reg_slots.iter().enumerate() {
            reg_index.insert(pair.clone(), slot as u8);
        }

        let mut ops = Vec::with_capacity(threads.len());
        let mut op_texts = Vec::with_capacity(threads.len());
        let mut need = Vec::with_capacity(threads.len());

        for (t_idx, prog) in threads.iter().enumerate() {
            let mut c_ops = Vec::with_capacity(prog.len());
            let mut texts = Vec::with_capacity(prog.len());
            for op in prog {
                texts.push(op.format_text());
                let compiled = match op {
                    HighOp::Load { reg, addr, acq } => {
                        let r = reg_index
                            .get(&(t_idx, reg.clone()))
                            .copied()
                            .ok_or_else(|| InputError::new(1, "missing reg slot"))?;
                        let a = addr_index
                            .get(addr)
                            .copied()
                            .ok_or_else(|| InputError::new(1, "missing addr slot"))?;
                        CompiledOp::Load {
                            reg: r,
                            addr: a,
                            acq: *acq,
                        }
                    }
                    HighOp::Store { addr, val, rel } => {
                        let a = addr_index
                            .get(addr)
                            .copied()
                            .ok_or_else(|| InputError::new(1, "missing addr slot"))?;
                        let v = match val {
                            ValueRef::Imm(imm) => Operand::Imm(*imm),
                            ValueRef::Reg(r) => Operand::Reg(
                                reg_index
                                    .get(&(t_idx, r.clone()))
                                    .copied()
                                    .ok_or_else(|| InputError::new(1, "missing reg slot"))?,
                            ),
                        };
                        CompiledOp::Store {
                            addr: a,
                            val: v,
                            rel: *rel,
                        }
                    }
                    HighOp::Fence { kind } => CompiledOp::Fence(*kind),
                    HighOp::Req { reg, cmp, rhs } => {
                        let r = reg_index
                            .get(&(t_idx, reg.clone()))
                            .copied()
                            .ok_or_else(|| InputError::new(1, "missing reg slot"))?;
                        let rv = match rhs {
                            ValueRef::Imm(imm) => Operand::Imm(*imm),
                            ValueRef::Reg(other) => Operand::Reg(
                                reg_index
                                    .get(&(t_idx, other.clone()))
                                    .copied()
                                    .ok_or_else(|| InputError::new(1, "missing reg slot"))?,
                            ),
                        };
                        CompiledOp::Req {
                            reg: r,
                            cmp: *cmp,
                            rhs: rv,
                        }
                    }
                };
                c_ops.push(compiled);
            }

            let mut t_need = Vec::with_capacity(c_ops.len());
            for j in 0..c_ops.len() {
                let mut mask = 0_u32;
                for i in 0..j {
                    if ordered(model, &c_ops[i], &c_ops[j]) {
                        mask |= 1_u32 << i;
                    }
                }
                t_need.push(mask);
            }

            ops.push(c_ops);
            op_texts.push(texts);
            need.push(t_need);
        }

        Ok(Self {
            num_threads: threads.len(),
            addrs,
            addr_index,
            reg_slots,
            reg_index,
            ops,
            op_texts,
            need,
            init_mem,
        })
    }

    pub fn num_threads(&self) -> usize {
        self.num_threads
    }

    pub fn addrs(&self) -> &[String] {
        &self.addrs
    }

    pub fn reg_slot(&self, slot: u8) -> Option<&(usize, String)> {
        self.reg_slots.get(usize::from(slot))
    }

    pub fn reg_val(&self, outcome: &CanonicalOutcome, thread: usize, reg: &str) -> Option<i32> {
        let slot = self.reg_index.get(&(thread, reg.to_owned())).copied()?;
        outcome
            .regs
            .iter()
            .find(|(s, _)| *s == slot)
            .map(|(_, v)| *v)
    }

    pub fn mem_val(&self, outcome: &CanonicalOutcome, addr: &str) -> Option<i32> {
        let idx = self.addr_index.get(addr).copied()? as usize;
        outcome.mem.get(idx).copied()
    }

    pub fn thread_passed(&self, outcome: &CanonicalOutcome, thread: usize) -> bool {
        !outcome.aborted.get(thread).copied().unwrap_or(true)
    }

    pub fn all_passed(&self, outcome: &CanonicalOutcome) -> bool {
        (0..self.num_threads).all(|t| !outcome.aborted[t])
    }

    fn reconstruct_trace(&self, nodes: &[BfsNode], terminal_idx: u32) -> Vec<TraceEvent> {
        let mut chain = Vec::new();
        let mut cur = Some(terminal_idx);
        while let Some(idx) = cur {
            let Some(node) = nodes.get(idx as usize) else {
                break;
            };
            if node.parent.is_some() {
                chain.push(idx);
            }
            cur = node.parent;
        }
        chain.reverse();

        let mut events = Vec::with_capacity(chain.len());
        for (step, node_idx) in chain.into_iter().enumerate() {
            let Some(node) = nodes.get(node_idx as usize) else {
                break;
            };
            let t = usize::from(node.thread);
            let op_idx = usize::from(node.op_idx);
            let op_text = self
                .op_texts
                .get(t)
                .and_then(|v| v.get(op_idx))
                .cloned()
                .unwrap_or_default();
            let mut mem_snapshot = BTreeMap::new();
            for (ai, addr) in self.addrs.iter().enumerate() {
                mem_snapshot.insert(addr.clone(), node.key.mem[ai]);
            }
            events.push(TraceEvent {
                step: step.saturating_add(1),
                thread: t,
                op_idx,
                op_text,
                aborted_thread: node.aborted,
                mem_snapshot,
            });
        }
        events
    }
}

pub struct ExplorationResult {
    pub program: CompiledProgram,
    pub outcomes: BTreeMap<CanonicalOutcome, u32>,
    nodes: Vec<BfsNode>,
    pub states_explored: usize,
    pub truncated: bool,
}

impl ExplorationResult {
    pub fn trace_for(&self, terminal_idx: u32) -> Vec<TraceEvent> {
        self.program.reconstruct_trace(&self.nodes, terminal_idx)
    }
}

fn read_slot(key: &StateKey, slot: u8) -> i32 {
    let idx = usize::from(slot);
    if (key.reg_set & (1_u16 << idx)) != 0 {
        key.regs[idx]
    } else {
        0
    }
}

fn eval_operand(key: &StateKey, op: Operand) -> i32 {
    match op {
        Operand::Imm(v) => v,
        Operand::Reg(r) => read_slot(key, r),
    }
}

/// Exhaustively explore all valid executions via BFS (guaranteeing shortest traces).
pub fn explore(
    model: Model,
    threads: &[Vec<HighOp>],
    init: &BTreeMap<String, i32>,
    max_states: usize,
) -> Result<ExplorationResult, InputError> {
    let prog = CompiledProgram::compile(model, threads, init)?;
    let mut start_cut = [0_u8; MAX_THREADS];
    for (t, t_ops) in prog.ops.iter().enumerate() {
        start_cut[t] = t_ops.len() as u8;
    }
    let start = StateKey {
        done: [0_u32; MAX_THREADS],
        cut: start_cut,
        reg_set: 0,
        regs: [0_i32; MAX_REG_SLOTS],
        mem: prog.init_mem,
    };

    let mut seen: HashSet<StateKey> = HashSet::new();
    let mut nodes: Vec<BfsNode> = Vec::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    let mut outcomes: BTreeMap<CanonicalOutcome, u32> = BTreeMap::new();
    let mut truncated = false;

    if max_states == 0 {
        return Ok(ExplorationResult {
            program: prog,
            outcomes,
            nodes,
            states_explored: 0,
            truncated: true,
        });
    }

    seen.insert(start);
    nodes.push(BfsNode {
        key: start,
        parent: None,
        thread: 0,
        op_idx: 0,
        aborted: false,
    });
    queue.push_back(0);

    while let Some(node_idx) = queue.pop_front() {
        let Some(key) = nodes.get(node_idx as usize).map(|n| n.key) else {
            break;
        };
        let mut moved = false;

        for t in 0..prog.num_threads {
            let t_ops = &prog.ops[t];
            let t_need = &prog.need[t];
            let t_cut = usize::from(key.cut[t]);
            let t_done = key.done[t];

            for j in 0..t_ops.len() {
                if j > t_cut || ((t_done >> j) & 1) != 0 || (t_need[j] & !t_done) != 0 {
                    continue;
                }
                moved = true;
                let mut next = key;
                next.done[t] |= 1_u32 << j;
                let mut aborted = false;

                match t_ops[j] {
                    CompiledOp::Load { reg, addr, .. } => {
                        let r_idx = usize::from(reg);
                        next.reg_set |= 1_u16 << r_idx;
                        next.regs[r_idx] = next.mem[usize::from(addr)];
                    }
                    CompiledOp::Store { addr, val, .. } => {
                        next.mem[usize::from(addr)] = eval_operand(&next, val);
                    }
                    CompiledOp::Req { reg, cmp, rhs } => {
                        let lhs = read_slot(&next, reg);
                        let rv = eval_operand(&next, rhs);
                        if !cmp.eval(lhs, rv) {
                            let j_u8 = j as u8;
                            if j_u8 < next.cut[t] {
                                next.cut[t] = j_u8;
                            }
                            aborted = true;
                        }
                    }
                    CompiledOp::Fence(_) => {}
                }

                if seen.contains(&next) {
                    continue;
                }
                if seen.len() >= max_states {
                    truncated = true;
                    break;
                }
                let child_idx = nodes.len() as u32;
                seen.insert(next);
                nodes.push(BfsNode {
                    key: next,
                    parent: Some(node_idx),
                    thread: t as u8,
                    op_idx: j as u8,
                    aborted,
                });
                queue.push_back(child_idx);
            }
            if truncated {
                break;
            }
        }

        if truncated {
            break;
        }

        if !moved {
            let mut ab = [false; MAX_THREADS];
            for (t, t_ops) in prog.ops.iter().enumerate() {
                ab[t] = usize::from(key.cut[t]) < t_ops.len();
            }
            let mut regs = Vec::new();
            for (slot, (owner, _)) in prog.reg_slots.iter().enumerate() {
                if !ab[*owner] && (key.reg_set & (1_u16 << slot)) != 0 {
                    regs.push((slot as u8, key.regs[slot]));
                }
            }
            let mem = key.mem[..prog.addrs.len()].to_vec();
            let outcome = CanonicalOutcome { aborted: ab, regs, mem };
            outcomes.entry(outcome).or_insert(node_idx);
        }
    }

    Ok(ExplorationResult {
        program: prog,
        outcomes,
        nodes,
        states_explored: seen.len(),
        truncated,
    })
}
