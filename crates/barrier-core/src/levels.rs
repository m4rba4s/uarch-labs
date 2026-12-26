//! Built-in Barrier Golf levels (`MP`, `SB`, `RING`, `SEQLOCK`), checker, and oracle solver.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::explore::{explore, CanonicalOutcome, CompiledProgram, TraceEvent};
#[cfg(any(test, feature = "oracle-solver"))]
use crate::model::FenceKind;
use crate::model::{apply_annotations, CmpOp, HighOp, InputError, Model, ThreadAnnotations};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LevelId {
    Mp,
    Sb,
    Ring,
    Seqlock,
}

impl LevelId {
    pub const ALL: [LevelId; 4] = [LevelId::Mp, LevelId::Sb, LevelId::Ring, LevelId::Seqlock];

    pub fn as_str(self) -> &'static str {
        match self {
            LevelId::Mp => "MP",
            LevelId::Sb => "SB",
            LevelId::Ring => "RING",
            LevelId::Seqlock => "SEQLOCK",
        }
    }

    pub fn from_str_id(raw: &str) -> Option<Self> {
        match raw.to_ascii_uppercase().as_str() {
            "MP" => Some(LevelId::Mp),
            "SB" => Some(LevelId::Sb),
            "RING" => Some(LevelId::Ring),
            "SEQLOCK" => Some(LevelId::Seqlock),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LevelSpec {
    pub id: LevelId,
    pub title: &'static str,
    pub description: &'static str,
    pub init: BTreeMap<String, i32>,
    pub threads: Vec<Vec<HighOp>>,
    pub par_tso: u32,
    pub par_weak: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counterexample {
    pub trace: Vec<TraceEvent>,
    pub aborted: Vec<bool>,
    pub regs: BTreeMap<String, i32>,
    pub mem: BTreeMap<String, i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LevelCheckResult {
    pub level: LevelId,
    pub model: Model,
    pub cost: u32,
    pub par: u32,
    pub outcomes: usize,
    pub states_explored: usize,
    pub truncated: bool,
    pub violated: bool,
    pub each_thread_can_pass: bool,
    pub passed: bool,
    pub counterexample: Option<Counterexample>,
    pub annotated_threads: Vec<Vec<String>>,
}

pub fn level_spec(level: LevelId) -> LevelSpec {
    match level {
        LevelId::Mp => {
            let mut init = BTreeMap::new();
            init.insert("data".to_owned(), 0);
            init.insert("flag".to_owned(), 0);
            let threads = vec![
                vec![
                    HighOp::store_imm("data", 42, false),
                    HighOp::store_imm("flag", 1, false),
                ],
                vec![
                    HighOp::load("r1", "flag", false),
                    HighOp::req_imm("r1", CmpOp::Eq, 1),
                    HighOp::load("r2", "data", false),
                ],
            ];
            LevelSpec {
                id: LevelId::Mp,
                title: "MP — Message Passing",
                description: "Prevent consumer T1 from observing flag==1 while reading stale data!=42.",
                init,
                threads,
                par_tso: 0,
                par_weak: 4,
            }
        }
        LevelId::Sb => {
            let mut init = BTreeMap::new();
            init.insert("x".to_owned(), 0);
            init.insert("y".to_owned(), 0);
            let threads = vec![
                vec![
                    HighOp::store_imm("x", 1, false),
                    HighOp::load("r1", "y", false),
                    HighOp::req_imm("r1", CmpOp::Eq, 0),
                ],
                vec![
                    HighOp::store_imm("y", 1, false),
                    HighOp::load("r1", "x", false),
                    HighOp::req_imm("r1", CmpOp::Eq, 0),
                ],
            ];
            LevelSpec {
                id: LevelId::Sb,
                title: "SB — Store Buffering",
                description: "Prevent both threads from reading 0 after writing their own flag.",
                init,
                threads,
                par_tso: 12,
                par_weak: 8,
            }
        }
        LevelId::Ring => {
            let mut init = BTreeMap::new();
            init.insert("buf".to_owned(), 0);
            init.insert("head".to_owned(), 0);
            init.insert("tail".to_owned(), 0);
            let threads = vec![
                vec![
                    HighOp::store_imm("buf", 1, false),
                    HighOp::store_imm("head", 1, false),
                    HighOp::load("r1", "tail", false),
                    HighOp::req_imm("r1", CmpOp::Eq, 1),
                    HighOp::store_imm("buf", 2, false),
                    HighOp::store_imm("head", 2, false),
                ],
                vec![
                    HighOp::load("r2", "head", false),
                    HighOp::req_imm("r2", CmpOp::Eq, 1),
                    HighOp::load("r3", "buf", false),
                    HighOp::store_imm("tail", 1, false),
                ],
            ];
            LevelSpec {
                id: LevelId::Ring,
                title: "RING — Single-Slot Ring Buffer",
                description: "Prevent consumer T1 from seeing buf!=1 when head==1 (both stale 0 and overwritten 2).",
                init,
                threads,
                par_tso: 0,
                par_weak: 6,
            }
        }
        LevelId::Seqlock => {
            let mut init = BTreeMap::new();
            init.insert("seq".to_owned(), 0);
            init.insert("d1".to_owned(), 0);
            init.insert("d2".to_owned(), 0);
            let threads = vec![
                vec![
                    HighOp::store_imm("seq", 1, false),
                    HighOp::store_imm("d1", 1, false),
                    HighOp::store_imm("d2", 1, false),
                    HighOp::store_imm("seq", 2, false),
                ],
                vec![
                    HighOp::load("r1", "seq", false),
                    HighOp::req_imm("r1", CmpOp::Even, 0),
                    HighOp::load("r2", "d1", false),
                    HighOp::load("r3", "d2", false),
                    HighOp::load("r4", "seq", false),
                    HighOp::req_reg("r4", CmpOp::Eq, "r1"),
                ],
            ];
            LevelSpec {
                id: LevelId::Seqlock,
                title: "SEQLOCK — Sequence Lock Reader",
                description: "Ensure reader T1 observes consistent (seq=0,0,0) or (seq=2,1,1) snapshots.",
                init,
                threads,
                par_tso: 0,
                par_weak: 10,
            }
        }
    }
}

pub fn is_bad_outcome(level: LevelId, prog: &CompiledProgram, out: &CanonicalOutcome) -> bool {
    match level {
        LevelId::Mp => {
            prog.thread_passed(out, 1) && prog.reg_val(out, 1, "r2") != Some(42)
        }
        LevelId::Sb => prog.thread_passed(out, 0) && prog.thread_passed(out, 1),
        LevelId::Ring => {
            prog.thread_passed(out, 1) && prog.reg_val(out, 1, "r3") != Some(1)
        }
        LevelId::Seqlock => {
            if !prog.thread_passed(out, 1) {
                return false;
            }
            let r1 = prog.reg_val(out, 1, "r1");
            let r2 = prog.reg_val(out, 1, "r2");
            let r3 = prog.reg_val(out, 1, "r3");
            !matches!((r1, r2, r3), (Some(0), Some(0), Some(0)) | (Some(2), Some(1), Some(1)))
        }
    }
}

fn outcome_to_counterexample(
    prog: &CompiledProgram,
    outcome: &CanonicalOutcome,
    trace: Vec<TraceEvent>,
) -> Counterexample {
    let aborted = outcome.aborted[..prog.num_threads].to_vec();
    let mut regs = BTreeMap::new();
    for &(slot, val) in &outcome.regs {
        if let Some((t, name)) = prog.reg_slots.get(usize::from(slot)) {
            regs.insert(format!("T{t}.{name}"), val);
        }
    }
    let mut mem = BTreeMap::new();
    for (idx, addr) in prog.addrs.iter().enumerate() {
        if let Some(&val) = outcome.mem.get(idx) {
            mem.insert(addr.clone(), val);
        }
    }
    Counterexample {
        trace,
        aborted,
        regs,
        mem,
    }
}

pub fn check_level(
    model: Model,
    level: LevelId,
    annotations: Option<&[ThreadAnnotations]>,
    max_states: usize,
) -> Result<LevelCheckResult, InputError> {
    let spec = level_spec(level);
    let mut threads = Vec::with_capacity(spec.threads.len());
    let mut total_cost = 0_u32;

    if let Some(anns) = annotations {
        if anns.len() != spec.threads.len() {
            return Err(InputError::new(
                1,
                format!(
                    "expected {} annotation objects for {}, got {}",
                    spec.threads.len(),
                    level.as_str(),
                    anns.len()
                ),
            ));
        }
        for (t_idx, (base, ann)) in spec.threads.iter().zip(anns.iter()).enumerate() {
            let (ops, cost) = apply_annotations(base, ann, t_idx)?;
            total_cost = total_cost.saturating_add(cost);
            threads.push(ops);
        }
    } else {
        threads = spec.threads.clone();
    }

    let annotated_threads: Vec<Vec<String>> = threads
        .iter()
        .map(|t| t.iter().map(HighOp::format_text).collect())
        .collect();

    let exp = explore(model, &threads, &spec.init, max_states)?;
    let mut best_bad: Option<(usize, &CanonicalOutcome, u32)> = None;
    let mut thread_passed_any = vec![false; exp.program.num_threads];

    for (outcome, &node_idx) in &exp.outcomes {
        for (t, flag) in thread_passed_any.iter_mut().enumerate() {
            if exp.program.thread_passed(outcome, t) {
                *flag = true;
            }
        }
        if is_bad_outcome(level, &exp.program, outcome) {
            let trace_len = exp.trace_for(node_idx).len();
            let replace = match best_bad {
                None => true,
                Some((prev_len, _, _)) => trace_len < prev_len,
            };
            if replace {
                best_bad = Some((trace_len, outcome, node_idx));
            }
        }
    }

    let each_thread_can_pass = thread_passed_any.iter().all(|&p| p);
    let violated = best_bad.is_some();
    let counterexample = best_bad.map(|(_, outcome, node_idx)| {
        let trace = exp.trace_for(node_idx);
        outcome_to_counterexample(&exp.program, outcome, trace)
    });

    let par = match model {
        Model::Sc => 0,
        Model::Tso => spec.par_tso,
        Model::Weak => spec.par_weak,
    };
    let passed = !violated && !exp.truncated && each_thread_can_pass;

    Ok(LevelCheckResult {
        level,
        model,
        cost: total_cost,
        par,
        outcomes: exp.outcomes.len(),
        states_explored: exp.states_explored,
        truncated: exp.truncated,
        violated,
        each_thread_can_pass,
        passed,
        counterexample,
        annotated_threads,
    })
}

#[cfg(any(test, feature = "oracle-solver"))]
pub type ParSolution = (Vec<String>, Vec<String>);

#[cfg(any(test, feature = "oracle-solver"))]
pub type ParResult = (Option<u32>, Vec<ParSolution>);

#[cfg(any(test, feature = "oracle-solver"))]
struct VariantSearch<'a> {
    limit: u32,
    base: &'a [HighOp],
    mem_indices: &'a [usize],
    fences: Vec<Option<FenceKind>>,
    anns: Vec<bool>,
    out: Vec<(u32, Vec<HighOp>, Vec<String>)>,
}

#[cfg(any(test, feature = "oracle-solver"))]
impl VariantSearch<'_> {
    fn rec_fences(&mut self, pos: usize, cur_cost: u32) {
        if pos == self.fences.len() {
            self.rec_anns(0, cur_cost);
            return;
        }
        for fc in [
            None,
            Some(FenceKind::St),
            Some(FenceKind::Ld),
            Some(FenceKind::Sy),
        ] {
            let add = fc.map_or(0, FenceKind::cost);
            if cur_cost.saturating_add(add) <= self.limit {
                self.fences[pos] = fc;
                self.rec_fences(pos + 1, cur_cost + add);
            }
        }
    }

    fn rec_anns(&mut self, pos: usize, cur_cost: u32) {
        if pos == self.anns.len() {
            let mut ta = ThreadAnnotations::default();
            let mut desc = Vec::new();
            for (g_idx, &fk) in self.fences.iter().enumerate() {
                if let Some(kind) = fk {
                    let gap = g_idx + 1;
                    ta.fences.insert(gap, kind);
                    desc.push(format!("dmb.{}<{gap}", kind.as_str()));
                }
            }
            for (&m_idx, &enabled) in self.mem_indices.iter().zip(self.anns.iter()) {
                if enabled {
                    ta.acq_rel.insert(m_idx);
                    let tag = match self.base.get(m_idx) {
                        Some(HighOp::Load { .. }) => "ldar",
                        _ => "stlr",
                    };
                    desc.push(format!("{tag}@{m_idx}"));
                }
            }
            desc.sort();
            if let Ok((prog, cost)) = apply_annotations(self.base, &ta, 0) {
                if cost <= self.limit {
                    self.out.push((cost, prog, desc));
                }
            }
            return;
        }
        self.anns[pos] = false;
        self.rec_anns(pos + 1, cur_cost);
        if cur_cost.saturating_add(2) <= self.limit {
            self.anns[pos] = true;
            self.rec_anns(pos + 1, cur_cost + 2);
        }
    }
}

#[cfg(any(test, feature = "oracle-solver"))]
fn enumerate_thread_variants(base: &[HighOp], limit: u32) -> Vec<(u32, Vec<HighOp>, Vec<String>)> {
    let mem_indices: Vec<usize> = base
        .iter()
        .enumerate()
        .filter_map(|(i, op)| match op {
            HighOp::Load { .. } | HighOp::Store { .. } => Some(i),
            _ => None,
        })
        .collect();
    let num_gaps = base.len().saturating_sub(1);
    let mut search = VariantSearch {
        limit,
        base,
        mem_indices: &mem_indices,
        fences: vec![None; num_gaps],
        anns: vec![false; mem_indices.len()],
        out: Vec::new(),
    };
    search.rec_fences(0, 0);
    search.out.sort_by_key(|v| v.0);
    search.out
}

/// Oracle PAR solver gated behind `oracle-solver` (never compiled into WASM).
#[cfg(any(test, feature = "oracle-solver"))]
pub fn solve_par(level: LevelId, model: Model, limit: u32) -> ParResult {
    let spec = level_spec(level);
    let p0 = enumerate_thread_variants(&spec.threads[0], limit);
    let p1 = enumerate_thread_variants(&spec.threads[1], limit);

    let mut combos: Vec<(u32, usize, usize)> = Vec::new();
    for (i, a) in p0.iter().enumerate() {
        for (j, b) in p1.iter().enumerate() {
            let c = a.0.saturating_add(b.0);
            if c <= limit {
                combos.push((c, i, j));
            }
        }
    }
    combos.sort();

    let mut best: Option<u32> = None;
    let mut sols = Vec::new();
    for (cost, i, j) in combos {
        if let Some(b) = best {
            if cost > b {
                break;
            }
        }
        let threads = [p0[i].1.clone(), p1[j].1.clone()];
        if let Ok(exp) = explore(model, &threads, &spec.init, crate::explore::DEFAULT_MAX_STATES) {
            let violated = exp
                .outcomes
                .keys()
                .any(|o| is_bad_outcome(level, &exp.program, o));
            if !violated && !exp.truncated {
                best = Some(cost);
                sols.push((p0[i].2.clone(), p1[j].2.clone()));
            }
        }
    }
    (best, sols)
}
