//! Memory model types, ordering relation (`SC` / `TSO` / `WEAK`), and annotation application.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub const ACQ_COST: u32 = 2;
pub const REL_COST: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Model {
    Sc,
    Tso,
    Weak,
}

impl Model {
    pub const ALL: [Model; 3] = [Model::Sc, Model::Tso, Model::Weak];

    pub fn as_str(self) -> &'static str {
        match self {
            Model::Sc => "SC",
            Model::Tso => "TSO",
            Model::Weak => "WEAK",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FenceKind {
    St,
    Ld,
    Sy,
}

impl FenceKind {
    pub const ALL: [FenceKind; 3] = [FenceKind::St, FenceKind::Ld, FenceKind::Sy];

    pub fn cost(self) -> u32 {
        match self {
            FenceKind::St => 3,
            FenceKind::Ld => 3,
            FenceKind::Sy => 6,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FenceKind::St => "st",
            FenceKind::Ld => "ld",
            FenceKind::Sy => "sy",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CmpOp {
    #[serde(rename = "==")]
    Eq,
    #[serde(rename = "!=")]
    Ne,
    #[serde(rename = ">=")]
    Ge,
    #[serde(rename = "even")]
    Even,
}

impl CmpOp {
    pub fn eval(self, lhs: i32, rhs: i32) -> bool {
        match self {
            CmpOp::Eq => lhs == rhs,
            CmpOp::Ne => lhs != rhs,
            CmpOp::Ge => lhs >= rhs,
            CmpOp::Even => lhs.rem_euclid(2) == 0,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            CmpOp::Eq => "==",
            CmpOp::Ne => "!=",
            CmpOp::Ge => ">=",
            CmpOp::Even => "even",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "lowercase")]
pub enum ValueRef {
    Imm(i32),
    Reg(String),
}

impl ValueRef {
    pub fn format_text(&self) -> String {
        match self {
            ValueRef::Imm(v) => v.to_string(),
            ValueRef::Reg(r) => r.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum HighOp {
    Load {
        reg: String,
        addr: String,
        #[serde(default)]
        acq: bool,
    },
    Store {
        addr: String,
        val: ValueRef,
        #[serde(default)]
        rel: bool,
    },
    Fence {
        kind: FenceKind,
    },
    Req {
        reg: String,
        cmp: CmpOp,
        rhs: ValueRef,
    },
}

impl HighOp {
    pub fn load(reg: &str, addr: &str, acq: bool) -> Self {
        Self::Load {
            reg: reg.to_owned(),
            addr: addr.to_owned(),
            acq,
        }
    }

    pub fn store_imm(addr: &str, val: i32, rel: bool) -> Self {
        Self::Store {
            addr: addr.to_owned(),
            val: ValueRef::Imm(val),
            rel,
        }
    }

    pub fn store_reg(addr: &str, reg: &str, rel: bool) -> Self {
        Self::Store {
            addr: addr.to_owned(),
            val: ValueRef::Reg(reg.to_owned()),
            rel,
        }
    }

    pub fn fence(kind: FenceKind) -> Self {
        Self::Fence { kind }
    }

    pub fn req_imm(reg: &str, cmp: CmpOp, val: i32) -> Self {
        Self::Req {
            reg: reg.to_owned(),
            cmp,
            rhs: ValueRef::Imm(val),
        }
    }

    pub fn req_reg(reg: &str, cmp: CmpOp, rhs: &str) -> Self {
        Self::Req {
            reg: reg.to_owned(),
            cmp,
            rhs: ValueRef::Reg(rhs.to_owned()),
        }
    }

    pub fn format_text(&self) -> String {
        match self {
            HighOp::Load { reg, addr, acq } => {
                let mn = if *acq { "LDAR" } else { "LD" };
                format!("{mn} {reg}, [{addr}]")
            }
            HighOp::Store { addr, val, rel } => {
                let mn = if *rel { "STLR" } else { "ST" };
                format!("{mn} [{addr}], {}", val.format_text())
            }
            HighOp::Fence { kind } => format!("dmb.{}", kind.as_str()),
            HighOp::Req { reg, cmp, rhs } => match cmp {
                CmpOp::Even => format!("REQ {reg} even"),
                _ => format!("REQ {reg} {} {}", cmp.as_str(), rhs.format_text()),
            },
        }
    }
}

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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadAnnotations {
    /// Gap index `g` (`1 <= g < base.len()`) -> fence inserted before `base[g]`.
    #[serde(default)]
    pub fences: BTreeMap<usize, FenceKind>,
    /// Base op indices annotated as acquire (`Load`) or release (`Store`).
    #[serde(default)]
    pub acq_rel: BTreeSet<usize>,
}

/// Apply validated fences and acquire/release modifiers to one base thread.
pub fn apply_annotations(
    base: &[HighOp],
    ann: &ThreadAnnotations,
    thread_idx: usize,
) -> Result<(Vec<HighOp>, u32), InputError> {
    for &gap in ann.fences.keys() {
        if gap == 0 || gap >= base.len() {
            return Err(InputError::new(
                gap.saturating_add(1),
                format!(
                    "thread T{thread_idx}: invalid fence gap {gap} (expected 1..{})",
                    base.len()
                ),
            ));
        }
    }
    for &idx in &ann.acq_rel {
        match base.get(idx) {
            Some(HighOp::Load { .. } | HighOp::Store { .. }) => {}
            Some(_) => {
                return Err(InputError::new(
                    idx.saturating_add(1),
                    format!(
                        "thread T{thread_idx}: op #{idx} is not a load/store and cannot take acquire/release"
                    ),
                ));
            }
            None => {
                return Err(InputError::new(
                    idx.saturating_add(1),
                    format!(
                        "thread T{thread_idx}: acquire/release index {idx} out of bounds (len {})",
                        base.len()
                    ),
                ));
            }
        }
    }

    let mut out = Vec::with_capacity(base.len().saturating_add(ann.fences.len()));
    let mut cost = 0_u32;

    for (idx, op) in base.iter().enumerate() {
        if idx > 0 {
            if let Some(&kind) = ann.fences.get(&idx) {
                cost = cost.saturating_add(kind.cost());
                out.push(HighOp::Fence { kind });
            }
        }
        let mark = ann.acq_rel.contains(&idx);
        let next_op = match op {
            HighOp::Load { reg, addr, acq } => {
                if mark {
                    cost = cost.saturating_add(ACQ_COST);
                }
                HighOp::Load {
                    reg: reg.clone(),
                    addr: addr.clone(),
                    acq: *acq || mark,
                }
            }
            HighOp::Store { addr, val, rel } => {
                if mark {
                    cost = cost.saturating_add(REL_COST);
                }
                HighOp::Store {
                    addr: addr.clone(),
                    val: val.clone(),
                    rel: *rel || mark,
                }
            }
            other => other.clone(),
        };
        out.push(next_op);
    }

    Ok((out, cost))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operand {
    Imm(i32),
    Reg(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompiledOp {
    Load { reg: u8, addr: u8, acq: bool },
    Store { addr: u8, val: Operand, rel: bool },
    Fence(FenceKind),
    Req { reg: u8, cmp: CmpOp, rhs: Operand },
}

fn writes_reg(op: &CompiledOp) -> Option<u8> {
    match op {
        CompiledOp::Load { reg, .. } => Some(*reg),
        _ => None,
    }
}

fn reads_reg(op: &CompiledOp, reg: u8) -> bool {
    match op {
        CompiledOp::Store {
            val: Operand::Reg(r),
            ..
        } => *r == reg,
        CompiledOp::Req { reg: r, rhs, .. } => {
            *r == reg || matches!(rhs, Operand::Reg(other) if *other == reg)
        }
        _ => false,
    }
}

fn mem_addr(op: &CompiledOp) -> Option<u8> {
    match op {
        CompiledOp::Load { addr, .. } | CompiledOp::Store { addr, .. } => Some(*addr),
        _ => None,
    }
}

/// Exact 1:1 port of `ordered(model, i, j)` from `reference/barrier.py`.
/// Returns `true` when later op `j` must wait for earlier op `i`.
pub(crate) fn ordered(model: Model, i: &CompiledOp, j: &CompiledOp) -> bool {
    match model {
        Model::Sc => true,
        Model::Tso => {
            if matches!(i, CompiledOp::Fence(k) if *k != FenceKind::Sy)
                || matches!(j, CompiledOp::Fence(k) if *k != FenceKind::Sy)
            {
                return false;
            }
            !matches!(
                (i, j),
                (
                    CompiledOp::Store { addr: ai, .. },
                    CompiledOp::Load { addr: aj, .. }
                ) if ai != aj
            )
        }
        Model::Weak => {
            if let (Some(ai), Some(aj)) = (mem_addr(i), mem_addr(j)) {
                if ai == aj {
                    return true;
                }
            }
            if let Some(wi) = writes_reg(i) {
                if reads_reg(j, wi) || writes_reg(j) == Some(wi) {
                    return true;
                }
            }
            if let Some(wj) = writes_reg(j) {
                if reads_reg(i, wj) {
                    return true;
                }
            }
            if matches!(i, CompiledOp::Req { .. })
                && matches!(j, CompiledOp::Store { .. } | CompiledOp::Req { .. })
            {
                return true;
            }
            if let CompiledOp::Fence(fi) = i {
                match fi {
                    FenceKind::Sy => return true,
                    FenceKind::St => {
                        if matches!(j, CompiledOp::Store { .. } | CompiledOp::Fence(FenceKind::Sy)) {
                            return true;
                        }
                    }
                    FenceKind::Ld => {
                        if matches!(
                            j,
                            CompiledOp::Load { .. }
                                | CompiledOp::Store { .. }
                                | CompiledOp::Fence(FenceKind::Sy)
                        ) {
                            return true;
                        }
                    }
                }
            }
            if let CompiledOp::Fence(fj) = j {
                match fj {
                    FenceKind::Sy => return true,
                    FenceKind::St => {
                        if matches!(i, CompiledOp::Store { .. }) {
                            return true;
                        }
                    }
                    FenceKind::Ld => {
                        if matches!(i, CompiledOp::Load { .. }) {
                            return true;
                        }
                    }
                }
            }
            if matches!(i, CompiledOp::Load { acq: true, .. }) {
                return true;
            }
            if matches!(j, CompiledOp::Store { rel: true, .. }) {
                return true;
            }
            if matches!(
                (i, j),
                (
                    CompiledOp::Store { rel: true, .. },
                    CompiledOp::Load { acq: true, .. }
                )
            ) {
                return true;
            }
            false
        }
    }
}
