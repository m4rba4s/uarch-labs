//! All 16 canonical litmus tests from `reference/litmus.py` (`SC`, `TSO`, `WEAK`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::explore::{explore, CanonicalOutcome, CompiledProgram, DEFAULT_MAX_STATES};
use crate::model::{CmpOp, FenceKind, HighOp, Model};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LitmusResult {
    pub name: &'static str,
    pub expected: &'static str,
    pub got: String,
    pub passed: bool,
    pub states_sc: usize,
    pub states_tso: usize,
    pub states_weak: usize,
}

type LitmusPred = fn(&CompiledProgram, &CanonicalOutcome) -> bool;

struct LitmusDef {
    name: &'static str,
    addrs: &'static [&'static str],
    expected: &'static str,
    build: fn() -> Vec<Vec<HighOp>>,
    pred: LitmusPred,
}

fn mp_threads(
    wf: Option<FenceKind>,
    rf: Option<FenceKind>,
    rel: bool,
    acq: bool,
    ctrl: bool,
) -> Vec<Vec<HighOp>> {
    let mut t0 = vec![HighOp::store_imm("x", 1, false)];
    if let Some(f) = wf {
        t0.push(HighOp::fence(f));
    }
    t0.push(HighOp::store_imm("y", 1, rel));

    let mut t1 = vec![HighOp::load("a", "y", acq)];
    if ctrl {
        t1.push(HighOp::req_imm("a", CmpOp::Eq, 1));
    }
    if let Some(f) = rf {
        t1.push(HighOp::fence(f));
    }
    t1.push(HighOp::load("b", "x", false));
    vec![t0, t1]
}

fn sb_threads(f: Option<FenceKind>, ra: bool) -> Vec<Vec<HighOp>> {
    let mk = |w: &str, r: &str| {
        let mut t = vec![HighOp::store_imm(w, 1, ra)];
        if let Some(fk) = f {
            t.push(HighOp::fence(fk));
        }
        t.push(HighOp::load("a", r, ra));
        t
    };
    vec![mk("x", "y"), mk("y", "x")]
}

fn lb_threads(ctrl: bool) -> Vec<Vec<HighOp>> {
    let mk = |r: &str, w: &str| {
        let mut t = vec![HighOp::load("a", r, false)];
        if ctrl {
            t.push(HighOp::req_imm("a", CmpOp::Eq, 1));
        }
        t.push(HighOp::store_imm(w, 1, false));
        t
    };
    vec![mk("x", "y"), mk("y", "x")]
}

fn w22_threads(f: Option<FenceKind>) -> Vec<Vec<HighOp>> {
    let mk = |p: &str, q: &str| {
        let mut t = vec![HighOp::store_imm(p, 1, false)];
        if let Some(fk) = f {
            t.push(HighOp::fence(fk));
        }
        t.push(HighOp::store_imm(q, 2, false));
        t
    };
    vec![mk("x", "y"), mk("y", "x")]
}

fn iriw_threads(acq: bool) -> Vec<Vec<HighOp>> {
    let rd = |p: &str, q: &str| vec![HighOp::load("a", p, acq), HighOp::load("b", q, false)];
    vec![
        vec![HighOp::store_imm("x", 1, false)],
        vec![HighOp::store_imm("y", 1, false)],
        rd("x", "y"),
        rd("y", "x"),
    ]
}

fn pred_mp(p: &CompiledProgram, o: &CanonicalOutcome) -> bool {
    p.reg_val(o, 1, "a") == Some(1) && p.reg_val(o, 1, "b") == Some(0)
}

fn pred_sb(p: &CompiledProgram, o: &CanonicalOutcome) -> bool {
    p.reg_val(o, 0, "a") == Some(0) && p.reg_val(o, 1, "a") == Some(0)
}

fn pred_lb(p: &CompiledProgram, o: &CanonicalOutcome) -> bool {
    p.reg_val(o, 0, "a") == Some(1) && p.reg_val(o, 1, "a") == Some(1)
}

fn pred_w22(p: &CompiledProgram, o: &CanonicalOutcome) -> bool {
    p.mem_val(o, "x") == Some(1) && p.mem_val(o, "y") == Some(1)
}

fn pred_corr(p: &CompiledProgram, o: &CanonicalOutcome) -> bool {
    p.reg_val(o, 1, "a") == Some(1) && p.reg_val(o, 1, "b") == Some(0)
}

fn pred_iriw(p: &CompiledProgram, o: &CanonicalOutcome) -> bool {
    p.reg_val(o, 2, "a") == Some(1)
        && p.reg_val(o, 2, "b") == Some(0)
        && p.reg_val(o, 3, "a") == Some(1)
        && p.reg_val(o, 3, "b") == Some(0)
}

const SUITE: &[LitmusDef] = &[
    LitmusDef {
        name: "MP",
        addrs: &["x", "y"],
        expected: "FFA",
        build: || mp_threads(None, None, false, false, false),
        pred: pred_mp,
    },
    LitmusDef {
        name: "MP+dmb.st+ctrl",
        addrs: &["x", "y"],
        expected: "FFA",
        build: || mp_threads(Some(FenceKind::St), None, false, false, true),
        pred: pred_mp,
    },
    LitmusDef {
        name: "MP+dmb.st+dmb.ld",
        addrs: &["x", "y"],
        expected: "FFF",
        build: || mp_threads(Some(FenceKind::St), Some(FenceKind::Ld), false, false, false),
        pred: pred_mp,
    },
    LitmusDef {
        name: "MP+stlr+ldar",
        addrs: &["x", "y"],
        expected: "FFF",
        build: || mp_threads(None, None, true, true, false),
        pred: pred_mp,
    },
    LitmusDef {
        name: "SB",
        addrs: &["x", "y"],
        expected: "FAA",
        build: || sb_threads(None, false),
        pred: pred_sb,
    },
    LitmusDef {
        name: "SB+dmb.sy",
        addrs: &["x", "y"],
        expected: "FFF",
        build: || sb_threads(Some(FenceKind::Sy), false),
        pred: pred_sb,
    },
    LitmusDef {
        name: "SB+dmb.st",
        addrs: &["x", "y"],
        expected: "FAA",
        build: || sb_threads(Some(FenceKind::St), false),
        pred: pred_sb,
    },
    LitmusDef {
        name: "SB+dmb.ld",
        addrs: &["x", "y"],
        expected: "FAA",
        build: || sb_threads(Some(FenceKind::Ld), false),
        pred: pred_sb,
    },
    LitmusDef {
        name: "SB+stlr+ldar(TSO ignores)",
        addrs: &["x", "y"],
        expected: "FAF",
        build: || sb_threads(None, true),
        pred: pred_sb,
    },
    LitmusDef {
        name: "LB",
        addrs: &["x", "y"],
        expected: "FFA",
        build: || lb_threads(false),
        pred: pred_lb,
    },
    LitmusDef {
        name: "LB+ctrl",
        addrs: &["x", "y"],
        expected: "FFF",
        build: || lb_threads(true),
        pred: pred_lb,
    },
    LitmusDef {
        name: "2+2W",
        addrs: &["x", "y"],
        expected: "FFA",
        build: || w22_threads(None),
        pred: pred_w22,
    },
    LitmusDef {
        name: "2+2W+dmb.st",
        addrs: &["x", "y"],
        expected: "FFF",
        build: || w22_threads(Some(FenceKind::St)),
        pred: pred_w22,
    },
    LitmusDef {
        name: "CoRR",
        addrs: &["x"],
        expected: "FFF",
        build: || {
            vec![
                vec![HighOp::store_imm("x", 1, false)],
                vec![
                    HighOp::load("a", "x", false),
                    HighOp::load("b", "x", false),
                ],
            ]
        },
        pred: pred_corr,
    },
    LitmusDef {
        name: "IRIW",
        addrs: &["x", "y"],
        expected: "FFA",
        build: || iriw_threads(false),
        pred: pred_iriw,
    },
    LitmusDef {
        name: "IRIW+ldar",
        addrs: &["x", "y"],
        expected: "FFF",
        build: || iriw_threads(true),
        pred: pred_iriw,
    },
];

pub fn run_litmus_suite() -> Vec<LitmusResult> {
    let mut results = Vec::with_capacity(SUITE.len());
    for def in SUITE {
        let threads = (def.build)();
        let mut init = BTreeMap::new();
        for &a in def.addrs {
            init.insert(a.to_owned(), 0);
        }

        let mut got = String::with_capacity(3);
        let mut counts = [0_usize; 3];
        for (idx, &model) in Model::ALL.iter().enumerate() {
            match explore(model, &threads, &init, DEFAULT_MAX_STATES) {
                Ok(exp) => {
                    counts[idx] = exp.states_explored;
                    let allowed = exp
                        .outcomes
                        .keys()
                        .any(|o| exp.program.all_passed(o) && (def.pred)(&exp.program, o));
                    got.push(if allowed { 'A' } else { 'F' });
                }
                Err(_) => got.push('?'),
            }
        }

        results.push(LitmusResult {
            name: def.name,
            expected: def.expected,
            passed: got == def.expected,
            got,
            states_sc: counts[0],
            states_tso: counts[1],
            states_weak: counts[2],
        });
    }
    results
}
