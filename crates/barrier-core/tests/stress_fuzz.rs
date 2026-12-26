//! Hardcore stress, fuzzing, mathematical monotonicity invariants, and negative tests for Barrier Golf.

use std::collections::{BTreeMap, BTreeSet};

use barrier_core::explore::{explore, CanonicalOutcome, DEFAULT_MAX_STATES};
use barrier_core::levels::{check_level, level_spec, LevelId};
use barrier_core::model::{CmpOp, FenceKind, HighOp, Model, ThreadAnnotations};

/// Deterministic SplitMix64 PRNG (zero external crates).
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, max_exclusive: usize) -> usize {
        if max_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max_exclusive
    }
}

fn canonical_set(res: &barrier_core::explore::ExplorationResult) -> BTreeSet<CanonicalOutcome> {
    res.outcomes.keys().cloned().collect()
}

fn random_plain_program(rng: &mut Rng) -> (Vec<Vec<HighOp>>, BTreeMap<String, i32>) {
    let addrs_pool = ["x", "y", "z"];
    let num_addrs = 2 + rng.range(2);
    let mut init = BTreeMap::new();
    for a in &addrs_pool[..num_addrs] {
        init.insert((*a).to_owned(), (rng.range(3) as i32) - 1);
    }

    let num_threads = 2 + rng.range(2); // 2 or 3 threads
    let mut threads = Vec::with_capacity(num_threads);
    for _ in 0..num_threads {
        let len = if num_threads == 3 { 2 } else { 2 + rng.range(3) };
        let mut defined_regs: Vec<&'static str> = Vec::new();
        let mut ops = Vec::with_capacity(len);
        for step in 0..len {
            let addr = addrs_pool[rng.range(num_addrs)];
            let pick = rng.range(4);
            match pick {
                0 => {
                    let r = if step % 2 == 0 { "r1" } else { "r2" };
                    ops.push(HighOp::load(r, addr, false));
                    if !defined_regs.contains(&r) {
                        defined_regs.push(r);
                    }
                }
                1 => {
                    if !defined_regs.is_empty() && rng.range(3) == 0 {
                        let r = defined_regs[rng.range(defined_regs.len())];
                        ops.push(HighOp::store_reg(addr, r, false));
                    } else {
                        let v = (rng.range(5) as i32) - 2;
                        ops.push(HighOp::store_imm(addr, v, false));
                    }
                }
                2 if !defined_regs.is_empty() => {
                    let r = defined_regs[rng.range(defined_regs.len())];
                    let cmp = match rng.range(4) {
                        0 => CmpOp::Eq,
                        1 => CmpOp::Ne,
                        2 => CmpOp::Ge,
                        _ => CmpOp::Even,
                    };
                    if defined_regs.len() >= 2 && rng.range(3) == 0 {
                        let rhs = defined_regs[rng.range(defined_regs.len())];
                        ops.push(HighOp::req_reg(r, cmp, rhs));
                    } else {
                        let imm = (rng.range(5) as i32) - 2;
                        ops.push(HighOp::req_imm(r, cmp, imm));
                    }
                }
                _ => {
                    let v = (rng.range(5) as i32) - 1;
                    ops.push(HighOp::store_imm(addr, v, false));
                }
            }
        }
        threads.push(ops);
    }
    (threads, init)
}

fn random_valid_annotations(rng: &mut Rng, threads: &[Vec<HighOp>]) -> Vec<ThreadAnnotations> {
    threads
        .iter()
        .map(|ops| {
            let mut ta = ThreadAnnotations::default();
            for gap in 1..ops.len() {
                let fk = match rng.range(8) {
                    0 => Some(FenceKind::St),
                    1 => Some(FenceKind::Ld),
                    2 => Some(FenceKind::Sy),
                    _ => None,
                };
                if let Some(k) = fk {
                    ta.fences.insert(gap, k);
                }
            }
            for (idx, op) in ops.iter().enumerate() {
                if matches!(op, HighOp::Load { .. } | HighOp::Store { .. }) && rng.range(4) == 0 {
                    ta.acq_rel.insert(idx);
                }
            }
            ta
        })
        .collect()
}

fn strengthen_annotations(
    rng: &mut Rng,
    base: &[ThreadAnnotations],
    threads: &[Vec<HighOp>],
) -> Vec<ThreadAnnotations> {
    base.iter()
        .zip(threads.iter())
        .map(|(a, ops)| {
            let mut b = a.clone();
            for gap in 1..ops.len() {
                match b.fences.get(&gap).copied() {
                    None => {
                        let add = match rng.range(6) {
                            0 => Some(FenceKind::St),
                            1 => Some(FenceKind::Ld),
                            2 => Some(FenceKind::Sy),
                            _ => None,
                        };
                        if let Some(k) = add {
                            b.fences.insert(gap, k);
                        }
                    }
                    Some(FenceKind::St | FenceKind::Ld) if rng.range(3) == 0 => {
                        b.fences.insert(gap, FenceKind::Sy);
                    }
                    _ => {}
                }
            }
            for (idx, op) in ops.iter().enumerate() {
                if matches!(op, HighOp::Load { .. } | HighOp::Store { .. })
                    && !b.acq_rel.contains(&idx)
                    && rng.range(4) == 0
                {
                    b.acq_rel.insert(idx);
                }
            }
            b
        })
        .collect()
}

#[test]
fn math_invariant_model_monotonicity_sc_tso_weak() {
    // Built-in levels: Outcomes(SC) ⊆ Outcomes(TSO) ⊆ Outcomes(WEAK)
    for level in LevelId::ALL {
        let spec = level_spec(level);
        let sc = explore(Model::Sc, &spec.threads, &spec.init, DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let tso = explore(Model::Tso, &spec.threads, &spec.init, DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let weak = explore(Model::Weak, &spec.threads, &spec.init, DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let s_sc = canonical_set(&sc);
        let s_tso = canonical_set(&tso);
        let s_weak = canonical_set(&weak);
        assert!(s_sc.is_subset(&s_tso), "{} SC ⊆ TSO violated", level.as_str());
        assert!(s_tso.is_subset(&s_weak), "{} TSO ⊆ WEAK violated", level.as_str());
    }

    // 500 random fence-free / acq-rel-free programs
    let mut rng = Rng(0xBA44_1E40_0001_2026);
    for case_idx in 0..500 {
        let (threads, init) = random_plain_program(&mut rng);
        let sc = explore(Model::Sc, &threads, &init, 100_000)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let tso = explore(Model::Tso, &threads, &init, 100_000)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let weak = explore(Model::Weak, &threads, &init, 100_000)
            .unwrap_or_else(|e| panic!("{}", e.message));
        if sc.truncated || tso.truncated || weak.truncated {
            continue;
        }
        let s_sc = canonical_set(&sc);
        let s_tso = canonical_set(&tso);
        let s_weak = canonical_set(&weak);
        assert!(s_sc.is_subset(&s_tso), "case {case_idx}: SC ⊆ TSO violated");
        assert!(s_tso.is_subset(&s_weak), "case {case_idx}: TSO ⊆ WEAK violated");
    }
}

#[test]
fn math_invariant_barrier_monotonicity_1000_pairs() {
    let mut rng = Rng(0xA5A5_5A5A_7777_1337);
    for idx in 0..1_000 {
        let level = LevelId::ALL[idx % LevelId::ALL.len()];
        let spec = level_spec(level);
        let ann_a = random_valid_annotations(&mut rng, &spec.threads);
        let ann_b = strengthen_annotations(&mut rng, &ann_a, &spec.threads);

        let mut threads_a = Vec::new();
        let mut threads_b = Vec::new();
        for (t, base) in spec.threads.iter().enumerate() {
            threads_a.push(
                barrier_core::apply_annotations(base, &ann_a[t], t)
                    .unwrap_or_else(|e| panic!("{}", e.message))
                    .0,
            );
            threads_b.push(
                barrier_core::apply_annotations(base, &ann_b[t], t)
                    .unwrap_or_else(|e| panic!("{}", e.message))
                    .0,
            );
        }

        let exp_a = explore(Model::Weak, &threads_a, &spec.init, DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let exp_b = explore(Model::Weak, &threads_b, &spec.init, DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let set_a = canonical_set(&exp_a);
        let set_b = canonical_set(&exp_b);
        assert!(
            set_b.is_subset(&set_a),
            "pair {idx} ({}) WEAK: strengthening barriers introduced a new outcome!",
            level.as_str()
        );

        let res_a = check_level(Model::Weak, level, Some(&ann_a), DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let res_b = check_level(Model::Weak, level, Some(&ann_b), DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        if !res_a.violated {
            assert!(
                !res_b.violated,
                "pair {idx} ({}) safety monotonicity violated!",
                level.as_str()
            );
        }
    }
}

#[test]
fn math_invariant_shortest_counterexample_optimality_and_replay() {
    let mut rng = Rng(0x0FF1_C1A1_BEEE_9999);
    for idx in 0..204 {
        let level = LevelId::ALL[idx % LevelId::ALL.len()];
        let spec = level_spec(level);
        let model = if idx < 4 {
            Model::Weak
        } else if idx % 5 == 0 {
            Model::Tso
        } else {
            Model::Weak
        };
        let anns = if idx < 4 {
            None
        } else {
            Some(random_valid_annotations(&mut rng, &spec.threads))
        };

        let res = check_level(model, level, anns.as_deref(), DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let res2 = check_level(model, level, anns.as_deref(), DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        assert_eq!(res, res2, "non-deterministic LevelCheckResult on case {idx}");

        if let Some(ce) = &res.counterexample {
            // Re-build annotated threads to verify trace steps & cut invariants
            let eff_threads: Vec<Vec<HighOp>> = if let Some(list) = &anns {
                spec.threads
                    .iter()
                    .zip(list.iter())
                    .enumerate()
                    .map(|(t, (b, a))| {
                        barrier_core::apply_annotations(b, a, t)
                            .unwrap_or_else(|e| panic!("{}", e.message))
                            .0
                    })
                    .collect()
            } else {
                spec.threads.clone()
            };

            let mut done = [0_u32; 4];
            let mut cut: Vec<usize> = eff_threads.iter().map(Vec::len).collect();
            for (i, ev) in ce.trace.iter().enumerate() {
                assert_eq!(ev.step, i + 1);
                assert!(ev.op_idx <= cut[ev.thread]);
                assert_eq!((done[ev.thread] >> ev.op_idx) & 1, 0);
                done[ev.thread] |= 1_u32 << ev.op_idx;
                if ev.aborted_thread && ev.op_idx < cut[ev.thread] {
                    cut[ev.thread] = ev.op_idx;
                }
            }
            if let Some(last) = ce.trace.last() {
                assert_eq!(last.mem_snapshot, ce.mem);
            }

            // Prove optimality: no bad outcome in explore() has a strictly shorter trace
            let exp = explore(model, &eff_threads, &spec.init, DEFAULT_MAX_STATES)
                .unwrap_or_else(|e| panic!("{}", e.message));
            let min_bad = exp
                .outcomes
                .iter()
                .filter(|(o, _)| barrier_core::levels::is_bad_outcome(level, &exp.program, o))
                .map(|(_, &node_idx)| exp.trace_for(node_idx).len())
                .min()
                .unwrap_or(usize::MAX);
            assert_eq!(ce.trace.len(), min_bad, "counterexample not shortest on case {idx}");
        }
    }
}

#[test]
fn fuzz_annotations_and_custom_programs_10000_cases_no_panic() {
    let mut rng = Rng(0xDEAD_BEEF_F00D_CAFE);

    // 5,000 malformed/valid annotation checks
    for _ in 0..5_000 {
        let level = LevelId::ALL[rng.range(LevelId::ALL.len())];
        let model = Model::ALL[rng.range(Model::ALL.len())];
        let thread_cnt = rng.range(6);
        let mut anns = Vec::with_capacity(thread_cnt);
        for _ in 0..thread_cnt {
            let mut ta = ThreadAnnotations::default();
            for _ in 0..rng.range(5) {
                let gap = match rng.range(5) {
                    0 => 0,
                    1 => usize::MAX,
                    _ => rng.range(12),
                };
                let fk = [FenceKind::St, FenceKind::Ld, FenceKind::Sy][rng.range(3)];
                ta.fences.insert(gap, fk);
            }
            for _ in 0..rng.range(5) {
                let idx = if rng.range(8) == 0 {
                    usize::MAX
                } else {
                    rng.range(12)
                };
                ta.acq_rel.insert(idx);
            }
            anns.push(ta);
        }
        let max_states = rng.range(500);
        match check_level(model, level, Some(&anns), max_states) {
            Ok(res) => assert!(res.states_explored <= max_states),
            Err(err) => {
                assert!(err.line >= 1);
                assert!(!err.message.is_empty());
            }
        }
    }

    // 5,000 arbitrary custom programs (including OOB thread/op/reg/addr limits)
    let addr_pool = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "unknown"];
    let reg_pool = ["r0", "r1", "r2", "r3", "r4", "r5"];
    for _ in 0..5_000 {
        let num_addrs = rng.range(10);
        let mut init = BTreeMap::new();
        for a in addr_pool.iter().take(num_addrs) {
            init.insert((*a).to_owned(), (rng.range(10) as i32) - 5);
        }
        let num_threads = rng.range(6);
        let mut threads = Vec::with_capacity(num_threads);
        for _ in 0..num_threads {
            let len = if rng.range(12) == 0 {
                33 + rng.range(4)
            } else {
                rng.range(6)
            };
            let mut ops = Vec::with_capacity(len);
            for _ in 0..len {
                let addr = addr_pool[rng.range(addr_pool.len())];
                let reg = reg_pool[rng.range(reg_pool.len())];
                match rng.range(6) {
                    0 => ops.push(HighOp::load(reg, addr, rng.range(2) == 0)),
                    1 => ops.push(HighOp::store_imm(addr, (rng.range(9) as i32) - 4, rng.range(2) == 0)),
                    2 => ops.push(HighOp::store_reg(addr, reg, rng.range(2) == 0)),
                    3 => ops.push(HighOp::fence([FenceKind::St, FenceKind::Ld, FenceKind::Sy][rng.range(3)])),
                    4 => ops.push(HighOp::req_imm(
                        reg,
                        [CmpOp::Eq, CmpOp::Ne, CmpOp::Ge, CmpOp::Even][rng.range(4)],
                        (rng.range(9) as i32) - 4,
                    )),
                    _ => ops.push(HighOp::req_reg(
                        reg,
                        [CmpOp::Eq, CmpOp::Ne, CmpOp::Ge, CmpOp::Even][rng.range(4)],
                        reg_pool[rng.range(reg_pool.len())],
                    )),
                }
            }
            threads.push(ops);
        }
        let model = Model::ALL[rng.range(Model::ALL.len())];
        let max_states = rng.range(200);
        match explore(model, &threads, &init, max_states) {
            Ok(res) => assert!(res.states_explored <= max_states),
            Err(err) => {
                assert!(err.line >= 1);
                assert!(!err.message.is_empty());
            }
        }
    }
}

#[test]
fn negative_security_and_semantic_edge_cases() {
    // 1. SB under TSO with ALL non-sy barriers + LDAR/STLR is STILL violated
    let mut sb_non_sy = ThreadAnnotations::default();
    sb_non_sy.fences.insert(1, FenceKind::St);
    sb_non_sy.acq_rel.insert(0);
    sb_non_sy.acq_rel.insert(1);
    let sb_res = check_level(
        Model::Tso,
        LevelId::Sb,
        Some(&[sb_non_sy.clone(), sb_non_sy]),
        DEFAULT_MAX_STATES,
    )
    .unwrap_or_else(|e| panic!("{}", e.message));
    assert!(sb_res.violated, "TSO must ignore dmb.st and LDAR/STLR on SB");

    // 2. MP under WEAK with one-sided barriers is STILL violated
    let mut only_rel = ThreadAnnotations::default();
    only_rel.acq_rel.insert(1);
    let mp_rel_only = check_level(
        Model::Weak,
        LevelId::Mp,
        Some(&[only_rel.clone(), ThreadAnnotations::default()]),
        DEFAULT_MAX_STATES,
    )
    .unwrap_or_else(|e| panic!("{}", e.message));
    assert!(mp_rel_only.violated);

    let mut only_acq = ThreadAnnotations::default();
    only_acq.acq_rel.insert(0);
    let mp_acq_only = check_level(
        Model::Weak,
        LevelId::Mp,
        Some(&[ThreadAnnotations::default(), only_acq.clone()]),
        DEFAULT_MAX_STATES,
    )
    .unwrap_or_else(|e| panic!("{}", e.message));
    assert!(mp_acq_only.violated);

    // 3. MP under WEAK with dmb.st on producer + REQ ctrl dep (no read barrier) is STILL violated
    let mut prod_st = ThreadAnnotations::default();
    prod_st.fences.insert(1, FenceKind::St);
    let mp_ctrl = check_level(
        Model::Weak,
        LevelId::Mp,
        Some(&[prod_st, ThreadAnnotations::default()]),
        DEFAULT_MAX_STATES,
    )
    .unwrap_or_else(|e| panic!("{}", e.message));
    assert!(mp_ctrl.violated);

    // 4. RING under WEAK with MP's cost-4 solution is STILL violated
    let ring_mp = check_level(
        Model::Weak,
        LevelId::Ring,
        Some(&[only_rel, only_acq]),
        DEFAULT_MAX_STATES,
    )
    .unwrap_or_else(|e| panic!("{}", e.message));
    assert!(ring_mp.violated);

    // 5. max_states=0 and 1 trigger truncated=true, passed=false
    for cap in [0_usize, 1] {
        let tr = check_level(Model::Weak, LevelId::Mp, None, cap)
            .unwrap_or_else(|e| panic!("{}", e.message));
        assert!(tr.truncated);
        assert!(!tr.passed);
        assert!(tr.states_explored <= cap);
    }

    // 6. Negative CmpOp::Even parity matches Python `a % 2 == 0`
    for v in [-4_i32, -2, 0, 2, 4] {
        assert!(CmpOp::Even.eval(v, 0), "{v} should be even");
    }
    for v in [-3_i32, -1, 1, 3] {
        assert!(!CmpOp::Even.eval(v, 0), "{v} should be odd");
    }
}
