use barrier_core::explore::{CompiledProgram, DEFAULT_MAX_STATES};
#[cfg(feature = "oracle-solver")]
use barrier_core::levels::solve_par;
use barrier_core::levels::{check_level, level_spec, LevelId};
use barrier_core::litmus::run_litmus_suite;
use barrier_core::model::{FenceKind, Model, ThreadAnnotations};

#[test]
fn all_16_litmus_tests_match_reference_verdicts() {
    let results = run_litmus_suite();
    assert_eq!(results.len(), 16);
    for res in results {
        assert!(
            res.passed,
            "litmus '{}' expected {} got {}",
            res.name, res.expected, res.got
        );
    }
}

#[test]
fn all_4_levels_unannotated_match_reference_exactly() {
    let cases = [
        (LevelId::Mp, Model::Sc, 12, 2, false, true, None),
        (LevelId::Mp, Model::Tso, 12, 2, false, true, None),
        (LevelId::Mp, Model::Weak, 40, 3, true, true, Some(5)),
        (LevelId::Sb, Model::Sc, 28, 3, false, true, None),
        (LevelId::Sb, Model::Tso, 47, 4, true, true, Some(6)),
        (LevelId::Sb, Model::Weak, 64, 4, true, true, Some(6)),
        (LevelId::Ring, Model::Sc, 31, 3, false, true, None),
        (LevelId::Ring, Model::Tso, 37, 3, false, true, None),
        (LevelId::Ring, Model::Weak, 158, 6, true, true, Some(8)),
        (LevelId::Seqlock, Model::Sc, 89, 3, false, true, None),
        (LevelId::Seqlock, Model::Tso, 89, 3, false, true, None),
        (LevelId::Seqlock, Model::Weak, 1050, 9, true, true, Some(10)),
    ];

    for (level, model, exp_states, exp_outcomes, exp_violated, exp_can_pass, exp_trace_len) in cases {
        let res = check_level(model, level, None, DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}:{} failed: {}", level.as_str(), model.as_str(), e.message));
        assert_eq!(res.states_explored, exp_states, "{} {:?} states", level.as_str(), model);
        assert_eq!(res.outcomes, exp_outcomes, "{} {:?} outcomes", level.as_str(), model);
        assert_eq!(res.violated, exp_violated, "{} {:?} violated", level.as_str(), model);
        assert_eq!(res.each_thread_can_pass, exp_can_pass, "{} {:?} can_pass", level.as_str(), model);
        assert!(!res.truncated);
        assert_eq!(
            res.counterexample.as_ref().map(|c| c.trace.len()),
            exp_trace_len,
            "{} {:?} min_trace_len",
            level.as_str(),
            model
        );
    }
}

#[cfg(feature = "oracle-solver")]
#[test]
fn par_scores_and_solution_counts_match_reference() {
    struct ParCase {
        level: LevelId,
        model: Model,
        par: u32,
        count: usize,
        t0: &'static [&'static str],
        t1: &'static [&'static str],
    }

    let cases = [
        ParCase { level: LevelId::Mp, model: Model::Tso, par: 0, count: 1, t0: &[], t1: &[] },
        ParCase { level: LevelId::Mp, model: Model::Weak, par: 4, count: 1, t0: &["stlr@1"], t1: &["ldar@0"] },
        ParCase { level: LevelId::Sb, model: Model::Tso, par: 12, count: 1, t0: &["dmb.sy<1"], t1: &["dmb.sy<1"] },
        ParCase { level: LevelId::Sb, model: Model::Weak, par: 8, count: 1, t0: &["ldar@1", "stlr@0"], t1: &["ldar@1", "stlr@0"] },
        ParCase { level: LevelId::Ring, model: Model::Tso, par: 0, count: 1, t0: &[], t1: &[] },
        ParCase { level: LevelId::Ring, model: Model::Weak, par: 6, count: 2, t0: &["stlr@1"], t1: &["ldar@0", "stlr@3"] },
        ParCase { level: LevelId::Seqlock, model: Model::Tso, par: 0, count: 1, t0: &[], t1: &[] },
        ParCase { level: LevelId::Seqlock, model: Model::Weak, par: 10, count: 1, t0: &["dmb.st<1", "stlr@3"], t1: &["dmb.ld<4", "ldar@0"] },
    ];

    for c in cases {
        let (best, sols) = solve_par(c.level, c.model, 14);
        assert_eq!(best, Some(c.par), "{} {:?} PAR", c.level.as_str(), c.model);
        assert_eq!(sols.len(), c.count, "{} {:?} solution count", c.level.as_str(), c.model);
        let want_t0: Vec<String> = c.t0.iter().map(|s| (*s).to_owned()).collect();
        let want_t1: Vec<String> = c.t1.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(sols[0], (want_t0, want_t1), "{} {:?} first solution", c.level.as_str(), c.model);
    }
}

#[test]
fn counterexample_traces_are_valid_and_reproducible() {
    let violated_cases = [
        (LevelId::Mp, Model::Weak),
        (LevelId::Sb, Model::Tso),
        (LevelId::Sb, Model::Weak),
        (LevelId::Ring, Model::Weak),
        (LevelId::Seqlock, Model::Weak),
    ];

    for (level, model) in violated_cases {
        let spec = level_spec(level);
        let res = check_level(model, level, None, DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        let ce = res.counterexample.as_ref().expect("expected counterexample");
        assert!(CompiledProgram::compile(model, &spec.threads, &spec.init).is_ok());

        // Verify cut semantics and no duplicate op execution in trace.
        let mut done = [0_u32; 4];
        let mut cut: Vec<usize> = spec.threads.iter().map(Vec::len).collect();
        for (i, ev) in ce.trace.iter().enumerate() {
            assert_eq!(ev.step, i + 1);
            assert!(ev.op_idx <= cut[ev.thread]);
            assert_eq!((done[ev.thread] >> ev.op_idx) & 1, 0);
            done[ev.thread] |= 1_u32 << ev.op_idx;
            if ev.aborted_thread && ev.op_idx < cut[ev.thread] {
                cut[ev.thread] = ev.op_idx;
            }
        }
        assert_eq!(ce.aborted.len(), spec.threads.len());
        for (t, &c) in cut.iter().enumerate() {
            assert_eq!(ce.aborted[t], c < spec.threads[t].len());
        }
        // Deterministic repeatability
        let res2 = check_level(model, level, None, DEFAULT_MAX_STATES)
            .unwrap_or_else(|e| panic!("{}", e.message));
        assert_eq!(res.counterexample, res2.counterexample);
    }
}

#[test]
fn annotation_validation_and_state_limit_negative_tests() {
    // Wrong annotation thread count
    let err_len = check_level(Model::Weak, LevelId::Mp, Some(&[]), DEFAULT_MAX_STATES)
        .expect_err("expected wrong thread count error");
    assert!(err_len.message.contains("expected 2"));

    // Invalid gap 0
    let mut bad_g0 = ThreadAnnotations::default();
    bad_g0.fences.insert(0, FenceKind::Sy);
    let err_g0 = check_level(
        Model::Weak,
        LevelId::Mp,
        Some(&[bad_g0, ThreadAnnotations::default()]),
        DEFAULT_MAX_STATES,
    )
    .expect_err("expected invalid gap 0");
    assert!(err_g0.message.contains("invalid fence gap"));

    // Invalid gap >= len
    let mut bad_gn = ThreadAnnotations::default();
    bad_gn.fences.insert(2, FenceKind::Sy);
    let err_gn = check_level(
        Model::Weak,
        LevelId::Mp,
        Some(&[bad_gn, ThreadAnnotations::default()]),
        DEFAULT_MAX_STATES,
    )
    .expect_err("expected out-of-range gap");
    assert!(err_gn.message.contains("invalid fence gap"));

    // acq_rel on Req op (MP T1 op #1 is REQ)
    let mut bad_req = ThreadAnnotations::default();
    bad_req.acq_rel.insert(1);
    let err_req = check_level(
        Model::Weak,
        LevelId::Mp,
        Some(&[ThreadAnnotations::default(), bad_req]),
        DEFAULT_MAX_STATES,
    )
    .expect_err("expected req acq/rel error");
    assert!(err_req.message.contains("not a load/store"));

    // Small max_states triggers truncation cleanly without passing
    let trunc = check_level(Model::Weak, LevelId::Seqlock, None, 10)
        .unwrap_or_else(|e| panic!("{}", e.message));
    assert!(trunc.truncated);
    assert!(!trunc.passed);
    assert_eq!(trunc.states_explored, 10);
}
