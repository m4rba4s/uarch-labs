use std::collections::BTreeMap;

use jit_core::levels::{
    check_rule, check_rule_range, mutant_rules, mutant_spec, LevelId,
};
#[cfg(feature = "oracle-solutions")]
use jit_core::levels::{verify_attack, JitExecOutcome};
use jit_core::t86::{default_rules, validate_rule};

#[test]
fn default_rules_and_mutants_match_reference_json_verbatim() {
    let ref_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../reference/jit_rules.json");
    let raw = std::fs::read_to_string(ref_path)
        .unwrap_or_else(|e| panic!("failed reading reference/jit_rules.json: {e}"));
    let parsed: serde_json::Value =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid json: {e}"));

    let ref_rules: BTreeMap<String, Vec<String>> =
        serde_json::from_value(parsed["rules"].clone()).unwrap_or_else(|e| panic!("{e}"));
    let got_rules = default_rules();
    assert_eq!(got_rules.len(), 35);
    assert_eq!(got_rules, ref_rules);

    for level in LevelId::ALL {
        let spec = mutant_spec(level);
        let ref_m = &parsed["mutants"][level.as_str()];
        assert_eq!(spec.rule_key, ref_m["rule"].as_str().unwrap_or(""));
        let ref_body: Vec<String> =
            serde_json::from_value(ref_m["body"].clone()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.mutated_body, ref_body, "{} body mismatch", level.as_str());
        #[cfg(feature = "oracle-solutions")]
        assert_eq!(spec.witness, ref_m["witness"].as_str().unwrap_or(""));
    }
}

#[cfg(feature = "oracle-solutions")]
#[test]
fn all_8_mutants_match_reference_numbers_and_witnesses() {
    struct Case {
        level: LevelId,
        key: &'static str,
        corpus: usize,
        failing: usize,
        diff_regs: &'static [u8],
        expect_trap: Option<&'static str>,
    }

    let cases = [
        Case { level: LevelId::L1, key: "mov.32", corpus: 54_720, failing: 13_500, diff_regs: &[0], expect_trap: None },
        Case { level: LevelId::L2, key: "arsh.32", corpus: 54_720, failing: 9_290, diff_regs: &[0], expect_trap: None },
        Case { level: LevelId::L3, key: "lsh.64", corpus: 54_720, failing: 48_310, diff_regs: &[4], expect_trap: None },
        Case { level: LevelId::L4, key: "div.64", corpus: 54_720, failing: 47_079, diff_regs: &[3], expect_trap: None },
        Case { level: LevelId::L5, key: "mod.32", corpus: 54_720, failing: 1_700, diff_regs: &[0], expect_trap: None },
        Case { level: LevelId::L6, key: "movsx8_32.32", corpus: 52_080, failing: 15_190, diff_regs: &[0], expect_trap: None },
        Case { level: LevelId::L7, key: "div.32", corpus: 54_720, failing: 4_340, diff_regs: &[], expect_trap: Some("DE") },
        Case { level: LevelId::L8, key: "sdiv.64", corpus: 54_720, failing: 100, diff_regs: &[], expect_trap: Some("DE") },
    ];

    for c in cases {
        let spec = mutant_spec(c.level);
        assert_eq!(spec.rule_key, c.key);

        let atk = verify_attack(c.level, spec.witness)
            .unwrap_or_else(|e| panic!("{} witness error: {}", c.level.as_str(), e.message));
        assert!(!atk.good_report.diverged, "{} good JIT diverged on witness", c.level.as_str());
        assert!(atk.mutant_report.diverged, "{} mutant JIT did not diverge", c.level.as_str());
        assert!(atk.passed);
        assert_eq!(atk.mutant_report.diff_regs, c.diff_regs);
        if let Some(trap_name) = c.expect_trap {
            assert_eq!(
                atk.mutant_report.jit_outcome,
                JitExecOutcome::Trap(trap_name.to_owned())
            );
        }

        let rset = mutant_rules(c.level);
        let res = check_rule(c.key, &rset, false)
            .unwrap_or_else(|e| panic!("{} check_rule error: {}", c.level.as_str(), e.message));
        assert_eq!(res.total, c.corpus, "{} corpus size", c.level.as_str());
        assert_eq!(res.failing, c.failing, "{} failing count", c.level.as_str());
        assert!(res.first_failure.is_some());
    }
}

#[test]
fn all_35_good_rules_pass_full_1793040_corpus() {
    let rules = default_rules();
    let mut total_cases = 0_usize;
    for key in rules.keys() {
        let res = check_rule(key, &rules, true)
            .unwrap_or_else(|e| panic!("rule '{key}' error: {}", e.message));
        assert_eq!(
            res.failing, 0,
            "good rule '{key}' failed: {:?}",
            res.first_failure
        );
        total_cases += res.total;
    }
    assert_eq!(total_cases, 1_793_040);
}

#[test]
fn static_rule_verifier_accepts_all_builtin_and_rejects_loops_and_bad_syntax() {
    let good = default_rules();
    for (k, body) in &good {
        validate_rule(k, body).unwrap_or_else(|e| panic!("good rule '{k}' rejected: {}", e.message));
    }
    for lvl in LevelId::ALL {
        let spec = mutant_spec(lvl);
        validate_rule(spec.rule_key, &spec.mutated_body)
            .unwrap_or_else(|e| panic!("mutant {} rejected: {}", lvl.as_str(), e.message));
    }

    // Backward jump rejected
    let back = vec!["L:".to_owned(), "mov64 rax, rax".to_owned(), "jmp L".to_owned()];
    assert!(validate_rule("mov.64", &back).is_err());

    // Self-loop rejected
    let self_loop = vec!["L:".to_owned(), "jmp L".to_owned()];
    assert!(validate_rule("mov.64", &self_loop).is_err());

    // Duplicate label rejected
    let dup = vec!["L:".to_owned(), "L:".to_owned(), "mov64 rax, rax".to_owned()];
    assert!(validate_rule("mov.64", &dup).is_err());

    // Undefined label rejected
    let undef = vec!["jmp MISSING".to_owned()];
    assert!(validate_rule("mov.64", &undef).is_err());

    // Unknown opcode rejected
    let bad_op = vec!["syscall".to_owned()];
    assert!(validate_rule("mov.64", &bad_op).is_err());

    // {src} in unary neg rule rejected
    let bad_src = vec!["mov64 {dst}, {src}".to_owned()];
    assert!(validate_rule("neg.64", &bad_src).is_err());

    // Empty rule rejected
    assert!(validate_rule("mov.64", &[]).is_err());

    // >64 lines rejected
    let too_long: Vec<String> = vec!["mov64 rax, rax".to_owned(); 65];
    assert!(validate_rule("mov.64", &too_long).is_err());
}

#[test]
fn chunked_check_rule_range_matches_full_check_rule() {
    for (level, exp_total, exp_fail) in [
        (LevelId::L1, 54_720_usize, 13_500_usize),
        (LevelId::L6, 52_080_usize, 15_190_usize),
        (LevelId::L8, 54_720_usize, 100_usize),
    ] {
        let spec = mutant_spec(level);
        let rset = mutant_rules(level);
        let mut total = 0_usize;
        let mut failing = 0_usize;
        let mut d = 0_usize;
        while d < 10 {
            let chunk = check_rule_range(spec.rule_key, &rset, d, d + 2, false)
                .unwrap_or_else(|e| panic!("{}", e.message));
            total += chunk.total;
            failing += chunk.failing;
            d += 2;
        }
        assert_eq!(total, exp_total);
        assert_eq!(failing, exp_fail);
    }
}
