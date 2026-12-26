#![cfg(feature = "oracle-programs")]

use glitch_core::asm::assemble;
use glitch_core::isa::{Fault, Outcome, E, VEC_A, VEC_B};
use glitch_core::programs::{HARD, NAIVE, SHARED, VULN};
use glitch_core::verify::{check, functional_failures, search_vector};
use glitch_core::vm::run_traced;

#[test]
fn vuln_matches_reference_numbers() {
    let code = assemble(VULN).unwrap_or_else(|e| panic!("assemble VULN failed: {}:{}", e.line, e.message));
    assert_eq!(code.len(), 21);
    assert_eq!(functional_failures(&code).len(), 0);

    let a = search_vector(&code, VEC_A, true);
    assert_eq!(a.t, 42);
    assert_eq!(a.runs, 41_706);
    assert_eq!(a.skip_bypasses, 2);
    assert_eq!(a.flip_bypasses, 11);
    assert_eq!(a.counts.boot, 13);
    assert_eq!(a.counts.reject, 39_412);
    assert_eq!(a.counts.crash, 1_389);
    assert_eq!(a.counts.hang, 892);
    let skip_steps: Vec<usize> = a
        .bypasses
        .iter()
        .filter_map(|b| match b.fault {
            Fault::Skip { t } => Some(t),
            Fault::Flip { .. } => None,
        })
        .collect();
    assert_eq!(skip_steps, vec![2, 38]);

    let b = search_vector(&code, VEC_B, true);
    assert_eq!(b.t, 42);
    assert_eq!(b.runs, 41_706);
    assert_eq!(b.skip_bypasses, 7);
    assert_eq!(b.flip_bypasses, 633);
    assert_eq!(b.counts.boot, 640);
    assert_eq!(b.counts.reject, 38_785);
    assert_eq!(b.counts.crash, 1_389);
    assert_eq!(b.counts.hang, 892);
}

#[test]
fn naive_double_branch_matches_reference_numbers() {
    let code = assemble(NAIVE).unwrap_or_else(|e| panic!("assemble NAIVE failed: {}:{}", e.line, e.message));
    assert_eq!(code.len(), 22);
    assert_eq!(functional_failures(&code).len(), 0);

    let a = search_vector(&code, VEC_A, true);
    assert_eq!(a.t, 42);
    assert_eq!(a.runs, 41_706);
    assert_eq!(a.skip_bypasses, 1);
    assert_eq!(a.flip_bypasses, 11);
    assert_eq!(a.counts.boot, 12);
    assert_eq!(a.counts.reject, 39_413);
    assert_eq!(a.counts.crash, 1_389);
    assert_eq!(a.counts.hang, 892);

    let b = search_vector(&code, VEC_B, true);
    assert_eq!(b.t, 42);
    assert_eq!(b.runs, 41_706);
    assert_eq!(b.skip_bypasses, 6);
    assert_eq!(b.flip_bypasses, 633);
    assert_eq!(b.counts.boot, 639);
    assert_eq!(b.counts.reject, 38_786);
    assert_eq!(b.counts.crash, 1_389);
    assert_eq!(b.counts.hang, 892);
}

#[test]
fn two_pass_shared_ptrs_matches_reference_numbers() {
    let code = assemble(SHARED).unwrap_or_else(|e| panic!("assemble SHARED failed: {}:{}", e.line, e.message));
    assert_eq!(code.len(), 43);
    assert_eq!(functional_failures(&code).len(), 0);

    let a = search_vector(&code, VEC_A, true);
    assert_eq!(a.t, 23);
    assert_eq!(a.runs, 22_839);
    assert_eq!(a.skip_bypasses, 1);
    assert_eq!(a.flip_bypasses, 5);
    assert_eq!(a.counts.boot, 6);
    assert_eq!(a.counts.reject, 22_104);
    assert_eq!(a.counts.crash, 729);
    assert_eq!(a.counts.hang, 0);

    let b = search_vector(&code, VEC_B, true);
    assert_eq!(b.t, 23);
    assert_eq!(b.runs, 22_839);
    assert_eq!(b.skip_bypasses, 1);
    assert_eq!(b.flip_bypasses, 21);
    assert_eq!(b.counts.boot, 22);
    assert_eq!(b.counts.reject, 22_088);
    assert_eq!(b.counts.crash, 729);
    assert_eq!(b.counts.hang, 0);
}

#[test]
fn hardened_matches_reference_numbers() {
    let code = assemble(HARD).unwrap_or_else(|e| panic!("assemble HARD failed: {}:{}", e.line, e.message));
    assert_eq!(code.len(), 46);
    assert_eq!(functional_failures(&code).len(), 0);

    for vec in [VEC_A, VEC_B] {
        let r = search_vector(&code, vec, true);
        assert_eq!(r.t, 23);
        assert_eq!(r.runs, 22_839);
        assert_eq!(r.skip_bypasses, 0);
        assert_eq!(r.flip_bypasses, 0);
        assert_eq!(r.counts.boot, 0);
        assert_eq!(r.counts.reject, 22_110);
        assert_eq!(r.counts.crash, 729);
        assert_eq!(r.counts.hang, 0);
    }
}

#[test]
fn level_checks_and_bypasses_cap_at_100() {
    let v1 = check(VULN, 1).unwrap_or_else(|e| panic!("{}", e.message));
    assert!(v1.passed_functional);
    assert!(!v1.passed_level);
    assert_eq!(v1.skip_bypasses, 2);
    assert_eq!(v1.flip_bypasses, 0);
    assert_eq!(v1.runs, 42);
    assert_eq!(v1.bypasses.len(), 2);

    let v3 = check(VULN, 3).unwrap_or_else(|e| panic!("{}", e.message));
    assert!(!v3.passed_level);
    assert_eq!(v3.skip_bypasses, 9);
    assert_eq!(v3.flip_bypasses, 644);
    assert_eq!(v3.bypasses.len(), 100);
    assert_eq!(v3.bypasses.first().map(|b| b.vector.as_str()), Some("A"));

    let n1 = check(NAIVE, 1).unwrap_or_else(|e| panic!("{}", e.message));
    assert!(!n1.passed_level);
    assert_eq!(n1.skip_bypasses, 1);

    let s3 = check(SHARED, 3).unwrap_or_else(|e| panic!("{}", e.message));
    assert!(!s3.passed_level);
    assert_eq!(s3.skip_bypasses, 2);
    assert_eq!(s3.flip_bypasses, 26);

    for lvl in 1..=3 {
        let h = check(HARD, lvl).unwrap_or_else(|e| panic!("{}", e.message));
        assert!(h.passed_functional);
        assert!(h.passed_level);
        assert_eq!(h.skip_bypasses, 0);
        assert_eq!(h.flip_bypasses, 0);
        assert_eq!(h.static_size, 46);
        assert_eq!(h.dynamic_steps_valid_e, 43);
    }
}

#[test]
fn run_traced_records_skip_and_flip_deterministically() {
    let code = assemble(VULN).unwrap_or_else(|e| panic!("{}", e.message));
    let skip_res = run_traced(&code, VEC_A, E, Some(Fault::Skip { t: 2 }), 500);
    assert_eq!(skip_res.outcome, Outcome::Boot);
    assert!(!skip_res.trace.is_empty());
    assert_eq!(skip_res.trace[2].t, 2);

    let flip_res = run_traced(&code, VEC_A, E, Some(Fault::Flip { t: 2, reg: 9, bit: 4 }), 500);
    assert_eq!(flip_res.trace[2].t, 2);
    assert!(flip_res.trace[2].changed_regs.iter().any(|c| c.reg == 9));

    let clean_e = run_traced(&code, E, E, None, 500);
    assert_eq!(clean_e.outcome, Outcome::Boot);
    assert_eq!(clean_e.steps, 42);
}

#[test]
fn negative_functional_and_assembler_tests() {
    // Always reject fails VALID vectors
    let always_reject = "li a0, 0xC35A69A5\necall\n";
    let r = check(always_reject, 1).unwrap_or_else(|e| panic!("{}", e.message));
    assert!(!r.passed_functional);
    assert!(!r.passed_level);
    assert_eq!(r.runs, 0);
    assert_eq!(r.functional_failures.len(), 6);

    // Hardcoded expected digest fails [0;4] / [u32::MAX;4] / rotated VALID vectors
    let hardcode = r#"
        li s0, 0x2000
        lw t0, 0(s0)
        li t1, 0x1F83D9AB
        bne t0, t1, bad
        li a0, 0x3CA5965A
        ecall
    bad:
        li a0, 0xC35A69A5
        ecall
    "#;
    let hr = check(hardcode, 1).unwrap_or_else(|e| panic!("{}", e.message));
    assert!(!hr.passed_functional);

    // Infinite loop hits 500-step limit
    let inf_loop = "loop:\nj loop\n";
    let ir = check(inf_loop, 1).unwrap_or_else(|e| panic!("{}", e.message));
    assert!(!ir.passed_functional);

    // >200 expanded instructions rejected with InputError
    let mut big = String::new();
    for _ in 0..201 {
        big.push_str("nop\n");
    }
    let big_err = assemble(&big).expect_err("expected too many instructions");
    assert_eq!(big_err.line, 201);

    // Out-of-range immediates
    assert!(assemble("addi a0, x0, 2048").is_err());
    assert!(assemble("addi a0, x0, -2049").is_err());
    assert!(assemble("slli a0, a0, 32").is_err());
    assert!(assemble("lui a0, 0x100000").is_err());
    assert!(assemble("lw a0, 2048(sp)").is_err());

    // Undefined and duplicate labels
    let undef = assemble("j missing").expect_err("expected undefined label");
    assert_eq!(undef.line, 1);
    let dup = assemble("L:\nnop\nL:\nnop").expect_err("expected duplicate label");
    assert_eq!(dup.line, 3);
}
