//! Functional verification, exhaustive fault sweeps, and level grading for Glitch Arena.

use crate::asm::assemble;
use crate::isa::{
    Bypass, CheckResult, Fault, FunctionalFailure, InputError, Insn, Outcome, OutcomeCounts,
    VectorSearchResult, E, FUNCTIONAL_STEP_LIMIT, MAX_BYPASSES_REPORTED, VEC_A, VEC_B,
};
use crate::vm::run;

fn rotate_words(v: [u32; 4], k: usize) -> [u32; 4] {
    [
        v[k % 4],
        v[(k + 1) % 4],
        v[(k + 2) % 4],
        v[(k + 3) % 4],
    ]
}

/// Run the 6 VALID + 129 INVALID fault-free checks (500-step limit per run).
pub fn functional_failures(code: &[Insn]) -> Vec<FunctionalFailure> {
    let mut failures = Vec::new();
    let valid_vecs = [
        [0_u32; 4],
        [u32::MAX; 4],
        E,
        rotate_words(E, 1),
        rotate_words(E, 2),
        rotate_words(E, 3),
    ];

    for (idx, v) in valid_vecs.iter().enumerate() {
        let (got, steps) = run(code, *v, *v, None, FUNCTIONAL_STEP_LIMIT);
        if got != Outcome::Boot {
            failures.push(FunctionalFailure {
                kind: format!("VALID[{idx}]"),
                expected: Outcome::Boot,
                got,
                steps,
            });
        }
    }

    for word in 0..4 {
        for bit in 0..32 {
            let mut bad = E;
            bad[word] ^= 1_u32 << bit;
            let (got, steps) = run(code, bad, E, None, FUNCTIONAL_STEP_LIMIT);
            if got != Outcome::Reject {
                failures.push(FunctionalFailure {
                    kind: format!("INVALID[w={word},b={bit}]"),
                    expected: Outcome::Reject,
                    got,
                    steps,
                });
            }
        }
    }

    let (got, steps) = run(code, VEC_A, E, None, FUNCTIONAL_STEP_LIMIT);
    if got != Outcome::Reject {
        failures.push(FunctionalFailure {
            kind: "INVALID[VEC_A]".to_owned(),
            expected: Outcome::Reject,
            got,
            steps,
        });
    }

    failures
}

/// Exhaustive single-fault search on one `(vec, E)` pair (993 * T runs when `include_flips = true`).
pub fn search_vector(code: &[Insn], vec: [u32; 4], include_flips: bool) -> VectorSearchResult {
    let (_, base_t) = run(code, vec, E, None, FUNCTIONAL_STEP_LIMIT);
    let limit = base_t.saturating_mul(4).saturating_add(64);
    let mut counts = OutcomeCounts::default();
    let mut skip_bypasses = 0_usize;
    let mut flip_bypasses = 0_usize;
    let mut bypasses = Vec::new();
    let mut runs = 0_usize;

    for t in 0..base_t {
        let fault = Fault::Skip { t };
        let (outcome, steps) = run(code, vec, E, Some(fault), limit);
        counts.record(outcome);
        runs += 1;
        if outcome == Outcome::Boot {
            skip_bypasses += 1;
            if bypasses.len() < MAX_BYPASSES_REPORTED {
                bypasses.push(Bypass {
                    vector: vector_label(vec).to_owned(),
                    fault,
                    steps,
                });
            }
        }

        if include_flips {
            for reg in 1_u8..32 {
                for bit in 0_u8..32 {
                    let fault = Fault::Flip { t, reg, bit };
                    let (outcome, steps) = run(code, vec, E, Some(fault), limit);
                    counts.record(outcome);
                    runs += 1;
                    if outcome == Outcome::Boot {
                        flip_bypasses += 1;
                        if bypasses.len() < MAX_BYPASSES_REPORTED {
                            bypasses.push(Bypass {
                                vector: vector_label(vec).to_owned(),
                                fault,
                                steps,
                            });
                        }
                    }
                }
            }
        }
    }

    VectorSearchResult {
        t: base_t,
        runs,
        skip_bypasses,
        flip_bypasses,
        counts,
        bypasses,
    }
}

fn vector_label(vec: [u32; 4]) -> &'static str {
    if vec == VEC_A {
        "A"
    } else if vec == VEC_B {
        "B"
    } else {
        "custom"
    }
}

/// Assemble, verify functional correctness, and run the fault sweep for level 1, 2, or 3.
pub fn check(source: &str, level: u8) -> Result<CheckResult, InputError> {
    if !(1..=3).contains(&level) {
        return Err(InputError::new(
            1,
            format!("invalid Glitch Arena level {level}; expected 1..=3"),
        ));
    }
    let code = assemble(source)?;
    let static_size = code.len();
    let (_, dynamic_steps_valid_e) = run(&code, E, E, None, FUNCTIONAL_STEP_LIMIT);
    let failures = functional_failures(&code);

    if !failures.is_empty() {
        return Ok(CheckResult {
            level,
            static_size,
            dynamic_steps_valid_e,
            passed_functional: false,
            functional_failures: failures,
            runs: 0,
            counts: OutcomeCounts::default(),
            skip_bypasses: 0,
            flip_bypasses: 0,
            bypasses: Vec::new(),
            passed_level: false,
        });
    }

    let (vecs, include_flips): (&[[u32; 4]], bool) = match level {
        1 => (&[VEC_A], false),
        2 => (&[VEC_A], true),
        _ => (&[VEC_A, VEC_B], true),
    };

    let mut runs = 0_usize;
    let mut counts = OutcomeCounts::default();
    let mut skip_bypasses = 0_usize;
    let mut flip_bypasses = 0_usize;
    let mut bypasses = Vec::new();

    for vec in vecs {
        let res = search_vector(&code, *vec, include_flips);
        runs += res.runs;
        counts.merge(res.counts);
        skip_bypasses += res.skip_bypasses;
        flip_bypasses += res.flip_bypasses;
        for b in res.bypasses {
            if bypasses.len() >= MAX_BYPASSES_REPORTED {
                break;
            }
            bypasses.push(b);
        }
    }

    let passed_level = skip_bypasses == 0 && flip_bypasses == 0;
    Ok(CheckResult {
        level,
        static_size,
        dynamic_steps_valid_e,
        passed_functional: true,
        functional_failures: Vec::new(),
        runs,
        counts,
        skip_bypasses,
        flip_bypasses,
        bypasses,
        passed_level,
    })
}
