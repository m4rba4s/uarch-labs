//! Stage 4 stress, fuzz, mathematical-invariant, and negative security tests for `jit-core`.

use jit_core::t86::MAX_RULE_LINES;
use jit_core::{
    default_rules, evaluate_program, execute, interp, lower, mutant_spec, parse_bpf, validate_rule,
    verify_attack, verify_fix_range, BpfInsn, BpfOp, JitExecOutcome, LevelId, T86Insn, Trap, IMMS,
    INIT, MAX_BPF_INSNS, VALS,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn next_regs(&mut self) -> [u64; 11] {
        let mut r = [0_u64; 11];
        for slot in &mut r {
            *slot = if self.gen_range(4) == 0 {
                VALS[self.gen_range(VALS.len())]
            } else {
                self.next_u64()
            };
        }
        r
    }
}

const ALL_ALU_OPS: [BpfOp; 15] = [
    BpfOp::Add,
    BpfOp::Sub,
    BpfOp::Mul,
    BpfOp::Div,
    BpfOp::Sdiv,
    BpfOp::Mod,
    BpfOp::Smod,
    BpfOp::Or,
    BpfOp::And,
    BpfOp::Xor,
    BpfOp::Lsh,
    BpfOp::Rsh,
    BpfOp::Arsh,
    BpfOp::Neg,
    BpfOp::Mov,
];

const ALL_MOVSX_OPS: [(BpfOp, u8); 5] = [
    (BpfOp::Movsx8, 64),
    (BpfOp::Movsx16, 64),
    (BpfOp::Movsx32, 64),
    (BpfOp::Movsx8_32, 32),
    (BpfOp::Movsx16_32, 32),
];

fn random_bpf_insn(rng: &mut SplitMix64, line: usize) -> BpfInsn {
    let dst = rng.gen_range(10) as u8;
    let roll = rng.gen_range(21);
    if roll == 0 {
        let imm = if rng.gen_range(2) == 0 {
            VALS[rng.gen_range(VALS.len())]
        } else {
            rng.next_u64()
        };
        return BpfInsn {
            op: BpfOp::Lddw,
            width: 64,
            dst,
            src: None,
            imm: Some(imm),
            line,
        };
    }
    if roll <= 5 {
        let (op, width) = ALL_MOVSX_OPS[roll - 1];
        let src = rng.gen_range(11) as u8;
        return BpfInsn {
            op,
            width,
            dst,
            src: Some(src),
            imm: None,
            line,
        };
    }
    let op = ALL_ALU_OPS[rng.gen_range(ALL_ALU_OPS.len())];
    let width = if rng.gen_range(2) == 0 { 64 } else { 32 };
    if op == BpfOp::Neg {
        return BpfInsn {
            op,
            width,
            dst,
            src: None,
            imm: None,
            line,
        };
    }
    if rng.gen_range(3) != 0 {
        let src = rng.gen_range(11) as u8;
        BpfInsn {
            op,
            width,
            dst,
            src: Some(src),
            imm: None,
            line,
        }
    } else {
        let imm = if rng.gen_range(2) == 0 {
            IMMS[rng.gen_range(IMMS.len())] as i64 as u64
        } else {
            (rng.next_u64() as i32) as i64 as u64
        };
        BpfInsn {
            op,
            width,
            dst,
            src: None,
            imm: Some(imm),
            line,
        }
    }
}

fn format_program(prog: &[BpfInsn]) -> String {
    prog.iter()
        .map(BpfInsn::format_text)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn fuzz_bpf_parser_10000_random_and_mutated_inputs_no_panic() {
    let mut rng = SplitMix64::new(0x4A49_545F_5041_5253);
    let alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_,;:#-+ \t\n\r\0\x01\x0b\x7f";
    let chars: Vec<char> = alphabet.chars().collect();
    let mut ok_count = 0_usize;
    let mut err_count = 0_usize;

    // 5,000 random UTF-8 / control / NUL soups
    for i in 0..5_000 {
        let len = rng.gen_range(160);
        let mut s = String::with_capacity(len + 4);
        for _ in 0..len {
            s.push(chars[rng.gen_range(chars.len())]);
        }
        if i % 17 == 0 {
            s.push_str("mov r0, 0x");
            s.push_str(&"f".repeat(rng.gen_range(80)));
        }
        if i % 31 == 0 {
            s.push_str("\u{00e9}\u{1f600}\u{202e}");
        }
        match parse_bpf(&s) {
            Ok(prog) => {
                ok_count += 1;
                assert!(!prog.is_empty() && prog.len() <= MAX_BPF_INSNS);
            }
            Err(e) => {
                err_count += 1;
                assert!(e.line >= 1, "line must be >= 1 for err={e:?}");
                assert!(!e.message.is_empty(), "empty error message");
            }
        }
        let lvl = LevelId::ALL[i % LevelId::ALL.len()];
        if let Err(e) = verify_attack(lvl, &s) {
            assert!(e.line >= 1 && !e.message.is_empty());
        }
    }

    // 5,000 grammar-mutated eBPF programs
    let mut_tokens = [
        "mov", "mov32", "lddw", "add", "add32", "div", "div32", "sdiv", "sdiv32", "mod", "mod32",
        "smod", "smod32", "lsh", "lsh32", "rsh", "rsh32", "arsh", "arsh32", "neg", "neg32",
        "movsx8", "movsx16", "movsx32", "movsx8_32", "movsx16_32", "exit", "bogus", "r0", "r4",
        "r9", "r10", "r11", "r999999999999", "-1", "0", "0x80000000", "0x7fffffff",
        "0xffffffffffffffff", "-999999999999999999999999999999", "0b1010", "0o77", "0x", "-",
        "+", ",", ";", "#", "\n",
    ];
    for i in 0..5_000 {
        let count = 1 + rng.gen_range(24);
        let mut s = String::new();
        for _ in 0..count {
            let tok = mut_tokens[rng.gen_range(mut_tokens.len())];
            s.push_str(tok);
            s.push(if rng.gen_range(4) == 0 { ';' } else { ' ' });
        }
        match parse_bpf(&s) {
            Ok(prog) => {
                ok_count += 1;
                assert!(!prog.is_empty() && prog.len() <= MAX_BPF_INSNS);
                let lvl = LevelId::ALL[i % LevelId::ALL.len()];
                let rep = verify_attack(lvl, &s).expect("valid parsed bpf must evaluate");
                assert!(!rep.good_report.diverged);
            }
            Err(e) => {
                err_count += 1;
                assert!(e.line >= 1 && !e.message.is_empty());
            }
        }
    }

    assert!(ok_count > 0 && err_count > 0);
}

#[test]
fn fuzz_t86_rule_validator_10000_inputs_and_termination_proof() {
    let mut rng = SplitMix64::new(0x5438_365F_4655_5A5A);
    let keys: Vec<String> = default_rules().keys().cloned().collect();
    let tregs = [
        "rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r13", "r14",
        "r15", "{dst}", "{src}", "rsp", "r12", "r0",
    ];
    let ops = [
        "mov64", "mov32", "movi64", "movi32", "add64", "add32", "sub64", "sub32", "mul64", "mul32",
        "or64", "or32", "and64", "and32", "xor64", "xor32", "neg64", "neg32", "shl64", "shl32",
        "shr64", "shr32", "sar64", "sar32", "cmpi64", "cmpi32", "div64", "div32", "idiv64",
        "idiv32", "movsx8_64", "movsx8_32", "movsx16_64", "movsx16_32", "movsx32_64", "cqo", "cdq",
        "jmp", "jne", "jeq", "trap", "syscall", "nop",
    ];
    let labels = ["L0", "L1", "NZ", "GO", "END", "BAD", "1bad", ""];

    // 5,000 random/mutated invalid & adversarial rule templates
    let mut accepted = 0_usize;
    let mut rejected = 0_usize;
    for i in 0..5_000 {
        let key = &keys[rng.gen_range(keys.len())];
        let n_lines = match i % 25 {
            0 => 0,
            1 => MAX_RULE_LINES + 1,
            2 => MAX_RULE_LINES + 10,
            _ => 1 + rng.gen_range(12),
        };
        let mut lines = Vec::with_capacity(n_lines);
        for _ in 0..n_lines {
            let line = match rng.gen_range(10) {
                0 => format!("{}:", labels[rng.gen_range(labels.len())]),
                1 => {
                    let j = ["jmp", "jne", "jeq"][rng.gen_range(3)];
                    format!("{j} {}", labels[rng.gen_range(labels.len())])
                }
                2 => format!(
                    "{} {}, {}",
                    ops[rng.gen_range(ops.len())],
                    tregs[rng.gen_range(tregs.len())],
                    tregs[rng.gen_range(tregs.len())]
                ),
                3 => format!(
                    "{} {}, {}",
                    ops[rng.gen_range(ops.len())],
                    tregs[rng.gen_range(tregs.len())],
                    rng.next_u64() as i64
                ),
                4 => format!(
                    "{} {}",
                    ops[rng.gen_range(ops.len())],
                    tregs[rng.gen_range(tregs.len())]
                ),
                5 => ops[rng.gen_range(ops.len())].to_owned(),
                6 => "# comment only".to_owned(),
                7 => "mov64 {dst}, {src}\0bad".to_owned(),
                8 => "movi64 {dst}, 0x10000000000000000".to_owned(),
                _ => "garbage!!! @@@".to_owned(),
            };
            lines.push(line);
        }

        match validate_rule(key, &lines) {
            Ok(()) => {
                accepted += 1;
                // Forward-only termination proof: validated rules must NEVER return Trap::Hang.
                let mut rules = default_rules();
                rules.insert(key.clone(), lines.clone());
                let check = jit_core::check_rule_range(key, &rules, 0, 1, true)
                    .expect("validated rule must compile and execute");
                if let Some(fail) = check.first_failure {
                    assert_ne!(
                        fail.jit_outcome,
                        JitExecOutcome::Trap("HANG".to_owned()),
                        "forward-only rule hung: key={key} lines={lines:?}"
                    );
                }
            }
            Err(e) => {
                rejected += 1;
                assert!(e.line >= 1 && !e.message.is_empty());
            }
        }
    }

    // 5,000 guaranteed-valid forward-only DAG rules tested through verify_fix_range
    for i in 0..5_000 {
        let lvl = LevelId::ALL[i % LevelId::ALL.len()];
        let spec = mutant_spec(lvl);
        let is_unary = spec.rule_key.starts_with("neg.");
        let mut lines = Vec::new();
        let n_steps = 1 + rng.gen_range(8);
        let mut next_lab = 0_usize;
        for step in 0..n_steps {
            let pick = rng.gen_range(6);
            if pick == 0 && step + 1 < n_steps {
                let lab = format!("F{next_lab}");
                next_lab += 1;
                lines.push("cmpi64 r10, 0".to_owned());
                lines.push(format!(
                    "{} {lab}",
                    ["jmp", "jne", "jeq"][rng.gen_range(3)]
                ));
                lines.push("movi64 r9, 0".to_owned());
                lines.push(format!("{lab}:"));
            } else if pick == 1 {
                lines.push("movi64 r10, 1".to_owned());
            } else if pick == 2 {
                lines.push("mov64 r9, {dst}".to_owned());
            } else if pick == 3 && !is_unary {
                lines.push("mov64 {dst}, {src}".to_owned());
            } else if pick == 4 {
                lines.push("add64 {dst}, r10".to_owned());
            } else {
                lines.push("movi32 r11, 0x1234".to_owned());
            }
        }
        let res = verify_fix_range(lvl, &lines, 0, 1, true)
            .expect("generated forward-only DAG rule must validate");
        if let Some(fail) = res.first_failure {
            assert_ne!(
                fail.jit_outcome,
                JitExecOutcome::Trap("HANG".to_owned()),
                "forward-only DAG rule returned HANG: {lines:?}"
            );
        }
    }

    // Explicit adversarial rejections
    let backward = vec!["LOOP:".to_owned(), "jmp LOOP".to_owned()];
    assert!(validate_rule("mov.64", &backward).is_err());
    let self_loop = vec!["S:".to_owned(), "jne S".to_owned()];
    assert!(validate_rule("mov.64", &self_loop).is_err());
    let dup_label = vec!["A:".to_owned(), "mov64 {dst}, {src}".to_owned(), "A:".to_owned()];
    assert!(validate_rule("mov.64", &dup_label).is_err());
    let undef_label = vec!["jmp NOWHERE".to_owned()];
    assert!(validate_rule("mov.64", &undef_label).is_err());
    let neg_with_src = vec!["mov64 {dst}, {src}".to_owned()];
    assert!(validate_rule("neg.64", &neg_with_src).is_err());
    assert!(validate_rule("neg.32", &neg_with_src).is_err());
    assert!(accepted > 0 && rejected > 0);
}

#[test]
fn math_invariant_good_jit_equals_interp_5000_random_programs() {
    let mut rng = SplitMix64::new(0x0D0E_ADBE_EFCA_FE01);
    let good = default_rules();

    for case_idx in 0..5_000 {
        let len = 2 + rng.gen_range(27); // 2..=28 instructions
        let prog: Vec<BpfInsn> = (0..len)
            .map(|i| random_bpf_insn(&mut rng, i + 1))
            .collect();
        let init = rng.next_regs();

        let expected = interp(&prog, init);
        let rep1 = evaluate_program(&prog, &good, init)
            .unwrap_or_else(|e| panic!("case {case_idx} failed: {e:?}"));
        let rep2 = evaluate_program(&prog, &good, init)
            .unwrap_or_else(|e| panic!("case {case_idx} rerun failed: {e:?}"));

        assert_eq!(rep1, rep2, "non-deterministic outcome on case {case_idx}");
        assert!(
            !rep1.diverged,
            "good JIT diverged on case {case_idx}: {:?}\nprog:\n{}\ninit={init:#x?}",
            rep1,
            format_program(&prog)
        );
        assert_eq!(rep1.interp_regs, expected);
        assert_eq!(rep1.jit_outcome, JitExecOutcome::Regs(expected));
        // r10 is strictly read-only
        assert_eq!(expected[10], init[10], "r10 modified on case {case_idx}");

        // Round-trip through text parser for a slice of programs
        if case_idx % 10 == 0 {
            let text = format_program(&prog);
            let reparsed = parse_bpf(&text).expect("formatted program must reparse");
            let rep3 = evaluate_program(&reparsed, &good, init).expect("reparsed eval");
            assert_eq!(rep3.interp_regs, expected);
            assert_eq!(rep3.jit_outcome, JitExecOutcome::Regs(expected));
        }
    }
}

#[test]
fn math_invariant_arithmetic_edge_cases_and_t86_traps() {
    let good = default_rules();

    // Signed division/modulo overflow & zero cases, 32-bit high-bit masking, shifts, movsx
    let programs: &[(&str, [u64; 11])] = &[
        // sdiv64 / smod64 INT64_MIN / -1
        ("sdiv r0, r1", {
            let mut r = INIT;
            r[0] = i64::MIN as u64;
            r[1] = u64::MAX;
            r
        }),
        ("smod r0, r1", {
            let mut r = INIT;
            r[0] = i64::MIN as u64;
            r[1] = u64::MAX;
            r
        }),
        // sdiv32 / smod32 INT32_MIN / -1 (with dirty upper 32 bits)
        ("sdiv32 r0, r1", {
            let mut r = INIT;
            r[0] = 0xDEAD_BEEF_8000_0000;
            r[1] = 0xCAFE_BABE_FFFF_FFFF;
            r
        }),
        ("smod32 r0, r1", {
            let mut r = INIT;
            r[0] = 0xDEAD_BEEF_8000_0000;
            r[1] = 0xCAFE_BABE_FFFF_FFFF;
            r
        }),
        // div/mod/sdiv/smod by zero (and 32-bit with non-zero upper 32 bits!)
        ("div r0, r1; mod r2, r1; sdiv r3, r1; smod r4, r1", {
            let mut r = INIT;
            r[1] = 0;
            r
        }),
        ("div32 r0, r1; mod32 r2, r1; sdiv32 r3, r1; smod32 r4, r1", {
            let mut r = INIT;
            r[0] = 0x1_0000_0005;
            r[1] = 0xFFFF_FFFF_0000_0000;
            r[2] = 0x1_0000_0009;
            r[3] = 0x2_0000_000A;
            r[4] = 0x3_0000_000B;
            r
        }),
        // arsh32 / arsh64 & shift masking
        ("arsh32 r0, 31; arsh32 r1, 32; arsh32 r2, 33; arsh r3, 63; arsh r4, 64; arsh r5, 65", {
            let mut r = INIT;
            r[0] = 0x1_8000_0000;
            r[1] = 0x1_8000_0000;
            r[2] = 0x1_8000_0000;
            r[3] = 0x8000_0000_0000_0000;
            r[4] = 0x8000_0000_0000_0000;
            r[5] = 0x8000_0000_0000_0000;
            r
        }),
        // Caller/scratch register preservation: r0 (rax), r3 (rdx), r4 (rcx), r10 (rbp)
        ("mov r0, 123; mov r3, 456; mov r4, 789; lsh r5, r6; rsh32 r7, r8; arsh r9, r10; div r5, r6; smod r7, r8", INIT),
    ];

    for (src, init) in programs {
        let prog = parse_bpf(src).expect("edge case program must parse");
        let rep = evaluate_program(&prog, &good, *init).expect("edge case must evaluate");
        assert!(!rep.diverged, "diverged on '{src}': {rep:?}");
        assert_eq!(rep.interp_regs[10], init[10]);
    }

    // All 5 movsx* sign boundaries
    let movsx_cases = [
        ("movsx8", [0x00_u64, 0x7F, 0x80, 0xFF, 0x180, 0xFFFF_FFFF_FFFF_FF7F].as_slice()),
        ("movsx16", [0x00, 0x7FFF, 0x8000, 0xFFFF, 0x1_8000, 0xFFFF_FFFF_FFFF_7FFF].as_slice()),
        ("movsx32", [0x00, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 0x1_8000_0000].as_slice()),
        ("movsx8_32", [0x00, 0x7F, 0x80, 0xFF, 0x180, 0xFFFF_FFFF_FFFF_FF80].as_slice()),
        ("movsx16_32", [0x00, 0x7FFF, 0x8000, 0xFFFF, 0x1_8000, 0xFFFF_FFFF_FFFF_8000].as_slice()),
    ];
    for (op, inputs) in movsx_cases {
        let src = format!("{op} r0, r1");
        let prog = parse_bpf(&src).expect("movsx parse");
        for &val in inputs {
            let mut r = INIT;
            r[1] = val;
            let rep = evaluate_program(&prog, &good, r).expect("movsx eval");
            assert!(!rep.diverged, "movsx diverged on {op} val={val:#x}: {rep:?}");
        }
    }

    // Direct T86 VM trap invariants
    // idiv64: i128::MIN / -1 -> Trap::De
    let idiv64_min = [
        T86Insn::Movi64(2, 0x8000_0000_0000_0000), // rdx
        T86Insn::Movi64(0, 0),                     // rax
        T86Insn::Movi64(10, u64::MAX),             // r11 = -1
        T86Insn::Idiv64(10),
    ];
    assert_eq!(execute(&idiv64_min, INIT), Err(Trap::De));

    // idiv32: i64::MIN / -1 -> Trap::De (must not panic!)
    let idiv32_min = [
        T86Insn::Movi64(2, 0x8000_0000), // rdx
        T86Insn::Movi64(0, 0),           // rax
        T86Insn::Movi64(10, u64::MAX),   // r11 = -1
        T86Insn::Idiv32(10),
    ];
    assert_eq!(execute(&idiv32_min, INIT), Err(Trap::De));

    // div64 overflow: (rdx=1, rax=0) / 1 -> q = 2^64 > u64::MAX -> Trap::De
    let div64_ovf = [
        T86Insn::Movi64(2, 1),
        T86Insn::Movi64(0, 0),
        T86Insn::Movi64(10, 1),
        T86Insn::Div64(10),
    ];
    assert_eq!(execute(&div64_ovf, INIT), Err(Trap::De));

    // div32 / div64 divide by zero -> Trap::De
    assert_eq!(
        execute(&[T86Insn::Movi64(10, 0), T86Insn::Div64(10)], INIT),
        Err(Trap::De)
    );
    assert_eq!(
        execute(&[T86Insn::Movi64(10, 0), T86Insn::Div32(10)], INIT),
        Err(Trap::De)
    );

    // Explicit Trap instruction -> Trap::Trap
    assert_eq!(execute(&[T86Insn::Trap], INIT), Err(Trap::Trap));

    // Missing rule error path
    let mut missing = default_rules();
    missing.remove("add.64");
    let prog = parse_bpf("add r0, r1").unwrap();
    assert!(lower(&prog, &missing).is_err());
}

#[test]
fn negative_security_and_boundary_suite() {
    // Exact MAX_BPF_INSNS: 64 OK, 65 Err
    let ok_64 = vec!["mov r0, 1"; MAX_BPF_INSNS].join("\n");
    assert_eq!(parse_bpf(&ok_64).unwrap().len(), MAX_BPF_INSNS);
    let err_65 = vec!["mov r0, 1"; MAX_BPF_INSNS + 1].join("\n");
    assert!(parse_bpf(&err_65).is_err());

    // Exact MAX_RULE_LINES: 64 OK, 65 Err
    let rule_64: Vec<String> = vec!["mov64 r9, r9".to_owned(); MAX_RULE_LINES];
    assert!(validate_rule("mov.64", &rule_64).is_ok());
    let rule_65: Vec<String> = vec!["mov64 r9, r9".to_owned(); MAX_RULE_LINES + 1];
    assert!(validate_rule("mov.64", &rule_65).is_err());

    // r10 writes rejected on every op class
    for bad in [
        "mov r10, 1",
        "mov32 r10, r0",
        "lddw r10, 0x1234",
        "add r10, r0",
        "neg r10",
        "neg32 r10",
        "movsx8 r10, r0",
        "movsx8_32 r10, r0",
    ] {
        assert!(parse_bpf(bad).is_err(), "expected r10 write rejection for '{bad}'");
    }

    // r10 reads are allowed
    assert!(parse_bpf("mov r0, r10").is_ok());
    assert!(parse_bpf("movsx32 r0, r10").is_ok());

    // exit terminates parsing; lone exit -> Err
    assert!(parse_bpf("exit").is_err());
    assert!(parse_bpf("# comment only\n   \n").is_err());
    let stopped = parse_bpf("mov r0, 1\nexit\nBOGUS INVALID GARBAGE").unwrap();
    assert_eq!(stopped.len(), 1);
    let stopped_semi = parse_bpf("mov r0, 1; exit; mov r1, 2").unwrap();
    assert_eq!(stopped_semi.len(), 1);

    // imm32 exact bounds
    assert!(parse_bpf(&format!("mov r0, {}", i32::MIN)).is_ok());
    assert!(parse_bpf(&format!("mov r0, {}", i32::MAX)).is_ok());
    assert!(parse_bpf(&format!("mov r0, {}", i64::from(i32::MIN) - 1)).is_err());
    assert!(parse_bpf(&format!("mov r0, {}", i64::from(i32::MAX) + 1)).is_err());

    // All 8 levels L1..L8 pass verify_fix_range with their canonical good rule (failing == 0)
    let good = default_rules();
    for lvl in LevelId::ALL {
        let spec = mutant_spec(lvl);
        let good_body = good
            .get(spec.rule_key)
            .unwrap_or_else(|| panic!("missing good rule for {}", spec.rule_key));
        let res = verify_fix_range(lvl, good_body, 0, 10, false)
            .unwrap_or_else(|e| panic!("verify_fix_range failed for {}: {e:?}", lvl.as_str()));
        assert_eq!(
            res.failing, 0,
            "good rule failed on level {} ({}): {:?}",
            lvl.as_str(),
            spec.rule_key,
            res.first_failure
        );
    }
}
