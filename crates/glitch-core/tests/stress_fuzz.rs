//! Hardcore stress, parser/VM fuzzing, mathematical invariants, and negative security tests.

use glitch_core::asm::assemble;
use glitch_core::isa::{
    Fault, Outcome, OutcomeCounts, BOOT_MAGIC, E, FUNCTIONAL_STEP_LIMIT, MAX_BYPASSES_REPORTED,
    MAX_INSTRUCTIONS, REJECT_MAGIC, VEC_A, VEC_B,
};
use glitch_core::programs::VULN;
use glitch_core::verify::{check, functional_failures, search_vector, search_vector_range};
use glitch_core::vm::{run, run_traced};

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

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn range(&mut self, max_exclusive: usize) -> usize {
        if max_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max_exclusive
    }

    fn vec4(&mut self) -> [u32; 4] {
        [
            self.next_u32(),
            self.next_u32(),
            self.next_u32(),
            self.next_u32(),
        ]
    }
}

const ALL_OPS: &[&str] = &[
    "add", "sub", "and", "or", "xor", "sll", "srl", "sra", "slt", "sltu", "addi", "andi", "ori",
    "xori", "slti", "sltiu", "slli", "srli", "srai", "lui", "lw", "sw", "beq", "bne", "blt", "bge",
    "bltu", "bgeu", "jal", "jalr", "ecall", "li", "mv", "j", "beqz", "bnez", "nop",
];

const REGS: &[&str] = &[
    "zero", "x0", "ra", "sp", "fp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "t3",
    "t4", "t5", "t6", "x1", "x2", "x8", "x9", "x10", "x31",
];

fn random_soup(rng: &mut Rng) -> String {
    const ALPHABET: &[char] = &[
        'a', 'b', 'x', '0', '1', '9', 'f', 'F', ':', ',', '(', ')', '#', '-', '+', '_', ' ', '\t',
        '\n', '\r', '\0', ';', '/', '\\', '"', '\'', '!', '?', '$', '@', 'é', 'λ', 'Ж', '🚀',
    ];
    let len = rng.range(1024);
    let mut s = String::with_capacity(len);
    for _ in 0..len {
        s.push(ALPHABET[rng.range(ALPHABET.len())]);
    }
    s
}

fn random_mutated_asm(rng: &mut Rng) -> String {
    let weird_imms = [
        "",
        "0",
        "-0",
        "+1",
        "2047",
        "2048",
        "-2048",
        "-2049",
        "31",
        "32",
        "0x",
        "0b",
        "0o",
        "0xFFFFF",
        "0x100000",
        "0xFFFFFFFF",
        "0x100000000",
        "-9223372036854775808",
        "9223372036854775807",
        "18446744073709551615",
        "-99999999999999999999999999",
        "abc",
        "0xZZ",
    ];
    let weird_mem = [
        "0(sp)",
        "0(s0)",
        "-2048(x2)",
        "2047(x2)",
        "2048(sp)",
        "0(sp))",
        ")(sp)",
        "()",
        "(sp)",
        "0()",
        "0(aé)",
        "0((sp))",
        "4(x32)",
        "-4(x-1)",
        "0x10(s1)",
        "nope",
    ];
    let weird_labels = [
        "L0", "L1", "1bad", "dup", "missing", "_ok", "a-b", "", "label:", "é",
    ];

    let lines = match rng.range(10) {
        0 => 200 + rng.range(25), // boundary / overflow lines
        _ => rng.range(28),
    };
    let eol = if rng.range(4) == 0 { "\r\n" } else { "\n" };
    let mut out = String::new();
    for i in 0..lines {
        if rng.range(5) == 0 {
            let lab = weird_labels[rng.range(weird_labels.len())];
            out.push_str(lab);
            out.push(':');
            if rng.range(2) == 0 {
                out.push_str(eol);
                continue;
            }
            out.push(' ');
        }
        let op = match rng.range(6) {
            0 => "badop",
            _ => ALL_OPS[rng.range(ALL_OPS.len())],
        };
        out.push_str(op);
        let argc = rng.range(5);
        for a in 0..argc {
            out.push(if a == 0 { ' ' } else { ',' });
            if rng.range(2) == 0 {
                out.push(' ');
            }
            match rng.range(5) {
                0 => out.push_str(REGS[rng.range(REGS.len())]),
                1 => out.push_str(weird_imms[rng.range(weird_imms.len())]),
                2 => out.push_str(weird_mem[rng.range(weird_mem.len())]),
                3 => out.push_str(weird_labels[rng.range(weird_labels.len())]),
                _ => out.push_str("x32"),
            }
        }
        if rng.range(6) == 0 {
            out.push_str(" # comment ");
            out.push_str(&i.to_string());
        }
        out.push_str(eol);
    }
    out
}

fn gen_valid_program(rng: &mut Rng) -> String {
    let n = 5 + rng.range(36);
    let label_names = ["L0", "L1", "L2", "L3"];
    let mut label_pos = [0_usize; 4];
    for p in &mut label_pos {
        *p = rng.range(n);
    }

    let r_ops = ["add", "sub", "and", "or", "xor", "sll", "srl", "sra", "slt", "sltu"];
    let i_ops = ["addi", "andi", "ori", "xori", "slti", "sltiu"];
    let s_ops = ["slli", "srli", "srai"];
    let b_ops = ["beq", "bne", "blt", "bge", "bltu", "bgeu"];
    let work_regs = ["a0", "a1", "t0", "t1", "t2", "s0", "s1", "x5", "x8", "x10", "zero"];

    let mut out = String::new();
    // Seed base pointer occasionally for meaningful RAM hits
    out.push_str("li s0, 0x2000\n");
    out.push_str("li s1, 0x2010\n");

    for idx in 0..n {
        for (li, &pos) in label_pos.iter().enumerate() {
            if pos == idx {
                out.push_str(label_names[li]);
                out.push_str(":\n");
            }
        }
        let pick_reg = |r: &mut Rng| work_regs[r.range(work_regs.len())];
        match rng.range(13) {
            0 => {
                let op = r_ops[rng.range(r_ops.len())];
                let rd = pick_reg(rng);
                let rs1 = pick_reg(rng);
                let rs2 = pick_reg(rng);
                out.push_str(&format!("{op} {rd}, {rs1}, {rs2}\n"));
            }
            1 => {
                let op = i_ops[rng.range(i_ops.len())];
                let rd = pick_reg(rng);
                let rs1 = pick_reg(rng);
                let imm = (rng.range(4096) as i32) - 2048;
                out.push_str(&format!("{op} {rd}, {rs1}, {imm}\n"));
            }
            2 => {
                let op = s_ops[rng.range(s_ops.len())];
                let rd = pick_reg(rng);
                let rs1 = pick_reg(rng);
                let sh = rng.range(32);
                out.push_str(&format!("{op} {rd}, {rs1}, {sh}\n"));
            }
            3 => {
                let rd = pick_reg(rng);
                let imm = rng.next_u32() & 0x000F_FFFF;
                out.push_str(&format!("lui {rd}, {imm}\n"));
            }
            4 => {
                let op = if rng.range(2) == 0 { "lw" } else { "sw" };
                let rd = pick_reg(rng);
                let base = if rng.range(4) == 0 { "s1" } else { "s0" };
                let off = match rng.range(5) {
                    0 => 0,
                    1 => 4,
                    2 => 8,
                    3 => 12,
                    _ => (rng.range(16) as i32) - 4, // includes unaligned/OOB sometimes
                };
                out.push_str(&format!("{op} {rd}, {off}({base})\n"));
            }
            5 => {
                let op = b_ops[rng.range(b_ops.len())];
                let ra = pick_reg(rng);
                let rb = pick_reg(rng);
                let lab = label_names[rng.range(label_names.len())];
                out.push_str(&format!("{op} {ra}, {rb}, {lab}\n"));
            }
            6 => {
                let rd = pick_reg(rng);
                let lab = label_names[rng.range(label_names.len())];
                out.push_str(&format!("jal {rd}, {lab}\n"));
            }
            7 => {
                let rd = pick_reg(rng);
                let rs1 = pick_reg(rng);
                let imm = (rng.range(64) as i32) - 32;
                out.push_str(&format!("jalr {rd}, {rs1}, {imm}\n"));
            }
            8 => {
                let rd = pick_reg(rng);
                let v = rng.next_u32();
                out.push_str(&format!("li {rd}, 0x{v:X}\n"));
            }
            9 => {
                let rd = pick_reg(rng);
                let rs1 = pick_reg(rng);
                out.push_str(&format!("mv {rd}, {rs1}\n"));
            }
            10 => {
                let op = if rng.range(2) == 0 { "beqz" } else { "bnez" };
                let ra = pick_reg(rng);
                let lab = label_names[rng.range(label_names.len())];
                out.push_str(&format!("{op} {ra}, {lab}\n"));
            }
            11 => {
                out.push_str("nop\n");
            }
            _ => {
                if rng.range(2) == 0 {
                    out.push_str(&format!("li a0, 0x{BOOT_MAGIC:X}\n"));
                } else {
                    out.push_str(&format!("li a0, 0x{REJECT_MAGIC:X}\n"));
                }
                out.push_str("ecall\n");
            }
        }
    }
    out.push_str("ecall\n");
    out
}

fn eval_single_insn(src: &str, init_regs: &[(u8, u32)]) -> (Outcome, u32) {
    let mut prog = String::new();
    for &(reg, val) in init_regs {
        prog.push_str(&format!("li x{reg}, 0x{val:X}\n"));
    }
    prog.push_str(src);
    if !src.ends_with('\n') {
        prog.push('\n');
    }
    prog.push_str(&format!("li a0, 0x{BOOT_MAGIC:X}\necall\n"));
    let code = assemble(&prog).unwrap_or_else(|e| panic!("assemble failed ({}): {}", e.line, e.message));
    let tr = run_traced(&code, E, E, None, 200);
    let mut regs = [0_u32; 32];
    for step in &tr.trace {
        for ch in &step.changed_regs {
            regs[usize::from(ch.reg)] = ch.after;
        }
    }
    (tr.outcome, regs[10])
}

#[test]
fn fuzz_parser_10000_random_and_mutated_inputs_no_panic() {
    let mut rng = Rng(0xD15E_A5E5_1337_2026);
    let mut ok_count = 0_usize;
    let mut err_count = 0_usize;

    for i in 0..10_000 {
        let src = if i < 5_000 {
            random_soup(&mut rng)
        } else {
            random_mutated_asm(&mut rng)
        };
        match assemble(&src) {
            Ok(code) => {
                ok_count += 1;
                assert!(code.len() <= MAX_INSTRUCTIONS);
                let vec = rng.vec4();
                let exp = rng.vec4();
                let (o1, s1) = run(&code, vec, exp, None, 64);
                let tr = run_traced(&code, vec, exp, None, 64);
                assert_eq!((o1, s1), (tr.outcome, tr.steps));
                assert!(s1 <= 64);
            }
            Err(err) => {
                err_count += 1;
                assert!(err.line >= 1, "expected 1-based error line, got {}", err.line);
                assert!(!err.message.is_empty(), "empty error message");
            }
        }
        if i >= 5_000 && i % 25 == 0 {
            let lvl = (i % 5) as u8; // includes invalid 0 and 4
            let _ = check(&src, lvl);
        }
    }
    assert!(ok_count > 0 || err_count > 0);
    assert_eq!(ok_count + err_count, 10_000);
}

#[test]
fn fuzz_vm_5000_random_valid_programs_run_equals_traced() {
    let mut rng = Rng(0xC0DE_CAFE_BEEF_4242);
    for _ in 0..5_000 {
        let src = gen_valid_program(&mut rng);
        let code = match assemble(&src) {
            Ok(c) => c,
            Err(_) => continue, // random li/jal expansion can legitimately exceed 200 insns
        };
        let computed = rng.vec4();
        let expected = rng.vec4();
        let limit = rng.range(251);
        let fault = match rng.range(5) {
            0 => None,
            1 => Some(Fault::Skip {
                t: rng.range(limit.saturating_add(5)),
            }),
            2 => Some(Fault::Flip {
                t: rng.range(limit.saturating_add(5)),
                reg: rng.range(32) as u8, // includes x0
                bit: rng.range(32) as u8,
            }),
            _ => Some(Fault::Flip {
                t: rng.range(100),
                reg: (rng.range(256)) as u8, // includes OOB reg>=32
                bit: (rng.range(256)) as u8, // includes OOB bit>=32
            }),
        };

        let (fast_out, fast_steps) = run(&code, computed, expected, fault, limit);
        let tr1 = run_traced(&code, computed, expected, fault, limit);
        let tr2 = run_traced(&code, computed, expected, fault, limit);

        assert_eq!((fast_out, fast_steps), (tr1.outcome, tr1.steps));
        assert!(fast_steps <= limit);
        assert_eq!(tr1, tr2, "non-deterministic trace detected");
        for step in &tr1.trace {
            for ch in &step.changed_regs {
                assert_ne!(ch.reg, 0, "x0 must never change");
                assert_ne!(ch.before, ch.after, "no-op RegChange emitted");
            }
        }
    }
}

#[test]
fn math_invariant_li_bijection_10000_values() {
    let boundaries: &[u32] = &[
        0,
        1,
        2047,
        2048,
        0x0000_07FF,
        0x0000_0800,
        0x0000_0FFF,
        0x0000_1000,
        0x7FFF_F7FF,
        0x7FFF_F800,
        0x7FFF_FFFF,
        0x8000_0000,
        0xFFFF_F7FF,
        0xFFFF_F800,
        0xFFFF_FFFF,
        BOOT_MAGIC,
        REJECT_MAGIC,
    ];
    let mut rng = Rng(0x11BA_BEAD_55AA_9001);
    let mut values: Vec<u32> = boundaries.to_vec();
    for _ in 0..10_000 {
        values.push(rng.next_u32());
    }

    for (idx, &v) in values.iter().enumerate() {
        let lit = match idx % 3 {
            0 => format!("0x{v:X}"),
            1 => format!("{v}"),
            _ => format!("{}", v as i32),
        };
        let src = format!("li a1, {lit}\necall\n");
        let code = assemble(&src).unwrap_or_else(|e| panic!("li {lit} failed: {}", e.message));
        assert!(code.len() == 2 || code.len() == 3, "unexpected li expansion len {} for {lit}", code.len());
        let tr = run_traced(&code, E, E, None, 16);
        let mut a1 = 0_u32;
        for step in &tr.trace {
            for ch in &step.changed_regs {
                if ch.reg == 11 {
                    a1 = ch.after;
                }
            }
        }
        assert_eq!(a1, v, "li round-trip mismatch for {lit} (expected 0x{v:08X}, got 0x{a1:08X})");
    }
}

#[test]
fn math_invariant_all_31_isa_ops_and_x0_immutability() {
    let check_a1 = |insn: &str, init: &[(u8, u32)], expected: u32| {
        let mut prog = String::new();
        for &(reg, val) in init {
            prog.push_str(&format!("li x{reg}, 0x{val:X}\n"));
        }
        prog.push_str(insn);
        prog.push('\n');
        prog.push_str(&format!("li a0, 0x{BOOT_MAGIC:X}\necall\n"));
        let code = assemble(&prog).unwrap_or_else(|e| panic!("assemble '{insn}': {}", e.message));
        let tr = run_traced(&code, E, E, None, 64);
        let mut regs = [0_u32; 32];
        for step in &tr.trace {
            for ch in &step.changed_regs {
                assert_ne!(ch.reg, 0);
                regs[usize::from(ch.reg)] = ch.after;
            }
        }
        assert_eq!(regs[11], expected, "op '{insn}' got 0x{:08X}, expected 0x{expected:08X}", regs[11]);
    };

    // R-type edge cases (including wrapping, signed/unsigned, shift masking & 31)
    check_a1("add a1, t0, t1", &[(5, 0xFFFF_FFFF), (6, 2)], 1);
    check_a1("sub a1, t0, t1", &[(5, 0), (6, 1)], 0xFFFF_FFFF);
    check_a1("and a1, t0, t1", &[(5, 0xF0F0_AA55), (6, 0x0FF0_00FF)], 0x00F0_0055);
    check_a1("or a1, t0, t1", &[(5, 0xF000_0001), (6, 0x0000_0F10)], 0xF000_0F11);
    check_a1("xor a1, t0, t1", &[(5, 0xAAAA_5555), (6, 0xFFFF_FFFF)], 0x5555_AAAA);
    check_a1("sll a1, t0, t1", &[(5, 1), (6, 33)], 2); // shift mask & 31
    check_a1("srl a1, t0, t1", &[(5, 0x8000_0000), (6, 33)], 0x4000_0000);
    check_a1("sra a1, t0, t1", &[(5, 0x8000_0000), (6, 33)], 0xC000_0000);
    check_a1("slt a1, t0, t1", &[(5, 0x8000_0000), (6, 1)], 1);
    check_a1("sltu a1, t0, t1", &[(5, 0x8000_0000), (6, 1)], 0);

    // I-type edge cases
    check_a1("addi a1, t0, -2048", &[(5, 100)], 100_u32.wrapping_sub(2048));
    check_a1("andi a1, t0, -1", &[(5, 0x1234_5678)], 0x1234_5678);
    check_a1("ori a1, t0, -2048", &[(5, 1)], 0xFFFF_F801);
    check_a1("xori a1, t0, -1", &[(5, 0x1234_5678)], !0x1234_5678);
    check_a1("slti a1, t0, 1", &[(5, 0xFFFF_FFFF)], 1);
    check_a1("sltiu a1, t0, 1", &[(5, 0xFFFF_FFFF)], 0);
    check_a1("slli a1, t0, 31", &[(5, 1)], 0x8000_0000);
    check_a1("srli a1, t0, 31", &[(5, 0x8000_0000)], 1);
    check_a1("srai a1, t0, 31", &[(5, 0x8000_0000)], 0xFFFF_FFFF);
    check_a1("lui a1, 0xABCDE", &[], 0xABCD_E000);

    // Memory round-trip + crashes on unaligned & OOB
    check_a1("sw t0, 32(s0)\nlw a1, 32(s0)", &[(8, 0x2000), (5, 0xDEAD_BEEF)], 0xDEAD_BEEF);
    for bad_addr in [0x2001_u32, 0x2002, 0x2003, 0x1FFC, 0x3000, 0xFFFF_FFFC] {
        let src = format!("li s0, 0x{bad_addr:X}\nlw a1, 0(s0)\nli a0, 0x{BOOT_MAGIC:X}\necall\n");
        let code = assemble(&src).unwrap_or_else(|e| panic!("{}", e.message));
        assert_eq!(run(&code, E, E, None, 32).0, Outcome::Crash, "expected CRASH for addr 0x{bad_addr:X}");
    }

    // All 6 branches (taken + signed/unsigned distinction)
    for (op, a, b, expect_taken) in [
        ("beq", 7_u32, 7_u32, true),
        ("beq", 7, 8, false),
        ("bne", 7, 8, true),
        ("bne", 7, 7, false),
        ("blt", 0x8000_0000, 1, true),
        ("blt", 1, 0x8000_0000, false),
        ("bge", 1, 0x8000_0000, true),
        ("bge", 0x8000_0000, 1, false),
        ("bltu", 0x8000_0000, 1, false),
        ("bltu", 1, 0x8000_0000, true),
        ("bgeu", 0x8000_0000, 1, true),
        ("bgeu", 1, 0x8000_0000, false),
    ] {
        let src = format!(
            "li t0, 0x{a:X}\nli t1, 0x{b:X}\n{op} t0, t1, taken\nli a0, 0x{REJECT_MAGIC:X}\necall\ntaken:\nli a0, 0x{BOOT_MAGIC:X}\necall\n"
        );
        let code = assemble(&src).unwrap_or_else(|e| panic!("{}", e.message));
        let want = if expect_taken { Outcome::Boot } else { Outcome::Reject };
        assert_eq!(run(&code, E, E, None, 32).0, want, "branch {op} failed");
    }

    // jal, jalr (clears bit 0, rd == rs1 preserves old rs1 for target, misaligned target crashes)
    let jal_src = format!(
        "jal ra, tgt\nli a0, 0x{REJECT_MAGIC:X}\necall\ntgt:\nli a0, 0x{BOOT_MAGIC:X}\necall\n"
    );
    let jal_code = assemble(&jal_src).unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(run(&jal_code, E, E, None, 32).0, Outcome::Boot);

    // PC 0: addi t0, x0, 13; PC 4: jalr t0, t0, 0 (old t0=13 -> target 12, writes t0=8)
    // PC 8: nop; PC 12..16: li a0, REJECT_MAGIC; PC 20: ecall
    let jalr_same_reg = format!(
        "li t0, 13\njalr t0, t0, 0\nnop\nli a0, 0x{REJECT_MAGIC:X}\necall\nli a0, 0x{BOOT_MAGIC:X}\necall\n"
    );
    let jr_code = assemble(&jalr_same_reg).unwrap_or_else(|e| panic!("{}", e.message));
    let jr_tr = run_traced(&jr_code, E, E, None, 32);
    assert_eq!(jr_tr.outcome, Outcome::Reject);
    let link_val = jr_tr
        .trace
        .iter()
        .find(|s| s.pc == 4)
        .and_then(|s| s.changed_regs.iter().find(|c| c.reg == 5))
        .map(|c| c.after);
    assert_eq!(link_val, Some(8));

    let jalr_misaligned = "li t0, 2\njalr x0, t0, 0\n";
    let jm_code = assemble(jalr_misaligned).unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(run(&jm_code, E, E, None, 16).0, Outcome::Crash);

    // ecall unknown magic -> CRASH
    let (ec_out, _) = eval_single_insn("li a0, 0x1234\necall", &[]);
    assert_eq!(ec_out, Outcome::Crash);

    // x0 immutability across writeback ops
    let x0_prog = format!(
        "li zero, 0x12345678\naddi x0, x0, 1\nadd zero, sp, sp\nlui x0, 0xFFFFF\nlw zero, 0(s0)\njal x0, ok\nok:\nbnez x0, bad\nli a0, 0x{BOOT_MAGIC:X}\necall\nbad:\nli a0, 0x{REJECT_MAGIC:X}\necall\n"
    );
    let x0_code = assemble(&format!("li s0, 0x2000\n{x0_prog}")).unwrap_or_else(|e| panic!("{}", e.message));
    let x0_tr = run_traced(&x0_code, E, E, None, 64);
    assert_eq!(x0_tr.outcome, Outcome::Boot);
    for step in &x0_tr.trace {
        for ch in &step.changed_regs {
            assert_ne!(ch.reg, 0);
        }
    }
}

#[test]
fn math_invariant_conservation_replay_and_chunk_equivalence() {
    let code = assemble(VULN).unwrap_or_else(|e| panic!("{}", e.message));
    for &include_flips in &[false, true] {
        for &vec in &[VEC_A, VEC_B] {
            let full = search_vector(&code, vec, include_flips);
            let sum = full.counts.boot + full.counts.reject + full.counts.crash + full.counts.hang;
            assert_eq!(sum, full.runs);
            let expected_runs = if include_flips { full.t * 993 } else { full.t };
            assert_eq!(full.runs, expected_runs);
            assert_eq!(full.skip_bypasses + full.flip_bypasses, full.counts.boot);

            // Replay soundness: every reported bypass must genuinely reproduce BOOT at exact step count
            let limit = full.t * 4 + 64;
            for b in &full.bypasses {
                let tr = run_traced(&code, vec, E, Some(b.fault), limit);
                assert_eq!(tr.outcome, Outcome::Boot);
                assert_eq!(tr.steps, b.steps);
            }

            // Chunk equivalence across multiple chunk sizes
            for &chunk_sz in &[1_usize, 2, 3, 6, 7, 13, 42, 100] {
                let mut counts = OutcomeCounts::default();
                let mut runs = 0_usize;
                let mut skip = 0_usize;
                let mut flip = 0_usize;
                let mut bypasses = Vec::new();
                let mut t = 0_usize;
                while t < full.t {
                    let rem = MAX_BYPASSES_REPORTED.saturating_sub(bypasses.len());
                    let c = search_vector_range(&code, vec, include_flips, t, t + chunk_sz, full.t, rem);
                    counts.merge(c.counts);
                    runs += c.runs;
                    skip += c.skip_bypasses;
                    flip += c.flip_bypasses;
                    bypasses.extend(c.bypasses);
                    t += chunk_sz;
                }
                assert_eq!(runs, full.runs);
                assert_eq!(counts, full.counts);
                assert_eq!(skip, full.skip_bypasses);
                assert_eq!(flip, full.flip_bypasses);
                assert_eq!(bypasses, full.bypasses);
            }
        }
    }
}

#[test]
fn negative_security_and_boundary_suite() {
    // Exact MAX_INSTRUCTIONS (200) allowed; 201 rejected
    let ok200 = "nop\n".repeat(MAX_INSTRUCTIONS);
    assert_eq!(assemble(&ok200).unwrap_or_else(|e| panic!("{}", e.message)).len(), MAX_INSTRUCTIONS);

    let bad201 = "nop\n".repeat(MAX_INSTRUCTIONS + 1);
    assert_eq!(assemble(&bad201).expect_err("expected limit error").line, MAX_INSTRUCTIONS + 1);

    // Pseudo-op expansion boundary: 199 nops + 2-insn `li` = 201 -> error on line 200
    let mut bad_expand = "nop\n".repeat(MAX_INSTRUCTIONS - 1);
    bad_expand.push_str("li a0, 0x3CA5965A\n");
    assert_eq!(assemble(&bad_expand).expect_err("expected expansion overflow").line, MAX_INSTRUCTIONS);

    // Always-boot fails all 129 INVALID checks
    let always_boot = assemble(&format!("li a0, 0x{BOOT_MAGIC:X}\necall\n"))
        .unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(functional_failures(&always_boot).len(), 129);

    // Always-reject fails all 6 VALID checks
    let always_reject = assemble(&format!("li a0, 0x{REJECT_MAGIC:X}\necall\n"))
        .unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(functional_failures(&always_reject).len(), 6);

    // Checking only words 0..2 misses all 32 single-bit flips of word 3
    let miss_w3 = format!(
        "li s0, 0x2000\nli s1, 0x2010\n\
         lw t0, 0(s0)\nlw t1, 0(s1)\nxor t2, t0, t1\n\
         lw t0, 4(s0)\nlw t1, 4(s1)\nxor t3, t0, t1\nor t2, t2, t3\n\
         lw t0, 8(s0)\nlw t1, 8(s1)\nxor t3, t0, t1\nor t2, t2, t3\n\
         bnez t2, r\nli a0, 0x{BOOT_MAGIC:X}\necall\nr:\nli a0, 0x{REJECT_MAGIC:X}\necall\n"
    );
    let miss_w3_code = assemble(&miss_w3).unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(functional_failures(&miss_w3_code).len(), 32);

    // Masking off bit 7 of word 2 misses exactly 1 single-bit INVALID check
    let mask_b7 = format!(
        "li s0, 0x2000\nli s1, 0x2010\n\
         lw t0, 0(s0)\nlw t1, 0(s1)\nxor t2, t0, t1\n\
         lw t0, 4(s0)\nlw t1, 4(s1)\nxor t3, t0, t1\nor t2, t2, t3\n\
         lw t0, 8(s0)\nlw t1, 8(s1)\nxor t3, t0, t1\nandi t3, t3, -129\nor t2, t2, t3\n\
         lw t0, 12(s0)\nlw t1, 12(s1)\nxor t3, t0, t1\nor t2, t2, t3\n\
         bnez t2, r\nli a0, 0x{BOOT_MAGIC:X}\necall\nr:\nli a0, 0x{REJECT_MAGIC:X}\necall\n"
    );
    let mask_b7_code = assemble(&mask_b7).unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(functional_failures(&mask_b7_code).len(), 1);

    // Infinite loop hits 500-step HANG limit on all 135 functional vectors
    let inf = assemble("L:\nj L\n").unwrap_or_else(|e| panic!("{}", e.message));
    let inf_fails = functional_failures(&inf);
    assert_eq!(inf_fails.len(), 135);
    assert!(inf_fails.iter().all(|f| f.got == Outcome::Hang && f.steps == FUNCTIONAL_STEP_LIMIT));

    // Invalid levels return InputError
    for bad_lvl in [0_u8, 4, 255] {
        let err = check(VULN, bad_lvl).expect_err("expected invalid level error");
        assert_eq!(err.line, 1);
    }
}
