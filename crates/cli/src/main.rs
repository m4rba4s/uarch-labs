//! CLI runner for uarch-labs oracle verification.

use std::process::ExitCode;

use glitch_core::programs::{HARD, NAIVE, SHARED, VULN};
use glitch_core::{assemble, functional_failures, search_vector, VEC_A, VEC_B};

struct Expected {
    name: &'static str,
    src: &'static str,
    size: usize,
    vec_name: &'static str,
    vec: [u32; 4],
    t: usize,
    runs: usize,
    skip: usize,
    flip: usize,
    boot: usize,
    reject: usize,
    crash: usize,
    hang: usize,
}

fn run_glitch_oracle() -> ExitCode {
    let cases = [
        Expected {
            name: "vuln",
            src: VULN,
            size: 21,
            vec_name: "A",
            vec: VEC_A,
            t: 42,
            runs: 41_706,
            skip: 2,
            flip: 11,
            boot: 13,
            reject: 39_412,
            crash: 1_389,
            hang: 892,
        },
        Expected {
            name: "vuln",
            src: VULN,
            size: 21,
            vec_name: "B",
            vec: VEC_B,
            t: 42,
            runs: 41_706,
            skip: 7,
            flip: 633,
            boot: 640,
            reject: 38_785,
            crash: 1_389,
            hang: 892,
        },
        Expected {
            name: "naive_double_branch",
            src: NAIVE,
            size: 22,
            vec_name: "A",
            vec: VEC_A,
            t: 42,
            runs: 41_706,
            skip: 1,
            flip: 11,
            boot: 12,
            reject: 39_413,
            crash: 1_389,
            hang: 892,
        },
        Expected {
            name: "naive_double_branch",
            src: NAIVE,
            size: 22,
            vec_name: "B",
            vec: VEC_B,
            t: 42,
            runs: 41_706,
            skip: 6,
            flip: 633,
            boot: 639,
            reject: 38_786,
            crash: 1_389,
            hang: 892,
        },
        Expected {
            name: "two_pass_shared_ptrs",
            src: SHARED,
            size: 43,
            vec_name: "A",
            vec: VEC_A,
            t: 23,
            runs: 22_839,
            skip: 1,
            flip: 5,
            boot: 6,
            reject: 22_104,
            crash: 729,
            hang: 0,
        },
        Expected {
            name: "two_pass_shared_ptrs",
            src: SHARED,
            size: 43,
            vec_name: "B",
            vec: VEC_B,
            t: 23,
            runs: 22_839,
            skip: 1,
            flip: 21,
            boot: 22,
            reject: 22_088,
            crash: 729,
            hang: 0,
        },
        Expected {
            name: "hardened",
            src: HARD,
            size: 46,
            vec_name: "A",
            vec: VEC_A,
            t: 23,
            runs: 22_839,
            skip: 0,
            flip: 0,
            boot: 0,
            reject: 22_110,
            crash: 729,
            hang: 0,
        },
        Expected {
            name: "hardened",
            src: HARD,
            size: 46,
            vec_name: "B",
            vec: VEC_B,
            t: 23,
            runs: 22_839,
            skip: 0,
            flip: 0,
            boot: 0,
            reject: 22_110,
            crash: 729,
            hang: 0,
        },
    ];

    println!(
        "{:<22} {:>4} {:>4} {:>3} {:>3} {:>6} {:>4} {:>4} {:>5} {:>6} {:>5} {:>4}  STATUS",
        "PROGRAM", "SIZE", "FUNC", "VEC", "T", "RUNS", "SKIP", "FLIP", "BOOT", "REJECT", "CRASH", "HANG"
    );
    let mut mismatches = 0_usize;

    for exp in cases {
        let code = match assemble(exp.src) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("assemble {} failed at line {}: {}", exp.name, err.line, err.message);
                return ExitCode::FAILURE;
            }
        };
        let func_fail = functional_failures(&code).len();
        let res = search_vector(&code, exp.vec, true);
        let ok = code.len() == exp.size
            && func_fail == 0
            && res.t == exp.t
            && res.runs == exp.runs
            && res.skip_bypasses == exp.skip
            && res.flip_bypasses == exp.flip
            && res.counts.boot == exp.boot
            && res.counts.reject == exp.reject
            && res.counts.crash == exp.crash
            && res.counts.hang == exp.hang;
        if !ok {
            mismatches += 1;
        }
        println!(
            "{:<22} {:>4} {:>4} {:>3} {:>3} {:>6} {:>4} {:>4} {:>5} {:>6} {:>5} {:>4}  {}",
            exp.name,
            code.len(),
            func_fail,
            exp.vec_name,
            res.t,
            res.runs,
            res.skip_bypasses,
            res.flip_bypasses,
            res.counts.boot,
            res.counts.reject,
            res.counts.crash,
            res.counts.hang,
            if ok { "OK" } else { "MISMATCH" }
        );
    }

    if mismatches > 0 {
        eprintln!("Glitch Arena oracle check FAILED ({mismatches} mismatch(es)).");
        return ExitCode::FAILURE;
    }
    println!("Glitch Arena oracle check PASSED (8/8 exact matches with reference/glitch.py).");
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("glitch") => run_glitch_oracle(),
        Some(other) => {
            eprintln!("unknown subcommand '{other}' (available: glitch | barrier | jit)");
            ExitCode::FAILURE
        }
        None => {
            println!(
                "uarch-labs CLI — available subcommands: {} | {} | {}",
                glitch_core::LAB_ID,
                barrier_core::LAB_ID,
                jit_core::LAB_ID
            );
            ExitCode::SUCCESS
        }
    }
}
