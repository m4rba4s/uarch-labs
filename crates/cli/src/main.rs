//! CLI runner for uarch-labs oracle verification.

use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::time::Instant;

use barrier_core::{
    check_level, explore, run_litmus_suite, solve_par, HighOp, LevelId, Model, DEFAULT_MAX_STATES,
};
use jit_core::{
    check_rule, default_rules, evaluate_program, mutant_rules, mutant_spec, parse_bpf,
    verify_attack, JitExecOutcome, LevelId as JitLevelId, INIT as JIT_INIT,
};
use glitch_core::programs::{HARD, NAIVE, SHARED, VULN};
use glitch_core::{
    assemble, check, functional_failures, run, run_traced, search_vector, Fault,
    FUNCTIONAL_STEP_LIMIT, VEC_A, VEC_B,
};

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

fn parse_u32_vec4(val: &serde_json::Value) -> Option<[u32; 4]> {
    let arr = val.as_array()?;
    if arr.len() != 4 {
        return None;
    }
    let mut out = [0_u32; 4];
    for (i, item) in arr.iter().enumerate() {
        out[i] = u32::try_from(item.as_u64()?).ok()?;
    }
    Some(out)
}

fn run_glitch_eval() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("stdin read error: {e}");
                return ExitCode::FAILURE;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<serde_json::Value>(&line) {
            Err(e) => serde_json::json!({"ok": false, "error": format!("invalid json: {e}")}),
            Ok(req) => {
                let src = req.get("source").and_then(|v| v.as_str()).unwrap_or("");
                let computed = req.get("computed").and_then(parse_u32_vec4);
                let expected = req.get("expected").and_then(parse_u32_vec4);
                let limit = req
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize)
                    .unwrap_or(FUNCTIONAL_STEP_LIMIT);
                let fault: Result<Option<Fault>, serde_json::Error> = match req.get("fault") {
                    None | Some(serde_json::Value::Null) => Ok(None),
                    Some(fv) => serde_json::from_value::<Fault>(fv.clone()).map(Some),
                };

                match (computed, expected, fault) {
                    (Some(c), Some(e), Ok(f)) => match assemble(src) {
                        Err(err) => serde_json::json!({
                            "ok": false,
                            "error": format!("line {}: {}", err.line, err.message)
                        }),
                        Ok(code) => {
                            let (fast_out, fast_steps) = run(&code, c, e, f, limit);
                            let tr = run_traced(&code, c, e, f, limit);
                            if (fast_out, fast_steps) != (tr.outcome, tr.steps) {
                                serde_json::json!({
                                    "ok": false,
                                    "error": format!(
                                        "run/run_traced mismatch: ({fast_out:?}, {fast_steps}) vs ({:?}, {})",
                                        tr.outcome, tr.steps
                                    )
                                })
                            } else {
                                serde_json::json!({
                                    "ok": true,
                                    "size": code.len(),
                                    "outcome": fast_out,
                                    "steps": fast_steps
                                })
                            }
                        }
                    },
                    _ => serde_json::json!({"ok": false, "error": "invalid eval payload"}),
                }
            }
        };

        if writeln!(out, "{resp}").is_err() {
            return ExitCode::FAILURE;
        }
    }
    if out.flush().is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_glitch_bench() -> ExitCode {
    let cases = [
        ("VULN_L3", VULN, 83_412_usize, 9_usize, 644_usize),
        ("HARD_L3", HARD, 45_678_usize, 0_usize, 0_usize),
    ];

    println!("{:<10} {:>8} {:>10} {:>14}  STATUS", "CASE", "RUNS", "TIME_MS", "RUNS_PER_SEC");
    for (name, src, exp_runs, exp_skip, exp_flip) in cases {
        let t0 = Instant::now();
        let res = match check(src, 3) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{name} check failed: {}:{}", e.line, e.message);
                return ExitCode::FAILURE;
            }
        };
        let elapsed = t0.elapsed();
        let secs = elapsed.as_secs_f64();
        let rps = if secs > 0.0 {
            (res.runs as f64) / secs
        } else {
            0.0
        };
        let ok = res.passed_functional
            && res.runs == exp_runs
            && res.skip_bypasses == exp_skip
            && res.flip_bypasses == exp_flip;
        println!(
            "{:<10} {:>8} {:>10.2} {:>14.0}  {}",
            name,
            res.runs,
            secs * 1000.0,
            rps,
            if ok { "OK" } else { "MISMATCH" }
        );
        if !ok {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn run_barrier_oracle() -> ExitCode {
    let level_cases = [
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

    println!("{:<8} {:<4} {:>6} {:>4} {:>8} {:>8} {:>5}  STATUS", "LEVEL", "MOD", "STATES", "OUT", "VIOLATED", "CANPASS", "TRACE");
    let mut mismatches = 0_usize;
    for (level, model, exp_states, exp_out, exp_viol, exp_pass, exp_tlen) in level_cases {
        let res = match check_level(model, level, None, DEFAULT_MAX_STATES) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("barrier {} {} error: {}", level.as_str(), model.as_str(), e.message);
                return ExitCode::FAILURE;
            }
        };
        let tlen = res.counterexample.as_ref().map(|c| c.trace.len());
        let ok = res.states_explored == exp_states
            && res.outcomes == exp_out
            && res.violated == exp_viol
            && res.each_thread_can_pass == exp_pass
            && !res.truncated
            && tlen == exp_tlen;
        if !ok {
            mismatches += 1;
        }
        println!(
            "{:<8} {:<4} {:>6} {:>4} {:>8} {:>8} {:>5}  {}",
            level.as_str(),
            model.as_str(),
            res.states_explored,
            res.outcomes,
            res.violated,
            res.each_thread_can_pass,
            tlen.map_or_else(|| "-".to_owned(), |v| v.to_string()),
            if ok { "OK" } else { "MISMATCH" }
        );
    }

    println!("\n{:<8} {:<4} {:>4} {:>4}  FIRST_SOLUTION  STATUS", "LEVEL", "MOD", "PAR", "SOLS");
    let par_cases = [
        (LevelId::Mp, Model::Tso, 0_u32, 1_usize),
        (LevelId::Mp, Model::Weak, 4, 1),
        (LevelId::Sb, Model::Tso, 12, 1),
        (LevelId::Sb, Model::Weak, 8, 1),
        (LevelId::Ring, Model::Tso, 0, 1),
        (LevelId::Ring, Model::Weak, 6, 2),
        (LevelId::Seqlock, Model::Tso, 0, 1),
        (LevelId::Seqlock, Model::Weak, 10, 1),
    ];
    for (level, model, exp_par, exp_sols) in par_cases {
        let (best, sols) = solve_par(level, model, 14);
        let ok = best == Some(exp_par) && sols.len() == exp_sols;
        if !ok {
            mismatches += 1;
        }
        let first = sols
            .first()
            .map_or_else(|| "-".to_owned(), |(t0, t1)| format!("T0={t0:?} T1={t1:?}"));
        println!(
            "{:<8} {:<4} {:>4} {:>4}  {}  {}",
            level.as_str(),
            model.as_str(),
            best.map_or_else(|| "-".to_owned(), |v| v.to_string()),
            sols.len(),
            first,
            if ok { "OK" } else { "MISMATCH" }
        );
    }

    println!("\n{:<28} {:>3} {:>3}  STATUS", "LITMUS", "EXP", "GOT");
    let litmus = run_litmus_suite();
    for r in &litmus {
        if !r.passed {
            mismatches += 1;
        }
        println!(
            "{:<28} {:>3} {:>3}  {}",
            r.name,
            r.expected,
            r.got,
            if r.passed { "OK" } else { "FAIL" }
        );
    }

    if mismatches > 0 {
        eprintln!("Barrier Golf oracle check FAILED ({mismatches} mismatch(es)).");
        return ExitCode::FAILURE;
    }
    println!(
        "\nBarrier Golf oracle check PASSED (12/12 levels, 8/8 PAR, {}/{} litmus exact matches).",
        litmus.len(),
        litmus.len()
    );
    ExitCode::SUCCESS
}

fn run_barrier_eval() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("stdin read error: {e}");
                return ExitCode::FAILURE;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<serde_json::Value>(&line) {
            Err(e) => serde_json::json!({"ok": false, "error": format!("invalid json: {e}")}),
            Ok(req) => {
                let model = req
                    .get("model")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<Model>(v).ok());
                let init = req.get("init").cloned().and_then(|v| {
                    serde_json::from_value::<std::collections::BTreeMap<String, i32>>(v).ok()
                });
                let threads = req
                    .get("threads")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<Vec<Vec<HighOp>>>(v).ok());
                let max_states = req
                    .get("max_states")
                    .and_then(|v| v.as_u64())
                    .map(|v| (v as usize).min(DEFAULT_MAX_STATES))
                    .unwrap_or(DEFAULT_MAX_STATES);

                match (model, init, threads) {
                    (Some(m), Some(ini), Some(th)) => match explore(m, &th, &ini, max_states) {
                        Err(err) => serde_json::json!({
                            "ok": false,
                            "error": format!("line {}: {}", err.line, err.message)
                        }),
                        Ok(exp) => {
                            let mut canonical: Vec<serde_json::Value> = exp
                                .outcomes
                                .keys()
                                .map(|o| {
                                    let ab: Vec<bool> =
                                        o.aborted[..exp.program.num_threads()].to_vec();
                                    let mut regs: Vec<(usize, String, i32)> = o
                                        .regs
                                        .iter()
                                        .filter_map(|&(slot, val)| {
                                            exp.program
                                                .reg_slot(slot)
                                                .map(|(t, name)| (*t, name.clone(), val))
                                        })
                                        .collect();
                                    regs.sort();
                                    let mem: Vec<(String, i32)> = exp
                                        .program
                                        .addrs()
                                        .iter()
                                        .enumerate()
                                        .map(|(idx, addr)| (addr.clone(), o.mem[idx]))
                                        .collect();
                                    serde_json::json!({
                                        "aborted": ab,
                                        "regs": regs,
                                        "mem": mem,
                                    })
                                })
                                .collect();
                            canonical.sort_by_key(|v| v.to_string());
                            serde_json::json!({
                                "ok": true,
                                "states": exp.states_explored,
                                "outcomes": exp.outcomes.len(),
                                "truncated": exp.truncated,
                                "canonical": canonical,
                            })
                        }
                    },
                    _ => serde_json::json!({"ok": false, "error": "invalid barrier-eval payload"}),
                }
            }
        };

        if writeln!(out, "{resp}").is_err() {
            return ExitCode::FAILURE;
        }
    }
    if out.flush().is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_barrier_bench() -> ExitCode {
    let iters = 100_usize;
    let t0 = Instant::now();
    let mut total_states = 0_usize;
    for _ in 0..iters {
        match check_level(Model::Weak, LevelId::Seqlock, None, DEFAULT_MAX_STATES) {
            Ok(res) => {
                if res.states_explored != 1050 || !res.violated {
                    eprintln!("unexpected SEQLOCK result during benchmark");
                    return ExitCode::FAILURE;
                }
                total_states += res.states_explored;
            }
            Err(e) => {
                eprintln!("bench error: {}", e.message);
                return ExitCode::FAILURE;
            }
        }
    }
    let bfs_secs = t0.elapsed().as_secs_f64();
    let sps = if bfs_secs > 0.0 {
        (total_states as f64) / bfs_secs
    } else {
        0.0
    };
    println!(
        "{:<18} {:>8} {:>10.2} {:>14.0}  OK",
        "SEQLOCK_WEAK_x100",
        total_states,
        bfs_secs * 1000.0,
        sps
    );

    let tp = Instant::now();
    let (best, sols) = solve_par(LevelId::Seqlock, Model::Weak, 14);
    let par_ms = tp.elapsed().as_secs_f64() * 1000.0;
    let ok = best == Some(10) && sols.len() == 1;
    println!(
        "{:<18} {:>8} {:>10.2} {:>14}  {}",
        "SEQLOCK_PAR_SOLVE",
        sols.len(),
        par_ms,
        format!("PAR={}", best.map_or(0, |v| v)),
        if ok { "OK" } else { "MISMATCH" }
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_jit_oracle() -> ExitCode {
    let expected = [
        (JitLevelId::L1, "mov.32", 54_720_usize, 13_500_usize),
        (JitLevelId::L2, "arsh.32", 54_720, 9_290),
        (JitLevelId::L3, "lsh.64", 54_720, 48_310),
        (JitLevelId::L4, "div.64", 54_720, 47_079),
        (JitLevelId::L5, "mod.32", 54_720, 1_700),
        (JitLevelId::L6, "movsx8_32.32", 52_080, 15_190),
        (JitLevelId::L7, "div.32", 54_720, 4_340),
        (JitLevelId::L8, "sdiv.64", 54_720, 100),
    ];

    let good = default_rules();
    println!("rules: {}", good.len());
    println!("{:<4} {:<14} {:>7} {:>7} {:<12} {:<20}  STATUS", "LVL", "RULE", "CORPUS", "FAIL", "DIFF_REGS", "JIT_OUT");
    let mut mismatches = 0_usize;

    for (lvl, exp_key, exp_corpus, exp_fail) in expected {
        let spec = mutant_spec(lvl);
        let atk = match verify_attack(lvl, spec.witness) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("jit {} witness error: {}", lvl.as_str(), e.message);
                return ExitCode::FAILURE;
            }
        };
        let rset = mutant_rules(lvl);
        let res = match check_rule(spec.rule_key, &rset, false) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("jit {} rule check error: {}", lvl.as_str(), e.message);
                return ExitCode::FAILURE;
            }
        };
        let ok = spec.rule_key == exp_key
            && atk.passed
            && res.total == exp_corpus
            && res.failing == exp_fail;
        if !ok {
            mismatches += 1;
        }
        let jit_str = match atk.mutant_report.jit_outcome {
            JitExecOutcome::Trap(t) => format!("TRAP({t})"),
            JitExecOutcome::Regs(r) => format!("r0=0x{:016x}", r[0]),
        };
        println!(
            "{:<4} {:<14} {:>7} {:>7} {:<12} {:<20}  {}",
            lvl.as_str(),
            spec.rule_key,
            res.total,
            res.failing,
            format!("{:?}", atk.mutant_report.diff_regs),
            jit_str,
            if ok { "OK" } else { "MISMATCH" }
        );
    }

    let t0 = Instant::now();
    let mut total_cases = 0_usize;
    for key in good.keys() {
        let res = match check_rule(key, &good, true) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("good rule '{key}' error: {}", e.message);
                return ExitCode::FAILURE;
            }
        };
        if res.failing != 0 {
            mismatches += 1;
            eprintln!("good rule '{key}' FAILED: {:?}", res.first_failure);
        }
        total_cases += res.total;
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if total_cases != 1_793_040 {
        mismatches += 1;
    }
    println!(
        "correct JIT: {}/{} rules passed, total cases = {} in {:.2} ms",
        good.len(),
        good.len(),
        total_cases,
        elapsed_ms
    );

    if mismatches > 0 {
        eprintln!("JIT Liar oracle check FAILED ({mismatches} mismatch(es)).");
        return ExitCode::FAILURE;
    }
    println!("JIT Liar oracle check PASSED (35/35 rules, 8/8 mutants, 1,793,040 cases).");
    ExitCode::SUCCESS
}

fn parse_u64_hex_regs(val: &serde_json::Value) -> Option<[u64; 11]> {
    let arr = val.as_array()?;
    if arr.len() != 11 {
        return None;
    }
    let mut out = [0_u64; 11];
    for (i, item) in arr.iter().enumerate() {
        let s = item.as_str()?;
        let hex = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s);
        out[i] = u64::from_str_radix(hex, 16).ok()?;
    }
    Some(out)
}

fn fmt_u64_hex_regs(regs: &[u64; 11]) -> Vec<String> {
    regs.iter().map(|v| format!("0x{v:016x}")).collect()
}

fn run_jit_eval() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let good = default_rules();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("stdin read error: {e}");
                return ExitCode::FAILURE;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<serde_json::Value>(&line) {
            Err(e) => serde_json::json!({"ok": false, "error": format!("invalid json: {e}")}),
            Ok(req) => {
                let src = req.get("source").and_then(|v| v.as_str()).unwrap_or("");
                let init_regs = match req.get("init_regs") {
                    None | Some(serde_json::Value::Null) => Some(JIT_INIT),
                    Some(v) => parse_u64_hex_regs(v),
                };
                let rules_opt = match req.get("level") {
                    None | Some(serde_json::Value::Null) => Some(good.clone()),
                    Some(v) => v
                        .as_str()
                        .and_then(JitLevelId::from_str_id)
                        .map(mutant_rules),
                };

                match (init_regs, rules_opt) {
                    (Some(regs), Some(rset)) => match parse_bpf(src) {
                        Err(err) => serde_json::json!({
                            "ok": false,
                            "error": format!("line {}: {}", err.line, err.message)
                        }),
                        Ok(prog) => match evaluate_program(&prog, &rset, regs) {
                            Err(err) => serde_json::json!({
                                "ok": false,
                                "error": format!("line {}: {}", err.line, err.message)
                            }),
                            Ok(rep) => {
                                let jit_json = match rep.jit_outcome {
                                    JitExecOutcome::Regs(r) => serde_json::json!({
                                        "kind": "regs",
                                        "value": fmt_u64_hex_regs(&r),
                                    }),
                                    JitExecOutcome::Trap(t) => serde_json::json!({
                                        "kind": "trap",
                                        "value": t,
                                    }),
                                };
                                serde_json::json!({
                                    "ok": true,
                                    "interp": fmt_u64_hex_regs(&rep.interp_regs),
                                    "jit": jit_json,
                                })
                            }
                        },
                    },
                    _ => serde_json::json!({"ok": false, "error": "invalid jit-eval payload"}),
                }
            }
        };

        if writeln!(out, "{resp}").is_err() {
            return ExitCode::FAILURE;
        }
    }
    if out.flush().is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_jit_bench() -> ExitCode {
    let good = default_rules();
    let t0 = Instant::now();
    let mut good_cases = 0_usize;
    for key in good.keys() {
        let res = match check_rule(key, &good, true) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("jit-bench good '{key}' error: {}", e.message);
                return ExitCode::FAILURE;
            }
        };
        if res.failing != 0 {
            eprintln!("jit-bench good '{key}' FAILED: {:?}", res.first_failure);
            return ExitCode::FAILURE;
        }
        good_cases += res.total;
    }
    let good_secs = t0.elapsed().as_secs_f64();
    let good_cps = if good_secs > 0.0 {
        (good_cases as f64) / good_secs
    } else {
        0.0
    };
    let good_ok = good_cases == 1_793_040;
    println!(
        "{:<18} {:>9} {:>10.2} {:>14.0}  {}",
        "JIT_GOOD_35_RULES",
        good_cases,
        good_secs * 1000.0,
        good_cps,
        if good_ok { "OK" } else { "MISMATCH" }
    );

    let tm = Instant::now();
    let mut mut_cases = 0_usize;
    let mut mut_failing = 0_usize;
    for lvl in JitLevelId::ALL {
        let spec = mutant_spec(lvl);
        let rset = mutant_rules(lvl);
        let res = match check_rule(spec.rule_key, &rset, false) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("jit-bench mutant '{}' error: {}", lvl.as_str(), e.message);
                return ExitCode::FAILURE;
            }
        };
        mut_cases += res.total;
        mut_failing += res.failing;
    }
    let mut_secs = tm.elapsed().as_secs_f64();
    let mut_cps = if mut_secs > 0.0 {
        (mut_cases as f64) / mut_secs
    } else {
        0.0
    };
    let mut_ok = mut_cases == 435_120 && mut_failing == 139_509;
    println!(
        "{:<18} {:>9} {:>10.2} {:>14.0}  fail={}  {}",
        "JIT_MUTANTS_L1_L8",
        mut_cases,
        mut_secs * 1000.0,
        mut_cps,
        mut_failing,
        if mut_ok { "OK" } else { "MISMATCH" }
    );

    if good_ok && mut_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("glitch") => run_glitch_oracle(),
        Some("glitch-eval") => run_glitch_eval(),
        Some("glitch-bench") => run_glitch_bench(),
        Some("barrier") => run_barrier_oracle(),
        Some("barrier-eval") => run_barrier_eval(),
        Some("barrier-bench") => run_barrier_bench(),
        Some("jit") => run_jit_oracle(),
        Some("jit-eval") => run_jit_eval(),
        Some("jit-bench") => run_jit_bench(),
        Some(other) => {
            eprintln!("unknown subcommand '{other}' (available: glitch | glitch-eval | glitch-bench | barrier | barrier-eval | barrier-bench | jit | jit-eval | jit-bench)");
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
