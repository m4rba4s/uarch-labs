#!/usr/bin/env python3
"""Cross-language differential verifier: reference/barrier.py vs Rust uarch-cli barrier-eval."""
import json
import os
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "reference"))
import barrier  # noqa: E402

CLI_BIN = os.path.join(ROOT, "target", "release", "uarch-cli")


def py_op_to_json(op):
    kind = op[0]
    if kind == "ld":
        return {"op": "load", "reg": op[1], "addr": op[2], "acq": bool(op[3])}
    if kind == "st":
        val = (
            {"kind": "reg", "value": op[2]}
            if isinstance(op[2], str)
            else {"kind": "imm", "value": int(op[2])}
        )
        return {"op": "store", "addr": op[1], "val": val, "rel": bool(op[3])}
    if kind == "f":
        return {"op": "fence", "kind": op[1]}
    if kind == "req":
        rhs = (
            {"kind": "reg", "value": op[3]}
            if isinstance(op[3], str)
            else {"kind": "imm", "value": int(op[3])}
        )
        return {"op": "req", "reg": op[1], "cmp": op[2], "rhs": rhs}
    raise ValueError(f"unknown op: {op}")


def annotate_py_thread(base, rng):
    out = []
    for idx, op in enumerate(base):
        if idx > 0 and rng.randrange(5) == 0:
            out.append(barrier.F(rng.choice(["st", "ld", "sy"])))
        if op[0] in ("ld", "st") and rng.randrange(4) == 0:
            out.append(op[:3] + (True,))
        else:
            out.append(op)
    return out


def gen_random_program(rng):
    addr_pool = ["x", "y", "z"]
    num_addrs = rng.choice([2, 3])
    addrs = addr_pool[:num_addrs]
    init = {a: rng.randint(-1, 1) for a in addrs}
    num_threads = rng.choice([2, 2, 3])
    threads = []
    for _ in range(num_threads):
        n_ops = 2 if num_threads == 3 else rng.randint(2, 4)
        defined = []
        prog = []
        for step in range(n_ops):
            kind = rng.randrange(5)
            addr = rng.choice(addrs)
            if kind == 0:
                reg = "r1" if step % 2 == 0 else "r2"
                prog.append(barrier.LD(reg, addr, rng.randrange(4) == 0))
                if reg not in defined:
                    defined.append(reg)
            elif kind == 1:
                if defined and rng.randrange(3) == 0:
                    val = rng.choice(defined)
                else:
                    val = rng.randint(-2, 3)
                prog.append(barrier.ST(addr, val, rng.randrange(4) == 0))
            elif kind == 2:
                prog.append(barrier.F(rng.choice(["st", "ld", "sy"])))
            elif kind == 3 and defined:
                r = rng.choice(defined)
                cmp_op = rng.choice(["==", "!=", ">=", "even"])
                if len(defined) >= 2 and rng.randrange(3) == 0:
                    rhs = rng.choice(defined)
                else:
                    rhs = rng.randint(-2, 3)
                prog.append(barrier.REQ(r, cmp_op, rhs))
            else:
                prog.append(barrier.ST(addr, rng.randint(-2, 3), rng.randrange(5) == 0))
        threads.append(prog)
    return init, threads


def normalize_py_finals(finals, addrs):
    sorted_addrs = sorted(addrs)
    items = []
    for ab, regs, mem in finals.keys():
        items.append({
            "aborted": list(ab),
            "regs": sorted([[t, name, int(val)] for (t, name), val in regs]),
            "mem": [[a, int(v)] for a, v in zip(sorted_addrs, mem)],
        })
    items.sort(key=lambda obj: json.dumps(obj, sort_keys=True))
    return items


def normalize_rs_canonical(canonical):
    items = []
    for entry in canonical:
        items.append({
            "aborted": list(entry["aborted"]),
            "regs": sorted([[int(t), str(name), int(val)] for t, name, val in entry["regs"]]),
            "mem": [[str(a), int(v)] for a, v in entry["mem"]],
        })
    items.sort(key=lambda obj: json.dumps(obj, sort_keys=True))
    return items


def main() -> int:
    if not os.path.exists(CLI_BIN):
        print(f"ERROR: missing {CLI_BIN}", file=sys.stderr)
        return 2

    rng = random.Random(20261226)
    configs = []

    # 4 built-in levels unannotated
    for name, spec in barrier.LEVELS.items():
        configs.append((f"LEVEL_{name}", spec["init"], spec["threads"]))

    # 20 randomly annotated variants of built-in levels
    level_names = list(barrier.LEVELS.keys())
    for i in range(20):
        name = level_names[i % len(level_names)]
        spec = barrier.LEVELS[name]
        ann_threads = [annotate_py_thread(t, rng) for t in spec["threads"]]
        configs.append((f"ANN_{name}_{i}", spec["init"], ann_threads))

    # 200 diverse random programs
    for i in range(200):
        init, threads = gen_random_program(rng)
        configs.append((f"RAND_{i}", init, threads))

    cases = []
    for name, init, threads in configs:
        for model in ("SC", "TSO", "WEAK"):
            finals, states = barrier.explore(model, threads, init)
            cases.append({
                "name": name,
                "model": model,
                "init": init,
                "threads": threads,
                "py_states": states,
                "py_outcomes": len(finals),
                "py_canonical": normalize_py_finals(finals, init.keys()),
            })

    payload_lines = [
        json.dumps({
            "model": c["model"],
            "init": c["init"],
            "threads": [[py_op_to_json(op) for op in t] for t in c["threads"]],
            "max_states": 2_000_000,
        })
        for c in cases
    ]

    proc = subprocess.Popen(
        [CLI_BIN, "barrier-eval"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stdout_text, stderr_text = proc.communicate(input="\n".join(payload_lines) + "\n")
    out_lines = [ln for ln in stdout_text.splitlines() if ln.strip()]

    if len(out_lines) != len(cases):
        print(f"ERROR: expected {len(cases)} output lines, got {len(out_lines)}", file=sys.stderr)
        if stderr_text:
            print(stderr_text, file=sys.stderr)
        return 1

    mismatches = 0
    for idx, (c, line) in enumerate(zip(cases, out_lines)):
        resp = json.loads(line)
        rs_canon = normalize_rs_canonical(resp.get("canonical", [])) if resp.get("ok") else None
        ok = (
            resp.get("ok") is True
            and resp.get("truncated") is False
            and resp.get("states") == c["py_states"]
            and resp.get("outcomes") == c["py_outcomes"]
            and rs_canon == c["py_canonical"]
        )
        if not ok:
            mismatches += 1
            print(f"MISMATCH #{mismatches} case={idx} ({c['name']} {c['model']}):")
            print(f"  init={c['init']} threads={c['threads']}")
            print(f"  py: states={c['py_states']} outcomes={c['py_outcomes']}")
            print(f"  rs: ok={resp.get('ok')} states={resp.get('states')} outcomes={resp.get('outcomes')} err={resp.get('error')}")
            if mismatches >= 5:
                break

    if mismatches or proc.returncode != 0:
        if stderr_text:
            print(stderr_text, file=sys.stderr)
        print(f"DIFF FAILED: mismatches={mismatches} rc={proc.returncode}")
        return 1

    print(
        f"BARRIER DIFF PASSED: {len(configs)} programs x 3 models = {len(cases)}/{len(cases)} exact matches "
        f"(states, outcomes, full canonical outcome sets)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
