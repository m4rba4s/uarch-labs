#!/usr/bin/env python3
"""Cross-language differential verifier: reference/jit.py vs Rust uarch-cli jit-eval."""
import json
import os
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "reference"))
import jit  # noqa: E402

CLI_BIN = os.path.join(ROOT, "target", "release", "uarch-cli")

BOUNDARY_U64 = [
    0,
    1,
    2,
    3,
    7,
    31,
    32,
    33,
    63,
    64,
    0x7F,
    0x80,
    0xFF,
    0x7FFF,
    0x8000,
    0x7FFFFFFF,
    0x80000000,
    0xFFFFFFFF,
    0x100000000,
    0x100000005,
    0x7FFFFFFFFFFFFFFF,
    0x8000000000000000,
    0xFFFFFFFF80000000,
    0xFFFFFFFFFFFFFFFF,
]

BOUNDARY_I32 = [0, 1, -1, 31, 32, 63, 64, 0x7FFFFFFF, -0x80000000, 0x80, 0x8000]
MOVSX_NAMES = list(jit.MOVSX.keys())


def fmt_regs(regs):
    return [f"0x{(v & jit.M64):016x}" for v in regs]


def random_regs(rng):
    out = []
    for _ in range(11):
        if rng.randrange(3) == 0:
            out.append(rng.choice(BOUNDARY_U64))
        else:
            out.append(rng.getrandbits(64))
    return out


def gen_random_bpf(rng):
    n = rng.randint(2, 18)
    lines = []
    for idx in range(n):
        dst = rng.randrange(10)
        # Ensure every op class appears regularly across the 400 programs
        if idx < 2 and rng.randrange(3) == 0:
            op = "lddw"
        else:
            roll = rng.randrange(21)
            if roll == 0:
                op = "lddw"
            elif roll <= 5:
                op = MOVSX_NAMES[roll - 1]
            else:
                op = rng.choice(jit.ALU)

        if op == "lddw":
            val = rng.choice(BOUNDARY_U64) if rng.randrange(2) == 0 else rng.getrandbits(64)
            lines.append(f"lddw r{dst}, 0x{val:x}")
        elif op in jit.MOVSX:
            src = rng.randrange(11)  # include r10 reads
            lines.append(f"{op} r{dst}, r{src}")
        else:
            mn = f"{op}32" if rng.randrange(2) == 0 else op
            if op == "neg":
                lines.append(f"{mn} r{dst}")
            elif rng.randrange(3) != 0:
                src = rng.randrange(11)  # include r10 reads
                lines.append(f"{mn} r{dst}, r{src}")
            else:
                imm = (
                    rng.choice(BOUNDARY_I32)
                    if rng.randrange(2) == 0
                    else rng.randint(-0x80000000, 0x7FFFFFFF)
                )
                lines.append(f"{mn} r{dst}, {imm}")
    return "; ".join(lines)


def main() -> int:
    if not os.path.exists(CLI_BIN):
        print(f"ERROR: missing {CLI_BIN}", file=sys.stderr)
        return 2

    rng = random.Random(20261226)
    good = jit.rules()
    mut_map = {}
    mut_ids = []
    for lid, key, rule, wit in jit.MUTANTS:
        rset = dict(good)
        rset[key] = rule
        mut_map[lid] = (key, rset, wit)
        mut_ids.append(lid)

    programs = [(f"WITNESS_{lid}", wit, lid) for lid, (_, _, wit) in mut_map.items()]
    for i in range(400):
        programs.append((f"RAND_{i}", gen_random_bpf(rng), rng.choice(mut_ids)))

    cases = []
    for name, src, mut_id in programs:
        prog = jit.parse(src)
        rand_init = random_regs(rng)
        specs = [
            (f"{name}/good", src, None, list(jit.INIT), good),
            (f"{name}/{mut_id}/init", src, mut_id, list(jit.INIT), mut_map[mut_id][1]),
            (f"{name}/{mut_id}/rand", src, mut_id, rand_init, mut_map[mut_id][1]),
        ]
        for label, s, lvl, init_regs, rset in specs:
            py_interp, py_jit = jit.outcome(prog, rset, init_regs)
            py_jit_json = (
                {"kind": "trap", "value": py_jit}
                if isinstance(py_jit, str)
                else {"kind": "regs", "value": fmt_regs(py_jit)}
            )
            cases.append({
                "label": label,
                "source": s,
                "level": lvl,
                "init_regs": fmt_regs(init_regs),
                "py_interp": fmt_regs(py_interp),
                "py_jit": py_jit_json,
            })

    payload_lines = [
        json.dumps({
            "source": c["source"],
            "level": c["level"],
            "init_regs": c["init_regs"],
        })
        for c in cases
    ]

    proc = subprocess.Popen(
        [CLI_BIN, "jit-eval"],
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
    traps = 0
    divergences = 0
    for idx, (c, line) in enumerate(zip(cases, out_lines)):
        resp = json.loads(line)
        if c["py_jit"]["kind"] == "trap":
            traps += 1
        if c["py_jit"]["kind"] != "regs" or c["py_jit"]["value"] != c["py_interp"]:
            divergences += 1
        ok = (
            resp.get("ok") is True
            and resp.get("interp") == c["py_interp"]
            and resp.get("jit") == c["py_jit"]
        )
        if not ok:
            mismatches += 1
            print(f"MISMATCH #{mismatches} case={idx} ({c['label']}):")
            print(f"  source={c['source']}")
            print(f"  py_interp={c['py_interp']}")
            print(f"  rs_interp={resp.get('interp')}")
            print(f"  py_jit   ={c['py_jit']}")
            print(f"  rs_jit   ={resp.get('jit')}")
            print(f"  rs_err   ={resp.get('error')}")
            if mismatches >= 5:
                break

    if mismatches or proc.returncode != 0:
        if stderr_text:
            print(stderr_text, file=sys.stderr)
        print(f"JIT DIFF FAILED: mismatches={mismatches} rc={proc.returncode}")
        return 1

    print(
        f"JIT DIFF PASSED: {len(programs)} programs x 3 evals = {len(cases)}/{len(cases)} exact matches "
        f"(divergences={divergences}, traps={traps})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
