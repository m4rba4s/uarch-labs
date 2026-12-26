#!/usr/bin/env python3
"""Cross-language differential verifier: reference/glitch.py vs Rust uarch-cli glitch-eval."""
import json
import os
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "reference"))
import glitch  # noqa: E402

CLI_BIN = os.path.join(ROOT, "target", "release", "uarch-cli")

R_OPS = ["add", "sub", "and", "or", "xor", "sll", "srl", "sra", "slt", "sltu"]
I_OPS = ["addi", "andi", "ori", "xori", "slti", "sltiu"]
S_OPS = ["slli", "srli", "srai"]
B_OPS = ["beq", "bne", "blt", "bge", "bltu", "bgeu"]
WORK_REGS = ["a0", "a1", "t0", "t1", "t2", "s0", "s1", "x5", "x8", "x10", "zero"]


def gen_program(rng: random.Random) -> str:
    n = rng.randint(5, 32)
    labels = ["L0", "L1", "L2", "L3"]
    label_pos = {idx: [] for idx in range(n)}
    for lab in labels:
        label_pos[rng.randrange(n)].append(lab)

    lines = ["li s0, 0x2000", "li s1, 0x2010"]
    for idx in range(n):
        for lab in label_pos[idx]:
            lines.append(f"{lab}:")
        kind = rng.randrange(13)
        if kind == 0:
            lines.append(f"{rng.choice(R_OPS)} {rng.choice(WORK_REGS)}, {rng.choice(WORK_REGS)}, {rng.choice(WORK_REGS)}")
        elif kind == 1:
            imm = rng.randint(-2048, 2047)
            lines.append(f"{rng.choice(I_OPS)} {rng.choice(WORK_REGS)}, {rng.choice(WORK_REGS)}, {imm}")
        elif kind == 2:
            sh = rng.randint(0, 31)
            lines.append(f"{rng.choice(S_OPS)} {rng.choice(WORK_REGS)}, {rng.choice(WORK_REGS)}, {sh}")
        elif kind == 3:
            lines.append(f"lui {rng.choice(WORK_REGS)}, {rng.randint(0, 0xFFFFF)}")
        elif kind == 4:
            op = rng.choice(["lw", "sw"])
            base = rng.choice(["s0", "s1"])
            off = rng.choice([0, 4, 8, 12, 1, -4, 2044])
            lines.append(f"{op} {rng.choice(WORK_REGS)}, {off}({base})")
        elif kind == 5:
            lines.append(f"{rng.choice(B_OPS)} {rng.choice(WORK_REGS)}, {rng.choice(WORK_REGS)}, {rng.choice(labels)}")
        elif kind == 6:
            lines.append(f"jal {rng.choice(WORK_REGS)}, {rng.choice(labels)}")
        elif kind == 7:
            lines.append(f"jalr {rng.choice(WORK_REGS)}, {rng.choice(WORK_REGS)}, {rng.randint(-32, 32)}")
        elif kind == 8:
            val = rng.choice([0, 1, 2047, 2048, 0xFFFFF800, 0xFFFFFFFF, 0x80000000, rng.getrandbits(32)])
            lines.append(f"li {rng.choice(WORK_REGS)}, 0x{val:X}")
        elif kind == 9:
            lines.append(f"mv {rng.choice(WORK_REGS)}, {rng.choice(WORK_REGS)}")
        elif kind == 10:
            lines.append(f"{rng.choice(['beqz', 'bnez'])} {rng.choice(WORK_REGS)}, {rng.choice(labels)}")
        elif kind == 11:
            lines.append("nop")
        else:
            magic = rng.choice([glitch.BOOT, glitch.REJECT])
            lines.append(f"li a0, 0x{magic:X}")
            lines.append("ecall")
    lines.append("ecall")
    return "\n".join(lines) + "\n"


def to_py_fault(fault):
    if fault is None:
        return None
    if fault["kind"] == "skip":
        return ("skip", fault["t"])
    return ("flip", fault["t"], fault["reg"], fault["bit"])


def main() -> int:
    if not os.path.exists(CLI_BIN):
        print(f"ERROR: missing {CLI_BIN}; run `cargo build --release -p uarch-cli`", file=sys.stderr)
        return 2

    rng = random.Random(20261226)
    programs = [
        ("REF_VULN", glitch.VULN),
        ("REF_NAIVE", glitch.NAIVE),
        ("REF_SHARED", glitch.SHARED),
        ("REF_HARD", glitch.HARD),
    ]
    for i in range(500):
        programs.append((f"RAND_{i}", gen_program(rng)))

    cases = []
    for name, src in programs:
        py_code = glitch.assemble(src)
        assert len(py_code) <= 200
        vec_a = [rng.getrandbits(32) for _ in range(4)]
        vec_b = [rng.getrandbits(32) for _ in range(4)]
        exp = [rng.getrandbits(32) for _ in range(4)]
        if name.startswith("REF_"):
            runs = [
                (glitch.VEC_A, glitch.E, None, 500),
                (glitch.VEC_A, glitch.E, {"kind": "skip", "t": 2}, 500),
                (glitch.VEC_A, glitch.E, {"kind": "flip", "t": 3, "reg": 9, "bit": 4}, 500),
                (glitch.VEC_B, glitch.E, {"kind": "skip", "t": 1}, 500),
            ]
        else:
            runs = [
                (vec_a, exp, None, 200),
                (vec_a, exp, {"kind": "skip", "t": rng.randint(0, 60)}, 200),
                (vec_a, exp, {"kind": "flip", "t": rng.randint(0, 60), "reg": rng.randint(1, 31), "bit": rng.randint(0, 31)}, 200),
                (vec_b, exp, {"kind": "flip", "t": rng.randint(0, 40), "reg": rng.randint(1, 31), "bit": rng.randint(0, 31)}, 200),
            ]
        for computed, expected, fault, limit in runs:
            py_out, py_steps = glitch.run(py_code, computed, expected, to_py_fault(fault), limit)
            cases.append({
                "name": name,
                "source": src,
                "computed": computed,
                "expected": expected,
                "fault": fault,
                "limit": limit,
                "py_size": len(py_code),
                "py_outcome": py_out,
                "py_steps": py_steps,
            })

    proc = subprocess.Popen(
        [CLI_BIN, "glitch-eval"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    payload_lines = [
        json.dumps(
            {
                "source": c["source"],
                "computed": c["computed"],
                "expected": c["expected"],
                "fault": c["fault"],
                "limit": c["limit"],
            }
        )
        for c in cases
    ]
    stdout_text, stderr_text = proc.communicate(input="\n".join(payload_lines) + "\n")
    out_lines = [ln for ln in stdout_text.splitlines() if ln.strip()]

    mismatches = 0
    if len(out_lines) != len(cases):
        print(
            f"ERROR: expected {len(cases)} output lines from Rust CLI, got {len(out_lines)}",
            file=sys.stderr,
        )
        if stderr_text:
            print(stderr_text, file=sys.stderr)
        return 1

    for idx, (c, line) in enumerate(zip(cases, out_lines)):
        resp = json.loads(line)
        ok = (
            resp.get("ok") is True
            and resp.get("size") == c["py_size"]
            and resp.get("outcome") == c["py_outcome"]
            and resp.get("steps") == c["py_steps"]
        )
        if not ok:
            mismatches += 1
            print(f"MISMATCH #{mismatches} case={idx} ({c['name']}):")
            print(f"  fault={c['fault']} limit={c['limit']}")
            print(f"  python: size={c['py_size']} outcome={c['py_outcome']} steps={c['py_steps']}")
            print(f"  rust:   {resp}")
            if mismatches >= 5:
                break

    rc = proc.returncode
    if mismatches or rc != 0:
        if stderr_text:
            print(stderr_text, file=sys.stderr)
        print(f"DIFF FAILED: mismatches={mismatches} rc={rc}")
        return 1
    print(f"DIFF PASSED: {len(programs)} programs x 4 runs = {len(cases)}/{len(cases)} exact matches (Python reference vs Rust)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
