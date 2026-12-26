//! Built-in Glitch Arena programs.
//! `NAIVE`, `SHARED`, and `HARD` are gated behind `oracle-programs` so `HARD` is never compiled into WASM.

pub const VULN: &str = "\
    li s0, 0x2000
    li s1, 0x2010
    li t0, 0
    li t1, 4
    li t2, 0
loop:
    lw t3, 0(s0)
    lw t4, 0(s1)
    xor t5, t3, t4
    or t2, t2, t5
    addi s0, s0, 4
    addi s1, s1, 4
    addi t0, t0, 1
    blt t0, t1, loop
    bnez t2, reject
    li a0, 0x3CA5965A
    ecall
reject:
    li a0, 0xC35A69A5
    ecall
";

#[cfg(any(test, feature = "oracle-programs"))]
pub const NAIVE: &str = "\
    li s0, 0x2000
    li s1, 0x2010
    li t0, 0
    li t1, 4
    li t2, 0
loop:
    lw t3, 0(s0)
    lw t4, 0(s1)
    xor t5, t3, t4
    or t2, t2, t5
    addi s0, s0, 4
    addi s1, s1, 4
    addi t0, t0, 1
    blt t0, t1, loop
    bnez t2, reject
    bnez t2, reject
    li a0, 0x3CA5965A
    ecall
reject:
    li a0, 0xC35A69A5
    ecall
";

#[cfg(any(test, feature = "oracle-programs"))]
pub const SHARED: &str = "\
    li s0, 0x2000
    li s1, 0x2010
    lw t0, 0(s0)
    lw t1, 0(s1)
    xor t0, t0, t1
    mv a1, t0
    lw t0, 4(s0)
    lw t1, 4(s1)
    xor t0, t0, t1
    or a1, a1, t0
    lw t0, 8(s0)
    lw t1, 8(s1)
    xor t0, t0, t1
    or a1, a1, t0
    lw t0, 12(s0)
    lw t1, 12(s1)
    xor t0, t0, t1
    or a1, a1, t0
    bnez a1, reject
    lw t3, 0(s0)
    lw t4, 0(s1)
    xor t3, t3, t4
    mv a2, t3
    lw t3, 4(s0)
    lw t4, 4(s1)
    xor t3, t3, t4
    or a2, a2, t3
    lw t3, 8(s0)
    lw t4, 8(s1)
    xor t3, t3, t4
    or a2, a2, t3
    lw t3, 12(s0)
    lw t4, 12(s1)
    xor t3, t3, t4
    or a2, a2, t3
    bnez a2, reject
    li a0, 0x3CA5965A
    ecall
reject:
    li a0, 0xC35A69A5
    ecall
";

#[cfg(any(test, feature = "oracle-programs"))]
pub const HARD: &str = "\
    li s0, 0x2000
    li s1, 0x2010
    lw t0, 0(s0)
    lw t1, 0(s1)
    xor t0, t0, t1
    mv a1, t0
    lw t0, 4(s0)
    lw t1, 4(s1)
    xor t0, t0, t1
    or a1, a1, t0
    lw t0, 8(s0)
    lw t1, 8(s1)
    xor t0, t0, t1
    or a1, a1, t0
    lw t0, 12(s0)
    lw t1, 12(s1)
    xor t0, t0, t1
    or a1, a1, t0
    bnez a1, reject
    li s2, 0x2000
    li s3, 0x2010
    lw t3, 0(s2)
    lw t4, 0(s3)
    xor t3, t3, t4
    mv a2, t3
    lw t3, 4(s2)
    lw t4, 4(s3)
    xor t3, t3, t4
    or a2, a2, t3
    lw t3, 8(s2)
    lw t4, 8(s3)
    xor t3, t3, t4
    or a2, a2, t3
    lw t3, 12(s2)
    lw t4, 12(s3)
    xor t3, t3, t4
    or a2, a2, t3
    bnez a2, reject
    li a0, 0x3CA5965A
    ecall
reject:
    li a0, 0xC35A69A5
    ecall
";
