//! CLI runner for uarch-labs reference checks (Stage 0 stub).

fn main() {
    println!(
        "uarch-labs CLI (stage 0) — available labs: {}, {}, {}",
        glitch_core::LAB_ID,
        barrier_core::LAB_ID,
        jit_core::LAB_ID
    );
}
