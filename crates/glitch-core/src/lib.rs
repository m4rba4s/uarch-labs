//! Glitch Arena core engine: RV32I subset assembler, fault-injection VM, and exhaustive verifier.

pub mod asm;
pub mod isa;
pub mod programs;
pub mod verify;
pub mod vm;

pub const LAB_ID: &str = "glitch";

pub use asm::assemble;
pub use isa::{
    Bypass, CheckResult, Fault, FunctionalFailure, InputError, Insn, Outcome, OutcomeCounts,
    RegChange, TraceResult, TraceStep, VectorSearchResult, BOOT_MAGIC, E, FUNCTIONAL_STEP_LIMIT,
    MAX_BYPASSES_REPORTED, MAX_INSTRUCTIONS, REJECT_MAGIC, VEC_A, VEC_B,
};
pub use programs::VULN;
pub use verify::{check, functional_failures, search_vector, search_vector_range};
pub use vm::{run, run_traced};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lab_id_matches_spec() {
        assert_eq!(LAB_ID, "glitch");
    }
}
