//! JIT Liar core engine: eBPF ALU/MOVSX subset, T86 VM, 35 lowering rules, 8 mutants.

pub mod bpf;
pub mod levels;
pub mod t86;

pub const LAB_ID: &str = "jit";

pub use bpf::{interp, parse_bpf, BpfInsn, BpfOp, InputError, MAX_BPF_INSNS};
pub use levels::{
    check_rule, check_rule_range, evaluate_program, mutant_rules, mutant_spec, verify_attack,
    verify_fix_range, AttackReport, JitExecOutcome, LevelId, MutantSpec, OutcomeReport,
    RuleCheckResult, RuleFailure, IMMS, INIT, VALS,
};
pub use t86::{
    default_rules, execute, lower, validate_rule, RuleSet, T86Insn, Trap, BPF2T, POISON,
    STEP_LIMIT, TNAMES,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lab_id_matches_spec() {
        assert_eq!(LAB_ID, "jit");
    }
}
