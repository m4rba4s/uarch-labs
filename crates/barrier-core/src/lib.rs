//! Barrier Golf core memory-model engine (`SC` / `TSO` / `WEAK`).

pub mod explore;
pub mod levels;
pub mod litmus;
pub mod model;

pub const LAB_ID: &str = "barrier";

pub use explore::{explore, TraceEvent, DEFAULT_MAX_STATES};
pub use levels::{check_level, level_spec, Counterexample, LevelCheckResult, LevelId, LevelSpec};
#[cfg(any(test, feature = "oracle-solver"))]
pub use levels::solve_par;
pub use litmus::{run_litmus_suite, LitmusResult};
pub use model::{
    apply_annotations, CmpOp, FenceKind, HighOp, InputError, Model, ThreadAnnotations, ValueRef,
    ACQ_COST, REL_COST,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lab_id_matches_spec() {
        assert_eq!(LAB_ID, "barrier");
    }
}
