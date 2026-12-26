//! Glitch Arena core engine (Stage 0 skeleton).

pub const LAB_ID: &str = "glitch";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lab_id_matches_spec() {
        assert_eq!(LAB_ID, "glitch");
    }
}
