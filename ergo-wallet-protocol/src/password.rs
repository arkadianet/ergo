//! Advice on a new wallet password. A weak one is accepted, as the Scala node
//! accepts it, but not in silence.

/// Shorter passwords are accepted with the advice to choose a longer one.
pub const RECOMMENDED_PASSWORD_CHARS: usize = 10;

/// What to tell the owner about a password shorter than
/// [`RECOMMENDED_PASSWORD_CHARS`] characters.
pub fn weak_password_warning(password: &str) -> Option<String> {
    (password.chars().count() < RECOMMENDED_PASSWORD_CHARS).then(|| {
        format!(
            "the wallet password has fewer than {RECOMMENDED_PASSWORD_CHARS} characters; \
             a longer one protects the wallet better"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_password_is_named_without_being_repeated() {
        for weak in ["", "a", "ninechars", "äöüäöüäöü"] {
            let warning = weak_password_warning(weak).unwrap();
            assert!(weak.is_empty() || weak == "a" || !warning.contains(weak));
        }
        assert_eq!(weak_password_warning("ten chars!"), None);
    }
}
