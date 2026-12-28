//! A time limit for the compilations of a thread.
//!
//! The passes look at it at every node, so that a script which takes too long
//! to compile ends with an error and does not keep its thread.

use std::cell::Cell;
use std::time::Instant;

/// The clock is read once in this many steps.
const STEPS_PER_LOOK: u32 = 256;

thread_local! {
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
    static STEPS: Cell<u32> = const { Cell::new(0) };
}

/// The message of the error a compilation ends with.
pub(crate) const TOO_LONG: &str = "the script takes too long to compile";

/// Run `work`; a compilation in it that is still running at `deadline` fails.
pub fn with_deadline<T>(deadline: Instant, work: impl FnOnce() -> T) -> T {
    struct Restore(Option<Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DEADLINE.set(self.0);
        }
    }
    let _restore = Restore(DEADLINE.replace(Some(deadline)));
    // The first step looks at the clock.
    STEPS.set(0);
    work()
}

/// Whether the deadline has passed, as far as the last look at the clock says.
pub(crate) fn passed() -> bool {
    let Some(deadline) = DEADLINE.get() else {
        return false;
    };
    let step = STEPS.get();
    STEPS.set(step.wrapping_add(1));
    step.is_multiple_of(STEPS_PER_LOOK) && Instant::now() >= deadline
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compile, NetworkPrefix, ScriptEnv};
    use std::time::Duration;

    #[test]
    fn a_compilation_ends_at_the_deadline() {
        let run = || {
            compile(
                &ScriptEnv::new(),
                "sigmaProp(HEIGHT > 1)",
                0,
                NetworkPrefix::Mainnet,
            )
        };
        let error = with_deadline(Instant::now(), run).unwrap_err();
        assert!(error.to_string().contains(TOO_LONG), "{error}");
        // With time left, and after the limited run, it compiles.
        assert!(with_deadline(Instant::now() + Duration::from_secs(600), run).is_ok());
        assert!(run().is_ok());
    }
}
