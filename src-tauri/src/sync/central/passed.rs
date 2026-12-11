//! Remembers the values that most recently passed a check whose answer depends on nothing but
//! the value, so an equal value passes again without the work being done twice.
use std::{collections::VecDeque, sync::Mutex};

pub(super) struct Passed<T> {
    kept: usize,
    values: Mutex<VecDeque<T>>,
}
impl<T: Clone + PartialEq> Passed<T> {
    pub(super) const fn keeping(kept: usize) -> Self {
        Self {
            kept,
            values: Mutex::new(VecDeque::new()),
        }
    }
    /// Runs `check` unless a value equal to this one already passed it. Only a pass is
    /// remembered, and the value that passed or was asked about longest ago is forgotten first.
    pub(super) fn check<E>(
        &self,
        value: &T,
        check: impl FnOnce(&T) -> Result<(), E>,
    ) -> Result<(), E> {
        if self.recall(value) {
            return Ok(());
        }
        check(value)?;
        let mut values = self.values.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if !values.contains(value) {
            if values.len() >= self.kept {
                values.pop_front();
            }
            values.push_back(value.clone());
        }
        Ok(())
    }
    /// Whether an equal value is remembered; asking keeps it from being forgotten next.
    fn recall(&self, value: &T) -> bool {
        let mut values = self.values.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(at) = values.iter().position(|passed| passed == value) else {
            return false;
        };
        if let Some(found) = values.remove(at) {
            values.push_back(found);
        }
        true
    }
}
#[cfg(test)]
mod tests {
    use super::Passed;
    use std::cell::Cell;

    /// Checks `value`, which passes unless it is empty, and counts the checks actually run.
    fn check(passed: &Passed<String>, value: &str, runs: &Cell<usize>) -> Result<(), ()> {
        passed.check(&value.to_string(), |value| {
            runs.set(runs.get() + 1);
            if value.is_empty() { Err(()) } else { Ok(()) }
        })
    }
    #[test]
    fn an_equal_value_passes_without_being_checked_again() {
        let (passed, runs) = (Passed::keeping(2), Cell::new(0));
        assert_eq!(check(&passed, "web-1", &runs), Ok(()));
        assert_eq!(check(&passed, "web-1", &runs), Ok(()));
        assert_eq!(runs.get(), 1);
    }
    #[test]
    fn a_different_value_is_checked() {
        let (passed, runs) = (Passed::keeping(2), Cell::new(0));
        assert_eq!(check(&passed, "web-1", &runs), Ok(()));
        assert_eq!(check(&passed, "web-2", &runs), Ok(()));
        assert_eq!(runs.get(), 2);
    }
    #[test]
    fn a_value_that_failed_is_checked_every_time() {
        let (passed, runs) = (Passed::keeping(2), Cell::new(0));
        assert_eq!(check(&passed, "", &runs), Err(()));
        assert_eq!(check(&passed, "", &runs), Err(()));
        assert_eq!(runs.get(), 2);
    }
    #[test]
    fn the_value_asked_about_longest_ago_is_forgotten_first() {
        let (passed, runs) = (Passed::keeping(2), Cell::new(0));
        for value in ["web-1", "web-2", "web-1", "web-3"] {
            assert_eq!(check(&passed, value, &runs), Ok(()));
        }
        assert_eq!(runs.get(), 3);
        assert_eq!(check(&passed, "web-1", &runs), Ok(()));
        assert_eq!(runs.get(), 3, "web-1 was asked about after web-2 and is still remembered");
        assert_eq!(check(&passed, "web-2", &runs), Ok(()));
        assert_eq!(runs.get(), 4, "web-2 was forgotten to make room for web-3");
    }
}
