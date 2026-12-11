//! Comparisons for a page that reads the owner on a timer, so it redraws only when a reading differs from what it shows.

/// Stores `next` in `slot` and reports whether that changed it.
pub(super) fn store<T: PartialEq>(slot: &mut T, next: T) -> bool {
    if *slot == next {
        return false;
    }
    *slot = next;
    true
}

/// Whether `reading` differs from what a page shows: its last value, or the error that took the value's place.
pub(super) fn differs<T: PartialEq>(
    shown: &Option<T>,
    error: &Option<String>,
    reading: &Result<T, String>,
) -> bool {
    match reading {
        Ok(value) => error.is_some() || shown.as_ref() != Some(value),
        Err(message) => shown.is_some() || error.as_ref() != Some(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storing_an_equal_reading_reports_no_change() {
        let mut slot = vec![1, 2];
        assert!(!store(&mut slot, vec![1, 2]));
        assert_eq!(slot, [1, 2]);
    }

    #[test]
    fn storing_a_different_reading_replaces_the_old_one() {
        let mut slot = vec![1, 2];
        assert!(store(&mut slot, vec![1, 3]));
        assert_eq!(slot, [1, 3]);
    }

    #[test]
    fn a_reading_equal_to_the_shown_value_or_error_does_not_differ() {
        assert!(!differs(&Some(7), &None, &Ok(7)));
        assert!(!differs(&None::<u8>, &Some("offline".into()), &Err("offline".into())));
    }

    #[test]
    fn a_new_value_a_new_error_and_a_recovery_all_differ() {
        assert!(differs(&None, &None, &Ok(7)));
        assert!(differs(&Some(7), &None, &Ok(8)));
        assert!(differs(&Some(7), &None, &Err("offline".into())));
        assert!(differs(&None::<u8>, &Some("offline".into()), &Err("denied".into())));
        assert!(differs(&None, &Some("offline".into()), &Ok(7)));
    }
}
