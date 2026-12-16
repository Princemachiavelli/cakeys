//! What checked a probe's `yes` (the `by` field in the profile): the host, with a check of its own,
//! or nothing outside the module. Only this file makes a [`Checked`] value, because its field is
//! private. The host's checks make it (a comparison with what the host knows, or a verification
//! that the host ran), or [`Checked::unverified`] makes it. No probe family can therefore record
//! that the host checked something that it did not check.

use cakeys_profile::By;

/// What checked a `yes` ([`super::Draft::yes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::probe) struct Checked {
    by: By,
}

impl Checked {
    /// Compares on the host what the module gave (`got`) with what the host knows (`want`): a
    /// value read back, a key's public key, a check value or a count. Returns a host check when
    /// they are equal, and `None` when they differ.
    pub(in crate::probe) fn same<T: PartialEq + ?Sized>(got: &T, want: &T) -> Option<Checked> {
        (got == want).then_some(Checked { by: By::Host })
    }

    /// Converts the result of a check that the host ran (a signature or a proof of possession
    /// that it verified, or a value that it computed again) into a host check.
    ///
    /// # Errors
    ///
    /// Returns the error of `check` when the check did not pass.
    pub(in crate::probe) fn verified<E>(check: Result<(), E>) -> Result<Checked, E> {
        check.map(|()| Checked { by: By::Host })
    }

    /// Records that nothing outside the module checked the result, for example when only the
    /// module's own round trip or its own commitment shows it.
    pub(in crate::probe) const fn unverified() -> Checked {
        Checked { by: By::Unverified }
    }

    /// Returns who checked the result, as the profile records it.
    pub(in crate::probe) const fn by(self) -> By {
        self.by
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A comparison checks on the host when the values are equal, and a verification when it
    /// passed; anything else records that nothing outside the module checked.
    #[test]
    fn what_checked_is_the_host_only_when_it_checked() {
        assert_eq!(Checked::same(&1, &1).map(Checked::by), Some(By::Host));
        assert_eq!(Checked::same(&1, &2), None);
        assert_eq!(Checked::verified(Ok::<(), &str>(())).map(Checked::by), Ok(By::Host));
        assert_eq!(Checked::verified(Err::<(), _>("no")), Err("no"));
        assert_eq!(Checked::unverified().by(), By::Unverified);
    }
}
