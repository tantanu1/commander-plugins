//! macOS device binding, OS-free (tested everywhere with a fake store): the 32-byte device
//! secret lives in a Keychain generic-password item (account = the header's key name), the
//! header's "wrapped" field holds only [`MARKER`]. Stores are tried in order: the data
//! protection keychain (honours WhenUnlockedThisDeviceOnly; needs a keychain-access-groups
//! entitlement),
//! then the login (file) keychain. A store this process can't use at all is skipped.
use std::io;
use zeroize::Zeroizing;

/// The header's wrapped bytes of a Keychain-bound vault. A Windows TPM blob never equals it.
pub(super) const MARKER: &[u8] = b"commander-vault macos-keychain v1";

/// A Security.framework `OSStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Status(pub i32);

impl Status {
    pub const NOT_FOUND: Self = Self(-25300); // errSecItemNotFound
    pub const DECODE: Self = Self(-26275); // errSecDecode: the item isn't 32 bytes of data
    const NOT_AVAILABLE: i32 = -25291; // errSecNotAvailable
    const NO_SUCH_KEYCHAIN: i32 = -25294; // errSecNoSuchKeychain
    const MISSING_ENTITLEMENT: i32 = -34018; // errSecMissingEntitlement
    const INTERACTION_NOT_ALLOWED: Self = Self(-25308); // errSecInteractionNotAllowed (locked)

    /// This process can't use that keychain at all (an unsigned app and the data
    /// protection keychain; no keychain): nothing of ours is in it, try the next one.
    fn unusable(self) -> bool {
        matches!(
            self.0,
            Self::MISSING_ENTITLEMENT | Self::NO_SUCH_KEYCHAIN | Self::NOT_AVAILABLE
        )
    }

    /// No item of ours there.
    fn absent(self) -> bool {
        self == Self::NOT_FOUND || self.unusable()
    }
}

impl From<Status> for io::Error {
    fn from(s: Status) -> Self {
        let kind = match s {
            Status::NOT_FOUND => io::ErrorKind::NotFound,
            Status::DECODE => io::ErrorKind::InvalidData,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, format!("keychain error {}", s.0))
    }
}

/// One keychain: the generic-password items of our service, by account.
pub(super) trait Keychain {
    fn add(&self, account: &str, secret: &[u8; 32]) -> Result<(), Status>;
    fn get(&self, account: &str) -> Result<Zeroizing<[u8; 32]>, Status>;
    /// A missing item is `Err(NOT_FOUND)`.
    fn delete(&self, account: &str) -> Result<(), Status>;
}

/// Store `secret` under `account` in the first usable store and read it back before the
/// header may name it (a mismatch removes the item again). Returns [`MARKER`].
pub(super) fn seal(
    stores: &[&dyn Keychain],
    account: &str,
    secret: &[u8; 32],
) -> io::Result<Vec<u8>> {
    let mut last = Status(Status::NOT_AVAILABLE);
    for s in stores {
        match s.add(account, secret) {
            Err(e) if e.unusable() => last = e,
            Err(e) => return Err(e.into()),
            Ok(()) => {
                let back = s.get(account);
                if back.as_ref().is_ok_and(|b| **b == *secret) {
                    return Ok(MARKER.to_vec());
                }
                let _ = s.delete(account); // unreadable: nothing may refer to it
                return Err(match back {
                    Err(e) => e.into(),
                    Ok(_) => {
                        io::Error::new(io::ErrorKind::InvalidData, "keychain read-back differs")
                    }
                });
            }
        }
    }
    Err(last.into())
}

/// The secret of `account` from whichever store has it.
pub(super) fn unseal(
    stores: &[&dyn Keychain],
    account: &str,
    wrapped: &[u8],
) -> io::Result<Zeroizing<[u8; 32]>> {
    if wrapped != MARKER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not bound by this Mac's Keychain",
        ));
    }
    let mut err = Status::NOT_FOUND;
    for s in stores {
        match s.get(account) {
            Ok(secret) => return Ok(secret),
            Err(e) if e.absent() => {}
            Err(e) => err = e, // e.g. locked or access denied: keep looking, report this
        }
    }
    Err(err.into())
}

/// Delete `account` from every store; missing = Ok. A locked keychain (-25308) counts as
/// missing too (deleting an absent key, e.g. a foreign or test name, must not fail; a
/// leftover item is harmless). All stores are tried, then the first real error is returned.
pub(super) fn delete(stores: &[&dyn Keychain], account: &str) -> io::Result<()> {
    let mut first = None;
    for s in stores {
        if let Err(e) = s.delete(account)
            && !e.absent()
            && e != Status::INTERACTION_NOT_ALLOWED
        {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), |e| Err(e.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    #[derive(Default)]
    struct Fake {
        items: RefCell<HashMap<String, [u8; 32]>>,
        /// Every call fails with this (e.g. missing entitlement, keychain locked).
        fail: Option<Status>,
        /// `get` returns other bytes than were added.
        garble: bool,
        calls: Cell<u32>,
    }

    impl Fake {
        fn failing(s: i32) -> Self {
            Self {
                fail: Some(Status(s)),
                ..Self::default()
            }
        }
        fn check(&self) -> Result<(), Status> {
            self.calls.set(self.calls.get() + 1);
            self.fail.map_or(Ok(()), Err)
        }
        fn has(&self, a: &str) -> bool {
            self.items.borrow().contains_key(a)
        }
    }

    impl Keychain for Fake {
        fn add(&self, a: &str, s: &[u8; 32]) -> Result<(), Status> {
            self.check()?;
            self.items.borrow_mut().insert(a.into(), *s);
            Ok(())
        }
        fn get(&self, a: &str) -> Result<Zeroizing<[u8; 32]>, Status> {
            self.check()?;
            let mut v = *self.items.borrow().get(a).ok_or(Status::NOT_FOUND)?;
            if self.garble {
                v[0] ^= 1;
            }
            Ok(Zeroizing::new(v))
        }
        fn delete(&self, a: &str) -> Result<(), Status> {
            self.check()?;
            self.items
                .borrow_mut()
                .remove(a)
                .map(drop)
                .ok_or(Status::NOT_FOUND)
        }
    }

    const A: &str = "Commander-Vault-00ff";
    const SECRET: [u8; 32] = [9; 32];
    const UNSIGNED: i32 = Status::MISSING_ENTITLEMENT;
    const LOCKED: i32 = Status::INTERACTION_NOT_ALLOWED.0;
    const DENIED: i32 = -128; // errSecUserCanceled

    #[test]
    fn first_usable_store_round_trip_and_delete() {
        let (dp, login) = (Fake::default(), Fake::default());
        let st: [&dyn Keychain; 2] = [&dp, &login];
        assert_eq!(seal(&st, A, &SECRET).unwrap(), MARKER);
        assert!(dp.has(A) && !login.has(A));
        assert_eq!(*unseal(&st, A, MARKER).unwrap(), SECRET);
        delete(&st, A).unwrap();
        assert!(!dp.has(A));
        let e = unseal(&st, A, MARKER).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn unsigned_app_falls_back_to_the_login_keychain() {
        let (dp, login) = (Fake::failing(UNSIGNED), Fake::default());
        let st: [&dyn Keychain; 2] = [&dp, &login];
        seal(&st, A, &SECRET).unwrap();
        assert!(login.has(A));
        assert_eq!(*unseal(&st, A, MARKER).unwrap(), SECRET);
        delete(&st, A).unwrap();
        assert!(!login.has(A));
    }

    #[test]
    fn item_in_the_later_store_is_found() {
        // E.g. bound by an unsigned build, opened by a signed one: still opens.
        let (dp, login) = (Fake::default(), Fake::default());
        login.items.borrow_mut().insert(A.into(), SECRET);
        let st: [&dyn Keychain; 2] = [&dp, &login];
        assert_eq!(*unseal(&st, A, MARKER).unwrap(), SECRET);
        assert!(login.has(A), "reading never moves or removes the item");
    }

    #[test]
    fn real_add_error_stops_without_fallback() {
        let (dp, login) = (Fake::failing(LOCKED), Fake::default());
        let st: [&dyn Keychain; 2] = [&dp, &login];
        assert!(seal(&st, A, &SECRET).is_err());
        assert_eq!(login.calls.get(), 0);
    }

    #[test]
    fn no_usable_store_is_an_error() {
        let (dp, login) = (
            Fake::failing(UNSIGNED),
            Fake::failing(Status::NO_SUCH_KEYCHAIN),
        );
        let st: [&dyn Keychain; 2] = [&dp, &login];
        assert!(seal(&st, A, &SECRET).is_err());
        delete(&st, A).unwrap(); // nothing can be there
    }

    #[test]
    fn read_back_mismatch_removes_the_item() {
        let dp = Fake {
            garble: true,
            ..Fake::default()
        };
        let login = Fake::default();
        let st: [&dyn Keychain; 2] = [&dp, &login];
        let e = seal(&st, A, &SECRET).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(!dp.has(A) && !login.has(A));
    }

    #[test]
    fn foreign_blob_never_queries_the_keychain() {
        let dp = Fake::default();
        let st: [&dyn Keychain; 1] = [&dp];
        let e = unseal(&st, A, &[1, 2, 3]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert_eq!(dp.calls.get(), 0);
    }

    #[test]
    fn locked_store_error_is_reported_but_others_are_tried() {
        let (dp, login) = (Fake::failing(LOCKED), Fake::default());
        let st: [&dyn Keychain; 2] = [&dp, &login];
        let e = unseal(&st, A, MARKER).unwrap_err();
        assert!(e.to_string().contains(&LOCKED.to_string()));
        login.items.borrow_mut().insert(A.into(), SECRET);
        assert_eq!(*unseal(&st, A, MARKER).unwrap(), SECRET);
        delete(&st, A).unwrap(); // locked counts as absent
        assert!(!login.has(A), "the other store is still cleaned");
    }

    #[test]
    fn other_delete_errors_are_reported_after_all_stores() {
        let (dp, login) = (Fake::failing(DENIED), Fake::default());
        login.items.borrow_mut().insert(A.into(), SECRET);
        let st: [&dyn Keychain; 2] = [&dp, &login];
        assert!(delete(&st, A).is_err());
        assert!(!login.has(A));
    }
}
