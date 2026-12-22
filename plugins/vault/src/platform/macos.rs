//! macOS: device binding in the Keychain (logic in `keychain.rs`; this is the FFI).
//! Item: generic password, service [`SERVICE`], account = the vault's key name, never
//! synchronizable. Data protection keychain first (WhenUnlockedThisDeviceOnly), the login
//! keychain when this build can't use it: release builds are Developer ID signed and
//! notarized but carry no keychain-access-groups entitlement / provisioning profile (dev
//! builds aren't signed at all). Login keychain items are ACL'd to the creating app's
//! signing identity: a build signed by a different identity gets an Allow prompt. No Secure
//! Enclave: SE keys need the data protection keychain too, so the fallback could never use
//! it, and a wrapped item adds nothing over the Keychain's own protection.
use super::keychain::{self, Keychain, Status};
use std::ffi::c_void;
use std::io;
use std::ptr::null;
use zeroize::Zeroizing;

/// Keychain service name (no owner handle: the plugin source is exported publicly).
const SERVICE: &str = "Commander Vault";
const LABEL: &str = "Commander vault device key";

type CFTypeRef = *const c_void;
type CFIndex = isize;

#[allow(non_upper_case_globals)]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    static kCFBooleanTrue: CFTypeRef;
    static kCFBooleanFalse: CFTypeRef;
    fn CFDictionaryCreate(
        alloc: CFTypeRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        n: CFIndex,
        key_cb: *const c_void,
        value_cb: *const c_void,
    ) -> CFTypeRef;
    fn CFDataCreate(alloc: CFTypeRef, bytes: *const u8, len: CFIndex) -> CFTypeRef;
    fn CFDataGetBytePtr(d: CFTypeRef) -> *const u8;
    fn CFDataGetLength(d: CFTypeRef) -> CFIndex;
    fn CFDataGetTypeID() -> usize;
    fn CFGetTypeID(t: CFTypeRef) -> usize;
    fn CFStringCreateWithBytes(
        alloc: CFTypeRef,
        bytes: *const u8,
        len: CFIndex,
        encoding: u32,
        external: u8,
    ) -> CFTypeRef;
    fn CFRelease(t: CFTypeRef);
}

#[allow(non_upper_case_globals)]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecClass: CFTypeRef;
    static kSecClassGenericPassword: CFTypeRef;
    static kSecAttrService: CFTypeRef;
    static kSecAttrAccount: CFTypeRef;
    static kSecAttrLabel: CFTypeRef;
    static kSecAttrAccessible: CFTypeRef;
    static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: CFTypeRef;
    static kSecAttrSynchronizable: CFTypeRef;
    static kSecUseDataProtectionKeychain: CFTypeRef;
    static kSecValueData: CFTypeRef;
    static kSecReturnData: CFTypeRef;
    static kSecMatchLimit: CFTypeRef;
    static kSecMatchLimitOne: CFTypeRef;
    fn SecItemAdd(attrs: CFTypeRef, result: *mut CFTypeRef) -> i32;
    fn SecItemCopyMatching(query: CFTypeRef, result: *mut CFTypeRef) -> i32;
    fn SecItemDelete(query: CFTypeRef) -> i32;
}

const UTF8: u32 = 0x0800_0100; // kCFStringEncodingUTF8
const ALLOC_FAILED: Status = Status(-108); // memFullErr

/// An owned CF object, released on drop.
struct Cf(CFTypeRef);

impl Cf {
    fn new(p: CFTypeRef) -> Result<Self, Status> {
        if p.is_null() {
            Err(ALLOC_FAILED)
        } else {
            Ok(Self(p))
        }
    }

    fn string(s: &str) -> Result<Self, Status> {
        // SAFETY: `s` is `len` readable UTF-8 bytes; CF copies them.
        Self::new(unsafe {
            CFStringCreateWithBytes(null(), s.as_ptr(), s.len() as CFIndex, UTF8, 0)
        })
    }
}

impl Drop for Cf {
    fn drop(&mut self) {
        // SAFETY: an owned (+1) CF object, released once.
        unsafe { CFRelease(self.0) }
    }
}

fn check(status: i32) -> Result<(), Status> {
    if status == 0 {
        Ok(())
    } else {
        Err(Status(status))
    }
}

/// One keychain: the data protection one, or the login (file) one.
struct Mac {
    data_protection: bool,
}

impl Mac {
    /// Build the dictionary {class, service, account, [data protection], ..extra} and run
    /// `f` on it. The dictionary retains its keys and values.
    fn with_query<T>(
        &self,
        account: &str,
        extra: &[(CFTypeRef, CFTypeRef)],
        f: impl FnOnce(CFTypeRef) -> Result<T, Status>,
    ) -> Result<T, Status> {
        let service = Cf::string(SERVICE)?;
        let account = Cf::string(account)?;
        // SAFETY: Security / CoreFoundation constants, valid for the process lifetime.
        let mut pairs = unsafe {
            vec![
                (kSecClass, kSecClassGenericPassword),
                (kSecAttrService, service.0),
                (kSecAttrAccount, account.0),
            ]
        };
        if self.data_protection {
            // SAFETY: as above.
            pairs.push(unsafe { (kSecUseDataProtectionKeychain, kCFBooleanTrue) });
        }
        pairs.extend_from_slice(extra);
        let (keys, values): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
        // SAFETY: `keys` / `values` hold `len` live CF objects each; the CFType callbacks
        // retain them for the dictionary.
        let dict = Cf::new(unsafe {
            CFDictionaryCreate(
                null(),
                keys.as_ptr(),
                values.as_ptr(),
                keys.len() as CFIndex,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        })?;
        f(dict.0)
    }
}

impl Keychain for Mac {
    fn add(&self, account: &str, secret: &[u8; 32]) -> Result<(), Status> {
        let label = Cf::string(LABEL)?;
        // A CF copy (not NoCopy: securityd / CF may keep the data past this call, and a
        // borrowed buffer must not dangle). Known residual: CF frees it without wiping.
        // SAFETY: `secret` is 32 readable bytes; CF copies them.
        let data = Cf::new(unsafe { CFDataCreate(null(), secret.as_ptr(), 32) })?;
        // SAFETY: Security / CoreFoundation constants.
        let mut extra = unsafe { vec![(kSecValueData, data.0), (kSecAttrLabel, label.0)] };
        if self.data_protection {
            // Both are data protection keychain attributes (the file keychain never syncs).
            // SAFETY: as above.
            extra.extend(unsafe {
                [
                    (
                        kSecAttrAccessible,
                        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                    ),
                    (kSecAttrSynchronizable, kCFBooleanFalse),
                ]
            });
        }
        // SAFETY: a valid attribute dictionary; no result requested.
        self.with_query(account, &extra, |q| {
            check(unsafe { SecItemAdd(q, std::ptr::null_mut()) })
        })
    }

    fn get(&self, account: &str) -> Result<Zeroizing<[u8; 32]>, Status> {
        // SAFETY: Security / CoreFoundation constants.
        let extra = unsafe {
            [
                (kSecReturnData, kCFBooleanTrue),
                (kSecMatchLimit, kSecMatchLimitOne),
            ]
        };
        self.with_query(account, &extra, |q| {
            let mut out: CFTypeRef = null();
            // SAFETY: a valid query; `out` receives a +1 CFData on success.
            check(unsafe { SecItemCopyMatching(q, &mut out) })?;
            let data = Cf::new(out)?;
            // SAFETY: `data` is a live CF object; its bytes are read only while it lives.
            unsafe {
                if CFGetTypeID(data.0) != CFDataGetTypeID() || CFDataGetLength(data.0) != 32 {
                    return Err(Status::DECODE);
                }
                let mut secret = Zeroizing::new([0u8; 32]);
                secret.copy_from_slice(std::slice::from_raw_parts(CFDataGetBytePtr(data.0), 32));
                Ok(secret)
            }
        })
    }

    fn delete(&self, account: &str) -> Result<(), Status> {
        // SAFETY: a valid query dictionary.
        self.with_query(account, &[], |q| check(unsafe { SecItemDelete(q) }))
    }
}

const DATA_PROTECTION: Mac = Mac {
    data_protection: true,
};
const LOGIN: Mac = Mac {
    data_protection: false,
};
const STORES: [&dyn Keychain; 2] = [&DATA_PROTECTION, &LOGIN];

/// The login keychain always exists for a logged-in user.
pub(super) fn tpm_available() -> bool {
    true
}

pub(super) fn tpm_seal(key_name: &str, secret: &[u8; 32]) -> io::Result<Vec<u8>> {
    keychain::seal(&STORES, key_name, secret)
}

pub(super) fn tpm_unseal(key_name: &str, wrapped: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    keychain::unseal(&STORES, key_name, wrapped)
}

pub(super) fn tpm_delete(key_name: &str) -> io::Result<()> {
    keychain::delete(&STORES, key_name)
}
