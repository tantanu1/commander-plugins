//! UTF-16 strings of the Win32 API.
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;

/// `s` as NUL-terminated UTF-16.
pub fn to_wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// The path in the NUL-terminated UTF-16 string at `p` (lossy); `None` for a null pointer.
///
/// # Safety
/// `p` is null or points to a NUL-terminated UTF-16 string.
pub unsafe fn from_wide(p: *const u16) -> Option<PathBuf> {
    if p.is_null() {
        return None;
    }
    // SAFETY: every unit up to the NUL is readable.
    let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
    // SAFETY: `len` units are readable.
    let s = unsafe { std::slice::from_raw_parts(p, len) };
    Some(PathBuf::from(String::from_utf16_lossy(s)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let w = to_wide("a é 😀");
        assert_eq!(w.last(), Some(&0));
        // SAFETY: NUL-terminated above; null is allowed.
        unsafe {
            assert_eq!(from_wide(w.as_ptr()), Some(PathBuf::from("a é 😀")));
            assert_eq!(from_wide(std::ptr::null()), None);
        }
    }
}
