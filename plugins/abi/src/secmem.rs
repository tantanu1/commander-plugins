//! Locked secret memory (feature `secmem`), shared by the host and the vault plugin so both use
//! one implementation: [`SecretBytes`] lives in pages that are locked (never paged out),
//! excluded from core dumps where the OS allows, and zeroized on drop.
use zeroize::Zeroize;

/// Key / plaintext bytes in locked, no-dump pages, zeroized on drop.
///
/// Locking is best effort: when the OS refuses (Windows working-set quota, Linux
/// `RLIMIT_MEMLOCK`) the buffer still works and is still zeroized on drop ([`Self::locked`]).
pub struct SecretBytes {
    pages: sys::Pages,
    len: usize,
}

impl SecretBytes {
    /// `len` zero bytes.
    pub fn new(len: usize) -> Self {
        Self {
            pages: sys::Pages::new(len),
            len,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `pages` owns at least `max(len, 1)` readable, initialized (zero-filled
        // by the OS) bytes for as long as `self` lives; `&self` forbids writers.
        unsafe { core::slice::from_raw_parts(self.pages.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as above, and `&mut self` makes this the only reference.
        unsafe { core::slice::from_raw_parts_mut(self.pages.as_ptr(), self.len) }
    }

    /// Zeroize the bytes now (volatile); the buffer stays usable. Drop does this too.
    pub fn wipe(&mut self) {
        self.as_mut_slice().zeroize();
    }

    /// Did the OS lock the pages (no paging out)?
    pub fn locked(&self) -> bool {
        self.pages.locked()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        // Volatile wipe before `pages` unlocks and frees the memory.
        self.wipe();
    }
}

impl core::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}

#[cfg(windows)]
mod sys {
    use core::ffi::c_void;
    use core::ptr::{NonNull, null};
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        VirtualLock, VirtualUnlock,
    };
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    /// Page-rounded `VirtualAlloc` region, `VirtualLock`ed when the working-set quota allows
    /// (a failed lock is ignored: the bytes are still zeroized on drop; a single small key
    /// buffer fits the default minimum working set, so no SetProcessWorkingSetSize bump).
    pub(super) struct Pages {
        ptr: NonNull<u8>,
        size: usize,
        locked: bool,
    }

    // SAFETY: `Pages` uniquely owns its region (like `Box<[u8]>`); access goes through
    // `SecretBytes`' `&` / `&mut` methods.
    unsafe impl Send for Pages {}
    // SAFETY: see `Send`; shared access is read-only.
    unsafe impl Sync for Pages {}

    impl Pages {
        pub(super) fn new(len: usize) -> Self {
            let mut info = SYSTEM_INFO::default();
            // SAFETY: valid out pointer.
            unsafe { GetSystemInfo(&mut info) };
            let page = (info.dwPageSize as usize).max(4096);
            let size = len
                .max(1)
                .checked_next_multiple_of(page)
                .expect("capacity overflow");
            // SAFETY: plain committed read/write allocation; null result checked below.
            let p = unsafe { VirtualAlloc(null(), size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
            let Some(ptr) = NonNull::new(p.cast::<u8>()) else {
                let layout =
                    std::alloc::Layout::from_size_align(size, 1).expect("capacity overflow");
                std::alloc::handle_alloc_error(layout);
            };
            // SAFETY: the region just allocated, `size` bytes.
            let locked = unsafe { VirtualLock(p, size) } != 0;
            Self { ptr, size, locked }
        }

        pub(super) fn as_ptr(&self) -> *mut u8 {
            self.ptr.as_ptr()
        }

        pub(super) fn locked(&self) -> bool {
            self.locked
        }
    }

    impl Drop for Pages {
        fn drop(&mut self) {
            let p = self.ptr.as_ptr().cast::<c_void>();
            // SAFETY: our region from `new`, locked iff `locked`, released exactly once.
            unsafe {
                if self.locked {
                    VirtualUnlock(p, self.size);
                }
                VirtualFree(p, 0, MEM_RELEASE);
            }
        }
    }
}

#[cfg(unix)]
mod sys {
    use core::ptr::{NonNull, null_mut};

    /// Page-rounded anonymous private mapping, `mlock`ed when `RLIMIT_MEMLOCK` allows (a
    /// failed lock is ignored: the bytes are still zeroized on drop). Linux also excludes it
    /// from core dumps (`MADV_DONTDUMP`).
    pub(super) struct Pages {
        ptr: NonNull<u8>,
        size: usize,
        locked: bool,
    }

    // SAFETY: `Pages` uniquely owns its mapping (like `Box<[u8]>`); access goes through
    // `SecretBytes`' `&` / `&mut` methods.
    unsafe impl Send for Pages {}
    // SAFETY: see `Send`; shared access is read-only.
    unsafe impl Sync for Pages {}

    impl Pages {
        pub(super) fn new(len: usize) -> Self {
            // SAFETY: sysconf has no preconditions.
            let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
                .unwrap_or(4096)
                .max(4096);
            let size = len
                .max(1)
                .checked_next_multiple_of(page)
                .expect("capacity overflow");
            // SAFETY: anonymous private read/write mapping; MAP_FAILED checked below.
            let p = unsafe {
                libc::mmap(
                    null_mut(),
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            let ptr = if p == libc::MAP_FAILED {
                None
            } else {
                NonNull::new(p.cast::<u8>())
            };
            let Some(ptr) = ptr else {
                let layout =
                    std::alloc::Layout::from_size_align(size, 1).expect("capacity overflow");
                std::alloc::handle_alloc_error(layout);
            };
            // SAFETY: the mapping just created, `size` bytes.
            let locked = unsafe { libc::mlock(p, size) } == 0;
            #[cfg(target_os = "linux")]
            // SAFETY: as above; advice only, failure is harmless.
            unsafe {
                libc::madvise(p, size, libc::MADV_DONTDUMP);
            }
            Self { ptr, size, locked }
        }

        pub(super) fn as_ptr(&self) -> *mut u8 {
            self.ptr.as_ptr()
        }

        pub(super) fn locked(&self) -> bool {
            self.locked
        }
    }

    impl Drop for Pages {
        fn drop(&mut self) {
            let p = self.ptr.as_ptr().cast::<libc::c_void>();
            // SAFETY: our mapping from `new`, locked iff `locked`, unmapped exactly once.
            unsafe {
                if self.locked {
                    libc::munlock(p, self.size);
                }
                libc::munmap(p, self.size);
            }
        }
    }
}

/// Fallback (neither Windows nor Unix): plain heap bytes, not locked (still zeroized).
#[cfg(not(any(unix, windows)))]
mod sys {
    use core::cell::UnsafeCell;

    pub(super) struct Pages(Box<[UnsafeCell<u8>]>);

    // SAFETY: unique owner of its bytes; access goes through `SecretBytes`' `&` / `&mut`.
    unsafe impl Sync for Pages {}

    impl Pages {
        pub(super) fn new(len: usize) -> Self {
            Self((0..len.max(1)).map(|_| UnsafeCell::new(0)).collect())
        }

        pub(super) fn as_ptr(&self) -> *mut u8 {
            UnsafeCell::raw_get(self.0.as_ptr())
        }

        pub(super) fn locked(&self) -> bool {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_zeroed_and_round_trip() {
        for len in [0, 1, 4096, 4097, 70_000] {
            let mut s = SecretBytes::new(len);
            assert_eq!(s.as_slice().len(), len);
            assert!(s.as_slice().iter().all(|&b| b == 0));
            s.as_mut_slice()
                .iter_mut()
                .enumerate()
                .for_each(|(i, b)| *b = i as u8);
            assert!(s.as_slice().iter().enumerate().all(|(i, &b)| b == i as u8));
        }
    }

    /// One page fits every OS default lock quota (Windows minimum working set, Linux
    /// RLIMIT_MEMLOCK >= 64 KiB, macOS).
    #[test]
    fn small_buffer_is_locked() {
        let s = SecretBytes::new(32);
        assert_eq!(s.locked(), cfg!(any(unix, windows)));
    }

    #[test]
    fn wipe_zeroes_and_keeps_the_buffer() {
        let mut s = SecretBytes::new(8);
        s.as_mut_slice().copy_from_slice(b"hunter22");
        s.wipe();
        assert_eq!(s.as_slice(), [0; 8]);
        s.as_mut_slice()[0] = 1;
        assert_eq!(s.as_slice()[0], 1, "still usable after a wipe");
    }

    #[test]
    fn debug_hides_bytes() {
        let mut s = SecretBytes::new(4);
        s.as_mut_slice().copy_from_slice(b"\x42\x42\x42\x42");
        assert_eq!(format!("{s:?}"), "SecretBytes(..)");
    }

    #[test]
    fn is_send_sync() {
        fn check<T: Send + Sync>() {}
        check::<SecretBytes>();
    }
}
