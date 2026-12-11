//! Reads from a spinning hard disk, one at a time and in head order.
//!
//! The workers read DirectStorage requests in parallel, which is right for
//! an SSD and wrong for an HDD: parallel reads at scattered offsets make
//! the head jump back and forth, and every jump costs ~10 ms. For a file
//! on an HDD the raw reads here go through one arbiter instead:
//!
//! - one raw read at a time (zlib inflate and BCPack decode still run in
//!   parallel on the workers);
//! - the next read granted is the one of the highest queue class, then the
//!   nearest at or after the head on the same file (C-LOOK), then the lowest
//!   on that file, then other files by offset, then first come;
//! - a read is cut into chunks of at most 512 KiB and the arbiter is asked
//!   again between chunks, so a high-priority read waits for one chunk of a
//!   long low-priority one, not for all of it.
//!
//! Ported from VIctory-Hydra's `HddArbiter` (GPL-3.0-or-later).
//!
//! `LARP_DSTORAGE_HDD`: `auto` (default, asks Windows whether the file's
//! drive has a seek penalty), `on` (every file), `off` (never).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

/// The most read under one grant.
pub const CHUNK: usize = 512 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    On,
    Off,
}

fn mode() -> Mode {
    static MODE: OnceLock<Mode> = OnceLock::new();
    *MODE.get_or_init(|| {
        match std::env::var("LARP_DSTORAGE_HDD")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("on" | "1" | "true") => Mode::On,
            Some("off" | "0" | "false") => Mode::Off,
            _ => Mode::Auto,
        }
    })
}

/// Whether reads of `file` go through the arbiter.
pub fn wanted(file: &std::fs::File, name: &str) -> bool {
    let hdd = match mode() {
        Mode::On => true,
        Mode::Off => false,
        Mode::Auto => file_is_hdd(file) == Some(true),
    };
    if hdd {
        static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !LOGGED.swap(true, Ordering::Relaxed) {
            tracing::info!(
                file = name,
                "dstorage: hard disk: raw reads one at a time in head order, 512 KiB chunks (LARP_DSTORAGE_HDD)"
            );
        }
    }
    hdd
}

/// A key per opened file for the arbiter (never 0).
pub fn next_key() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// `Some(true)` for a drive with a seek penalty (a spinning disk), from the
/// real path behind the handle (our virtual drives included).
fn file_is_hdd(file: &std::fs::File) -> Option<bool> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: an open handle and a buffer of `buf.len()` units.
        let len = unsafe {
            GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0)
        } as usize;
        if len == 0 {
            return None;
        }
        if len < buf.len() {
            buf.truncate(len);
            break;
        }
        if buf.len() > 32 * 1024 {
            return None;
        }
        buf.resize(len + 1, 0);
    }
    let path = std::ffi::OsString::from_wide(&buf);
    let path = path.to_string_lossy();
    // `\\?\D:\...`; a volume GUID path or a share has no letter: unknown.
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    let bytes = path.as_bytes();
    if bytes.len() < 2 || bytes[1] != b':' || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    drive_is_hdd(bytes[0] as char)
}

/// `Some(true)` when `path` (a folder or file, absolute or not) is on a
/// drive with a seek penalty.
pub fn path_is_hdd(path: &std::path::Path) -> Option<bool> {
    drive_is_hdd(drive_letter(path)?)
}

/// The drive letter of `path` (made absolute first).
fn drive_letter(path: &std::path::Path) -> Option<char> {
    let abs = std::path::absolute(path).ok()?;
    let text = abs.to_string_lossy();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let bytes = text.as_bytes();
    (bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()).then(|| bytes[0] as char)
}

/// Free bytes for this user on the drive of `path`.
pub fn free_bytes(path: &std::path::Path) -> Option<u64> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let root: Vec<u16> = format!(r"{}:\", drive_letter(path)?).encode_utf16().chain(Some(0)).collect();
    let mut free = 0u64;
    // SAFETY: a NUL-terminated root path and an out value; the others may be null.
    let ok = unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
    (ok != 0).then_some(free)
}

/// Asks the volume for `StorageDeviceSeekPenaltyProperty` (no admin rights
/// needed).
fn drive_is_hdd(letter: char) -> Option<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;

    let volume: Vec<u16> = format!(r"\\.\{}:", letter.to_ascii_uppercase())
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: a NUL-terminated path; no access asked, so no elevation needed.
    let handle = unsafe {
        CreateFileW(
            volume.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    // STORAGE_PROPERTY_QUERY: PropertyId, QueryType (0 = standard), 4 bytes.
    let mut query = [0u8; 12];
    query[0..4].copy_from_slice(&STORAGE_DEVICE_SEEK_PENALTY_PROPERTY.to_le_bytes());
    // DEVICE_SEEK_PENALTY_DESCRIPTOR: Version, Size, IncursSeekPenalty (byte 8).
    let mut out = [0u8; 12];
    let mut returned = 0u32;
    // SAFETY: an open volume handle and 12-byte buffers.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            query.as_ptr().cast(),
            query.len() as u32,
            out.as_mut_ptr().cast(),
            out.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: opened above.
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    seek_penalty(&out, returned)
}

/// `IncursSeekPenalty` from a `DEVICE_SEEK_PENALTY_DESCRIPTOR` (its tail
/// padding is not looked at).
fn seek_penalty(out: &[u8], returned: u32) -> Option<bool> {
    if (returned as usize) < 9 || out.len() < 9 {
        return None;
    }
    let size = u32::from_le_bytes([out[4], out[5], out[6], out[7]]);
    (size >= 9).then_some(out[8] != 0)
}

#[derive(Clone, Copy)]
struct Waiter {
    class: usize,
    file: u64,
    offset: u64,
    id: u64,
}

struct State {
    busy: bool,
    granted: Option<u64>,
    next_id: u64,
    /// Where the head is: the file and offset the last read ended at.
    head_file: u64,
    head_offset: u64,
    waiters: Vec<Waiter>,
}

impl State {
    const fn new() -> State {
        State { busy: false, granted: None, next_id: 1, head_file: 0, head_offset: 0, waiters: Vec::new() }
    }

    /// Smallest first: highest class; then, on the head's file, at or after
    /// the head, then before it; then other files; by offset; then first come.
    fn key(&self, w: &Waiter) -> (std::cmp::Reverse<usize>, u8, u64, u64, u64) {
        let same = w.file == self.head_file;
        let (tier, file) = if same && w.offset >= self.head_offset {
            (0, 0)
        } else if same {
            (1, 0)
        } else {
            (2, w.file)
        };
        (std::cmp::Reverse(w.class), tier, file, w.offset, w.id)
    }

    fn pick(&mut self) -> Option<Waiter> {
        let best = (0..self.waiters.len()).min_by_key(|&i| self.key(&self.waiters[i]))?;
        Some(self.waiters.swap_remove(best))
    }
}

pub struct Arbiter {
    state: Mutex<State>,
    turn: Condvar,
}

/// One grant: the disk is this reader's until it is dropped.
pub struct Grant<'a>(&'a Arbiter);

impl Arbiter {
    pub const fn new() -> Arbiter {
        Arbiter { state: Mutex::new(State::new()), turn: Condvar::new() }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits for the disk to read `file` from `offset`.
    pub fn acquire(&self, class: usize, file: u64, offset: u64) -> Grant<'_> {
        let mut state = self.lock();
        if !state.busy && state.granted.is_none() && state.waiters.is_empty() {
            state.busy = true;
            return Grant(self);
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1).max(1);
        state.waiters.push(Waiter { class, file, offset, id });
        while state.granted != Some(id) {
            state = self.turn.wait(state).unwrap_or_else(|e| e.into_inner());
        }
        state.granted = None;
        Grant(self)
    }

    /// Whether a read of a higher class waits.
    pub fn higher_waits(&self, class: usize) -> bool {
        self.lock().waiters.iter().any(|w| w.class > class)
    }

    fn release(&self, file: u64, end: u64) {
        let mut state = self.lock();
        state.head_file = file;
        state.head_offset = end;
        match state.pick() {
            Some(next) => {
                state.granted = Some(next.id);
                self.turn.notify_all();
            }
            None => {
                state.busy = false;
                state.granted = None;
            }
        }
    }
}

impl Grant<'_> {
    /// Ends the grant with the head at `end` of `file`.
    pub fn done(self, file: u64, end: u64) {
        let arbiter = self.0;
        std::mem::forget(self);
        arbiter.release(file, end);
    }
}

impl Drop for Grant<'_> {
    /// A grant dropped without `done` (a panic): the head is unknown.
    fn drop(&mut self) {
        self.0.release(0, 0);
    }
}

pub static ARBITER: Arbiter = Arbiter::new();

std::thread_local! {
    /// The class of the request this worker runs (`dstorage::work`).
    pub static CLASS: std::cell::Cell<usize> = const { std::cell::Cell::new(1) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waiter(class: usize, file: u64, offset: u64, id: u64) -> Waiter {
        Waiter { class, file, offset, id }
    }

    #[test]
    fn c_look_then_wrap_then_other_files() {
        let mut s = State::new();
        s.head_file = 1;
        s.head_offset = 1000;
        s.waiters = vec![
            waiter(1, 2, 0, 1),
            waiter(1, 1, 500, 2),
            waiter(1, 1, 5000, 3),
            waiter(1, 1, 2000, 4),
        ];
        let order: Vec<u64> = std::iter::from_fn(|| s.pick().map(|w| w.offset)).collect();
        assert_eq!(order, [2000, 5000, 500, 0]);
    }

    #[test]
    fn higher_class_first() {
        let mut s = State::new();
        s.head_file = 1;
        s.head_offset = 0;
        s.waiters = vec![waiter(0, 1, 10, 1), waiter(2, 3, 99_999, 2)];
        assert_eq!(s.pick().map(|w| w.id), Some(2));
    }

    #[test]
    fn seek_penalty_descriptor() {
        let mut hdd = [1, 0, 0, 0, 12, 0, 0, 0, 1, 0xAA, 0xBB, 0xCC];
        assert_eq!(seek_penalty(&hdd, 12), Some(true));
        hdd[8] = 0;
        assert_eq!(seek_penalty(&hdd, 9), Some(false));
        assert_eq!(seek_penalty(&hdd, 8), None);
    }
}
