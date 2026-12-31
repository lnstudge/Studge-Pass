//! OS clipboard handling for copied secrets (S3 part C1/C2).
//!
//! Mirrors `cli/src/commands/clear_clipboard.rs`: when the user copies a
//! secret, the Rust side writes it to the OS clipboard itself and remembers
//! a random 32-byte key plus the BLAKE3 keyed hash of the text. Later — at
//! the end of the countdown, on lock, on quit — the clipboard is cleared
//! ONLY if its current text still hashes to the same value (constant-time
//! compare), so a later copy by the user (here or in another app) is never
//! wiped. The plaintext never crosses into the webview on the copy path.
//!
//! C2: secret writes are also MARKED so clipboard history and cloud sync
//! skip them where the platform offers a mechanism (Windows registered
//! formats, macOS ConcealedType, Linux x-kde-passwordManagerHint) — see
//! `OsClipboard::set_secret_text` and docs/DECISIONS.md D-0610.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::api::ApiError;

/// The OS clipboard, injected so tests can substitute a fake (the same
/// injected-trait pattern core uses for storage and transport).
pub trait Clipboard {
    fn get_text(&mut self) -> Result<String, String>;
    fn set_text(&mut self, text: &str) -> Result<(), String>;
    /// Empty the clipboard. Default: write an empty string.
    fn clear(&mut self) -> Result<(), String> {
        self.set_text("")
    }
    /// Write a secret. Platforms that can mark the clip so clipboard
    /// history / cloud sync skip it do so here (S3 part C2); the default
    /// is a plain write.
    fn set_secret_text(&mut self, text: &str) -> Result<(), String> {
        self.set_text(text)
    }
}

/// The real OS clipboard (arboard).
pub struct OsClipboard {
    inner: arboard::Clipboard,
}

impl OsClipboard {
    pub fn new() -> Result<Self, String> {
        arboard::Clipboard::new()
            .map(|inner| Self { inner })
            .map_err(|e| e.to_string())
    }
}

impl Clipboard for OsClipboard {
    fn get_text(&mut self) -> Result<String, String> {
        self.inner.get_text().map_err(|e| e.to_string())
    }

    fn set_text(&mut self, text: &str) -> Result<(), String> {
        self.inner.set_text(text).map_err(|e| e.to_string())
    }

    fn clear(&mut self) -> Result<(), String> {
        self.inner.clear().map_err(|e| e.to_string())
    }

    /// S3 C2: mark the clip so clipboard history and cloud sync skip it.
    ///
    /// - Windows: the OS-documented registered formats
    ///   `CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard`,
    ///   each set to the serialized 0 DWORD (RegisterClipboardFormat +
    ///   SetClipboardData via arboard's safe `SetExtWindows`; see
    ///   https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats).
    ///   Enforced by the Windows shell itself.
    /// - macOS: the `org.nspasteboard.ConcealedType` community standard
    ///   (nspasteboard.org) via `SetExtApple` — honored by well-behaved
    ///   clipboard managers, not enforced by the OS for arbitrary software.
    ///   Universal Clipboard (`NSPasteboard ... .currentHostOnly`) is NOT
    ///   set by arboard — open follow-up.
    /// - Linux: the `x-kde-passwordManagerHint` MIME type via
    ///   `SetExtLinux` — the most widely adopted convention, honored by
    ///   participating managers; X11 has no protocol-level mechanism.
    fn set_secret_text(&mut self, text: &str) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            use arboard::SetExtWindows;
            self.inner
                .set()
                .exclude_from_history()
                .exclude_from_cloud()
                .text(text)
                .map_err(|e| e.to_string())
        }
        #[cfg(target_os = "macos")]
        {
            use arboard::SetExtApple;
            self.inner
                .set()
                .exclude_from_history()
                .text(text)
                .map_err(|e| e.to_string())
        }
        #[cfg(target_os = "linux")]
        {
            use arboard::SetExtLinux;
            self.inner
                .set()
                .exclude_from_history()
                .text(text)
                .map_err(|e| e.to_string())
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            self.set_text(text)
        }
    }
}

/// What we wrote, and the key that recognizes it later. The key is
/// zeroized on drop; the expected hash is keyed, so it is not usable
/// without the key.
pub struct ClipboardGuard {
    key: Zeroizing<[u8; 32]>,
    expected: [u8; 32],
}

impl ClipboardGuard {
    pub fn new(value: &str) -> Result<Self, ApiError> {
        let key = studge_core::crypto::random::array::<32>().map_err(|_| ApiError::Internal)?;
        let expected = blake3::keyed_hash(&key, value.as_bytes());
        Ok(Self {
            key: Zeroizing::new(key),
            expected: *expected.as_bytes(),
        })
    }

    /// Constant-time compare of a candidate text against what we copied
    /// (subtle, AGENTS.md rule 5).
    pub fn matches(&self, current: &str) -> bool {
        let actual = blake3::keyed_hash(&self.key, current.as_bytes());
        bool::from(actual.as_bytes().ct_eq(&self.expected))
    }

    /// Clear the clipboard only if it still holds exactly what we copied.
    /// Returns true when the clipboard was cleared.
    pub fn clear_if_unchanged<C: Clipboard + ?Sized>(&self, clipboard: &mut C) -> bool {
        let Ok(current) = clipboard.get_text() else {
            return false;
        };
        if !self.matches(&current) {
            return false;
        }
        clipboard.clear().is_ok()
    }
}

impl Clone for ClipboardGuard {
    fn clone(&self) -> Self {
        Self {
            key: Zeroizing::new(*self.key),
            expected: self.expected,
        }
    }
}

/// The clipboard slot in `AppState`: the latest copy's guard plus an epoch
/// that invalidates older countdown timers.
#[derive(Default)]
pub struct ClipboardSlot {
    epoch: u64,
    guard: Option<ClipboardGuard>,
}

impl ClipboardSlot {
    /// Record a fresh copy; returns the epoch its countdown timer must
    /// present to still be allowed to clear.
    pub fn arm(&mut self, guard: ClipboardGuard) -> u64 {
        self.epoch = self.epoch.wrapping_add(1);
        self.guard = Some(guard);
        self.epoch
    }

    /// The timed clear: only when this copy is still the latest one and
    /// the clipboard still holds what it wrote.
    pub fn clear_if_current<C: Clipboard + ?Sized>(&self, epoch: u64, clipboard: &mut C) -> bool {
        if epoch != self.epoch {
            return false;
        }
        match &self.guard {
            Some(guard) => guard.clear_if_unchanged(clipboard),
            None => false,
        }
    }

    /// Lock / quit: invalidate every pending timer and clear if the
    /// clipboard still holds the latest copy.
    pub fn clear_now<C: Clipboard + ?Sized>(&mut self, clipboard: &mut C) -> bool {
        self.epoch = self.epoch.wrapping_add(1);
        match self.guard.take() {
            Some(guard) => guard.clear_if_unchanged(clipboard),
            None => false,
        }
    }
}

/// Factory for clipboard handles. The countdown thread builds its own
/// handle inside the thread (like the CLI builds its arboard handle after
/// sleeping), so no handle ever crosses a thread boundary.
pub type ClipboardFactory = Arc<dyn Fn() -> Option<Box<dyn Clipboard>> + Send + Sync>;

/// The production factory: a fresh OS clipboard handle.
pub fn os_clipboard_factory() -> ClipboardFactory {
    Arc::new(|| {
        OsClipboard::new()
            .ok()
            .map(|c| Box::new(c) as Box<dyn Clipboard>)
    })
}

/// Write `value` to the clipboard as a secret, arm the guard, and spawn the
/// countdown thread that clears the clipboard after `delay` — only if the
/// clipboard still holds this exact value and no newer copy superseded it.
pub fn copy_value(
    slot: &Arc<Mutex<ClipboardSlot>>,
    value: &str,
    delay: Duration,
    factory: &ClipboardFactory,
) -> Result<(), ApiError> {
    let mut clipboard = factory().ok_or(ApiError::ClipboardUnavailable)?;
    let guard = ClipboardGuard::new(value)?;
    clipboard
        .set_secret_text(value)
        .map_err(|_| ApiError::ClipboardUnavailable)?;
    let epoch = {
        let mut slot = slot.lock().map_err(|_| ApiError::Internal)?;
        slot.arm(guard)
    };
    spawn_countdown(Arc::clone(slot), epoch, delay, Arc::clone(factory));
    Ok(())
}

/// The countdown thread: sleep, then clear only if this copy is still the
/// latest and the clipboard still holds its exact value. The clipboard
/// handle is built inside the thread (the CLI does the same after its
/// sleep), so no handle ever crosses a thread boundary.
fn spawn_countdown(
    slot: Arc<Mutex<ClipboardSlot>>,
    epoch: u64,
    delay: Duration,
    factory: ClipboardFactory,
) {
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        let Some(mut clipboard) = factory() else {
            return;
        };
        if let Ok(slot) = slot.lock() {
            slot.clear_if_current(epoch, &mut *clipboard);
        }
    });
}

/// Lock / quit: clear the clipboard if it still holds the latest copy.
/// Best effort — a clipboard error must never block locking or quitting.
pub fn clear_now(slot: &Arc<Mutex<ClipboardSlot>>, factory: &ClipboardFactory) {
    let Some(mut clipboard) = factory() else {
        return;
    };
    if let Ok(mut slot) = slot.lock() {
        slot.clear_now(&mut *clipboard);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shared fake clipboard state; every handle from the factory points
    /// at the same state, like two arboard handles on one OS clipboard.
    struct FakeState {
        text: String,
        fail_reads: bool,
        writes: Vec<String>,
        clears: usize,
        secret_writes: Vec<String>,
    }

    struct FakeClipboard {
        state: Arc<Mutex<FakeState>>,
    }

    impl Clipboard for FakeClipboard {
        fn get_text(&mut self) -> Result<String, String> {
            let s = self.state.lock().unwrap();
            if s.fail_reads {
                return Err("no clipboard".to_string());
            }
            Ok(s.text.clone())
        }

        fn set_text(&mut self, text: &str) -> Result<(), String> {
            let mut s = self.state.lock().unwrap();
            s.text = text.to_string();
            s.writes.push(text.to_string());
            Ok(())
        }

        fn clear(&mut self) -> Result<(), String> {
            let mut s = self.state.lock().unwrap();
            s.text.clear();
            s.clears += 1;
            Ok(())
        }

        fn set_secret_text(&mut self, text: &str) -> Result<(), String> {
            let mut s = self.state.lock().unwrap();
            s.text = text.to_string();
            s.secret_writes.push(text.to_string());
            Ok(())
        }
    }

    fn fake(initial: &str) -> (ClipboardFactory, Arc<Mutex<FakeState>>) {
        let state = Arc::new(Mutex::new(FakeState {
            text: initial.to_string(),
            fail_reads: false,
            writes: Vec::new(),
            clears: 0,
            secret_writes: Vec::new(),
        }));
        let shared = Arc::clone(&state);
        let factory: ClipboardFactory = Arc::new(move || {
            Some(Box::new(FakeClipboard {
                state: Arc::clone(&shared),
            }) as Box<dyn Clipboard>)
        });
        (factory, state)
    }

    /// Serializes the real-OS-clipboard tests (one machine clipboard).
    /// Poison-tolerant: one test's panic must not cascade into the others.
    static REAL_CLIPBOARD_LOCK: Mutex<()> = Mutex::new(());

    /// Open the real clipboard with retries — OpenClipboard fails
    /// transiently while another process (or a countdown thread) holds it,
    /// which is exactly why arboard retries too.
    #[cfg(target_os = "windows")]
    fn with_real_clipboard(f: impl FnMut()) {
        clipboard_win::with_clipboard_attempts(200, f).expect("open clipboard");
    }

    #[test]
    fn guard_matches_only_the_copied_text() {
        let guard = ClipboardGuard::new("demo-only-password").expect("guard");
        assert!(guard.matches("demo-only-password"));
        assert!(!guard.matches("demo-only-password2"));
        assert!(!guard.matches(""));
        assert!(!guard.matches("user-copied-this"));
    }

    #[test]
    fn clear_if_unchanged_clears_only_while_the_clipboard_holds_our_copy() {
        let guard = ClipboardGuard::new("demo-only-password").expect("guard");
        // Still ours -> cleared.
        let (factory, state) = fake("demo-only-password");
        let mut cb = factory().expect("handle");
        assert!(guard.clear_if_unchanged(&mut *cb));
        {
            let s = state.lock().unwrap();
            assert_eq!(s.text, "");
            assert_eq!(s.clears, 1);
        }
        // The user copied something else in between -> never wiped.
        let (factory, state) = fake("user-copied-this");
        let mut cb = factory().expect("handle");
        assert!(!guard.clear_if_unchanged(&mut *cb));
        let s = state.lock().unwrap();
        assert_eq!(s.text, "user-copied-this");
        assert_eq!(s.clears, 0);
        assert!(s.writes.is_empty());
    }

    #[test]
    fn clear_if_unchanged_is_a_no_op_when_the_clipboard_cannot_be_read() {
        let guard = ClipboardGuard::new("demo-only-password").expect("guard");
        let (factory, state) = fake("demo-only-password");
        state.lock().unwrap().fail_reads = true;
        let mut cb = factory().expect("handle");
        assert!(!guard.clear_if_unchanged(&mut *cb));
        assert_eq!(state.lock().unwrap().clears, 0);
    }

    #[test]
    fn a_superseded_countdown_never_clears() {
        let mut slot = ClipboardSlot::default();
        let e1 = slot.arm(ClipboardGuard::new("first-secret").expect("guard"));
        let e2 = slot.arm(ClipboardGuard::new("second-secret").expect("guard"));
        assert_ne!(e1, e2);
        // The first copy's timer fires late: epoch mismatch -> no clear,
        // even though the clipboard still holds the first secret.
        let (factory, state) = fake("first-secret");
        let mut cb = factory().expect("handle");
        assert!(!slot.clear_if_current(e1, &mut *cb));
        assert_eq!(state.lock().unwrap().text, "first-secret");
        // The latest copy's timer clears its own value.
        let (factory, state) = fake("second-secret");
        let mut cb = factory().expect("handle");
        assert!(slot.clear_if_current(e2, &mut *cb));
        assert_eq!(state.lock().unwrap().text, "");
    }

    #[test]
    fn clear_now_invalidates_pending_timers_and_takes_the_guard() {
        let mut slot = ClipboardSlot::default();
        let e = slot.arm(ClipboardGuard::new("demo-only-password").expect("guard"));
        let (factory, state) = fake("demo-only-password");
        let mut cb = factory().expect("handle");
        assert!(slot.clear_now(&mut *cb));
        assert_eq!(state.lock().unwrap().text, "");
        // A timer that was already running must not clear anything now.
        let (factory, state) = fake("demo-only-password");
        let mut cb = factory().expect("handle");
        assert!(!slot.clear_if_current(e, &mut *cb));
        assert_eq!(state.lock().unwrap().clears, 0);
        // Lock/quit with nothing copied: no-op.
        let (factory, state) = fake("user-text");
        let mut cb = factory().expect("handle");
        assert!(!slot.clear_now(&mut *cb));
        assert_eq!(state.lock().unwrap().text, "user-text");
    }

    #[test]
    fn copy_value_writes_the_secret_marks_it_and_the_countdown_thread_clears() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let (factory, state) = fake("");
        copy_value(
            &slot,
            "demo-only-password",
            Duration::from_millis(80),
            &factory,
        )
        .expect("copy");
        {
            let s = state.lock().unwrap();
            assert_eq!(s.text, "demo-only-password");
            assert_eq!(
                s.secret_writes,
                vec!["demo-only-password".to_string()],
                "the copy must go through set_secret_text (the C2 marking seam), not a plain write"
            );
            assert!(s.writes.is_empty());
        }
        std::thread::sleep(Duration::from_millis(600));
        let s = state.lock().unwrap();
        assert_eq!(s.text, "", "the countdown thread must clear the clipboard");
        assert_eq!(s.clears, 1);
    }

    #[test]
    fn copy_value_never_wipes_a_later_user_copy() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let (factory, state) = fake("");
        copy_value(
            &slot,
            "demo-only-password",
            Duration::from_millis(80),
            &factory,
        )
        .expect("copy");
        // The user copies something else (in another app) before the timer fires.
        state.lock().unwrap().text = "user-copied-this".to_string();
        std::thread::sleep(Duration::from_millis(600));
        let s = state.lock().unwrap();
        assert_eq!(s.text, "user-copied-this");
        assert_eq!(s.clears, 0);
    }

    #[test]
    fn copy_value_fails_cleanly_when_the_clipboard_is_unavailable() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let factory: ClipboardFactory = Arc::new(|| None);
        assert_eq!(
            copy_value(
                &slot,
                "demo-only-password",
                Duration::from_millis(10),
                &factory
            ),
            Err(ApiError::ClipboardUnavailable)
        );
        // Nothing was armed: a later clear_now is a no-op.
        let (factory2, state) = fake("user-text");
        clear_now(&slot, &factory2);
        assert_eq!(state.lock().unwrap().text, "user-text");
    }

    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "needs a real OS clipboard; run locally: cargo test -p studge-desktop real_os_clipboard -- --ignored"]
    fn real_os_clipboard_secret_write_marks_history_and_cloud_exclusion() {
        let _lock = REAL_CLIPBOARD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut cb = OsClipboard::new().expect("clipboard");
        cb.set_secret_text("demo-only-password")
            .expect("secret write");
        let history =
            clipboard_win::raw::register_format("CanIncludeInClipboardHistory").expect("format");
        let cloud =
            clipboard_win::raw::register_format("CanUploadToCloudClipboard").expect("format");
        with_real_clipboard(|| {
            assert!(
                clipboard_win::raw::is_format_avail(history.get()),
                "CanIncludeInClipboardHistory must be present on a secret write (MS clipboard-formats doc)"
            );
            assert!(
                clipboard_win::raw::is_format_avail(cloud.get()),
                "CanUploadToCloudClipboard must be present on a secret write"
            );
            // The documented exclusion value is a serialized DWORD of zero.
            let mut buf = Vec::new();
            clipboard_win::raw::get_vec(history.get(), &mut buf).expect("read history format");
            assert_eq!(
                buf.as_slice(),
                &0u32.to_ne_bytes(),
                "history exclusion must be the 0 DWORD"
            );
            let mut buf = Vec::new();
            clipboard_win::raw::get_vec(cloud.get(), &mut buf).expect("read cloud format");
            assert_eq!(
                buf.as_slice(),
                &0u32.to_ne_bytes(),
                "cloud exclusion must be the 0 DWORD"
            );
        });
        // A plain (non-secret) write must NOT carry the marks.
        cb.set_text("plain-text").expect("plain write");
        with_real_clipboard(|| {
            assert!(
                !clipboard_win::raw::is_format_avail(history.get()),
                "plain writes must not be marked for history exclusion"
            );
            assert!(
                !clipboard_win::raw::is_format_avail(cloud.get()),
                "plain writes must not be marked for cloud exclusion"
            );
        });
        let _ = cb.clear(); // leave the machine's clipboard clean
    }

    #[test]
    #[ignore = "needs a real OS clipboard; run locally: cargo test -p studge-desktop real_os_clipboard -- --ignored"]
    fn real_os_clipboard_is_cleared_after_the_countdown() {
        let _lock = REAL_CLIPBOARD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let factory = os_clipboard_factory();
        copy_value(
            &slot,
            "demo-only-password",
            Duration::from_millis(300),
            &factory,
        )
        .expect("copy");
        {
            let mut cb = OsClipboard::new().expect("clipboard");
            assert_eq!(cb.get_text().expect("read"), "demo-only-password");
        }
        std::thread::sleep(Duration::from_millis(1500));
        let mut cb = OsClipboard::new().expect("clipboard");
        let after = cb.get_text().unwrap_or_default();
        assert!(
            after.is_empty(),
            "clipboard must be cleared after the countdown, holds {after:?}"
        );
    }

    #[test]
    #[ignore = "needs a real OS clipboard; run locally: cargo test -p studge-desktop real_os_clipboard -- --ignored"]
    fn real_os_clipboard_keeps_a_later_user_copy() {
        let _lock = REAL_CLIPBOARD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let factory = os_clipboard_factory();
        copy_value(
            &slot,
            "demo-only-password",
            Duration::from_millis(400),
            &factory,
        )
        .expect("copy");
        std::thread::sleep(Duration::from_millis(150));
        let mut cb = OsClipboard::new().expect("clipboard");
        cb.set_text("user-copied-this").expect("user copy");
        std::thread::sleep(Duration::from_millis(1500));
        let mut cb = OsClipboard::new().expect("clipboard");
        assert_eq!(cb.get_text().expect("read"), "user-copied-this");
        let _ = cb.clear(); // leave the machine's clipboard clean
    }

    #[test]
    #[ignore = "needs a real OS clipboard; run locally: cargo test -p studge-desktop real_os_clipboard -- --ignored"]
    fn real_os_clipboard_clear_now_clears_our_copy_only() {
        let _lock = REAL_CLIPBOARD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let factory = os_clipboard_factory();
        // Long countdown: the timer must not fire during this test.
        copy_value(
            &slot,
            "demo-only-password",
            Duration::from_secs(60),
            &factory,
        )
        .expect("copy");
        clear_now(&slot, &factory);
        let mut cb = OsClipboard::new().expect("clipboard");
        let after = cb.get_text().unwrap_or_default();
        assert!(
            after.is_empty(),
            "lock/quit clear must empty the clipboard, holds {after:?}"
        );
    }
}
