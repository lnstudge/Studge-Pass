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
//! `OsClipboard::set_secret_text` and docs/DECISIONS.md D-0625.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::api::ApiError;

/// The OS clipboard, injected so tests can substitute a fake (the same
/// injected-trait pattern core uses for storage and transport).
/// `Send` because the countdown thread uses the shared handle.
pub trait Clipboard: Send {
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

/// Why a clear did not happen. The countdown and the lock/quit clear
/// retry only `Failed` (S3 C4: another program holds the clipboard for a
/// moment); `NotOurs` must never be retried into wiping a copy the user
/// made later.
#[derive(Debug, PartialEq, Eq)]
pub enum ClearOutcome {
    Cleared,
    NotOurs,
    Failed,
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
    pub fn clear_if_unchanged<C: Clipboard + ?Sized>(&self, clipboard: &mut C) -> ClearOutcome {
        let current = match clipboard.get_text() {
            Ok(current) => current,
            Err(_) => return ClearOutcome::Failed,
        };
        if !self.matches(&current) {
            return ClearOutcome::NotOurs;
        }
        match clipboard.clear() {
            Ok(()) => ClearOutcome::Cleared,
            Err(_) => ClearOutcome::Failed,
        }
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
    pub fn clear_if_current<C: Clipboard + ?Sized>(
        &self,
        epoch: u64,
        clipboard: &mut C,
    ) -> ClearOutcome {
        if epoch != self.epoch {
            return ClearOutcome::NotOurs;
        }
        match &self.guard {
            Some(guard) => guard.clear_if_unchanged(clipboard),
            None => ClearOutcome::NotOurs,
        }
    }

    /// Lock / quit: clear if the clipboard still holds the latest copy.
    /// C4 (2027-01-02): the guard is dropped and the pending timers
    /// invalidated ONLY when the clear worked or the clip no longer
    /// holds our copy. On a failed read/clear the guard stays armed, so
    /// the caller's short retry (or a later lock) can still clear —
    /// taking the guard before knowing the outcome used to leave the
    /// secret on the clipboard forever.
    pub fn clear_now<C: Clipboard + ?Sized>(&mut self, clipboard: &mut C) -> ClearOutcome {
        let outcome = match &self.guard {
            Some(guard) => guard.clear_if_unchanged(clipboard),
            None => return ClearOutcome::NotOurs,
        };
        match outcome {
            ClearOutcome::Cleared | ClearOutcome::NotOurs => {
                self.guard = None;
                self.epoch = self.epoch.wrapping_add(1);
            }
            ClearOutcome::Failed => {
                // Keep the guard and the epoch: the retry (or the still
                // pending countdown timer) may still clear.
            }
        }
        outcome
    }
}

/// S3 C1 (2027-01-02): ONE clipboard handle for the life of the app,
/// shared by copy, the countdown, lock and quit under one lock. On X11
/// the owning program must stay alive — a handle dropped after the write
/// loses the clip at once (the reported Linux bug) — and parallel opens
/// can fail with ClipboardOccupied, so a fresh handle per operation (the
/// old factory) was wrong. `None` means the OS clipboard was unavailable
/// when the app started; every operation then reports
/// ClipboardUnavailable instead of writing nothing silently.
pub type SharedClipboard = Arc<Mutex<Option<Box<dyn Clipboard>>>>;

/// The production handle: the real OS clipboard, created once at startup
/// and kept alive until the process exits.
pub fn os_clipboard() -> SharedClipboard {
    Arc::new(Mutex::new(
        OsClipboard::new()
            .ok()
            .map(|c| Box::new(c) as Box<dyn Clipboard>),
    ))
}

/// Run `f` with the shared handle. Lock order everywhere is
/// session (api.rs) -> clipboard handle -> slot, so no two paths can
/// deadlock.
fn with_handle<R>(
    cb: &SharedClipboard,
    f: impl FnOnce(&mut dyn Clipboard) -> Result<R, ApiError>,
) -> Result<R, ApiError> {
    let mut guard = cb.lock().map_err(|_| ApiError::Internal)?;
    let handle = guard.as_mut().ok_or(ApiError::ClipboardUnavailable)?;
    f(&mut **handle)
}

/// Write `value` to the clipboard as a secret, arm the guard, and spawn the
/// countdown thread that clears the clipboard after `delay` — only if the
/// clipboard still holds this exact value and no newer copy superseded it.
/// The write goes through the ONE shared handle (S3 C1), so on X11 the
/// clip stays owned by this process after the function returns.
pub fn copy_value(
    slot: &Arc<Mutex<ClipboardSlot>>,
    value: &str,
    delay: Duration,
    cb: &SharedClipboard,
) -> Result<(), ApiError> {
    let guard = ClipboardGuard::new(value)?;
    with_handle(cb, |clipboard| {
        clipboard
            .set_secret_text(value)
            .map_err(|_| ApiError::ClipboardUnavailable)
    })?;
    let epoch = {
        let mut slot = slot.lock().map_err(|_| ApiError::Internal)?;
        slot.arm(guard)
    };
    spawn_countdown(Arc::clone(slot), epoch, delay, Arc::clone(cb));
    Ok(())
}

/// S3 C4: how often the countdown retries a failed read/clear and the
/// pause between attempts — a few tries over a short period (~1.2 s).
/// Product behaviour, not a test retry: another program can hold the
/// clipboard open briefly, and giving up would leave the secret in place.
const CLEAR_RETRY_ATTEMPTS: usize = 5;
const CLEAR_RETRY_DELAY: Duration = Duration::from_millis(300);

/// The countdown thread: sleep, then clear only if this copy is still the
/// latest and the clipboard still holds its exact value, retrying a failed
/// read/clear a few times over a short period (S3 C4). `NotOurs` (a newer
/// copy or a later user copy) is never retried and never wiped.
fn spawn_countdown(
    slot: Arc<Mutex<ClipboardSlot>>,
    epoch: u64,
    delay: Duration,
    cb: SharedClipboard,
) {
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        for attempt in 0..CLEAR_RETRY_ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(CLEAR_RETRY_DELAY);
            }
            let outcome = with_handle(&cb, |clipboard| {
                let slot = slot.lock().map_err(|_| ApiError::Internal)?;
                Ok(slot.clear_if_current(epoch, clipboard))
            });
            match outcome {
                Ok(ClearOutcome::Cleared) | Ok(ClearOutcome::NotOurs) => return,
                Ok(ClearOutcome::Failed) | Err(_) => continue,
            }
        }
    });
}

/// Lock: clear the clipboard if it still holds the latest copy, with the
/// same short retry as the countdown (C4) — a clipboard that is busy for
/// a moment must not leave the secret. Best effort — a clipboard error
/// must never block locking. The retry pauses happen outside any lock.
pub fn clear_now(slot: &Arc<Mutex<ClipboardSlot>>, cb: &SharedClipboard) {
    for attempt in 0..CLEAR_RETRY_ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(CLEAR_RETRY_DELAY);
        }
        let outcome = with_handle(cb, |clipboard| {
            let mut slot = slot.lock().map_err(|_| ApiError::Internal)?;
            Ok(slot.clear_now(clipboard))
        });
        match outcome {
            Ok(ClearOutcome::Cleared) | Ok(ClearOutcome::NotOurs) => return,
            Ok(ClearOutcome::Failed) | Err(_) => continue,
        }
    }
}

/// Quit (C4): the same clear, but the retry is bounded to about one
/// second — the process is exiting and must not hang on a busy
/// clipboard. The guard is kept on failure either way (honest limit: if
/// the clip stayed busy the whole second the secret may remain; the
/// countdown thread can still clear it before the process exits).
pub fn clear_now_on_exit(slot: &Arc<Mutex<ClipboardSlot>>, cb: &SharedClipboard) {
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        let outcome = with_handle(cb, |clipboard| {
            let mut slot = slot.lock().map_err(|_| ApiError::Internal)?;
            Ok(slot.clear_now(clipboard))
        });
        match outcome {
            Ok(ClearOutcome::Cleared) | Ok(ClearOutcome::NotOurs) => return,
            Ok(ClearOutcome::Failed) | Err(_) => {}
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return;
        }
        std::thread::sleep(CLEAR_RETRY_DELAY.min(deadline - now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Shared fake clipboard state; the ONE shared handle points at it
    /// (S3 C1: copy, countdown, lock and quit all use the same handle).
    struct FakeState {
        text: String,
        fail_reads: bool,
        read_failures_left: usize,
        clear_failures_left: usize,
        reads: usize,
        writes: Vec<String>,
        clears: usize,
        secret_writes: Vec<String>,
    }

    struct FakeClipboard {
        state: Arc<Mutex<FakeState>>,
    }

    impl Clipboard for FakeClipboard {
        fn get_text(&mut self) -> Result<String, String> {
            let mut s = self.state.lock().unwrap();
            s.reads += 1;
            if s.fail_reads || s.read_failures_left > 0 {
                if s.read_failures_left > 0 {
                    s.read_failures_left -= 1;
                }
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
            if s.clear_failures_left > 0 {
                s.clear_failures_left -= 1;
                return Err("clipboard busy".to_string());
            }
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

    fn fake_state(initial: &str) -> Arc<Mutex<FakeState>> {
        Arc::new(Mutex::new(FakeState {
            text: initial.to_string(),
            fail_reads: false,
            read_failures_left: 0,
            clear_failures_left: 0,
            reads: 0,
            writes: Vec::new(),
            clears: 0,
            secret_writes: Vec::new(),
        }))
    }

    /// One shared handle over the fake state, like the one OS handle.
    fn fake(initial: &str) -> (SharedClipboard, Arc<Mutex<FakeState>>) {
        let state = fake_state(initial);
        let handle: SharedClipboard = Arc::new(Mutex::new(Some(Box::new(FakeClipboard {
            state: Arc::clone(&state),
        }))));
        (handle, state)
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
        let (cb, state) = fake("demo-only-password");
        let outcome = with_handle(&cb, |c| Ok(guard.clear_if_unchanged(c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::Cleared);
        {
            let s = state.lock().unwrap();
            assert_eq!(s.text, "");
            assert_eq!(s.clears, 1);
        }
        // The user copied something else in between -> never wiped.
        let (cb, state) = fake("user-copied-this");
        let outcome = with_handle(&cb, |c| Ok(guard.clear_if_unchanged(c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::NotOurs);
        let s = state.lock().unwrap();
        assert_eq!(s.text, "user-copied-this");
        assert_eq!(s.clears, 0);
        assert!(s.writes.is_empty());
    }

    #[test]
    fn clear_if_unchanged_reports_failed_when_the_clipboard_cannot_be_read() {
        let guard = ClipboardGuard::new("demo-only-password").expect("guard");
        let (cb, state) = fake("demo-only-password");
        state.lock().unwrap().fail_reads = true;
        let outcome = with_handle(&cb, |c| Ok(guard.clear_if_unchanged(c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::Failed);
        assert_eq!(state.lock().unwrap().clears, 0);
    }

    #[test]
    fn a_superseded_countdown_never_clears() {
        let mut slot = ClipboardSlot::default();
        let e1 = slot.arm(ClipboardGuard::new("first-secret").expect("guard"));
        let e2 = slot.arm(ClipboardGuard::new("second-secret").expect("guard"));
        assert_ne!(e1, e2);
        // The first copy's timer fires late: epoch mismatch -> NotOurs,
        // even though the clipboard still holds the first secret.
        let (cb, state) = fake("first-secret");
        let outcome = with_handle(&cb, |c| Ok(slot.clear_if_current(e1, c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::NotOurs);
        assert_eq!(state.lock().unwrap().text, "first-secret");
        // The latest copy's timer clears its own value.
        let (cb, state) = fake("second-secret");
        let outcome = with_handle(&cb, |c| Ok(slot.clear_if_current(e2, c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::Cleared);
        assert_eq!(state.lock().unwrap().text, "");
    }

    #[test]
    fn clear_now_invalidates_pending_timers_and_takes_the_guard() {
        let mut slot = ClipboardSlot::default();
        let e = slot.arm(ClipboardGuard::new("demo-only-password").expect("guard"));
        let (cb, state) = fake("demo-only-password");
        let outcome = with_handle(&cb, |c| Ok(slot.clear_now(c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::Cleared);
        assert_eq!(state.lock().unwrap().text, "");
        // A timer that was already running must not clear anything now.
        let (cb, state) = fake("demo-only-password");
        let outcome = with_handle(&cb, |c| Ok(slot.clear_if_current(e, c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::NotOurs);
        assert_eq!(state.lock().unwrap().clears, 0);
        // Lock/quit with nothing copied: no-op.
        let (cb, state) = fake("user-text");
        let outcome = with_handle(&cb, |c| Ok(slot.clear_now(c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::NotOurs);
        assert_eq!(state.lock().unwrap().text, "user-text");
    }

    #[test]
    fn copy_value_writes_the_secret_marks_it_and_the_countdown_thread_clears() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let (cb, state) = fake("");
        copy_value(&slot, "demo-only-password", Duration::from_millis(80), &cb).expect("copy");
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
        let (cb, state) = fake("");
        copy_value(&slot, "demo-only-password", Duration::from_millis(80), &cb).expect("copy");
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
        let cb: SharedClipboard = Arc::new(Mutex::new(None));
        assert_eq!(
            copy_value(&slot, "demo-only-password", Duration::from_millis(10), &cb),
            Err(ApiError::ClipboardUnavailable)
        );
        // Nothing was armed: a later clear_now is a no-op.
        let (cb2, state) = fake("user-text");
        clear_now(&slot, &cb2);
        assert_eq!(state.lock().unwrap().text, "user-text");
    }

    /// S3 C1 (2027-01-02): copy, the countdown and lock/quit must all go
    /// through ONE shared handle. Counting handle instances proves it: the
    /// old per-operation factory created a fresh handle for every call,
    /// which on X11 drops clipboard ownership the moment the write returns.
    #[test]
    fn copy_countdown_and_lock_all_use_one_shared_handle() {
        static INSTANCES: AtomicUsize = AtomicUsize::new(0);
        struct CountingClipboard {
            state: Arc<Mutex<FakeState>>,
        }
        impl CountingClipboard {
            fn new(state: Arc<Mutex<FakeState>>) -> Self {
                INSTANCES.fetch_add(1, Ordering::SeqCst);
                Self { state }
            }
        }
        impl Clipboard for CountingClipboard {
            fn get_text(&mut self) -> Result<String, String> {
                Ok(self.state.lock().unwrap().text.clone())
            }
            fn set_text(&mut self, text: &str) -> Result<(), String> {
                self.state.lock().unwrap().text = text.to_string();
                Ok(())
            }
            fn clear(&mut self) -> Result<(), String> {
                let mut s = self.state.lock().unwrap();
                s.text.clear();
                s.clears += 1;
                Ok(())
            }
            fn set_secret_text(&mut self, text: &str) -> Result<(), String> {
                self.state.lock().unwrap().text = text.to_string();
                Ok(())
            }
        }
        impl Drop for CountingClipboard {
            fn drop(&mut self) {
                INSTANCES.fetch_add(100, Ordering::SeqCst);
            }
        }
        let state = fake_state("");
        let cb: SharedClipboard = Arc::new(Mutex::new(Some(Box::new(CountingClipboard::new(
            Arc::clone(&state),
        )))));
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        copy_value(&slot, "demo-only-password", Duration::from_millis(60), &cb).expect("copy");
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            state.lock().unwrap().clears,
            1,
            "the countdown cleared through the shared handle"
        );
        // A second copy cleared by lock/quit through the same handle (the
        // first guard is gone, so the lock clear is the one that fires).
        copy_value(&slot, "second-secret", Duration::from_secs(60), &cb).expect("copy");
        clear_now(&slot, &cb);
        // Exactly one instance was ever constructed (the shared handle) and
        // it was never dropped: no per-operation handles, no dropped owner.
        // (A drop would add 100; a per-operation handle would add more.)
        assert_eq!(INSTANCES.load(Ordering::SeqCst), 1);
        assert_eq!(
            state.lock().unwrap().clears,
            2,
            "countdown + lock both cleared through the one shared handle"
        );
    }

    /// S3 C4: a failed read at the countdown end is retried for a short
    /// period instead of giving up and leaving the secret in place.
    #[test]
    fn countdown_retries_a_failed_read_then_clears() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let (cb, state) = fake("");
        state.lock().unwrap().read_failures_left = 2;
        copy_value(&slot, "demo-only-password", Duration::from_millis(60), &cb).expect("copy");
        // 60 ms delay + 2 failed attempts (300 ms apart) + the successful
        // third attempt: well inside 2 s.
        std::thread::sleep(Duration::from_millis(2000));
        let s = state.lock().unwrap();
        assert_eq!(s.text, "", "the retry must eventually clear the secret");
        assert_eq!(s.clears, 1);
        assert_eq!(s.reads, 3, "two failed reads then the successful one");
    }

    /// S3 C4: a failed clear (not just a failed read) is retried too.
    #[test]
    fn countdown_retries_a_failed_clear_then_clears() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let (cb, state) = fake("");
        state.lock().unwrap().clear_failures_left = 1;
        copy_value(&slot, "demo-only-password", Duration::from_millis(60), &cb).expect("copy");
        std::thread::sleep(Duration::from_millis(2000));
        let s = state.lock().unwrap();
        assert_eq!(s.text, "");
        assert_eq!(s.clears, 1);
        assert_eq!(s.reads, 2, "one failed clear then the successful retry");
    }

    /// S3 C4: a later user copy is NotOurs — never retried, never wiped,
    /// exactly one read.
    #[test]
    fn countdown_never_retries_a_later_user_copy() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let (cb, state) = fake("");
        copy_value(&slot, "demo-only-password", Duration::from_millis(60), &cb).expect("copy");
        state.lock().unwrap().text = "user-copied-this".to_string();
        std::thread::sleep(Duration::from_millis(2000));
        let s = state.lock().unwrap();
        assert_eq!(s.text, "user-copied-this");
        assert_eq!(s.clears, 0);
        assert_eq!(
            s.reads, 1,
            "NotOurs stops after the first read — no retries"
        );
    }

    /// S3 C4: when the clipboard stays busy for the whole retry window the
    /// countdown gives up after CLEAR_RETRY_ATTEMPTS reads — bounded, not
    /// an infinite loop.
    #[test]
    fn countdown_gives_up_after_the_retry_window() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let (cb, state) = fake("");
        state.lock().unwrap().fail_reads = true;
        copy_value(&slot, "demo-only-password", Duration::from_millis(60), &cb).expect("copy");
        std::thread::sleep(Duration::from_millis(3000));
        let s = state.lock().unwrap();
        assert_eq!(s.reads, CLEAR_RETRY_ATTEMPTS);
        assert_eq!(s.clears, 0);
    }

    /// C4 (2027-01-02): a lock during a busy clipboard must not lose the
    /// secret. clear_now keeps the guard when the clear could not be
    /// verified, so the caller's short retry (or a later lock) can still
    /// clear — the guard is dropped only when the clear worked or the
    /// clip no longer holds our copy.
    #[test]
    fn clear_now_keeps_the_guard_when_the_read_fails() {
        let mut slot = ClipboardSlot::default();
        slot.arm(ClipboardGuard::new("demo-only-password").expect("guard"));
        let (cb, state) = fake("demo-only-password");
        state.lock().unwrap().fail_reads = true;
        let outcome = with_handle(&cb, |c| Ok(slot.clear_now(c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::Failed);
        assert_eq!(state.lock().unwrap().text, "demo-only-password");
        // The guard is still armed: with the clipboard readable again the
        // same clear_now clears.
        state.lock().unwrap().fail_reads = false;
        let outcome = with_handle(&cb, |c| Ok(slot.clear_now(c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::Cleared);
        assert_eq!(state.lock().unwrap().text, "");
    }

    #[test]
    fn clear_now_drops_the_guard_only_when_the_clear_worked_or_the_clip_is_not_ours() {
        // NotOurs (a later user copy): the guard is finished — a later
        // clear_now must not read or wipe anything, even if the clip
        // later holds our old text again (that is the user's copy now).
        let mut slot = ClipboardSlot::default();
        slot.arm(ClipboardGuard::new("demo-only-password").expect("guard"));
        let (cb, state) = fake("user-copied-this");
        let outcome = with_handle(&cb, |c| Ok(slot.clear_now(c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::NotOurs);
        let reads_after_first = state.lock().unwrap().reads;
        state.lock().unwrap().text = "demo-only-password".to_string();
        let outcome = with_handle(&cb, |c| Ok(slot.clear_now(c))).expect("outcome");
        assert_eq!(outcome, ClearOutcome::NotOurs);
        let s = state.lock().unwrap();
        assert_eq!(s.reads, reads_after_first, "no guard left: no read at all");
        assert_eq!(s.text, "demo-only-password", "never wiped without a guard");
        assert_eq!(s.clears, 0);
    }

    /// C4: the lock clear uses the same short retry as the countdown — a
    /// clipboard that is busy for a moment must not leave the secret
    /// (the founder's repro: copy, one failed read, lock — the password
    /// used to stay on the clip forever).
    #[test]
    fn clear_now_retries_a_busy_clipboard_then_clears() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let (cb, state) = fake("demo-only-password");
        {
            let mut s = slot.lock().unwrap();
            s.arm(ClipboardGuard::new("demo-only-password").expect("guard"));
        }
        state.lock().unwrap().read_failures_left = 2;
        clear_now(&slot, &cb);
        let s = state.lock().unwrap();
        assert_eq!(s.text, "", "the retry must clear the secret");
        assert_eq!(s.clears, 1);
        assert_eq!(s.reads, 3, "two failed reads then the successful one");
    }

    /// C4: when the clipboard stays busy for the whole retry window the
    /// clear gives up bounded — but the guard is KEPT, so a later lock
    /// can still clear.
    #[test]
    fn clear_now_gives_up_bounded_but_keeps_the_guard() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let (cb, state) = fake("demo-only-password");
        {
            let mut s = slot.lock().unwrap();
            s.arm(ClipboardGuard::new("demo-only-password").expect("guard"));
        }
        state.lock().unwrap().fail_reads = true;
        let start = std::time::Instant::now();
        clear_now(&slot, &cb);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "bounded retry window, took {elapsed:?}"
        );
        {
            let s = state.lock().unwrap();
            assert_eq!(s.reads, CLEAR_RETRY_ATTEMPTS);
            assert_eq!(s.text, "demo-only-password");
        }
        // The guard survived: with the clipboard readable again a later
        // clear_now still clears.
        state.lock().unwrap().fail_reads = false;
        clear_now(&slot, &cb);
        assert_eq!(state.lock().unwrap().text, "");
    }

    /// C4: on quit the retry is bounded to about one second — the process
    /// is exiting and must not hang on a busy clipboard.
    #[test]
    fn exit_clear_retries_for_at_most_about_one_second() {
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let (cb, state) = fake("demo-only-password");
        {
            let mut s = slot.lock().unwrap();
            s.arm(ClipboardGuard::new("demo-only-password").expect("guard"));
        }
        state.lock().unwrap().fail_reads = true;
        let start = std::time::Instant::now();
        clear_now_on_exit(&slot, &cb);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(2500),
            "exit clear must be bounded to about a second, took {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(400),
            "it did retry, took {elapsed:?}"
        );
        let s = state.lock().unwrap();
        assert_eq!(
            s.text, "demo-only-password",
            "honest limit: still busy, still there"
        );
        assert!(s.reads >= 2, "it retried at least once");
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

    /// S3 C2 (2027-01-02): read the clip from a SECOND PROCESS (xclip) —
    /// proof that another program can paste what we wrote, and that the
    /// clear really emptied it for other programs too. Returns None when
    /// xclip is unavailable or the clip has no owner (callers note it).
    #[cfg(target_os = "linux")]
    fn read_clip_from_second_process() -> Option<String> {
        let out = std::process::Command::new("xclip")
            .args(["-selection", "clipboard", "-o"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    }

    #[test]
    #[ignore = "needs a real OS clipboard; run locally: cargo test -p studge-desktop real_os_clipboard -- --ignored"]
    fn real_os_clipboard_is_cleared_after_the_countdown() {
        let _lock = REAL_CLIPBOARD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let cb = os_clipboard();
        copy_value(&slot, "demo-only-password", Duration::from_millis(300), &cb).expect("copy");
        {
            let mut reader = OsClipboard::new().expect("clipboard");
            assert_eq!(reader.get_text().expect("read"), "demo-only-password");
        }
        #[cfg(target_os = "linux")]
        match read_clip_from_second_process() {
            Some(text) => assert_eq!(
                text, "demo-only-password",
                "a second process must be able to paste our copy (S3 C2)"
            ),
            None => eprintln!("xclip unavailable or no owner; second-process read skipped"),
        }
        std::thread::sleep(Duration::from_millis(1500));
        let mut reader = OsClipboard::new().expect("clipboard");
        let after = reader.get_text().unwrap_or_default();
        assert!(
            after.is_empty(),
            "clipboard must be cleared after the countdown, holds {after:?}"
        );
        #[cfg(target_os = "linux")]
        if let Some(text) = read_clip_from_second_process() {
            assert!(
                text.is_empty(),
                "a second process must see the cleared clipboard, holds {text:?}"
            );
        }
    }

    #[test]
    #[ignore = "needs a real OS clipboard; run locally: cargo test -p studge-desktop real_os_clipboard -- --ignored"]
    fn real_os_clipboard_keeps_a_later_user_copy() {
        let _lock = REAL_CLIPBOARD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let cb = os_clipboard();
        copy_value(&slot, "demo-only-password", Duration::from_millis(400), &cb).expect("copy");
        std::thread::sleep(Duration::from_millis(150));
        let mut user = OsClipboard::new().expect("clipboard");
        user.set_text("user-copied-this").expect("user copy");
        std::thread::sleep(Duration::from_millis(1500));
        let mut reader = OsClipboard::new().expect("clipboard");
        assert_eq!(reader.get_text().expect("read"), "user-copied-this");
        let _ = reader.clear(); // leave the machine's clipboard clean
    }

    #[test]
    #[ignore = "needs a real OS clipboard; run locally: cargo test -p studge-desktop real_os_clipboard -- --ignored"]
    fn real_os_clipboard_clear_now_clears_our_copy_only() {
        let _lock = REAL_CLIPBOARD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let slot = Arc::new(Mutex::new(ClipboardSlot::default()));
        let cb = os_clipboard();
        // Long countdown: the timer must not fire during this test.
        copy_value(&slot, "demo-only-password", Duration::from_secs(60), &cb).expect("copy");
        clear_now(&slot, &cb);
        let mut reader = OsClipboard::new().expect("clipboard");
        let after = reader.get_text().unwrap_or_default();
        assert!(
            after.is_empty(),
            "lock/quit clear must empty the clipboard, holds {after:?}"
        );
    }
}
