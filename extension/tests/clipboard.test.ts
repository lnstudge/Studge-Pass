// S3 C5 (2027-01-02): the background-owned clipboard countdown. The popup
// delegates secret copies to the background (copy-secret message); this
// module owns the write, the in-memory keyed hash and the compare-then-clear
// at countdown end and on lock. Tests use a fake ClipboardIo and fake timers.
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import {
  armCopy,
  armCopyPersistent,
  clearArmed,
  clearOnLock,
  resetArmedForTests,
  restoreArmed,
  type ClipboardIo,
} from "../src/lib/clipboard";

const SECRET = "demo-only-password";

function fakeIo(initial = "") {
  const state = { text: initial, writes: [] as string[], failReads: false };
  const io: ClipboardIo = {
    write: async (text: string) => {
      state.text = text;
      state.writes.push(text);
    },
    read: async () => {
      if (state.failReads) throw new Error("clipboard busy");
      return state.text;
    },
  };
  return { io, state };
}

beforeEach(() => {
  resetArmedForTests();
});

afterEach(() => {
  resetArmedForTests();
  vi.useRealTimers();
});

describe("background-owned clipboard countdown (S3 C5)", () => {
  it("writes the secret and clears it at countdown end", async () => {
    vi.useFakeTimers();
    const { io, state } = fakeIo();
    await armCopy(io, SECRET, 30);
    expect(state.text).toBe(SECRET);
    // The plaintext is not retained anywhere but the clipboard itself.
    vi.advanceTimersByTime(30_000);
    await vi.waitFor(() => expect(state.text).toBe(""));
    expect(state.writes).toEqual([SECRET, ""]);
  });

  it("never wipes a later copy by the user", async () => {
    vi.useFakeTimers();
    const { io, state } = fakeIo();
    await armCopy(io, SECRET, 30);
    state.text = "user-copied-this";
    vi.advanceTimersByTime(30_000);
    await vi.waitFor(() => expect(state.writes.length).toBe(1));
    expect(state.text).toBe("user-copied-this");
    expect(state.writes).toEqual([SECRET]);
  });

  it("leaves the clip alone when the read is refused", async () => {
    vi.useFakeTimers();
    const { io, state } = fakeIo();
    await armCopy(io, SECRET, 30);
    state.failReads = true;
    vi.advanceTimersByTime(30_000);
    await vi.waitFor(() => expect(state.writes.length).toBe(1));
    expect(state.text).toBe(SECRET);
  });

  it("a superseded countdown never clears the newer copy", async () => {
    vi.useFakeTimers();
    const { io, state } = fakeIo();
    await armCopy(io, "first-secret", 30);
    await armCopy(io, "second-secret", 30);
    // The first timer was replaced; only the second copy's timer exists.
    vi.advanceTimersByTime(30_000);
    await vi.waitFor(() => expect(state.text).toBe(""));
    expect(state.writes).toEqual(["first-secret", "second-secret", ""]);
  });

  it("clearArmed with a stale epoch does nothing", async () => {
    const { io, state } = fakeIo();
    await armCopy(io, SECRET, 30);
    await armCopy(io, "second-secret", 30);
    // Epoch 1 is stale (epoch 2 is armed): clearing for epoch 1 must not
    // touch the clipboard even though it holds "second-secret".
    const cleared = await clearArmed(io, 1);
    expect(cleared).toBe(false);
    expect(state.text).toBe("second-secret");
  });

  it("clearOnLock clears while the clip still holds our copy", async () => {
    const { io, state } = fakeIo();
    await armCopy(io, SECRET, 30);
    await clearOnLock(io);
    expect(state.text).toBe("");
    // A second lock with nothing armed is a no-op.
    await clearOnLock(io);
    expect(state.writes).toEqual([SECRET, ""]);
  });

  it("clearOnLock never wipes a later user copy", async () => {
    const { io, state } = fakeIo();
    await armCopy(io, SECRET, 30);
    state.text = "user-copied-this";
    await clearOnLock(io);
    expect(state.text).toBe("user-copied-this");
  });

  it("clearArmed with nothing armed is a no-op", async () => {
    const { io, state } = fakeIo("user-text");
    expect(await clearArmed(io)).toBe(false);
    expect(state.text).toBe("user-text");
    expect(state.writes).toEqual([]);
  });
});

describe("C2: durable armed snapshot (Firefox countdown survives page death)", () => {
  it("armCopyPersistent returns a snapshot that restores compare-then-clear after a page death", async () => {
    const { io, state } = fakeIo();
    const snap = await armCopyPersistent(io, SECRET, 30);
    expect(state.text).toBe(SECRET);
    // The page is stopped and started again: all in-memory state is gone.
    resetArmedForTests();
    expect(await clearArmed(io)).toBe(false);
    expect(state.text).toBe(SECRET);
    // Re-hydrate from the snapshot (what the alarm / page-start path does).
    await restoreArmed(snap);
    expect(await clearArmed(io)).toBe(true);
    expect(state.text).toBe("");
    expect(state.writes).toEqual([SECRET, ""]);
  });

  it("the snapshot never contains the plaintext", async () => {
    const { io } = fakeIo();
    const snap = await armCopyPersistent(io, SECRET, 30);
    expect(JSON.stringify(snap)).not.toContain(SECRET);
    expect(snap.keyRaw.length).toBeGreaterThan(0);
    expect(snap.hash.length).toBeGreaterThan(0);
    expect(snap.endsAt).toBeGreaterThan(Date.now());
    expect(snap.epoch).toBeGreaterThan(0);
  });

  it("a restored snapshot never wipes a later user copy", async () => {
    const { io, state } = fakeIo();
    const snap = await armCopyPersistent(io, SECRET, 30);
    resetArmedForTests();
    await restoreArmed(snap);
    state.text = "user-copied-this";
    expect(await clearArmed(io)).toBe(false);
    expect(state.text).toBe("user-copied-this");
    expect(state.writes).toEqual([SECRET]);
  });

  it("armCopyPersistent sets no in-page timer: the durable countdown is the browser alarm", async () => {
    vi.useFakeTimers();
    const { io, state } = fakeIo();
    await armCopyPersistent(io, SECRET, 30);
    vi.advanceTimersByTime(60_000);
    // No setTimeout was armed, so nothing fired in-page.
    expect(state.writes).toEqual([SECRET]);
    expect(state.text).toBe(SECRET);
  });
});
