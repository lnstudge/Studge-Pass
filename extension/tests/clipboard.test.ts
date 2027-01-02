// S3 C5 (2027-01-02): the background-owned clipboard countdown. The popup
// delegates secret copies to the background (copy-secret message); this
// module owns the write, the in-memory keyed hash and the compare-then-clear
// at countdown end and on lock. Tests use a fake ClipboardIo and fake timers.
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import {
  armCopy,
  armCopyPersistent,
  armedEpoch,
  clearArmed,
  clearOnLock,
  resetArmedForTests,
  restoreArmed,
  setOnSettled,
  type ClipboardIo,
} from "../src/lib/clipboard";

const SECRET = "demo-only-password";

function fakeIo(initial = "") {
  const state = {
    text: initial,
    writes: [] as string[],
    failReads: false,
    readFailuresLeft: 0,
    writeFailuresLeft: 0,
    reads: 0,
  };
  const io: ClipboardIo = {
    write: async (text: string) => {
      if (state.writeFailuresLeft > 0) {
        state.writeFailuresLeft -= 1;
        throw new Error("clipboard busy");
      }
      state.text = text;
      state.writes.push(text);
    },
    read: async () => {
      state.reads += 1;
      if (state.failReads || state.readFailuresLeft > 0) {
        if (state.readFailuresLeft > 0) {
          state.readFailuresLeft -= 1;
        }
        throw new Error("clipboard busy");
      }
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

describe("C6: clearArmed retries a busy clipboard within a short window", () => {
  it("retries a failed read and then clears", async () => {
    const { io, state } = fakeIo();
    await armCopy(io, SECRET, 30);
    state.readFailuresLeft = 2;
    const cleared = await clearArmed(io);
    expect(cleared).toBe(true);
    expect(state.text).toBe("");
    expect(state.reads).toBe(3);
    expect(state.writes).toEqual([SECRET, ""]);
  });

  it("retries a failed clear write and then clears", async () => {
    const { io, state } = fakeIo();
    await armCopy(io, SECRET, 30);
    state.writeFailuresLeft = 1; // the clear's write fails once
    const cleared = await clearArmed(io);
    expect(cleared).toBe(true);
    expect(state.text).toBe("");
    expect(state.writes).toEqual([SECRET, ""]);
  });

  it("keeps the guard when the whole window is busy, so a later clear still works", async () => {
    const { io, state } = fakeIo();
    await armCopy(io, SECRET, 30);
    state.failReads = true;
    const cleared = await clearArmed(io);
    expect(cleared).toBe(false);
    expect(state.reads).toBe(5); // the whole retry window was used
    expect(state.text).toBe(SECRET);
    // The guard survived: with the clipboard readable again a later
    // clear still clears (the founder's busy-clipboard lock repro).
    state.failReads = false;
    expect(await clearArmed(io)).toBe(true);
    expect(state.text).toBe("");
  });

  it("never retries a later user copy: one read, no wipe", async () => {
    const { io, state } = fakeIo();
    await armCopy(io, SECRET, 30);
    state.text = "user-copied-this";
    const cleared = await clearArmed(io);
    expect(cleared).toBe(false);
    expect(state.reads).toBe(1);
    expect(state.text).toBe("user-copied-this");
    expect(state.writes).toEqual([SECRET]);
  });

  it("fires the settle hook with the epoch when the clear settles, and not on give-up", async () => {
    const settled: number[] = [];
    setOnSettled((epoch) => settled.push(epoch));
    try {
      const { io, state } = fakeIo();
      await armCopy(io, SECRET, 30);
      const epoch = armedEpoch();
      expect(epoch).not.toBeNull();
      expect(await clearArmed(io)).toBe(true);
      expect(settled).toEqual([epoch]);
      // Nothing armed now: a further clear settles nothing.
      expect(await clearArmed(io)).toBe(false);
      expect(settled).toEqual([epoch]);

      // Give-up (busy window) keeps the guard: no settle fires.
      settled.length = 0;
      await armCopy(io, SECRET, 30);
      state.failReads = true;
      expect(await clearArmed(io)).toBe(false);
      expect(settled).toEqual([]);
      expect(armedEpoch()).not.toBeNull();
    } finally {
      setOnSettled(null);
    }
  });
});
