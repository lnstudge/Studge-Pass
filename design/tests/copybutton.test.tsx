// CopyButton clipboard hygiene (S3 C3): with clearOnExpire the OS clipboard
// is cleared when the countdown ends ONLY while it still holds exactly the
// copied value (read back and compared first) — a later copy by the user is
// never wiped. Without it only the caller's DOM state wipes (links, blobs).
// With copyValue the write goes through the given function (the desktop app
// routes secret copies through the Rust side, which owns the clipboard and
// its hash-compared clear) and the component never touches
// navigator.clipboard.
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { CopyButton, COPY_SECONDS } from "../src/components/CopyButton";

const writeText = vi.fn().mockResolvedValue(undefined);
const readText = vi.fn().mockResolvedValue("");
Object.assign(navigator, { clipboard: { writeText, readText } });

beforeEach(() => {
  writeText.mockClear();
  readText.mockClear();
  readText.mockResolvedValue("");
  writeText.mockResolvedValue(undefined);
});
afterEach(() => cleanup());

/** Advance past the countdown and flush the async compare-then-clear. */
async function runCountdown() {
  await act(async () => {
    vi.advanceTimersByTime(COPY_SECONDS * 1000 + 500);
  });
  // Flush the readText -> compare -> writeText microtask chain.
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe("CopyButton clearOnExpire (compare-then-clear)", () => {
  it("clears the OS clipboard at countdown end while it still holds our value", async () => {
    vi.useFakeTimers();
    try {
      readText.mockResolvedValue("secret-code");
      render(<CopyButton value="secret-code" clearOnExpire label="Copy" />);
      await act(async () => {
        fireEvent.click(screen.getByText("Copy"));
      });
      expect(writeText).toHaveBeenCalledWith("secret-code");
      writeText.mockClear();
      await runCountdown();
      expect(readText).toHaveBeenCalled();
      expect(writeText).toHaveBeenCalledWith("");
    } finally {
      vi.useRealTimers();
    }
  });

  it("does NOT clear the OS clipboard when the user copied something else in between", async () => {
    vi.useFakeTimers();
    try {
      render(<CopyButton value="secret-code" clearOnExpire label="Copy" />);
      await act(async () => {
        fireEvent.click(screen.getByText("Copy"));
      });
      writeText.mockClear();
      // The user copies something else (here or in another app) before the
      // countdown ends.
      readText.mockResolvedValue("user-copied-this");
      await runCountdown();
      expect(writeText).not.toHaveBeenCalledWith("");
      expect(writeText).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("does NOT clear when the clipboard read is refused, and still calls onExpire", async () => {
    vi.useFakeTimers();
    const onExpire = vi.fn();
    try {
      render(<CopyButton value="secret-code" clearOnExpire onExpire={onExpire} label="Copy" />);
      await act(async () => {
        fireEvent.click(screen.getByText("Copy"));
      });
      writeText.mockClear();
      readText.mockRejectedValue(new Error("denied"));
      await runCountdown();
      expect(writeText).not.toHaveBeenCalledWith("");
      expect(onExpire).toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("leaves the OS clipboard alone without clearOnExpire", async () => {
    vi.useFakeTimers();
    try {
      render(<CopyButton value="ciphertext-blob" label="Copy" />);
      await act(async () => {
        fireEvent.click(screen.getByText("Copy"));
      });
      expect(writeText).toHaveBeenCalledWith("ciphertext-blob");
      writeText.mockClear();
      await runCountdown();
      expect(writeText).not.toHaveBeenCalled();
      expect(readText).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("starts no countdown when the copy write itself is refused", async () => {
    vi.useFakeTimers();
    const onExpire = vi.fn();
    writeText.mockRejectedValueOnce(new Error("denied"));
    try {
      render(<CopyButton value="secret-code" clearOnExpire onExpire={onExpire} label="Copy" />);
      await act(async () => {
        fireEvent.click(screen.getByText("Copy"));
      });
      await runCountdown();
      expect(onExpire).not.toHaveBeenCalled();
      expect(screen.getByText("Copy")).toBeTruthy();
    } finally {
      vi.useRealTimers();
      writeText.mockResolvedValue(undefined);
    }
  });
});

describe("CopyButton copyValue (Rust-owned clipboard path)", () => {
  it("routes the write through copyValue and never touches navigator.clipboard", async () => {
    vi.useFakeTimers();
    const copyValue = vi.fn().mockResolvedValue(undefined);
    const onExpire = vi.fn();
    try {
      render(
        <CopyButton value="secret-code" copyValue={copyValue} clearOnExpire onExpire={onExpire} label="Copy" />,
      );
      await act(async () => {
        fireEvent.click(screen.getByText("Copy"));
      });
      expect(copyValue).toHaveBeenCalledWith("secret-code");
      expect(writeText).not.toHaveBeenCalled();
      await runCountdown();
      // The copy implementation owns the OS clipboard and its clear; the
      // component must not blind-write anything.
      expect(writeText).not.toHaveBeenCalled();
      expect(readText).not.toHaveBeenCalled();
      expect(onExpire).toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("starts no countdown when copyValue refuses", async () => {
    vi.useFakeTimers();
    const copyValue = vi.fn().mockRejectedValue(new Error("clipboard unavailable"));
    const onExpire = vi.fn();
    try {
      render(<CopyButton value="secret-code" copyValue={copyValue} onExpire={onExpire} label="Copy" />);
      await act(async () => {
        fireEvent.click(screen.getByText("Copy"));
      });
      await runCountdown();
      expect(onExpire).not.toHaveBeenCalled();
      expect(writeText).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });
});
