// CopyButton clipboard hygiene: with clearOnExpire the OS clipboard is
// cleared when the countdown ends (secret values: invite/safety/recovery
// codes); without it only the caller's DOM state wipes (links, blobs).
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { CopyButton, COPY_SECONDS } from "../src/components/CopyButton";

const writeText = vi.fn().mockResolvedValue(undefined);
Object.assign(navigator, { clipboard: { writeText } });

beforeEach(() => writeText.mockClear());
afterEach(() => cleanup());

describe("CopyButton clearOnExpire", () => {
  it("clears the OS clipboard when the countdown ends", async () => {
    vi.useFakeTimers();
    try {
      render(<CopyButton value="secret-code" clearOnExpire label="Copy" />);
      await act(async () => {
        fireEvent.click(screen.getByText("Copy"));
      });
      expect(writeText).toHaveBeenCalledWith("secret-code");
      writeText.mockClear();
      act(() => {
        vi.advanceTimersByTime(COPY_SECONDS * 1000 + 500);
      });
      expect(writeText).toHaveBeenCalledWith("");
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
      act(() => {
        vi.advanceTimersByTime(COPY_SECONDS * 1000 + 500);
      });
      expect(writeText).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("still calls onExpire when the clipboard clear is refused", async () => {
    vi.useFakeTimers();
    const onExpire = vi.fn();
    try {
      render(<CopyButton value="secret-code" clearOnExpire onExpire={onExpire} label="Copy" />);
      await act(async () => {
        fireEvent.click(screen.getByText("Copy"));
      });
      // The clear write (not the copy itself) is refused; the rejection is
      // swallowed and onExpire still fires at the end of the countdown.
      writeText.mockRejectedValueOnce(new Error("denied"));
      act(() => {
        vi.advanceTimersByTime(COPY_SECONDS * 1000 + 500);
      });
      expect(onExpire).toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
      writeText.mockResolvedValue(undefined);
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
      act(() => {
        vi.advanceTimersByTime(COPY_SECONDS * 1000 + 500);
      });
      expect(onExpire).not.toHaveBeenCalled();
      expect(screen.getByText("Copy")).toBeTruthy();
    } finally {
      vi.useRealTimers();
      writeText.mockResolvedValue(undefined);
    }
  });
});
