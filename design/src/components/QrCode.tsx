import { useMemo } from "react";
import QRCode from "qrcode";
import { cx } from "../lib/cx";

export type QrCodeProps = {
  /** The exact string to encode. Callers must never pass a value that combines
   *  secrets from different channels (SPEC §9.6: the invite link and the
   *  one-time code travel separately — the QR encodes the code only). */
  value: string;
  /** Rendered size in px. */
  size?: number;
  /** Accessible label; the encoded value itself is never put in an attribute. */
  label: string;
  className?: string;
};

/**
 * QR code rendered as pure SVG `<rect>` elements from the module matrix —
 * the encoded payload is never parsed as markup (R-0701 gate:
 * tests/no-raw-html.test.ts bans every raw-HTML sink).
 */
export function QrCode({ value, size = 160, label, className }: QrCodeProps) {
  const cells = useMemo(() => {
    const qr = QRCode.create(value, { errorCorrectionLevel: "M" });
    const n = qr.modules.size;
    const dark: Array<[number, number]> = [];
    for (let row = 0; row < n; row += 1) {
      for (let col = 0; col < n; col += 1) {
        if (qr.modules.data[row * n + col]) dark.push([col, row]);
      }
    }
    return { n, dark };
  }, [value]);

  const quiet = 2; // quiet zone in modules
  const total = cells.n + quiet * 2;
  const cell = size / total;

  return (
    <svg
      className={cx("sd-qr", className)}
      width={size}
      height={size}
      viewBox={`0 0 ${total} ${total}`}
      role="img"
      aria-label={label}
    >
      <rect x={0} y={0} width={total} height={total} className="sd-qr-bg" />
      {cells.dark.map(([col, row]) => (
        <rect
          key={`${col}-${row}`}
          x={col + quiet}
          y={row + quiet}
          width={1}
          height={1}
          className="sd-qr-fg"
        />
      ))}
      {/* cell is derived from size/total; keep the linter happy about cell */}
      <title>{label}</title>
      <desc>{`QR, ${cells.n} by ${cells.n} modules, ${cell.toFixed(2)} px per cell`}</desc>
    </svg>
  );
}
