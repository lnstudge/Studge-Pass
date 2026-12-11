import { tokens } from "../generated/tokens";

const PALETTE = [tokens.dataviz.teal, tokens.dataviz.blue, tokens.dataviz.amber, tokens.dataviz.coral, tokens.dataviz.green, tokens.dataviz.slate];

function hash(text: string): number {
  let h = 0;
  for (let i = 0; i < text.length; i++) h = (h * 31 + text.charCodeAt(i)) >>> 0;
  return h;
}

/** Locally generated monogram avatar — we never fetch site favicons from
 *  third parties (privacy rule, THREAT_MODEL). */
export function MonogramAvatar({ name, size = 36 }: { name: string; size?: number }) {
  const initials = name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => Array.from(part)[0]?.toUpperCase() ?? "")
    .join("");
  const background = PALETTE[hash(name.toLowerCase()) % PALETTE.length];
  return (
    <span
      className="sd-avatar"
      style={{ width: size, height: size, background, fontSize: Math.round(size * 0.4) }}
      role="img"
      aria-label={name}
    >
      {initials || "?"}
    </span>
  );
}
