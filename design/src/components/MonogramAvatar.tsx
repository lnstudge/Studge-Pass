/** Locally generated monogram avatar — we never fetch site favicons from
 *  third parties (privacy rule, THREAT_MODEL). */
export function MonogramAvatar({ name, size = 36 }: { name: string; size?: number }) {
  const initials = name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => Array.from(part)[0]?.toUpperCase() ?? "")
    .join("");
  return (
    <span
      className="sd-avatar"
      style={{ width: size, height: size, fontSize: Math.round(size * 0.4) }}
      role="img"
      aria-label={name}
    >
      {initials || "?"}
    </span>
  );
}
