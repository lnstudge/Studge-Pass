/** Animated health-score ring. Honours prefers-reduced-motion via the global
 *  CSS override (transition-duration ~0). `showCaption={false}` keeps the
 *  accessible name but hides the visible caption for dense rows/cards. */
export function ScoreRing({ score, caption = "Health score", size = 96, showCaption = true }: { score: number; caption?: string; size?: number; showCaption?: boolean }) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const radius = (size - 12) / 2;
  const circumference = 2 * Math.PI * radius;
  const strokeWidth = Math.max(3, Math.round(size * 0.08));
  const tone = clamped >= 80 ? "good" : clamped >= 50 ? "warning" : "critical";
  return (
    <span className="sd-score-ring" style={{ width: size, height: size }} role="img" aria-label={`${caption}: ${clamped} out of 100`}>
      <svg className="sd-score-ring-svg" width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
        <circle className="sd-score-ring-bg" cx={size / 2} cy={size / 2} r={radius} fill="none" strokeWidth={strokeWidth} />
        <circle
          className="sd-score-ring-fg"
          data-tone={tone}
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={circumference * (1 - clamped / 100)}
        />
      </svg>
      <span className="sd-score-ring-label">
        <span
          className="sd-score-ring-value"
          style={{ fontSize: Math.max(8, size * 0.24) }}
        >
          {clamped}
        </span>
        {showCaption && <span className="sd-score-ring-caption">{caption}</span>}
      </span>
    </span>
  );
}

export function ProgressBar({ segments }: { segments: { value: number; color?: string }[] }) {
  const total = segments.reduce((sum, s) => sum + s.value, 0) || 1;
  return (
    <div className="sd-progress" role="progressbar" aria-label="Breakdown" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round((segments.reduce((s, x) => s + x.value, 0) / total) * 100)}>
      {segments.map((seg, i) => (
        <span
          key={i}
          className="sd-progress-seg"
          style={{ width: `${(seg.value / total) * 100}%`, background: seg.color ?? "var(--color-accent-text)" }}
        />
      ))}
    </div>
  );
}
