import { forwardRef, useState } from "react";
import type { InputHTMLAttributes } from "react";
import { Eye, EyeOff } from "lucide-react";
import { cx } from "../lib/cx";
import { Input } from "./Field";

/** Lightweight strength estimate (0–3): length plus character variety.
 *  Deliberately dependency-free; the server-side zxcvbn score is separate. */
export function passwordStrength(password: string): 0 | 1 | 2 | 3 {
  if (password.length === 0) return 0;
  let variety = 0;
  if (/[a-z]/.test(password)) variety++;
  if (/[A-Z]/.test(password)) variety++;
  if (/[0-9]/.test(password)) variety++;
  if (/[^a-zA-Z0-9]/.test(password)) variety++;
  const lengthScore = password.length >= 8 ? 1 : 0;
  const longScore = password.length >= 14 ? 1 : 0;
  const score = lengthScore + longScore + (variety >= 3 ? 1 : 0);
  return Math.min(3, Math.max(password.length > 0 ? 1 : 0, score)) as 0 | 1 | 2 | 3;
}

const STRENGTH_LABELS = ["Weak", "Fair", "Good", "Strong"] as const;

export interface PasswordFieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, "type"> {
  showStrength?: boolean;
}

/** Password input with a reveal toggle. The revealed state never logs the
 *  value; the toggle only flips the input type. */
export const PasswordField = forwardRef<HTMLInputElement, PasswordFieldProps>(
  ({ showStrength = false, className, value, ...props }, ref) => {
    const [revealed, setRevealed] = useState(false);
    const password = typeof value === "string" ? value : "";
    const strength = showStrength ? passwordStrength(password) : null;
    return (
      <div className={cx("sd-field", className)}>
        <div className="sd-password-wrap">
          <Input
            ref={ref}
            type={revealed ? "text" : "password"}
            autoComplete="current-password"
            spellCheck={false}
            value={value}
            {...props}
          />
          <button
            type="button"
            className="sd-password-toggle"
            aria-label={revealed ? "Hide password" : "Reveal password"}
            aria-pressed={revealed}
            onClick={() => setRevealed((r) => !r)}
          >
            {revealed ? <EyeOff size={18} aria-hidden="true" /> : <Eye size={18} aria-hidden="true" />}
          </button>
        </div>
        {strength !== null && (
          <>
            <div className="sd-strength" role="meter" aria-label="Password strength" aria-valuemin={0} aria-valuemax={3} aria-valuenow={strength}>
              {[0, 1, 2, 3].map((level) => (
                <span key={level} className="sd-strength-bar" data-on={level < strength + 1} data-level={strength} aria-hidden="true" />
              ))}
            </div>
            <span className="sd-strength-label">{STRENGTH_LABELS[strength]}</span>
          </>
        )}
      </div>
    );
  },
);
PasswordField.displayName = "PasswordField";
