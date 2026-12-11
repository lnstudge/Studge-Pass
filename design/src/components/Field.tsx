import { cloneElement, forwardRef, isValidElement, useId } from "react";
import type { InputHTMLAttributes, ReactElement, ReactNode } from "react";
import { cx } from "../lib/cx";

export interface FieldProps {
  label: string;
  hint?: string;
  error?: string;
  children: ReactNode;
  className?: string;
}

/** Labelled form field with hint/error text wired up via aria-describedby. */
export function Field({ label, hint, error, children, className }: FieldProps) {
  const id = useId();
  const describedBy = error ? `${id}-error` : hint ? `${id}-hint` : undefined;
  return (
    <div className={cx("sd-field", className)}>
      <label className="sd-label" htmlFor={id}>
        {label}
      </label>
      <FieldInput id={id} aria-describedby={describedBy} aria-invalid={error ? true : undefined}>
        {children}
      </FieldInput>

      {error ? (
        <span className="sd-error-text" id={`${id}-error`} role="alert">
          {error}
        </span>
      ) : hint ? (
        <span className="sd-hint" id={`${id}-hint`}>
          {hint}
        </span>
      ) : null}
    </div>
  );
}

// Attaches id/aria-* to a single child input element.
function FieldInput({
  id,
  children,
  ...aria
}: {
  id: string;
  children: ReactNode;
  "aria-describedby"?: string;
  "aria-invalid"?: boolean;
}) {
  if (isValidElement(children)) {
    return cloneElement(children as ReactElement<Record<string, unknown>>, { id, ...aria });
  }
  return <>{children}</>;
}

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  invalid?: boolean;
}

export const Input = forwardRef<HTMLInputElement, InputProps>(({ className, invalid, ...props }, ref) => (
  <input ref={ref} className={cx("sd-input", className)} aria-invalid={invalid || undefined} {...props} />
));
Input.displayName = "Input";
