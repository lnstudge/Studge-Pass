import { forwardRef } from "react";
import type { ButtonHTMLAttributes, ReactNode } from "react";
import { cx } from "../lib/cx";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "danger" | "ghost";
  size?: "md" | "sm";
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  ({ variant = "secondary", size = "md", className, children, ...props }, ref) => (
    <button
      ref={ref}
      className={cx("sd-btn", variant === "primary" && "sd-btn--primary", variant === "danger" && "sd-btn--danger", variant === "ghost" && "sd-btn--ghost", size === "sm" && "sd-btn--sm", className)}
      {...props}
    >
      {children}
    </button>
  ),
);
Button.displayName = "Button";

export interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  label: string; // always required: icon-only buttons need an accessible name
  children: ReactNode;
}

export const IconButton = forwardRef<HTMLButtonElement, IconButtonProps>(
  ({ label, className, children, ...props }, ref) => (
    <button ref={ref} type="button" aria-label={label} title={label} className={cx("sd-icon-btn", className)} {...props}>
      {children}
    </button>
  ),
);
IconButton.displayName = "IconButton";
