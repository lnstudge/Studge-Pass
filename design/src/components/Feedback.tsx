import type { ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Info, XCircle } from "lucide-react";
import { cx } from "../lib/cx";

/* Badge / Pill */
export function Badge({
  tone = "neutral",
  children,
  className,
}: {
  tone?: "neutral" | "accent" | "good" | "warning" | "critical";
  children: ReactNode;
  className?: string;
}) {
  return (
    <span className={cx("sd-badge", tone !== "neutral" && `sd-badge--${tone}`, className)}>
      {children}
    </span>
  );
}

/* Banner (info / warning / critical) */
export function Banner({
  variant = "info",
  title,
  children,
  className,
}: {
  variant?: "info" | "good" | "warning" | "critical";
  title?: string;
  children?: ReactNode;
  className?: string;
}) {
  const Icon = variant === "critical" ? XCircle : variant === "warning" ? AlertTriangle : variant === "good" ? CheckCircle2 : Info;
  return (
    <div className={cx("sd-banner", `sd-banner--${variant}`, className)} role={variant === "critical" ? "alert" : "status"}>
      <Icon className="sd-banner-icon" size={20} aria-hidden="true" />
      <div>
        {title && <strong>{title}</strong>}
        {children}
      </div>
    </div>
  );
}

/* Card */
export function Card({ children, className, ...props }: { children: ReactNode; className?: string } & React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cx("sd-card", className)} {...props}>
      {children}
    </div>
  );
}

/* Skeleton (loading placeholder, not a spinner) */
export function Skeleton({ width, height = 16, className }: { width?: string | number; height?: string | number; className?: string }) {
  return (
    <div
      className={cx("sd-skeleton", className)}
      style={{ width: typeof width === "number" ? `${width}px` : width, height: typeof height === "number" ? `${height}px` : height }}
      aria-hidden="true"
    />
  );
}

/* EmptyState */
export function EmptyState({
  icon,
  title,
  text,
  action,
}: {
  icon: ReactNode;
  title: string;
  text: string;
  action?: ReactNode;
}) {
  return (
    <div className="sd-empty">
      <span className="sd-empty-icon" aria-hidden="true">
        {icon}
      </span>
      <p className="sd-empty-title">{title}</p>
      <p className="sd-empty-text">{text}</p>
      {action}
    </div>
  );
}
