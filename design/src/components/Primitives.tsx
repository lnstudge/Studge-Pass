// Radix UI wrappers, styled only with tokens. Radix gives us keyboard nav,
// focus management, ARIA wiring and escape/overlay handling for free.
import { Checkbox, Dialog, DropdownMenu, Select, Switch, Tabs, Toast, Tooltip } from "radix-ui";
import { useId } from "react";
import type { ReactNode } from "react";
import { Check, ChevronDown } from "lucide-react";
import { cx } from "../lib/cx";

/* ---------- Select ---------- */
export function SelectField({
  label,
  value,
  onValueChange,
  options,
  placeholder = "Choose…",
  className,
}: {
  label: string;
  value: string;
  onValueChange: (value: string) => void;
  options: { value: string; label: string }[];
  placeholder?: string;
  className?: string;
}) {
  const labelId = useId();
  return (
    <div className={cx("sd-field", className)}>
      <span className="sd-label" id={labelId}>
        {label}
      </span>
      <Select.Root value={value} onValueChange={onValueChange}>
        <Select.Trigger className="sd-select-trigger" aria-labelledby={labelId}>
          <Select.Value placeholder={placeholder} />
          <Select.Icon>
            <ChevronDown size={16} aria-hidden="true" />
          </Select.Icon>
        </Select.Trigger>
        <Select.Portal>
          <Select.Content className="sd-select-content" position="popper">
            <Select.Viewport>
              {options.map((option) => (
                <Select.Item key={option.value} value={option.value} className="sd-select-item">
                  <Select.ItemText>{option.label}</Select.ItemText>
                  <Select.ItemIndicator>
                    <Check size={14} aria-hidden="true" />
                  </Select.ItemIndicator>
                </Select.Item>
              ))}
            </Select.Viewport>
          </Select.Content>
        </Select.Portal>
      </Select.Root>
    </div>
  );
}

/* ---------- Checkbox ---------- */
export function CheckboxField({
  label,
  checked,
  onCheckedChange,
}: {
  label: string;
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
}) {
  return (
    <label className="sd-check-row">
      <Checkbox.Root className="sd-checkbox" checked={checked} onCheckedChange={(v) => onCheckedChange(v === true)}>
        <Checkbox.Indicator>
          <Check size={16} aria-hidden="true" />
        </Checkbox.Indicator>
      </Checkbox.Root>
      <span>{label}</span>
    </label>
  );
}

/* ---------- Switch ---------- */
export function SwitchField({
  label,
  checked,
  onCheckedChange,
}: {
  label: string;
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
}) {
  return (
    <label className="sd-check-row">
      <Switch.Root className="sd-switch" checked={checked} onCheckedChange={onCheckedChange}>
        <Switch.Thumb className="sd-switch-thumb" />
      </Switch.Root>
      <span>{label}</span>
    </label>
  );
}

/* ---------- Tabs ---------- */
export function TabsNav({
  tabs,
  value,
  onValueChange,
}: {
  tabs: { value: string; label: string }[];
  value: string;
  onValueChange: (value: string) => void;
}) {
  return (
    <Tabs.Root value={value} onValueChange={onValueChange}>
      <Tabs.List className="sd-tabs-list" aria-label="Sections">
        {tabs.map((tab) => (
          <Tabs.Trigger key={tab.value} value={tab.value} className="sd-tabs-trigger">
            {tab.label}
          </Tabs.Trigger>
        ))}
      </Tabs.List>
      {/* Content panes keep each trigger's aria-controls valid for axe. */}
      {tabs.map((tab) => (
        <Tabs.Content key={tab.value} value={tab.value} hidden>
          {tab.label}
        </Tabs.Content>
      ))}
    </Tabs.Root>
  );
}

/* ---------- Dialog ---------- */
export function DialogShell({
  open,
  onOpenChange,
  title,
  description,
  children,
  actions,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  children: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="sd-overlay" />
        <Dialog.Content className="sd-dialog" aria-describedby={description ? undefined : undefined}>
          <Dialog.Title className="sd-dialog-title">{title}</Dialog.Title>
          {description && <Dialog.Description className="sd-dialog-description">{description}</Dialog.Description>}
          {children}
          {actions && <div className="sd-dialog-actions">{actions}</div>}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/* ---------- Sheet (side dialog) ---------- */
export function SheetShell({
  open,
  onOpenChange,
  title,
  description,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="sd-overlay" />
        <Dialog.Content className="sd-sheet">
          <Dialog.Title className="sd-sheet-title">{title}</Dialog.Title>
          {description && <Dialog.Description className="sd-sheet-description">{description}</Dialog.Description>}
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/* ---------- Toast ---------- */
export function ToastProvider({ children }: { children: ReactNode }) {
  return (
    <Toast.Provider swipeDirection="right" duration={5000}>
      {children}
      <Toast.Viewport className="sd-toast-viewport" label="Notifications" />
    </Toast.Provider>
  );
}

export function ToastItem({
  open,
  onOpenChange,
  variant = "info",
  title,
  description,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  variant?: "info" | "good" | "critical";
  title: string;
  description?: string;
}) {
  return (
    <Toast.Root open={open} onOpenChange={onOpenChange} className={cx("sd-toast", variant !== "info" && `sd-toast--${variant}`)}>
      <Toast.Title>{title}</Toast.Title>
      {description && <Toast.Description>{description}</Toast.Description>}
    </Toast.Root>
  );
}

/* ---------- Tooltip ---------- */
export function TooltipProvider({ children }: { children: ReactNode }) {
  return <Tooltip.Provider delayDuration={300}>{children}</Tooltip.Provider>;
}

export function Tip({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Tooltip.Root>
      <Tooltip.Trigger asChild>{children}</Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content className="sd-tooltip-content" sideOffset={6}>
          {label}
          <Tooltip.Arrow />
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

/* ---------- Menu (dropdown) ---------- */
export function Menu({
  trigger,
  items,
  onSelect,
}: {
  trigger: ReactNode;
  items: { label: string; value: string; danger?: boolean }[];
  onSelect: (value: string) => void;
}) {
  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild>{trigger}</DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content className="sd-menu-content" sideOffset={6}>
          {items.map((item) => (
            <DropdownMenu.Item
              key={item.value}
              className="sd-menu-item"
              style={item.danger ? { color: "var(--color-critical)" } : undefined}
              onSelect={() => onSelect(item.value)}
            >
              {item.label}
            </DropdownMenu.Item>
          ))}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}
