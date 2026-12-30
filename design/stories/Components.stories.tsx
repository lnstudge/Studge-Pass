import type { Meta, StoryObj } from "@storybook/react-vite";
import { useState } from "react";
import {
  Badge,
  Banner,
  Button,
  Card,
  CheckboxField,
  CopyButton,
  DialogShell,
  EmptyState,
  Field,
  IconButton,
  Input,
  Menu,
  MonogramAvatar,
  PasswordField,
  ProgressBar,
  ScoreRing,
  SelectField,
  SheetShell,
  Skeleton,
  SwitchField,
  TabsNav,
  ToastProvider,
  TotpCode,
  rfc6238TestSecret,
  VaultListRow,
} from "../src/index";
import { KeyRound, Lock, Plus, Search, Trash2 } from "lucide-react";

const meta = {
  title: "Components",
  parameters: { layout: "padded" },
} satisfies Meta;
export default meta;

export const Buttons: StoryObj = {
  render: () => (
    <div className="sd-stack" style={{ maxWidth: 420 }}>
      <div className="sd-row">
        <Button variant="primary">Save changes</Button>
        <Button>Cancel</Button>
        <Button variant="danger">Delete vault</Button>
        <Button variant="ghost">Skip</Button>
        <Button disabled>Disabled</Button>
      </div>
      <div className="sd-row">
        <IconButton label="Add item"><Plus size={18} /></IconButton>
        <IconButton label="Search"><Search size={18} /></IconButton>
        <IconButton label="Delete"><Trash2 size={18} /></IconButton>
      </div>
    </div>
  ),
};

export const Inputs: StoryObj = {
  render: () => (
    <div className="sd-stack" style={{ maxWidth: 420 }}>
      <Field label="Email" hint="Used for the account id.">
        <Input placeholder="you@example.com" />
      </Field>
      <Field label="Vault name" error="Name is already used.">
        <Input defaultValue="Personal" invalid />
      </Field>
      <Field label="Master password">
        <PasswordField showStrength value="Tr0ub4dor&3-long!" onChange={() => {}} />
      </Field>
    </div>
  ),
};

/** E4+C3 (2026-12-30): every ring configuration in use — vault row
 *  (32/2.5/11), hero card (62/4/17), health dashboard (112, defaults) —
 *  x scores 0/34/98/100. visual/score-ring-fit.spec.ts measures that the
 *  number stays fully inside the ring's inner edge for every combination,
 *  in both themes, and that a score of 98 still leaves a visible gap. */
export const ScoreRingFit: StoryObj = {
  render: () => (
    <div className="sd-stack" style={{ maxWidth: 480 }}>
      {[
        { size: 32, strokeWidth: 2.5, valueSize: 11 },
        { size: 62, strokeWidth: 4, valueSize: 17 },
        { size: 112 },
      ].map((cfg) => (
        <div className="sd-row" key={cfg.size} data-ring-size={cfg.size}>
          {[0, 34, 98, 100].map((score) => (
            <ScoreRing
              key={score}
              score={score}
              size={cfg.size}
              strokeWidth={cfg.strokeWidth}
              valueSize={cfg.valueSize}
              showCaption={false}
              caption={`Score ${score}`}
            />
          ))}
        </div>
      ))}
    </div>
  ),
};

export const Controls: StoryObj = {
  render: () => {
    const [sync, setSync] = useState(true);
    const [news, setNews] = useState(false);
    const [vault, setVault] = useState("personal");
    const [tab, setTab] = useState("all");
    return (
      <div className="sd-stack" style={{ maxWidth: 420 }}>
        <SwitchField label="Sync with relay" checked={sync} onCheckedChange={setSync} />
        <CheckboxField label="Email me product news" checked={news} onCheckedChange={setNews} />
        <SelectField
          label="Default vault"
          value={vault}
          onValueChange={setVault}
          options={[
            { value: "personal", label: "Personal" },
            { value: "work", label: "Work" },
            { value: "family", label: "Family" },
          ]}
        />
        <TabsNav tabs={[{ value: "all", label: "All" }, { value: "logins", label: "Logins" }, { value: "passkeys", label: "Passkeys" }]} value={tab} onValueChange={setTab} />
      </div>
    );
  },
};

export const Feedback: StoryObj = {
  render: () => (
    <div className="sd-stack" style={{ maxWidth: 560 }}>
      <div className="sd-row">
        <Badge>Login</Badge>
        <Badge tone="accent">Passkey</Badge>
        <Badge tone="good">Strong</Badge>
        <Badge tone="warning">Reused</Badge>
        <Badge tone="critical">Leaked</Badge>
      </div>
      <Banner variant="info" title="Sync is on.">Your vault encrypts on this device before anything leaves it.</Banner>
      <Banner variant="warning" title="2 passwords are reused.">Reusing a password across sites multiplies the damage of one breach.</Banner>
      <Banner variant="critical" title="1 password appeared in a breach.">Change it now — start with your email account.</Banner>
    </div>
  ),
};

export const CardsStates: StoryObj = {
  render: () => (
    <div className="sd-stack" style={{ maxWidth: 560 }}>
      <Card>
        <strong>Card</strong> — settings and details live here.
      </Card>
      <div className="sd-row">
        <Skeleton width={120} />
        <Skeleton width="40%" />
        <Skeleton width={64} height={32} />
      </div>
      <Card>
        <EmptyState
          icon={<Lock size={24} />}
          title="No items yet"
          text="Add your first login — it is encrypted on this device before it syncs anywhere."
          action={<Button variant="primary">Add login</Button>}
        />
      </Card>
    </div>
  ),
};

export const Dialogs: StoryObj = {
  render: () => {
    const [dialog, setDialog] = useState(false);
    const [sheet, setSheet] = useState(false);
    return (
      <div className="sd-row">
        <Button onClick={() => setDialog(true)}>Open dialog</Button>
        <Button onClick={() => setSheet(true)}>Open sheet</Button>
        <DialogShell
          open={dialog}
          onOpenChange={setDialog}
          title="Delete item?"
          description="This permanently removes the item from every synced device."
          actions={
            <>
              <Button onClick={() => setDialog(false)}>Cancel</Button>
              <Button variant="danger" onClick={() => setDialog(false)}>Delete</Button>
            </>
          }
        >
          <p className="sd-muted">The item “Demo Bank” will be removed.</p>
        </DialogShell>
        <SheetShell open={sheet} onOpenChange={setSheet} title="Item editor" description="Changes are signed and synced.">
          <Field label="Title"><Input defaultValue="Demo Bank" /></Field>
        </SheetShell>
      </div>
    );
  },
};

export const Domain: StoryObj = {
  render: () => (
    <ToastProvider>
      <div className="sd-stack" style={{ maxWidth: 560 }}>
        <Card>
          <div className="sd-row" style={{ justifyContent: "space-between" }}>
            <div className="sd-row">
              <MonogramAvatar name="Demo Bank" />
              <div>
                <div style={{ fontWeight: 600 }}>Demo Bank</div>
                <div className="sd-muted" style={{ fontSize: 13 }}>user@demo.example</div>
              </div>
            </div>
            <CopyButton value="hunter2-demo-only" label="Copy password" />
          </div>
        </Card>
        <Card>
          <div className="sd-row" style={{ justifyContent: "space-between" }}>
            <span className="sd-muted">TOTP</span>
            <TotpCode secret={rfc6238TestSecret()} now={59_000} />
          </div>
        </Card>
        <div className="sd-row">
          <ScoreRing score={82} />
          <div>
            <strong>Vault health</strong>
            <p className="sd-muted" style={{ margin: "4px 0 0" }}>1 leaked password to fix.</p>
            <ProgressBar segments={[{ value: 82, color: "var(--color-good)" }, { value: 18, color: "var(--color-line)" }]} />
          </div>
        </div>
        <Menu
          trigger={<Button>Actions</Button>}
          items={[
            { value: "edit", label: "Edit" },
            { value: "duplicate", label: "Duplicate" },
            { value: "delete", label: "Delete", danger: true },
          ]}
          onSelect={() => {}}
        />
      </div>
    </ToastProvider>
  ),
};

export const VaultRows: StoryObj = {
  render: () => (
    <div className="sd-list" style={{ maxWidth: 560 }}>
      <VaultListRow title="Northwind Mail" subtitle="asha@demo.example" feature trailing={<KeyRound size={16} className="sd-muted" />} />
      <VaultListRow title="Tax portal" subtitle="asha@demo.example" />
      <VaultListRow title="Demo Bank" subtitle="user@demo.example" selected trailing={<KeyRound size={16} className="sd-muted" />} />
      <VaultListRow title="Passport" subtitle="Travel documents" trailing={<Badge tone="accent">Secure note</Badge>} />
      <VaultListRow title="GitHub" subtitle="alex.chen@example.com" />
      <VaultListRow title="Very long item title that must ellipsize instead of breaking the layout across two lines" subtitle="a very long subtitle as well" />
    </div>
  ),
};
