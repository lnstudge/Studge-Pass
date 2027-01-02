import type { Meta, StoryObj } from "@storybook/react-vite";
import { useState } from "react";
import {
  Badge,
  Banner,
  Button,
  Card,
  CopyButton,
  EmptyState,
  Field,
  HeroCard,
  IconButton,
  Input,
  PasswordField,
  ProgressBar,
  ScoreRing,
  SelectField,
  SwitchField,
  TotpCode,
  rfc6238TestSecret,
  VaultListRow,
} from "../src/index";
import { ArrowLeft, Copy, KeyRound, Lock, Plus, ShieldCheck } from "lucide-react";

// Full-page mockups with DEMO data only. Each story has a desktop and a
// 360px extension-popup variant via the viewportWidth parameter.

const meta = {
  title: "Mockups",
  parameters: { layout: "fullscreen" },
} satisfies Meta;
export default meta;

const demoItems = [
  { id: "1", title: "Demo Bank", sub: "user@demo.example" },
  { id: "2", title: "GitHub", sub: "alex.chen@example.com" },
  { id: "3", title: "Cloud storage", sub: "alex@demo.example" },
  { id: "4", title: "Flight bookings", sub: "user@mail.example" },
];

function Page({ children }: { children: React.ReactNode }) {
  return <div className="sd-page">{children}</div>;
}

function Header({ title, back }: { title: string; back?: () => void }) {
  return (
    <div className="sd-page-header">
      <div className="sd-row">
        {back && <IconButton label="Back" onClick={back}><ArrowLeft size={18} /></IconButton>}
        <h1 className="sd-page-title">{title}</h1>
      </div>
      <IconButton label="Add item"><Plus size={18} /></IconButton>
    </div>
  );
}

export const Onboarding: StoryObj = {
  render: () => {
    const [step, setStep] = useState(0);
    return (
      <Page>
        <Card style={{ maxWidth: 460, margin: "48px auto" }}>
          {step === 0 && (
            <div className="sd-stack">
              <h1 className="sd-page-title">Create your account</h1>
              <p className="sd-muted">The master password never leaves this device. We can't reset it — write it down.</p>
              <Field label="Master password">
                <PasswordField showStrength value="" onChange={() => {}} />
              </Field>
              <Field label="Repeat master password">
                <PasswordField value="" onChange={() => {}} />
              </Field>
              <SwitchField label="Sync with the relay (end-to-end encrypted)" checked onCheckedChange={() => {}} />
              <Button variant="primary" onClick={() => setStep(1)}>Create account</Button>
            </div>
          )}
          {step === 1 && (
            <div className="sd-stack">
              <h1 className="sd-page-title">Your Secret Key</h1>
              <Banner variant="warning" title="Shown exactly once.">Store it with your recovery kit — anyone with it can unlock your account.</Banner>
              <Card className="sd-code sd-code--small">studge-sk-demo-0000-0000-0000-000000000000</Card>
              <Button variant="primary" onClick={() => setStep(2)}>I saved it</Button>
            </div>
          )}
          {step === 2 && (
            <div className="sd-stack">
              <EmptyState
                icon={<ShieldCheck size={24} />}
                title="You're set up"
                text="Your vault is encrypted on this device. Sync only ever sends ciphertext."
                action={<Button variant="primary">Open vault</Button>}
              />
            </div>
          )}
        </Card>
      </Page>
    );
  },
};

export const Unlock: StoryObj = {
  render: () => (
    <Page>
      <Card style={{ maxWidth: 400, margin: "64px auto" }}>
        <div className="sd-stack">
          <div className="sd-row"><Lock size={20} /><h1 className="sd-page-title">Unlock</h1></div>
          <Field label="Master password">
            <PasswordField value="" onChange={() => {}} />
          </Field>
          <Banner variant="critical" title="Wrong password">Try again, or use your Secret Key.</Banner>
          <Button variant="primary">Unlock</Button>
          <Button variant="ghost">Use Secret Key instead</Button>
        </div>
      </Card>
    </Page>
  ),
};

export const VaultList: StoryObj = {
  render: () => (
    <Page>
      <Header title="Vault" />
      <div className="sd-list">
        {demoItems.map((item, i) => (
          <VaultListRow key={item.id} title={item.title} subtitle={item.sub} feature={i === 0} selected={i === 1} trailing={<KeyRound size={16} className="sd-muted" />} />
        ))}
      </div>
    </Page>
  ),
};

export const ItemDetail: StoryObj = {
  render: () => (
    <Page>
      <Header title="Demo Bank" back={() => {}} />
      <div className="sd-stack">
        <Card>
          <div className="sd-stack">
            <div className="sd-row" style={{ justifyContent: "space-between" }}>
              <strong>Username</strong>
              <CopyButton value="user@demo.example" />
            </div>
            <div className="sd-row" style={{ justifyContent: "space-between" }}>
              <strong>Password</strong>
              <div className="sd-row">
                <span aria-label="hidden password">••••••••••</span>
                <CopyButton value="demo-only-password" />
              </div>
            </div>
            <div className="sd-row" style={{ justifyContent: "space-between" }}>
              <strong>TOTP</strong>
              <TotpCode secret={rfc6238TestSecret()} now={59_000} />
            </div>
          </div>
        </Card>
        <div className="sd-row">
          <Badge tone="good">Strong</Badge>
          <Badge tone="accent">Login</Badge>
          <Badge>banking</Badge>
        </div>
      </div>
    </Page>
  ),
};

export const ItemEditor: StoryObj = {
  render: () => (
    <Page>
      <Header title="Edit item" back={() => {}} />
      <div className="sd-stack" style={{ maxWidth: 480 }}>
        <Field label="Title"><Input defaultValue="Demo Bank" /></Field>
        <Field label="Username"><Input defaultValue="user@demo.example" /></Field>
        <Field label="Password">
          <PasswordField showStrength value="demo-only-password" onChange={() => {}} />
        </Field>
        <Field label="URL"><Input defaultValue="https://demo.example/login" /></Field>
        <SelectField label="Vault" value="personal" onValueChange={() => {}} options={[{ value: "personal", label: "Personal" }, { value: "work", label: "Work" }]} />
        <div className="sd-form-actions">
          <Button variant="primary">Save</Button>
          <Button>Cancel</Button>
        </div>
      </div>
    </Page>
  ),
};

export const Generator: StoryObj = {
  render: () => (
    <Page>
      <Header title="Generate password" />
      <Card style={{ maxWidth: 480 }}>
        <div className="sd-stack">
          <Field label="Generated password">
            <PasswordField showStrength value="kX9!vQ2#mP8$zL4&nR7@wT" onChange={() => {}} />
          </Field>
          <ProgressBar segments={[{ value: 100, color: "var(--color-good)" }]} />
          <div className="sd-row">
            <Button>Regenerate</Button>
            <CopyButton value="kX9!vQ2#mP8$zL4&nR7@wT" label="Copy" />
          </div>
        </div>
      </Card>
    </Page>
  ),
};

export const SecurityDashboard: StoryObj = {
  render: () => (
    <Page>
      <Header title="Security" />
      <div className="sd-stack">
        <Card>
          <div className="sd-row">
            <ScoreRing score={72} />
            <div>
              <strong>Vault health: 72/100</strong>
              <p className="sd-muted" style={{ margin: "4px 0 8px" }}>Fix the items below to raise your score.</p>
              <ProgressBar segments={[{ value: 72, color: "var(--color-warning)" }, { value: 28, color: "var(--color-line)" }]} />
            </div>
          </div>
        </Card>
        <Banner variant="critical" title="1 leaked password">“Demo Bank” appeared in a public breach list. Change it now.</Banner>
        <Banner variant="warning" title="2 reused passwords">GitHub and Flight bookings share a password.</Banner>
        <Banner variant="info" title="Everything else looks good">All items are encrypted; 2FA is on for 3 of 4 logins.</Banner>
      </div>
    </Page>
  ),
};

export const EmptyVault: StoryObj = {
  render: () => (
    <Page>
      <Header title="Vault" />
      <Card>
        <EmptyState
          icon={<Lock size={24} />}
          title="Your vault is empty"
          text="Add a login, a passkey or a secure note. Everything is encrypted on this device first."
          action={<Button variant="primary">Add your first item</Button>}
        />
      </Card>
    </Page>
  ),
};

// E9: hero card + item rows. DEMO data only — the score rings here are sample
// data for design comparison; the wired app screens omit scores because the
// list data has no per-item score yet (listed in the PR).
export const CardsRows: StoryObj = {
  render: () => (
    <Page>
      <div className="sd-stack" style={{ maxWidth: 480, margin: "48px auto" }}>
        <HeroCard
          title="GitHub"
          username="alex.chen@example.com"
          favourite
          dots
          score={98}
          onOpen={() => {}}
          onFill={() => {}}
          actions={
            <IconButton label="Copy password">
              <Copy size={18} />
            </IconButton>
          }
        />
        <div role="list" aria-label="Vault" className="sd-list">
          <div role="listitem">
            <VaultListRow title="Demo Bank" subtitle="user@demo.example" dots score={92} onClick={() => {}} />
          </div>
          <div role="listitem">
            <VaultListRow title="Cloud storage" subtitle="alex@demo.example" dots score={88} onClick={() => {}} />
          </div>
          <div role="listitem">
            <VaultListRow
              title="Flight bookings"
              subtitle="user@mail.example"
              dots
              trailing={<Badge tone="accent">Pinned</Badge>}
              onClick={() => {}}
            />
          </div>
        </div>
      </div>
    </Page>
  ),
};

// 360px extension-popup variants of every mockup.
export const PopupOnboarding: StoryObj = { ...Onboarding, parameters: { viewportWidth: 360 } };
export const PopupUnlock: StoryObj = { ...Unlock, parameters: { viewportWidth: 360 } };
export const PopupVaultList: StoryObj = { ...VaultList, parameters: { viewportWidth: 360 } };
export const PopupItemDetail: StoryObj = { ...ItemDetail, parameters: { viewportWidth: 360 } };
export const PopupItemEditor: StoryObj = { ...ItemEditor, parameters: { viewportWidth: 360 } };
export const PopupGenerator: StoryObj = { ...Generator, parameters: { viewportWidth: 360 } };
export const PopupSecurityDashboard: StoryObj = { ...SecurityDashboard, parameters: { viewportWidth: 360 } };
export const PopupEmptyVault: StoryObj = { ...EmptyVault, parameters: { viewportWidth: 360 } };
export const PopupCardsRows: StoryObj = { ...CardsRows, parameters: { viewportWidth: 360 } };
