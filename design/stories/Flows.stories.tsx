import type { Meta, StoryObj } from "@storybook/react-vite";
import { useState } from "react";
import {
  Badge,
  Banner,
  Button,
  Card,
  CopyButton,
  Field,
  Input,
  PasswordField,
  ProgressBar,
  SelectField,
  TotpCode,
  VaultListRow,
  rfc6238TestSecret,
} from "../src/index";
import { KeyRound, Plus } from "lucide-react";

// Phase 7 flow mockups with DEMO data only.

const meta = {
  title: "Flows (Phase 7)",
  parameters: { layout: "fullscreen" },
} satisfies Meta;
export default meta;

function Page({ children }: { children: React.ReactNode }) {
  return <div className="sd-page">{children}</div>;
}

const demoItems = [
  { id: "1", title: "Demo Bank", sub: "Login" },
  { id: "2", title: "GitHub", sub: "Login" },
  { id: "3", title: "PAN card", sub: "Identity" },
];

export const SearchAndList: StoryObj = {
  render: () => (
    <Page>
      <div className="sd-page-header">
        <h1 className="sd-page-title">Vault</h1>
        <Button size="sm" variant="primary"><Plus size={16} aria-hidden="true" /> Add item</Button>
      </div>
      <div className="sd-stack">
        <Input aria-label="Search" placeholder="Search items…" defaultValue="bank" autoFocus />
        <div className="sd-stack" role="list" aria-label="Vault">
          {demoItems.slice(0, 1).map((item) => (
            <div key={item.id} role="listitem">
              <VaultListRow title={item.title} subtitle={item.sub} selected trailing={<KeyRound size={16} className="sd-muted" aria-hidden="true" />} />
            </div>
          ))}
        </div>
        <p className="sd-muted">No items match “bank” — try another search.</p>
      </div>
    </Page>
  ),
};

export const ItemDetailWithTotp: StoryObj = {
  render: () => (
    <Page>
      <Card>
        <div className="sd-stack">
          <div className="sd-row" style={{ justifyContent: "space-between" }}>
            <h2 style={{ margin: 0 }}>Demo Bank</h2>
            <div className="sd-row">
              <Button size="sm">Edit</Button>
              <Button size="sm" variant="danger">Delete</Button>
            </div>
          </div>
          <div className="sd-row"><Badge tone="accent">login</Badge><Badge>banking</Badge></div>
          <div className="sd-row" style={{ justifyContent: "space-between" }}>
            <span className="sd-muted">Username</span><span>user@demo.example</span>
          </div>
          <div className="sd-row" style={{ justifyContent: "space-between" }}>
            <span className="sd-muted">Password</span>
            <span className="sd-row"><code>••••••••</code><Button size="sm">Reveal</Button><CopyButton value="demo-only" /></span>
          </div>
          <div className="sd-row" style={{ justifyContent: "space-between" }}>
            <span className="sd-muted">TOTP</span>
            <TotpCode secret={rfc6238TestSecret()} now={59_000} />
          </div>
          <Banner variant="info" title="Copied password — clipboard clears in 24s">
            <ProgressBar segments={[{ value: 24, color: "var(--color-accent)" }, { value: 6, color: "var(--color-border)" }]} />
          </Banner>
        </div>
      </Card>
    </Page>
  ),
};

export const ItemEditor: StoryObj = {
  render: () => {
    const kinds = [
      { kind: "login", label: "Login" },
      { kind: "card", label: "Card" },
      { kind: "note", label: "Secure note" },
    ];
    const [kind, setKind] = useState("login");
    return (
      <Page>
        <Card style={{ maxWidth: 520 }}>
          <div className="sd-stack">
            <h2 style={{ margin: 0 }}>Edit item</h2>
            <SelectField label="Type" value={kind} onValueChange={setKind} options={kinds.map((k) => ({ value: k.kind, label: k.label }))} />
            <Field label="Title"><Input defaultValue="Demo Bank" /></Field>
            <Field label="Username"><Input defaultValue="user@demo.example" /></Field>
            <Field label="Password">
              <div className="sd-row">
                <div style={{ flex: 1 }}><PasswordField aria-label="Password" showStrength value="demo-only-password" onChange={() => {}} /></div>
                <Button size="sm">Generate</Button>
              </div>
            </Field>
            <Field label="URL"><Input defaultValue="https://demo.example/login" /></Field>
            <Field label="Tags (comma separated)"><Input defaultValue="banking, demo" /></Field>
            <div className="sd-row" style={{ justifyContent: "flex-end" }}>
              <Button>Cancel</Button>
              <Button variant="primary">Save</Button>
            </div>
          </div>
        </Card>
      </Page>
    );
  },
};

export const Generator: StoryObj = {
  render: () => (
    <Page>
      <Card style={{ maxWidth: 520 }}>
        <div className="sd-stack">
          <h2 style={{ margin: 0 }}>Generate password</h2>
          <Field label="Length"><Input type="number" defaultValue="20" /></Field>
          <PasswordField aria-label="Generated password" showStrength value="kX9!vQ2#mP8$zL4&nR7@wT" onChange={() => {}} />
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

export const Import: StoryObj = {
  render: () => (
    <Page>
      <Card style={{ maxWidth: 520 }}>
        <div className="sd-stack">
          <h2 style={{ margin: 0 }}>Import</h2>
          <p className="sd-muted">Choose an export file from another manager. It is parsed locally and encrypted before storage — nothing is uploaded.</p>
          <SelectField label="Format" value="bitwarden" onValueChange={() => {}} options={[{ value: "bitwarden", label: "Bitwarden (JSON)" }, { value: "csv", label: "CSV" }, { value: "1password", label: "1Password" }]} />
          <div className="sd-row"><Button>Choose file…</Button><span className="sd-muted">bitwarden-export.json</span></div>
          <Banner variant="good" title="Imported 42, skipped 1" />
        </div>
      </Card>
    </Page>
  ),
};

export const Devices: StoryObj = {
  render: () => (
    <Page>
      <Card style={{ maxWidth: 560 }}>
        <div className="sd-stack">
          <h2 style={{ margin: 0 }}>Devices</h2>
          <p className="sd-muted">Devices certified on this account.</p>
          {[
            { id: "d1a2…f0", current: true, revoked: false, at: "2026-12-01T09:00:00Z" },
            { id: "77bc…12", current: false, revoked: false, at: "2026-12-05T18:22:00Z" },
          ].map((d) => (
            <div key={d.id} className="sd-row" style={{ justifyContent: "space-between" }}>
              <span style={{ fontFamily: "monospace", fontSize: 13 }}>{d.id}</span>
              <span className="sd-row">
                {d.current && <Badge tone="accent">This device</Badge>}
                <span className="sd-muted">{d.at}</span>
              </span>
            </div>
          ))}
        </div>
      </Card>
    </Page>
  ),
};

export const Settings: StoryObj = {
  render: () => {
    const [theme, setTheme] = useState("system");
    const [lang, setLang] = useState("en");
    return (
      <Page>
        <Card style={{ maxWidth: 520 }}>
          <div className="sd-stack">
            <h2 style={{ margin: 0 }}>Settings</h2>
            <Field label="Auto-lock after (minutes)"><Input type="number" defaultValue="10" /></Field>
            <Field label="Clipboard clears after (seconds)"><Input type="number" defaultValue="30" /></Field>
            <SelectField label="Theme" value={theme} onValueChange={setTheme} options={[{ value: "system", label: "System" }, { value: "light", label: "Light" }, { value: "dark", label: "Dark" }]} />
            <SelectField label="Language" value={lang} onValueChange={setLang} options={[{ value: "en", label: "English" }, { value: "hi", label: "हिन्दी" }]} />
            <div><Button variant="primary">Save</Button></div>
          </div>
        </Card>
      </Page>
    );
  },
};

export const PopupEditor: StoryObj = { ...ItemEditor, parameters: { viewportWidth: 360 } };
