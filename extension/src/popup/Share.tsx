// Phase 11 sharing panel in the popup (SPEC §9). All crypto runs in the
// background worker (wasm core); the popup only passes/returns plain strings.
// Relay submission of these payloads is follow-up issue #80.
import { useState } from "react";
import browser from "webextension-polyfill";
import { Banner, Button, CopyButton, Field, Input, InviteCard, SafetyCodePanel } from "@studge/design";
import { copySecretViaBackground } from "../lib/copySecret";

async function call<T>(msg: unknown): Promise<T> {
  return (await browser.runtime.sendMessage(msg)) as T;
}

interface Invite {
  link: string;
  code: string;
}

export function SharePanel({ onBack }: { onBack: () => void }) {
  const [invite, setInvite] = useState<Invite | null>(null);
  const [role, setRole] = useState("editor");
  const [ktPayload, setKtPayload] = useState<string | null>(null);
  const [accLink, setAccLink] = useState("");
  const [accCode, setAccCode] = useState("");
  const [acceptance, setAcceptance] = useState<string | null>(null);
  const [verifyLink, setVerifyLink] = useState("");
  const [verifyCode, setVerifyCode] = useState("");
  const [verifyAcc, setVerifyAcc] = useState("");
  const [verified, setVerified] = useState<{ invitee_account_id: string; invitee_key_fingerprint: string } | null>(null);
  const [safetyOther, setSafetyOther] = useState("");
  const [safetyCode, setSafetyCode] = useState<string | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await f();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="sd-stack" style={{ gap: 12 }}>
      <div className="sd-row" style={{ justifyContent: "space-between" }}>
        <strong>Share vault</strong>
        <Button size="sm" variant="ghost" onClick={onBack}>
          Back
        </Button>
      </div>
      {error && (
        <p role="alert" className="sd-danger">
          {error}
        </p>
      )}

      <section className="sd-card sd-share-panel">
        <h3 className="sd-h3">Invite someone</h3>
        <div className="sd-row">
          <select value={role} onChange={(e) => setRole(e.target.value)} aria-label="Role">
            <option value="editor">Editor</option>
            <option value="viewer">Viewer</option>
          </select>
          <Button
            size="sm"
            disabled={busy}
            onClick={() => void run(async () => setInvite(((await call({ type: "share-invite-create", role })) as { invite: Invite }).invite))}
          >
            Create invite
          </Button>
        </div>
        {invite && <InviteCard link={invite.link} code={invite.code} role={role as "editor" | "viewer"} expiresAt="24 h" />}
      </section>

      <section className="sd-card sd-share-panel">
        <h3 className="sd-h3">Accept an invite</h3>
        <Field label="Invite link">
          <Input value={accLink} onChange={(e) => setAccLink(e.target.value)} />
        </Field>
        <Field label="One-time code (sent by a different app)">
          <Input value={accCode} onChange={(e) => setAccCode(e.target.value)} />
        </Field>
        <Button
          size="sm"
          disabled={busy || !accLink || !accCode}
          onClick={() =>
            void run(async () => {
              const r = (await call({ type: "share-build-acceptance", link: accLink, code: accCode })) as { acceptance: string };
              setAcceptance(r.acceptance);
            })
          }
        >
          Build acceptance
        </Button>
        {acceptance && (
          <div className="sd-row">
            <span className="sd-mono">{acceptance.slice(0, 48)}…</span>
            {/* C7: route through copy-secret so the clear survives the popup closing */}
            <CopyButton value={acceptance} label="Copy" copyValue={copySecretViaBackground} />
          </div>
        )}
      </section>

      <section className="sd-card sd-share-panel">
        <h3 className="sd-h3">Verify an acceptance (owner)</h3>
        <Field label="Invite link">
          <Input value={verifyLink} onChange={(e) => setVerifyLink(e.target.value)} />
        </Field>
        <Field label="One-time code">
          <Input value={verifyCode} onChange={(e) => setVerifyCode(e.target.value)} />
        </Field>
        <Field label="Acceptance (hex)">
          <Input value={verifyAcc} onChange={(e) => setVerifyAcc(e.target.value)} />
        </Field>
        <Button
          size="sm"
          disabled={busy || !verifyLink || !verifyCode || !verifyAcc}
          onClick={() =>
            void run(async () => {
              const r = (await call({
                type: "share-verify-acceptance",
                link: verifyLink,
                code: verifyCode,
                acceptanceHex: verifyAcc,
              })) as { result: typeof verified };
              setVerified(r.result);
              setConfirmed(false);
            })
          }
        >
          Verify code
        </Button>
        {verified && (
          <div className="sd-stack" style={{ gap: 8 }}>
            <p className="sd-muted">
              Verified: account {verified.invitee_account_id.slice(0, 12)}…, fingerprint{" "}
              {verified.invitee_key_fingerprint.slice(0, 12)}…
            </p>
            <Banner variant="warning" title="Verify the safety code first">
              Compare the safety code with the invitee in person or over a trusted call. Accept stays blocked
              until you confirm. It is never auto-accepted.
            </Banner>
            <Field label="Invitee's KT entry (hex CBOR)">
              <Input value={safetyOther} onChange={(e) => setSafetyOther(e.target.value)} />
            </Field>
            <Button
              size="sm"
              disabled={busy || !safetyOther}
              onClick={() => void run(async () => setSafetyCode(((await call({ type: "share-safety-code", otherEntryHex: safetyOther })) as { code: string }).code))}
            >
              Show safety code
            </Button>
            {safetyCode && <SafetyCodePanel code={safetyCode} otherLabel="the invitee" />}
            <label className="sd-row">
              <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
              I compared the safety codes with this person and they match
            </label>
            <Button size="sm" disabled={!confirmed || busy} onClick={() => void run(async () => {})}>
              Accept member
            </Button>
          </div>
        )}
      </section>

      <section className="sd-card sd-share-panel">
        <h3 className="sd-h3">Publish your key (key transparency)</h3>
        <p className="sd-muted">
          Your signed identity keys go to the append-only KT log. Relay submission is follow-up #80; copy the payload
          to submit via the CLI meanwhile.
        </p>
        <div className="sd-row">
          <Button size="sm" disabled={busy} onClick={() => void run(async () => setKtPayload(((await call({ type: "share-kt-entry" })) as { payload: string }).payload))}>
            Build my KT entry
          </Button>
        </div>
        {ktPayload && (
          <div className="sd-row">
            <span className="sd-mono">{ktPayload.slice(0, 48)}…</span>
            {/* C7: signed identity keys — route through copy-secret */}
            <CopyButton value={ktPayload} label="Copy" copyValue={copySecretViaBackground} />
          </div>
        )}
      </section>
    </div>
  );
}
