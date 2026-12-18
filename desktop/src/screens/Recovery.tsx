// Phase 12 recovery + emergency access screen (SPEC §10, D-1201..D-1208).
// Client-side flows only — relay submission is follow-up issue #80. The
// confirmation code is shown for out-of-band reading and never sent anywhere
// by this UI (R-1201); approvals are never auto-submitted (the code gate is
// the approval). All dynamic values render as React text (no raw HTML), which
// desktop/tests/recovery-xss.test.tsx locks with hostile device names.
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import QRCode from "qrcode";
import { Banner, Button, Card, CopyButton, Field, Input } from "@studge/design";
import * as api from "../lib/api";
import type {
  EmergencyGrantRowView,
  EmergencyGrantView,
  KitWriteView,
  RecoveryRequestView,
  RecoverySetupView,
  RecoveryStatusView,
} from "../lib/api";

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/** Self-contained kit HTML (CSP meta, no external resources). The QR encodes
 * the Secret Key only — the same single channel as the printed sheet. */
async function buildKitHtml(data: api.KitDataView): Promise<string> {
  const qrSvg = await QRCode.toString(data.secret_key, { type: "svg", margin: 1 });
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Studge Pass recovery kit</title>
<style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;line-height:1.5}code{background:#eee;padding:.1em .3em;word-break:break-all}.key{font-size:1.1rem}</style>
</head><body>
<h1>Studge Pass recovery kit</h1>
<p>This page is self-contained. Store it somewhere safe (a printed sheet in a
safe place, not a cloud-synced folder). It does <strong>not</strong> contain
your master password — both are needed to unlock.</p>
<p>Account id: <code>${escapeHtml(data.account_id)}</code></p>
<p>Secret Key: <code class="key">${escapeHtml(data.secret_key)}</code></p>
${qrSvg}
<p>Relay: <code>${escapeHtml(data.relay_url)}</code></p>
<p>Created: ${escapeHtml(data.created_at)}</p>
<p>If you lose every device, unlock with your master password plus this Secret
Key on a new device. If a guardian set is armed, recovery is also possible via
the Recovery screen — read the confirmation code to your guardians yourself.</p>
</body></html>`;
}

/** Lockout-guard warning for the home and health screens (R-1208). Fetches
 * the status once on mount; renders nothing when the guard is satisfied or
 * the call fails (outside Tauri). The Recovery screen owns the details. */
export function LockoutGuardBanner() {
  const { t } = useTranslation();
  const [warn, setWarn] = useState(false);
  useEffect(() => {
    let cancelled = false;
    api
      .recoveryStatus()
      .then((s) => {
        if (!cancelled) setWarn(s.lockout_warn);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);
  if (!warn) return null;
  return (
    <Banner variant="warning" title={t("recovery.lockoutWarnTitle")}>
      {t("recovery.lockoutWarn")}
    </Banner>
  );
}

export function Recovery({ onError }: { onError: (message: string) => void }) {
  const { t } = useTranslation();
  const [status, setStatus] = useState<RecoveryStatusView | null>(null);
  const [busy, setBusy] = useState(false);

  // Kit flow.
  const [kitPassword, setKitPassword] = useState("");
  const [kitPath, setKitPath] = useState("");
  const [kitWrite, setKitWrite] = useState<KitWriteView | null>(null);
  const [kitConfirmed, setKitConfirmed] = useState(false);

  // Guardians setup.
  const [guardianEntries, setGuardianEntries] = useState(["", "", ""]);
  const [windowHours, setWindowHours] = useState(72);
  const [setup, setSetup] = useState<RecoverySetupView | null>(null);

  // Guardian inbox (approve).
  const [apRequest, setApRequest] = useState("");
  const [apShare, setApShare] = useState("");
  const [apIndex, setApIndex] = useState(1);
  const [apCode, setApCode] = useState("");
  const [approval, setApproval] = useState<string | null>(null);

  // Owner cancel.
  const [cancelRequest, setCancelRequest] = useState("");
  const [cancellation, setCancellation] = useState<string | null>(null);

  // New-device request + finish.
  const [rqAccount, setRqAccount] = useState("");
  const [rqDevice, setRqDevice] = useState("");
  const [rqEpoch, setRqEpoch] = useState(1);
  const [request, setRequest] = useState<RecoveryRequestView | null>(null);
  const [finRequest, setFinRequest] = useState("");
  const [finEnvelope, setFinEnvelope] = useState("");
  const [finBundle, setFinBundle] = useState("");
  const [finApprovals, setFinApprovals] = useState("");
  const [finSeed, setFinSeed] = useState("");
  const [finPolicy, setFinPolicy] = useState("");
  const [finEntries, setFinEntries] = useState("");
  const [finishProof, setFinishProof] = useState<string | null>(null);
  const [finishKeyStored, setFinishKeyStored] = useState(false);

  // Emergency access.
  const [emContact, setEmContact] = useState("");
  const [emVault, setEmVault] = useState("");
  const [emWaitDays, setEmWaitDays] = useState(7);
  const [grant, setGrant] = useState<EmergencyGrantView | null>(null);
  const [grants, setGrants] = useState<EmergencyGrantRowView[]>([]);

  const refresh = async () => {
    try {
      setStatus(await api.recoveryStatus());
      setGrants(await api.emergencyList());
    } catch (e) {
      onError(String(e));
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    try {
      await f();
    } catch (e) {
      onError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const doKit = () =>
    run(async () => {
      const data = await api.recoveryKitData(kitPassword);
      setKitPassword(""); // clear the password copy immediately
      const html = await buildKitHtml(data);
      const written = await api.recoveryKitWrite(kitPath, html);
      setKitWrite(written);
      await refresh();
    });

  const doGuardians = () =>
    run(async () => {
      const entries = guardianEntries.map((e) => e.trim()).filter(Boolean);
      const view = await api.recoveryGuardiansSetup(JSON.stringify(entries), windowHours);
      setSetup(view);
      await refresh();
    });

  const doApprove = () =>
    run(async () => {
      const hex = await api.recoveryApprove(apRequest.trim(), apCode.trim(), apShare.trim(), apIndex);
      setApproval(hex);
      setApCode("");
    });

  const doCancel = () =>
    run(async () => {
      setCancellation(await api.recoveryCancel(cancelRequest.trim()));
    });

  const doRequest = () =>
    run(async () => {
      setRequest(await api.recoveryRequestCreate(rqAccount.trim(), rqDevice, rqEpoch));
    });

  const doFinish = () =>
    run(async () => {
      const approvals = finApprovals
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
      const entries = finEntries
        .split(",")
        .map((l) => l.trim())
        .filter(Boolean);
      const view = await api.recoveryFinish({
        requestHex: finRequest.trim(),
        envelopeHex: finEnvelope.trim(),
        bundleHex: finBundle.trim(),
        approvalsJson: JSON.stringify(approvals),
        requestSeedHex: finSeed.trim(),
        policyHex: finPolicy.trim(),
        ktEntriesJson: JSON.stringify(entries),
      });
      setFinishProof(view.recovery_proof);
      setFinishKeyStored(view.new_key_stored);
      await refresh();
    });

  const doGrant = () =>
    run(async () => {
      setGrant(await api.emergencyGrant(emContact.trim(), emVault.trim(), emWaitDays));
      await refresh();
    });

  const doRevoke = (grantId: string) =>
    run(async () => {
      await api.emergencyRevoke(grantId);
      await refresh();
    });

  return (
    <div className="sd-stack">
      <Card aria-label={t("recovery.title")}>
        <div className="sd-stack">
          <h2 style={{ margin: 0 }}>{t("recovery.title")}</h2>
          <p className="sd-muted">{t("recovery.text")}</p>
          {status && (
            <>
              <p className="sd-muted">
                {t("recovery.status", {
                  epoch: status.recovery_epoch,
                  hours: Math.round(status.window_seconds / 3600),
                  grants: status.emergency_grants,
                  ways: status.lockout_ways,
                })}
              </p>
              {status.lockout_warn && (
                <Banner variant="warning" title={t("recovery.lockoutWarnTitle")}>
                  {t("recovery.lockoutWarn")}
                </Banner>
              )}
            </>
          )}
        </div>
      </Card>

      <Card aria-label={t("recovery.kitTitle")}>
        <div className="sd-stack">
          <h3 style={{ margin: 0 }}>{t("recovery.kitTitle")}</h3>
          <p className="sd-muted">{t("recovery.kitText")}</p>
          <Field label={t("recovery.kitPassword")}>
            <Input
              type="password"
              value={kitPassword}
              onChange={(e) => setKitPassword(e.target.value)}
              autoComplete="current-password"
            />
          </Field>
          <Field label={t("recovery.kitPath")} hint={t("recovery.kitPathHint")}>
            <Input
              value={kitPath}
              onChange={(e) => setKitPath(e.target.value)}
              placeholder={t("recovery.kitPathPlaceholder")}
            />
          </Field>
          <div className="sd-row">
            <Button onClick={() => void doKit()} disabled={busy || !kitPassword || !kitPath}>
              {t("recovery.kitWrite")}
            </Button>
            {kitWrite && !kitConfirmed && (
              <Button
                variant="primary"
                onClick={() =>
                  void run(async () => {
                    await api.recoveryKitConfirm();
                    setKitConfirmed(true);
                    setKitWrite(null);
                    await refresh();
                  })
                }
              >
                {t("recovery.kitConfirm")}
              </Button>
            )}
          </div>
          {kitWrite?.cloud_warning && (
            <Banner variant="critical" title={t("recovery.cloudWarnTitle")}>
              {t("recovery.cloudWarn")}
            </Banner>
          )}
          {kitWrite && !kitWrite.cloud_warning && (
            <Banner variant="good" title={t("recovery.kitWrittenTitle")}>
              {t("recovery.kitWritten", { path: kitWrite.path })}
            </Banner>
          )}
        </div>
      </Card>

      <Card aria-label={t("recovery.guardiansTitle")}>
        <div className="sd-stack">
          <h3 style={{ margin: 0 }}>{t("recovery.guardiansTitle")}</h3>
          <p className="sd-muted">{t("recovery.guardiansText")}</p>
          {[0, 1, 2].map((i) => (
            <Field key={i} label={t("recovery.guardianEntry", { n: i + 1 })}>
              <Input
                value={guardianEntries[i]}
                onChange={(e) =>
                  setGuardianEntries((prev) =>
                    prev.map((v, j) => (j === i ? e.target.value : v)),
                  )
                }
              />
            </Field>
          ))}
          <Field label={t("recovery.windowHours")}>
            <Input
              type="number"
              min={24}
              max={720}
              value={windowHours}
              onChange={(e) => setWindowHours(Number(e.target.value))}
            />
          </Field>
          <Button onClick={() => void doGuardians()} disabled={busy}>
            {t("recovery.guardiansArm")}
          </Button>
          {setup && (
            <div className="sd-stack">
              <p className="sd-muted">{t("recovery.setupReady", { epoch: setup.epoch })}</p>
              <Field label={t("recovery.policyBlob")}>
                <Input readOnly value={setup.policy} />
              </Field>
              <CopyButton value={setup.policy} label={t("common.copy")} />
              <Field label={t("recovery.envelopeBlob")}>
                <Input readOnly value={setup.envelope} />
              </Field>
              <CopyButton value={setup.envelope} label={t("common.copy")} />
              {setup.shares.map((s, i) => (
                <div key={i} className="sd-stack">
                  <Field label={t("recovery.shareBlob", { n: i + 1 })}>
                    <Input readOnly value={s} />
                  </Field>
                  <CopyButton value={s} label={t("common.copy")} />
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>

      <Card aria-label={t("recovery.inboxTitle")}>
        <div className="sd-stack">
          <h3 style={{ margin: 0 }}>{t("recovery.inboxTitle")}</h3>
          <p className="sd-muted">{t("recovery.inboxText")}</p>
          <Field label={t("recovery.requestBlob")}>
            <Input value={apRequest} onChange={(e) => setApRequest(e.target.value)} />
          </Field>
          <Field label={t("recovery.shareBlobInput")}>
            <Input value={apShare} onChange={(e) => setApShare(e.target.value)} />
          </Field>
          <Field label={t("recovery.shareIndex")}>
            <Input
              type="number"
              min={1}
              max={3}
              value={apIndex}
              onChange={(e) => setApIndex(Number(e.target.value))}
            />
          </Field>
          <Field label={t("recovery.codeLabel")} hint={t("recovery.codeHint")}>
            <Input
              value={apCode}
              onChange={(e) => setApCode(e.target.value)}
              inputMode="numeric"
              autoComplete="off"
            />
          </Field>
          <Button onClick={() => void doApprove()} disabled={busy || apCode.trim().length !== 10}>
            {t("recovery.approve")}
          </Button>
          {approval && (
            <div className="sd-stack">
              <Field label={t("recovery.approvalBlob")}>
                <Input readOnly value={approval} />
              </Field>
              <CopyButton value={approval} label={t("common.copy")} />
            </div>
          )}
          <Field label={t("recovery.cancelRequest")}>
            <Input value={cancelRequest} onChange={(e) => setCancelRequest(e.target.value)} />
          </Field>
          <Button variant="ghost" onClick={() => void doCancel()} disabled={busy}>
            {t("recovery.cancel")}
          </Button>
          {cancellation && <CopyButton value={cancellation} label={t("common.copy")} />}
        </div>
      </Card>

      <Card aria-label={t("recovery.recoverTitle")}>
        <div className="sd-stack">
          <h3 style={{ margin: 0 }}>{t("recovery.recoverTitle")}</h3>
          <p className="sd-muted">{t("recovery.recoverText")}</p>
          <Field label={t("recovery.accountId")}>
            <Input value={rqAccount} onChange={(e) => setRqAccount(e.target.value)} />
          </Field>
          <Field label={t("recovery.deviceName")}>
            <Input value={rqDevice} onChange={(e) => setRqDevice(e.target.value)} maxLength={64} />
          </Field>
          <Field label={t("recovery.epoch")}>
            <Input
              type="number"
              min={1}
              value={rqEpoch}
              onChange={(e) => setRqEpoch(Number(e.target.value))}
            />
          </Field>
          <Button onClick={() => void doRequest()} disabled={busy}>
            {t("recovery.createRequest")}
          </Button>
          {request && (
            <div className="sd-stack">
              <Banner variant="warning" title={t("recovery.codeBannerTitle")}>
                {t("recovery.codeBanner")}
              </Banner>
              <p className="sd-confirm-code">{request.confirmation_code}</p>
              <CopyButton value={request.confirmation_code} label={t("common.copy")} />
              <Field label={t("recovery.requestBlob")}>
                <Input readOnly value={request.request} />
              </Field>
              <CopyButton value={request.request} label={t("common.copy")} />
              <Field label={t("recovery.requestSeed")} hint={t("recovery.requestSeedHint")}>
                <Input readOnly value={request.request_seed} />
              </Field>
              <CopyButton value={request.request_seed} label={t("common.copy")} />
            </div>
          )}
          <Field label={t("recovery.finishRequest")}>
            <Input value={finRequest} onChange={(e) => setFinRequest(e.target.value)} />
          </Field>
          <Field label={t("recovery.envelopeBlob")}>
            <Input value={finEnvelope} onChange={(e) => setFinEnvelope(e.target.value)} />
          </Field>
          <Field label={t("recovery.bundleBlob")}>
            <Input value={finBundle} onChange={(e) => setFinBundle(e.target.value)} />
          </Field>
          <Field label={t("recovery.approvalsBlob")} hint={t("recovery.approvalsHint")}>
            <textarea
              className="sd-input"
              rows={3}
              value={finApprovals}
              onChange={(e) => setFinApprovals(e.target.value)}
            />
          </Field>
          <Field label={t("recovery.requestSeed")}>
            <Input value={finSeed} onChange={(e) => setFinSeed(e.target.value)} />
          </Field>
          <Field label={t("recovery.policyBlob")}>
            <Input value={finPolicy} onChange={(e) => setFinPolicy(e.target.value)} />
          </Field>
          <Field label={t("recovery.ktEntries")} hint={t("recovery.ktEntriesHint")}>
            <Input value={finEntries} onChange={(e) => setFinEntries(e.target.value)} />
          </Field>
          <Button onClick={() => void doFinish()} disabled={busy}>
            {t("recovery.finish")}
          </Button>
          {finishProof && (
            <div className="sd-stack">
              <Banner variant="good" title={t("recovery.finishedTitle")}>
                {finishKeyStored ? t("recovery.finishedKeyStored") : t("recovery.finishedNoKey")}
              </Banner>
              <Field label={t("recovery.proofBlob")}>
                <Input readOnly value={finishProof} />
              </Field>
              <CopyButton value={finishProof} label={t("common.copy")} />
            </div>
          )}
        </div>
      </Card>

      <Card aria-label={t("recovery.emergencyTitle")}>
        <div className="sd-stack">
          <h3 style={{ margin: 0 }}>{t("recovery.emergencyTitle")}</h3>
          <p className="sd-muted">{t("recovery.emergencyText")}</p>
          <Field label={t("recovery.contactEntry")}>
            <Input value={emContact} onChange={(e) => setEmContact(e.target.value)} />
          </Field>
          <Field label={t("recovery.vaultId")}>
            <Input value={emVault} onChange={(e) => setEmVault(e.target.value)} />
          </Field>
          <Field label={t("recovery.waitDays")}>
            <Input
              type="number"
              min={1}
              max={30}
              value={emWaitDays}
              onChange={(e) => setEmWaitDays(Number(e.target.value))}
            />
          </Field>
          <Button onClick={() => void doGrant()} disabled={busy}>
            {t("recovery.grant")}
          </Button>
          {grant && (
            <div className="sd-stack">
              <Field label={t("recovery.grantBlob")}>
                <Input readOnly value={grant.grant} />
              </Field>
              <CopyButton value={grant.grant} label={t("common.copy")} />
            </div>
          )}
          {grants.length > 0 && (
            <div className="sd-stack">
              {grants.map((g) => (
                <div key={g.grant_id} className="sd-row">
                  <span className="sd-muted">
                    {t("recovery.grantRow", {
                      id: g.grant_id.slice(0, 8),
                      contact: g.contact_id.slice(0, 16),
                      days: Math.round(g.wait_seconds / 86400),
                      revoked: g.revoked ? t("recovery.revoked") : t("recovery.active"),
                    })}
                  </span>
                  {!g.revoked && (
                    <Button size="sm" variant="ghost" onClick={() => void doRevoke(g.grant_id)}>
                      {t("recovery.revoke")}
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}
