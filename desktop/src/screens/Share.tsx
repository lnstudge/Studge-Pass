// Phase 11 sharing screen (SPEC §9): members, invites, safety codes, KT entry.
// Client-side flows only — relay submission is follow-up issue #80.
import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Banner,
  Button,
  Card,
  CopyButton,
  Field,
  Input,
  InviteCard,
  MembersList,
  SafetyCodePanel,
} from "@studge/design";
import * as api from "../lib/api";
import type {
  AcceptanceView,
  InviteView,
  KtEntryView,
  MemberView,
  ShareOverview,
  VerifiedAcceptanceView,
} from "../lib/api";

export function Share({
  overview,
  onChanged,
  onError,
}: {
  overview: ShareOverview;
  onChanged: (o: ShareOverview) => void;
  onError: (message: string) => void;
}) {
  const { t } = useTranslation();
  const [invite, setInvite] = useState<InviteView | null>(null);
  const [inviteRole, setInviteRole] = useState("editor");
  const [ktEntry, setKtEntry] = useState<KtEntryView | null>(null);
  const [accLink, setAccLink] = useState("");
  const [accCode, setAccCode] = useState("");
  const [acceptance, setAcceptance] = useState<AcceptanceView | null>(null);
  const [verifyLink, setVerifyLink] = useState("");
  const [verifyCode, setVerifyCode] = useState("");
  const [verifyAcc, setVerifyAcc] = useState("");
  const [verified, setVerified] = useState<VerifiedAcceptanceView | null>(null);
  const [safetyOther, setSafetyOther] = useState("");
  const [safetyCode, setSafetyCode] = useState<string | null>(null);
  const [safetyConfirmed, setSafetyConfirmed] = useState(false);
  const [newMember, setNewMember] = useState("");
  const [newMemberFp, setNewMemberFp] = useState("");
  const [newMemberRole, setNewMemberRole] = useState("editor");
  const [removeWraps, setRemoveWraps] = useState("");
  const [busy, setBusy] = useState(false);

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

  const members: MemberView[] = overview.members;
  const isOwner = members.some((m) => m.role === "owner" && m.key_fingerprint.length > 0);

  return (
    <div className="sd-stack">
      <Card aria-label={t("share.title")}>
        <div className="sd-stack">
          <h2 style={{ margin: 0 }}>{t("share.title")}</h2>
          <p className="sd-muted">
            {t("share.text")} {t("share.epoch", { epoch: overview.key_epoch })}
          </p>
          <MembersList
            members={members.map((m) => ({
              accountId: m.account_id,
              name: m.role === "owner" ? t("share.you") : m.account_id.slice(0, 8),
              role: m.role as "owner" | "editor" | "viewer",
              keyFingerprint: m.key_fingerprint,
              verified: false,
            }))}
            canManage={isOwner}
            onRemove={(accountId) =>
              void run(async () => {
                // Local-only desktop: the owner pastes each remaining member's
                // X-Wing pubkey (from their KT entry) as MEMBER=XWING_PUB lines.
                const wraps = removeWraps
                  .split("\n")
                  .map((l) => l.trim())
                  .filter(Boolean);
                const o = await api.shareRemoveMember(accountId, wraps);
                onChanged(o);
              })
            }
          />
          {isOwner && (
            <>
              <h3 className="sd-h3">{t("share.addMember")}</h3>
              <Field label={t("share.memberAccount")}>
                <Input value={newMember} onChange={(e) => setNewMember(e.target.value)} placeholder="aa…" />
              </Field>
              <Field label={t("share.memberFingerprint")}>
                <Input value={newMemberFp} onChange={(e) => setNewMemberFp(e.target.value)} placeholder="ab…" />
              </Field>
              <div className="sd-row">
                <select value={newMemberRole} onChange={(e) => setNewMemberRole(e.target.value)} aria-label={t("share.role")}>
                  <option value="editor">{t("share.editor")}</option>
                  <option value="viewer">{t("share.viewer")}</option>
                </select>
                <Button
                  size="sm"
                  disabled={busy || !newMember || !newMemberFp}
                  onClick={() =>
                    void run(async () => {
                      const o = await api.shareAddMember(newMember.trim(), newMemberRole, newMemberFp.trim());
                      onChanged(o);
                      setNewMember("");
                      setNewMemberFp("");
                    })
                  }
                >
                  {t("share.add")}
                </Button>
              </div>
              <Field label={t("share.removeWrapsHint")}>
                <Input value={removeWraps} onChange={(e) => setRemoveWraps(e.target.value)} placeholder={"aa…=bb…"} />
              </Field>
            </>
          )}
        </div>
      </Card>

      {isOwner && (
        <Card aria-label={t("share.invite.title")}>
          <div className="sd-stack">
            <h3 className="sd-h3">{t("share.invite.title")}</h3>
            <div className="sd-row">
              <select value={inviteRole} onChange={(e) => setInviteRole(e.target.value)} aria-label={t("share.role")}>
                <option value="editor">{t("share.editor")}</option>
                <option value="viewer">{t("share.viewer")}</option>
              </select>
              <Button
                size="sm"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    setInvite(await api.shareInviteCreate(inviteRole));
                  })
                }
              >
                {t("share.invite.create")}
              </Button>
            </div>
            {invite && (
              <InviteCard link={invite.link} code={invite.code} role={invite.role as "editor" | "viewer"} expiresAt={invite.expires_at} />
            )}
          </div>
        </Card>
      )}

      <Card aria-label={t("share.accept.title")}>
        <div className="sd-stack">
          <h3 className="sd-h3">{t("share.accept.title")}</h3>
          <p className="sd-muted">{t("share.accept.text")}</p>
          <Field label={t("share.accept.link")}>
            <Input value={accLink} onChange={(e) => setAccLink(e.target.value)} />
          </Field>
          <Field label={t("share.accept.code")}>
            <Input value={accCode} onChange={(e) => setAccCode(e.target.value)} />
          </Field>
          <Button
            size="sm"
            disabled={busy || !accLink || !accCode}
            onClick={() =>
              void run(async () => {
                setAcceptance(await api.shareBuildAcceptance(accLink.trim(), accCode.trim()));
              })
            }
          >
            {t("share.accept.build")}
          </Button>
          {acceptance && (
            <div className="sd-stack">
              <p className="sd-muted">
                {t("share.accept.summary", {
                  role: acceptance.role,
                  vault: acceptance.vault_id.slice(0, 8),
                  expires: acceptance.expires_at,
                })}
              </p>
              <div className="sd-row">
                <span className="sd-mono">{acceptance.acceptance.slice(0, 48)}…</span>
                <CopyButton value={acceptance.acceptance} label={t("share.accept.copy")} />
              </div>
            </div>
          )}
        </div>
      </Card>

      {isOwner && (
        <Card aria-label={t("share.verify.title")}>
          <div className="sd-stack">
            <h3 className="sd-h3">{t("share.verify.title")}</h3>
            <Field label={t("share.accept.link")}>
              <Input value={verifyLink} onChange={(e) => setVerifyLink(e.target.value)} />
            </Field>
            <Field label={t("share.verify.code")}>
              <Input value={verifyCode} onChange={(e) => setVerifyCode(e.target.value)} />
            </Field>
            <Field label={t("share.verify.acceptance")}>
              <Input value={verifyAcc} onChange={(e) => setVerifyAcc(e.target.value)} />
            </Field>
            <Button
              size="sm"
              disabled={busy || !verifyLink || !verifyCode || !verifyAcc}
              onClick={() =>
                void run(async () => {
                  setVerified(
                    await api.shareVerifyAcceptance(verifyLink.trim(), verifyCode.trim(), verifyAcc.trim()),
                  );
                  setSafetyConfirmed(false);
                })
              }
            >
              {t("share.verify.button")}
            </Button>
            {verified && (
              <div className="sd-stack">
                <p className="sd-muted">
                  {t("share.verify.result", {
                    account: verified.invitee_account_id.slice(0, 12),
                    fp: verified.invitee_key_fingerprint.slice(0, 12),
                  })}
                </p>
                <Banner variant="warning" title={t("share.verify.warningTitle")}>
                  {t("share.verify.warningBody")}
                </Banner>
                <Field label={t("share.safety.otherEntry")}>
                  <Input value={safetyOther} onChange={(e) => setSafetyOther(e.target.value)} />
                </Field>
                <div className="sd-row">
                  <Button
                    size="sm"
                    disabled={busy || !safetyOther}
                    onClick={() =>
                      void run(async () => {
                        setSafetyCode(await api.shareSafetyCode(safetyOther.trim()));
                      })
                    }
                  >
                    {t("share.safety.show")}
                  </Button>
                </div>
                {safetyCode && <SafetyCodePanel code={safetyCode} otherLabel={t("share.safety.otherPerson")} />}
                <label className="sd-row">
                  <input
                    type="checkbox"
                    checked={safetyConfirmed}
                    onChange={(e) => setSafetyConfirmed(e.target.checked)}
                  />
                  {t("share.verify.confirmSafety")}
                </label>
                <Button size="sm" disabled={!safetyConfirmed || busy} onClick={() => void run(async () => {})}>
                  {t("share.verify.accept")}
                </Button>
              </div>
            )}
          </div>
        </Card>
      )}

      <Card aria-label={t("share.kt.title")}>
        <div className="sd-stack">
          <h3 className="sd-h3">{t("share.kt.title")}</h3>
          <p className="sd-muted">{t("share.kt.text")}</p>
          <div className="sd-row">
            <Button
              size="sm"
              disabled={busy}
              onClick={() => void run(async () => setKtEntry(await api.shareKtEntry()))}
            >
              {t("share.kt.button")}
            </Button>
          </div>
          {ktEntry && (
            <div className="sd-stack">
              <p className="sd-mono">{ktEntry.entry.slice(0, 48)}…</p>
              <p className="sd-mono">{ktEntry.sig.slice(0, 48)}…</p>
              <CopyButton value={`${ktEntry.entry}:${ktEntry.sig}`} label={t("share.kt.copy")} />
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}
