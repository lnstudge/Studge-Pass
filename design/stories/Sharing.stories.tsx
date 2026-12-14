// Phase 11 sharing stories (SPEC §9): safety codes, invites, members, KT log.
import type { Meta, StoryObj } from "@storybook/react-vite";
import { InviteCard, KtLogViewer, MembersList, SafetyCodePanel } from "../src/index";
import demo from "../../docs/preview/demo-phase-11.json";

const meta = { title: "Phase 11 / Sharing" } satisfies Meta;
export default meta;

export const SafetyCodes: StoryObj = {
  render: () => (
    <SafetyCodePanel code={demo.safety_codes.alice_vs_bob} otherLabel="Bob" />
  ),
};

export const Invite: StoryObj = {
  render: () => (
    <InviteCard
      link={demo.invite.link}
      code={demo.invite.code}
      role={demo.invite.role as "editor" | "viewer"}
      expiresAt={demo.invite.expires_at}
    />
  ),
};

export const Members: StoryObj = {
  render: () => (
    <MembersList
      canManage
      members={[
        { accountId: demo.accounts[0].account_id, name: "Alice (demo)", role: "owner", keyFingerprint: demo.accounts[0].key_fingerprint, verified: true },
        { accountId: demo.accounts[1].account_id, name: "Bob (demo)", role: "editor", keyFingerprint: demo.accounts[1].key_fingerprint },
        { accountId: "ff".repeat(16), name: "<img src=x onerror=alert(1)>", role: "viewer", keyFingerprint: "ab".repeat(32) },
      ]}
      onRemove={() => undefined}
    />
  ),
};

export const KtLog: StoryObj = {
  render: () => (
    <KtLogViewer
      treeSize={demo.kt_log.tree_size}
      sthRoot={demo.kt_log.sth_root}
      logId={demo.kt_log.log_id}
      timestamp={demo.kt_log.sth_timestamp}
      entries={demo.kt_log.entries.map((e) => ({
        account: e.account,
        seq: e.seq,
        proof: e.proof,
        verified: true,
      }))}
    />
  ),
};

export const HostileStrings: StoryObj = {
  render: () => (
    <InviteCard
      link={'<img src=x onerror=alert(1)>" autofocus onfocus="alert(2)'}
      code={'<svg onload=alert(3)> AAAA BBBB'}
      role="viewer"
      expiresAt={'"><script>alert(4)</script>'}
    />
  ),
};
