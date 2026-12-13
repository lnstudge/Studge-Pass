import type { Meta, StoryObj } from "@storybook/react-vite";
import { HealthDashboard, type HealthReportView } from "../src/index";

// Phase 10 health dashboard with DEMO data only — a deterministic pseudo-
// random vault of ~40 fake accounts (fixed seed, no real credentials; the
// "passwords" below are never used, they only shape the report).

const meta = {
  title: "Phase 10 / Health dashboard",
  parameters: { layout: "fullscreen" },
} satisfies Meta;
export default meta;

function Page({ children }: { children: React.ReactNode }) {
  return (
    <div className="sd-page" style={{ maxWidth: 760, margin: "0 auto" }}>
      {children}
    </div>
  );
}

// Tiny deterministic PRNG (mulberry32) so the demo vault is stable.
function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const SITES = [
  "github.com",
  "google.com",
  "amazon.in",
  "bankofexample.com",
  "irctc.co.in",
  "netflix.com",
  "spotify.com",
  "linkedin.com",
  "x.com",
  "dropbox.com",
  "reddit.com",
  "stackoverflow.com",
  "zoom.us",
  "canva.com",
  "notion.so",
];

function demoReport(seed = 10, hibp: string = "off"): { report: HealthReportView; hibp: string } {
  const rand = rng(seed);
  const items: HealthReportView["items"] = [];
  const actions: HealthReportView["actions"] = [];
  const counts: Record<string, number> = {};
  const bump = (k: string) => {
    counts[k] = (counts[k] ?? 0) + 1;
  };

  // 40 fake accounts with a realistic mix.
  for (let i = 0; i < 40; i++) {
    const site = SITES[Math.floor(rand() * SITES.length)];
    const title = `${site} ${i % 7 === 0 ? "(work)" : ""}`.trim();
    const id = `${i.toString(16).padStart(2, "0")}`.repeat(8);
    const roll = rand();
    let kind = "login";
    const findings: string[] = [];
    let protection = 0.6;
    if (roll < 0.18) {
      // passkey item
      kind = "passkey";
      protection = 1;
    } else if (roll < 0.3) {
      // passkey-linked login with fallback password
      findings.push("fallback-password");
      bump("fallback-password");
      protection = 0.8;
    } else if (roll < 0.45) {
      // weak password
      findings.push("weak", "breached");
      bump("weak");
      bump("breached");
      protection = 0;
    } else if (roll < 0.55 && i % 3 === 0) {
      // reused password (shared with another item)
      findings.push("reused");
      bump("reused");
      protection = 0.1;
    } else if (roll < 0.65) {
      // no 2FA where the site offers it
      findings.push("no-2fa");
      bump("no-2fa");
      protection = 0.1;
    } else if (roll < 0.75) {
      // passkey-capable site, password only
      findings.push("passkey-capable-password-only");
      bump("passkey-capable-password-only");
      protection = 0.1;
    } else if (roll < 0.8) {
      // old password
      findings.push("old");
      bump("old");
      protection = 0.1;
    }
    if (i === 39) {
      // a CXF-imported passkey living elsewhere
      kind = "passkey";
      findings.push("passkey-elsewhere");
      bump("passkey-elsewhere");
      protection = 0.5;
    }
    items.push({
      item_id: id,
      kind,
      title,
      weight: i % 11 === 0 ? 5 : 1,
      protection,
      protection_reason: "demo",
      findings,
      urls: [`https://${site}/login`],
    });
    if (findings.length > 0) {
      actions.push({
        item_id: id,
        title,
        finding: findings[0],
        rank: (i % 11 === 0 ? 5 : 1) * (1 - protection),
        action: findings.includes("passkey-capable-password-only")
          ? "upgrade-passkey"
          : findings.includes("no-2fa")
            ? "add-2fa"
            : findings.includes("breached") || findings.includes("weak") || findings.includes("reused")
              ? "fix-password"
              : findings.includes("passkey-elsewhere")
                ? "import-passkey"
                : "retire",
      });
    }
  }
  actions.sort((a, b) => b.rank - a.rank);
  const totalW = items.reduce((s, i) => s + i.weight, 0) || 1;
  const score = Math.round(100 * (items.reduce((s, i) => s + i.weight * i.protection, 0) / totalW));
  return {
    hibp,
    report: {
      score: Math.max(0, Math.min(100, score)),
      empty: false,
      items,
      actions,
      roots: [
        { root: "demo.user@gmail.com", provider: "gmail", item_ids: items.slice(0, 14).map((i) => i.item_id) },
        { root: "me@outlook.com", provider: "outlook", item_ids: items.slice(14, 25).map((i) => i.item_id) },
        { root: "+919876543210", provider: "carrier", item_ids: items.slice(25).map((i) => i.item_id) },
      ],
      counts,
    },
  };
}

export const DemoVault: StoryObj = {
  render: () => {
    const { report, hibp } = demoReport(10, "off");
    return (
      <Page>
        <HealthDashboard report={report} hibp={hibp} onOpenItem={() => {}} onRefresh={() => {}} />
      </Page>
    );
  },
};

export const DemoVaultBreachCheckOn: StoryObj = {
  render: () => {
    const { report, hibp } = demoReport(10, "ran");
    return (
      <Page>
        <HealthDashboard report={report} hibp={hibp} onOpenItem={() => {}} onRefresh={() => {}} />
      </Page>
    );
  },
};

export const EmptyVault: StoryObj = {
  render: () => (
    <Page>
      <HealthDashboard report={{ score: 100, empty: true, items: [], actions: [], roots: [], counts: {} }} hibp="off" />
    </Page>
  ),
};

export const Loading: StoryObj = {
  render: () => (
    <Page>
      <HealthDashboard report={null} loading hibp="off" />
    </Page>
  ),
};

/** Hostile imported title must render as text, never markup. */
export const HostileTitle: StoryObj = {
  render: () => {
    const { report } = demoReport(11, "off");
    report.items[0] = { ...report.items[0], title: '<img src=x onerror=alert(1)>' };
    report.actions[0] = { ...report.actions[0], title: '<img src=x onerror=alert(1)><script>alert(2)</script>' };
    return (
      <Page>
        <HealthDashboard report={report} hibp="off" onOpenItem={() => {}} />
      </Page>
    );
  },
};
