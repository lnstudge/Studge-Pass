// Phase 12 demo section for the preview dashboard: renders
// docs/preview/demo-phase-12.json (produced by
// `cargo run -p studge-core --example recovery_tour -- --json=...`).
// Four fake accounts (owner + 3 guardians) and the recovery timeline.
// All DOM via textContent; no innerHTML anywhere.
import demo from "../../../docs/preview/demo-phase-12.json";

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className !== undefined && className !== "") node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

type Demo = typeof demo;

export function buildRecoveryDemo(): HTMLElement | null {
  const data = demo as Demo;
  if (!data || data.demo_only !== true) return null;

  const section = el("section", "demo-section");
  section.id = "recovery-demo";
  section.appendChild(el("h2", undefined, "Phase 12 demo — recovery & emergency access (DEMO ONLY)"));
  section.appendChild(
    el("p", "muted", "Four fake accounts, patterned demo keys. Nothing here is real; the confirmation code is derived from a demo request."),
  );

  // Accounts.
  const accounts = el("div", "demo-accounts");
  for (const a of data.accounts) {
    const card = el("div", "demo-account");
    card.appendChild(el("strong", undefined, a.name));
    card.appendChild(el("span", "muted", `${a.role} · ${a.account_id.slice(0, 12)}…`));
    accounts.appendChild(card);
  }
  section.appendChild(accounts);

  // Timeline: request → code → approvals → window → recovered.
  const timeline = el("ol", "demo-timeline");
  for (const step of data.timeline) {
    const item = el("li", "demo-timeline-step");
    item.appendChild(el("strong", undefined, `${step.step}. ${step.title}`));
    item.appendChild(el("span", "muted", step.detail));
    timeline.appendChild(item);
  }
  section.appendChild(timeline);

  // Confirmation code callout.
  const code = el("div", "demo-recovery-code");
  code.appendChild(el("span", "muted", "Confirmation code (read out of band, never to the relay):"));
  code.appendChild(el("strong", "demo-recovery-code-value", data.confirmation_code));
  section.appendChild(code);

  // Lockout guard + emergency grant summary.
  const meta = el("div", "demo-meta");
  meta.appendChild(
    el("p", "muted", `Lockout guard: ${data.lockout.ways} way(s) to unlock, warn = ${data.lockout.warn}`),
  );
  meta.appendChild(
    el(
      "p",
      "muted",
      `Emergency grant ${data.emergency.grant_id.slice(0, 12)}… → contact ${data.emergency.contact.slice(0, 12)}… · vault ${data.emergency.vault_id.slice(0, 12)}… · wait ${data.emergency.wait_days} d (relay time-locks release)`,
    ),
  );
  section.appendChild(meta);

  return section;
}
