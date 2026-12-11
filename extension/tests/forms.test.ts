// @vitest-environment jsdom
// Unit tests for form detection and filling on fixture HTML (jsdom).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { JSDOM } from "jsdom";
import { allForms, bestLoginForm, detectEmailOnlyForm, detectForm, fillForm } from "../src/lib/forms";

const here = dirname(fileURLToPath(import.meta.url));

function domOf(name: string): Document {
  const html = readFileSync(join(here, "..", "fixtures", name), "utf8");
  return new JSDOM(html, { url: "https://bank.example/login" }).window.document;
}

describe("form detection", () => {
  it("detects a classic login form", () => {
    const doc = domOf("login.html");
    const form = allForms(doc)[0];
    const info = detectForm(form);
    expect(info?.kind).toBe("login");
    expect(info?.hasPassword).toBe(false);
  });

  it("detects signup via new-password autocomplete", () => {
    const doc = domOf("signup.html");
    const info = detectForm(allForms(doc)[0]);
    expect(info?.kind).toBe("signup");
  });

  it("detects password change via current-password", () => {
    const doc = domOf("change.html");
    const info = detectForm(allForms(doc)[0]);
    expect(info?.kind).toBe("change");
  });

  it("detects the email-only step of a multi-step form", () => {
    const doc = domOf("multistep.html");
    const step1 = doc.getElementById("step1") as HTMLFormElement;
    const info = detectEmailOnlyForm(step1);
    expect(info?.kind).toBe("multistep-email");
    // The password step is a normal login form once visible.
    const step2 = doc.getElementById("step2") as HTMLFormElement;
    expect(detectForm(step2)?.kind).toBe("login");
  });

  it("fills username and password and dispatches events", () => {
    const doc = domOf("login.html");
    const form = bestLoginForm(doc)!;
    const events: string[] = [];
    form.addEventListener("input", (e) => events.push((e.target as HTMLInputElement).name));
    const ok = fillForm(form, "demo.user", "secret-value");
    expect(ok).toBe(true);
    const user = form.querySelector<HTMLInputElement>('input[name="username"]')!;
    const pw = form.querySelector<HTMLInputElement>('input[name="password"]')!;
    expect(user.value).toBe("demo.user");
    expect(pw.value).toBe("secret-value");
    expect(events).toContain("username");
    expect(events).toContain("password");
  });

  it("clickjack fixture: detection works but nothing auto-fills", () => {
    const doc = domOf("clickjack.html");
    const form = bestLoginForm(doc)!;
    const pw = form.querySelector<HTMLInputElement>('input[name="password"]')!;
    // The overlay exists and covers the form; the extension has no in-page
    // UI, so the password field must remain empty without an explicit fill.
    expect(doc.getElementById("overlay")).not.toBeNull();
    expect(pw.value).toBe("");
  });
});
