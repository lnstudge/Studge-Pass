// Login-form detection. Runs in the content script's isolated world and only
// ever reads the DOM; it never renders UI into the page (DEF CON 33 rule:
// no fill/save prompt is ever drawn in page-controlled DOM).
import type { FormInfo } from "./messages";

function isVisible(el: Element): boolean {
  if (el instanceof HTMLInputElement && el.type === "hidden") return false;
  const style = (el as HTMLElement).style;
  if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
    return false;
  }
  // jsdom has no layout (all rects are 0x0); only apply the rect check when
  // the document actually has a layout engine.
  const hasLayout = document.documentElement.getBoundingClientRect().width > 0;
  if (!hasLayout) return true;
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}

function inputValue(el: Element): string {
  return el instanceof HTMLInputElement ? el.value : "";
}

function usernameFieldOf(form: HTMLFormElement, password: HTMLInputElement): string {
  // Prefer autocomplete="username" / "email", then the visible text/email
  // input that precedes the password field in the same form.
  const candidates = Array.from(
    form.querySelectorAll<HTMLInputElement>(
      'input[autocomplete="username"], input[autocomplete="email"], input[type="email"], input[type="text"]',
    ),
  ).filter((el) => el !== password && isVisible(el));
  const byAutocomplete = candidates.find((el) =>
    ["username", "email"].includes((el.getAttribute("autocomplete") || "").toLowerCase()),
  );
  if (byAutocomplete) return inputValue(byAutocomplete);
  const before = candidates.filter(
    (el) => el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING,
  );
  return before.length > 0 ? inputValue(before[before.length - 1]) : "";
}

export function detectForm(form: HTMLFormElement): FormInfo | null {
  const passwords = Array.from(form.querySelectorAll<HTMLInputElement>('input[type="password"]')).filter(
    isVisible,
  );
  if (passwords.length === 0) return null;
  const pw = passwords[0];
  const acs = passwords.map((p) => (p.getAttribute("autocomplete") || "").toLowerCase());
  const hasPassword = passwords.some((p) => p.value.length > 0);
  const hasNew = acs.includes("new-password");
  const hasCurrent = acs.includes("current-password");
  if (hasNew && hasCurrent) {
    // current + new on one form: password change.
    return { kind: "change", username: usernameFieldOf(form, pw), hasPassword };
  }
  if (hasNew || passwords.length >= 2) {
    // new-password (optionally with a confirm field): signup.
    return { kind: "signup", username: usernameFieldOf(form, pw), hasPassword };
  }
  // A single password field (current-password or none): login. Multi-step
  // email-first flows report their email-only form via detectEmailOnlyForm.
  return { kind: "login", username: usernameFieldOf(form, pw), hasPassword };
}

export function detectEmailOnlyForm(form: HTMLFormElement): FormInfo | null {
  const passwords = form.querySelectorAll('input[type="password"]');
  if (passwords.length > 0) return null;
  const email = form.querySelector<HTMLInputElement>(
    'input[autocomplete="username"], input[autocomplete="email"], input[type="email"]',
  );
  if (!email || !isVisible(email)) return null;
  return { kind: "multistep-email", username: email.value, hasPassword: false };
}

export function allForms(doc: Document): HTMLFormElement[] {
  return Array.from(doc.querySelectorAll("form"));
}

/** Fill a detected form's fields and dispatch the events pages expect. */
export function fillForm(form: HTMLFormElement, username: string, password: string): boolean {
  const passwords = Array.from(form.querySelectorAll<HTMLInputElement>('input[type="password"]')).filter(
    isVisible,
  );
  const pw = passwords.find((p) => p.value.length > 0) ?? passwords[0];
  if (!pw) return false;
  const user = Array.from(
    form.querySelectorAll<HTMLInputElement>(
      'input[autocomplete="username"], input[autocomplete="email"], input[type="email"], input[type="text"]',
    ),
  ).find((el) => el !== pw && isVisible(el));
  const set = (el: HTMLInputElement, value: string) => {
    el.focus();
    el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    el.blur();
  };
  if (user && username) set(user, username);
  set(pw, password);
  return true;
}

/** Best form for credentials on the page: the one with a filled password, else
 * the first with a password field. */
export function bestLoginForm(doc: Document): HTMLFormElement | null {
  const forms = allForms(doc);
  const withPw = forms.filter((f) => f.querySelector('input[type="password"]'));
  if (withPw.length === 0) return null;
  return (
    withPw.find((f) =>
      Array.from(f.querySelectorAll<HTMLInputElement>('input[type="password"]')).some(
        (p) => p.value.length > 0,
      ),
    ) ?? withPw[0]
  );
}
