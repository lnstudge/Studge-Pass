// Playwright smoke test for the desktop web build. Outside Tauri the API
// calls fail, so the app must land on the onboarding screen, render the brand
// and form, and log no console errors or page errors.
import { test, expect } from "@playwright/test";

test("app shell renders the onboarding screen without errors", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });

  await page.goto("/");
  await expect(page.locator("#root")).not.toBeEmpty();
  // Brand + onboarding heading (English default).
  await expect(page.getByRole("heading", { name: "Create your account" })).toBeVisible();
  await expect(page.getByLabel("Master password").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Create account" })).toBeVisible();

  // No secrets or stack traces in the DOM/console.
  const html = await page.locator("#root").innerHTML();
  expect(html).not.toContain("secret_key");
  expect(errors, errors.join("\n")).toEqual([]);
});

test("dark theme attribute applies from the tokens CSS", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "dark"));
  const bg = await page.evaluate(() =>
    getComputedStyle(document.body).backgroundColor,
  );
  // Dark bg token is #161412 -> rgb(22, 20, 18).
  expect(bg).toBe("rgb(22, 20, 18)");
});
