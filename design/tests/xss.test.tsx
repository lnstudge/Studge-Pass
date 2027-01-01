// XSS regression tests (R-0701): attacker-controlled item fields must render
// as inert text — no element creation, no script execution, no attribute
// injection — in VaultListRow, PasswordField and friends.
import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { VaultListRow } from "../src/components/VaultListRow";
import { PasswordField } from "../src/components/PasswordField";
import { MonogramAvatar } from "../src/components/MonogramAvatar";
import { Badge, Banner, EmptyState } from "../src/components/Feedback";
import { AppFrame, DetailPane, SideMenu } from "../src/components/AppFrame";

const PAYLOAD = '<img src=x onerror=window.__xss=1>';
const PAYLOAD_ATTR = '" autofocus onfocus="window.__xss2=1';

describe("XSS: item fields render as text only", () => {
  it("VaultListRow does not create elements from the title payload", () => {
    const spy = vi.fn();
    (window as unknown as { __xss?: number }).__xss = 0;
    render(<VaultListRow title={PAYLOAD} subtitle={PAYLOAD_ATTR} />);
    expect(document.querySelector("img")).toBeNull();
    expect(document.querySelectorAll("*").length).toBeLessThan(10);
    // The literal string is present as text, not parsed.
    expect(screen.getByText(PAYLOAD)).toBeTruthy();
    expect((window as unknown as { __xss?: number }).__xss).toBe(0);
    void spy;
  });

  it("MonogramAvatar never injects markup from the name", () => {
    render(<MonogramAvatar name={PAYLOAD} />);
    expect(document.querySelector("img")).toBeNull();
    expect(document.querySelector(".sd-avatar")?.getAttribute("aria-label")).toBe(PAYLOAD);
  });

  it("PasswordField value is not interpreted as HTML", () => {
    render(<PasswordField value={PAYLOAD} aria-label="pw" />);
    const input = screen.getByLabelText("pw") as HTMLInputElement;
    expect(input.value).toBe(PAYLOAD);
    expect(document.querySelector("img")).toBeNull();
  });

  it("Badge/Banner/EmptyState render payloads as text", () => {
    render(
      <>
        <Badge>{PAYLOAD}</Badge>
        <Banner title={PAYLOAD_ATTR}>{PAYLOAD}</Banner>
        <EmptyState icon={<span>i</span>} title={PAYLOAD} text={PAYLOAD_ATTR} />
      </>,
    );
    expect(document.querySelector("img")).toBeNull();
    expect(screen.getAllByText(PAYLOAD).length).toBeGreaterThanOrEqual(2);
  });

  // Part L: the new frame components render attacker-controlled item data
  // (title, subtitle, field labels/values, urls, nav labels) as inert text.
  it("DetailPane renders item fields, urls and title as text only", () => {
    (window as unknown as { __xss?: number }).__xss = 0;
    render(
      <DetailPane
        title={PAYLOAD}
        subtitle={PAYLOAD_ATTR}
        fields={[
          { name: "username", label: PAYLOAD_ATTR, secret: false, value: PAYLOAD },
          { name: "password", label: "Password", secret: true, value: null },
        ]}
        urls={[PAYLOAD, PAYLOAD_ATTR]}
        hasTotp
        totp={null}
        revealed={null}
        onReveal={() => {}}
        onCopy={() => {}}
        onTotp={() => {}}
        onEdit={() => {}}
        onDelete={() => {}}
        labels={{
          back: "Back",
          edit: "Edit",
          delete: "Delete",
          reveal: "Reveal",
          hide: "Hide",
          copy: "Copy",
          copySecret: "Copy password",
          oneTimeCode: "One-time code",
          website: "Website",
          urls: "URLs",
          hidden: "Password hidden",
          codeHidden: "Code hidden",
        }}
      />,
    );
    expect(document.querySelector("img")).toBeNull();
    expect(document.querySelector("script")).toBeNull();
    expect((window as unknown as { __xss?: number }).__xss).toBe(0);
    // The literal payload strings are present as text, not parsed.
    expect(screen.getAllByText(PAYLOAD).length).toBeGreaterThanOrEqual(2);
  });

  it("SideMenu and AppFrame render labels as text only", () => {
    render(
      <AppFrame
        side={
          <SideMenu
            logo={<span>logo</span>}
            label={PAYLOAD_ATTR}
            items={[{ id: "x", label: PAYLOAD, icon: <span>i</span>, onClick: () => {} }]}
          />
        }
        main={<p>{PAYLOAD}</p>}
        detail={<p>{PAYLOAD_ATTR}</p>}
        detailOpen
        mainLabel={PAYLOAD_ATTR}
        detailLabel={PAYLOAD}
      />,
    );
    expect(document.querySelector("img")).toBeNull();
    expect(screen.getAllByText(PAYLOAD).length).toBeGreaterThanOrEqual(2);
    // data-detail-open is a fixed boolean string, never user input.
    expect(document.querySelector(".sd-frame")?.getAttribute("data-detail-open")).toBe("true");
  });
});
