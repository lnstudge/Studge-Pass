import { describe, expect, it } from "vitest";
import { tokens, darkColor } from "../src/index";

describe("@studge/design tokens", () => {
  it("exposes the light palette and the separately-designed dark palette", () => {
    expect(tokens.color.accent).toBe("#144B47");
    expect(darkColor.accent).toBe("#63ABA5");
    expect(tokens.color.bg).not.toBe(darkColor.bg);
  });

  it("keeps the 8-pt spacing grid and 44 px-friendly scale", () => {
    expect(tokens.space[2]).toBe("8px");
    expect(tokens.breakpoint.popup).toBe("360px");
  });
});
