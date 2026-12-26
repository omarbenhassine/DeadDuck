import { readFileSync } from "node:fs";
import { expect, test } from "vitest";

const css = readFileSync(new URL("../src/style.css", import.meta.url), "utf8");

/** The value of a colour in the light and in the dark theme. */
function colour(name: string): [string, string] {
  const value = new RegExp(`--${name}: ([^;]+);`).exec(css)?.[1] ?? "";
  const [light = "", dark = light] = value.match(/#[0-9a-f]{6}/g) ?? [];
  return [light, dark];
}

function light(hex: string): number {
  const [red = 0, green = 0, blue = 0] = [1, 3, 5].map((at) => {
    const part = Number.parseInt(hex.slice(at, at + 2), 16) / 255;
    return part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

/** The lower contrast of the two themes, from 1 to 21, as WCAG 2 counts it. */
function contrast(front: string, back: string): number {
  const [fronts, backs] = [colour(front), colour(back)];
  return Math.min(
    ...[0, 1].map((theme) => {
      const pair = [light(fronts[theme] ?? ""), light(backs[theme] ?? "")];
      return (Math.max(...pair) + 0.05) / (Math.min(...pair) + 0.05);
    }),
  );
}

const TEXTS = ["ink", "soft", "malicious", "suspicious", "clear", "unknown"];

test.each(["page", "panel", "raised", "chosen"])("texts can be read on %s", (back) => {
  for (const front of TEXTS) expect(contrast(front, back), front).toBeGreaterThanOrEqual(4.5);
});

test("texts can be read on solid colours", () => {
  for (const back of ["orange", "evidence"]) {
    expect(contrast("on-orange", back), back).toBeGreaterThanOrEqual(4.5);
  }
  for (const back of ["malicious", "suspicious", "clear", "unknown"]) {
    expect(contrast("on-tone", back), back).toBeGreaterThanOrEqual(4.5);
  }
});

test("fields and the focus can be seen", () => {
  for (const front of ["edge", "ring"]) {
    for (const back of ["page", "panel"]) {
      expect(contrast(front, back), `${front} on ${back}`).toBeGreaterThanOrEqual(3);
    }
  }
});
