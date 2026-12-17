import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync("src/styles.css", "utf8");
const blocks = [...css.matchAll(/\{([^{}]*--c-bg:[^{}]*)\}/g)].map((m) =>
  Object.fromEntries([...(m[1] ?? "").matchAll(/--c-([\w-]+):\s*(#[0-9a-f]{6})/g)].map((c) => [c[1], c[2]])),
) as Record<string, string>[];

function luminance(hex: string) {
  const [r = 0, g = 0, b = 0] = [1, 3, 5].map((i) => {
    const v = parseInt(hex.slice(i, i + 2), 16) / 255;
    return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a: string, b: string) {
  const [x = 0, y = 0] = [luminance(a), luminance(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

const TEXT: [string, string[]][] = [
  ["text", ["bg", "panel", "surface", "raised", "accent-soft", "prod-soft", "stage-soft"]],
  ["muted", ["bg", "panel", "surface", "raised"]],
  ["faint", ["bg", "panel", "surface", "raised", "accent-soft"]],
  ["accent", ["bg", "panel", "surface", "accent-soft"]],
  ["on-accent", ["accent"]],
  ["on-danger", ["danger"]],
  ["prod", ["bg", "surface", "prod-soft"]],
  ["stage", ["bg", "panel", "surface", "stage-soft"]],
  ["dev", ["bg", "panel", "surface", "dev-soft"]],
];

describe("контраст WCAG AA", () => {
  it("обе темы найдены", () => expect(blocks).toHaveLength(2));
  it.each([["тёмная", 0], ["светлая", 1]] as const)("%s тема", (_, i) => {
    const c = blocks[i] ?? {};
    for (const [fg, backs] of TEXT) for (const bg of backs) expect(contrast(c[fg]!, c[bg]!), `${fg} на ${bg}`).toBeGreaterThanOrEqual(4.5);
    for (const bg of ["bg", "surface", "panel"]) for (const ui of ["edge", "accent", "prod-strip"]) expect(contrast(c[ui]!, c[bg]!), `${ui} на ${bg}`).toBeGreaterThanOrEqual(3);
  });
});
