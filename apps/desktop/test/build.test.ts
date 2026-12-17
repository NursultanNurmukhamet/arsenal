import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "vite";
import { afterAll, beforeAll, expect, it, vi } from "vitest";

const out = mkdtempSync(join(tmpdir(), "arsenal-build-"));
let code = "";

beforeAll(async () => {
  // Vitest ставит NODE_ENV=test, а проверять нужно ту же сборку, что делает pnpm build.
  vi.stubEnv("NODE_ENV", "production");
  vi.stubEnv("VITE_MOCK", "");
  await build({ mode: "production", logLevel: "error", build: { outDir: out, emptyOutDir: true } });
  const walk = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((f) => (f.isDirectory() ? walk(join(dir, f.name)) : [join(dir, f.name)]));
  code = walk(out).filter((f) => /\.(js|css|html)$/.test(f)).map((f) => readFileSync(f, "utf8")).join("\n");
});
afterAll(() => vi.unstubAllEnvs());
afterAll(() => rmSync(out, { recursive: true, force: true }));

it("демо-бэкенд не попадает в рабочую сборку", () => {
  expect(code.length).toBeGreaterThan(100_000);
  for (const marker of ["NOT-A-REAL-KEY", "arsenalMock", "ars_mock_", "MockHost", "raiseApprovals"]) expect(code.includes(marker), marker).toBe(false);
});

it("сборка не обращается к сети и не встраивает шрифты", () => {
  expect(code).not.toMatch(/url\(["']?(https?:|\/\/|data:font)/);
  expect(code).not.toMatch(/(src|href)=["'](https?:)?\/\//);
  // Пространства имён XML, ссылка в тексте ошибки React, комментарий Tailwind и образец в поле ввода.
  const known = ["www.w3.org", "react.dev", "tailwindcss.com", "example.com"];
  const hosts = new Set([...code.matchAll(/https?:\/\/([\w.-]+)/g)].map((m) => m[1]));
  expect([...hosts].filter((h) => !known.includes(h ?? ""))).toEqual([]);
});
