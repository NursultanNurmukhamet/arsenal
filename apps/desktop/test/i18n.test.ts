import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { translate, type Key } from "../src/lib/i18n";
import en from "../src/locales/en.json";
import ru from "../src/locales/ru.json";

type Table = Record<string, string | Record<string, string>>;
const tables: Record<"ru" | "en", Table> = { ru, en };
const keys = Object.keys(ru) as Key[];
const params = (value: string | Record<string, string>) =>
  [...new Set((typeof value === "string" ? value : Object.values(value).join(" ")).match(/\{\w+\}/g) ?? [])].sort();

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((f) => (f.isDirectory() ? files(join(dir, f.name)) : [join(dir, f.name)]));
const sources = files("src").filter((f) => /\.tsx?$/.test(f) && !/[\\/]mock[\\/]/.test(f));

describe("переводы", () => {
  it("наборы ключей совпадают", () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(ru).sort());
  });

  it("параметры и формы числа совпадают", () => {
    for (const key of keys) {
      expect(params(tables.en[key] ?? ""), key).toEqual(params(tables.ru[key] ?? ""));
      const [r, e] = [tables.ru[key], tables.en[key]];
      expect(typeof r, key).toBe(typeof e);
      if (typeof r === "object") expect(Object.keys(r), key).toEqual(expect.arrayContaining(["one", "few", "many"]));
      if (typeof e === "object") expect(Object.keys(e).sort(), key).toEqual(["one", "other"]);
    }
  });

  it("нет пустых строк", () => {
    for (const table of Object.values(tables))
      for (const [key, value] of Object.entries(table))
        for (const text of typeof value === "string" ? [value] : Object.values(value)) expect(text.trim(), key).not.toBe("");
  });

  it("русские числа склоняются", () => {
    const say = (n: number) => translate("ru", "count.entries", { n });
    expect([1, 2, 5, 11, 21, 22, 112].map(say)).toEqual(["1 запись", "2 записи", "5 записей", "11 записей", "21 запись", "22 записи", "112 записей"]);
    expect([0, 1, 2].map((n) => translate("en", "count.entries", { n }))).toEqual(["0 entries", "1 entry", "2 entries"]);
  });

  it("в компонентах нет русского текста мимо файлов перевода", () => {
    for (const file of sources) {
      const code = readFileSync(file, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
      const bare = code.split("\n").filter((line) => /[а-яё]/i.test(line.replace('"Русский"', "")) && !/\/.*[а-яё].*\/[gimu]*/i.test(line));
      expect(bare, file).toEqual([]);
    }
  });

  it("нет неиспользуемых ключей", () => {
    const code = sources.map((f) => readFileSync(f, "utf8")).join("\n");
    const prefixes = [...code.matchAll(/`((?:[\w-]+\.)+)\$\{/g)].map((m) => m[1] ?? "");
    const unused = keys.filter((k) => !code.includes(`"${k}"`) && !code.includes(`\`${k}\``) && !prefixes.some((p) => k.startsWith(p)));
    expect(unused).toEqual([]);
  });
});
