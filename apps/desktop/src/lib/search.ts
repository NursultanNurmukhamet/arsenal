import type { EntryView } from "./types";

interface Indexed {
  title: string;
  host: string;
  text: string;
}

const cache = new WeakMap<EntryView, Indexed>();
// Обложка хранится в attrs картинкой, искать по ней нельзя.
const SKIP_ATTRS = new Set(["cover", "key", "jump"]);

/** Индекс строится из полей EntryView: значений секретов в них нет. */
function indexed(e: EntryView): Indexed {
  const hit = cache.get(e);
  if (hit) return hit;
  const attrs = Object.entries(e.attrs).filter(([name]) => !SKIP_ATTRS.has(name));
  const made: Indexed = {
    title: e.title.toLowerCase(),
    host: (e.attrs.host ?? "").toLowerCase(),
    text: [e.title, e.username, e.url, e.notes, ...e.tags, ...attrs.map(([, value]) => value)].join("\n").toLowerCase(),
  };
  cache.set(e, made);
  return made;
}

const OPERATORS = ["env", "tag", "provider", "kind"] as const;
type Operator = (typeof OPERATORS)[number];

interface Query {
  words: string[];
  filters: [Operator, string][];
}

export function parseQuery(input: string): Query {
  const query: Query = { words: [], filters: [] };
  for (const raw of input.toLowerCase().match(/\w+:"[^"]*"|\S+/g) ?? []) {
    const colon = raw.indexOf(":");
    const name = raw.slice(0, colon);
    const operator = OPERATORS.find((o) => o === name);
    const value = raw.slice(colon + 1).replaceAll('"', "");
    if (operator && value) query.filters.push([operator, value]);
    else if (!operator) query.words.push(raw);
  }
  return query;
}

function passes(e: EntryView, [operator, value]: [Operator, string]): boolean {
  if (operator === "tag") return e.tags.some((tag) => tag.toLowerCase() === value);
  if (operator === "kind") return e.kind === value;
  return (e.attrs[operator] ?? "").toLowerCase() === value;
}

/** 0 = не подходит, больше = точнее. */
function rank(e: EntryView, words: string[]): number {
  const { title, host, text } = indexed(e);
  let total = 1;
  for (const word of words) {
    if (title.startsWith(word)) total += 8;
    else if (title.includes(word)) total += 5;
    else if (host.includes(word)) total += 4;
    else if (text.includes(word)) total += 1;
    else return 0;
  }
  return total;
}

export function search(entries: EntryView[], input: string): EntryView[] {
  const query = parseQuery(input);
  if (!query.words.length && !query.filters.length) return entries;
  const found: [EntryView, number][] = [];
  for (const e of entries) {
    if (!query.filters.every((f) => passes(e, f))) continue;
    const score = rank(e, query.words);
    if (score) found.push([e, score]);
  }
  return found.sort((a, b) => b[1] - a[1]).map(([e]) => e);
}

const quote = (value: string) => (/\s/.test(value) ? `"${value}"` : value);

/** Подсказки для последнего слова: теги, окружения, провайдеры. */
export function suggest(entries: EntryView[], input: string, limit = 6): string[] {
  const last = input.toLowerCase().match(/\S*$/)?.[0] ?? "";
  if (!last) return [];
  const counts = new Map<string, number>();
  const add = (operator: Operator, value: string | undefined) => {
    if (value) counts.set(`${operator}:${quote(value)}`, (counts.get(`${operator}:${quote(value)}`) ?? 0) + 1);
  };
  for (const e of entries) {
    e.tags.forEach((tag) => add("tag", tag));
    add("env", e.attrs.env);
    add("provider", e.attrs.provider);
  }
  return [...counts]
    .filter(([s]) => s.toLowerCase() !== last && (s.toLowerCase().startsWith(last) || s.toLowerCase().split(":")[1]?.replace('"', "").startsWith(last)))
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([s]) => s);
}
