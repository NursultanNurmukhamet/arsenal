import { search } from "./search";
import type { Chip, SmartId, SortMode, View } from "./store";
import type { EntryView, Group, HealthReport } from "./types";

const DAY = 86_400_000;
const RECENT_DAYS = 14;
const CLOUDS = /aws|amazon|azure|gcp|google|hetzner|digitalocean|yandex|selectel|timeweb|vultr|linode|ovh|oracle|cloud|ps\.kz|облак/i;
const HOME = /^(home|дом|homelab|proxmox)/i;

export type Env = "prod" | "stage" | "dev" | "other" | "none";

export function envOf(e: EntryView): Env {
  const env = (e.attrs.env ?? "").toLowerCase();
  if (!env) return "none";
  return env === "prod" || env === "stage" || env === "dev" ? env : "other";
}

export function isExpiring(e: EntryView, days = 30, now = Date.now()): boolean {
  return e.expires !== null && Date.parse(e.expires) - now < days * DAY;
}

export function groupTree(groups: Group[], id: string): Set<string> {
  const ids = new Set([id]);
  for (let size = 0; size !== ids.size; ) {
    size = ids.size;
    for (const g of groups) if (g.parent && ids.has(g.parent)) ids.add(g.id);
  }
  return ids;
}

export interface Context {
  groups: Group[];
  health: HealthReport | null;
  now: number;
}

function smart(id: SmartId, entries: EntryView[], { health, now }: Context): EntryView[] {
  if (id === "old_keys")
    return entries.filter((e) => e.kind === "ssh_key" && e.created !== null && now - Date.parse(e.created) > 365 * DAY);
  if (id === "expiring") return entries.filter((e) => isExpiring(e, 30, now));
  const code = id === "weak" ? /^weak_password$/ : /^reused_password$/;
  const ids = new Set(health?.issues.filter((i) => code.test(i.code)).map((i) => i.entry));
  if (id === "duplicates") {
    const seen = new Map<string, string>();
    for (const e of entries) {
      const key = e.attrs.fingerprint || (e.attrs.host || e.url ? `${e.kind}|${e.attrs.host ?? e.url}|${e.username}|${e.attrs.port ?? ""}` : "");
      const twin = key && seen.get(key);
      if (twin) ids.add(twin).add(e.id);
      else if (key) seen.set(key, e.id);
    }
  }
  return entries.filter((e) => ids.has(e.id));
}

const lastUsed = (e: EntryView) => (e.last_used ? Date.parse(e.last_used) : 0);
const isRecent = (e: EntryView, { now }: Context) => now - lastUsed(e) < RECENT_DAYS * DAY;

export function byView(all: EntryView[], view: View, ctx: Context): EntryView[] {
  if (view.section === "trash") return all.filter((e) => e.trashed);
  const entries = all.filter((e) => !e.trashed);
  switch (view.section) {
    case "library":
      return entries.filter((e) => e.kind === "server");
    case "favorites":
      return entries.filter((e) => e.favorite);
    case "recent":
      return entries.filter((e) => isRecent(e, ctx));
    case "group": {
      const ids = groupTree(ctx.groups, view.id);
      return entries.filter((e) => ids.has(e.group));
    }
    case "tag":
      return entries.filter((e) => e.tags.includes(view.tag));
    case "smart":
      return smart(view.id, entries, ctx);
    default:
      return entries;
  }
}

const CHIP_TESTS: Record<Chip, (e: EntryView, ctx: Context) => boolean> = {
  prod: (e) => envOf(e) === "prod",
  stage: (e) => envOf(e) === "stage",
  dev: (e) => envOf(e) === "dev",
  cloud: (e) => CLOUDS.test(e.attrs.provider ?? ""),
  home: (e) => HOME.test(e.attrs.provider ?? "") || e.tags.some((t) => HOME.test(t)),
  recent: isRecent,
};

/** Окружения складываются по «или», остальные чипсы сужают выбор. */
export function byChips(entries: EntryView[], chips: Chip[], ctx: Context): EntryView[] {
  const envs = chips.filter((c) => c === "prod" || c === "stage" || c === "dev");
  const rest = chips.filter((c) => c === "cloud" || c === "home" || c === "recent");
  return entries.filter(
    (e) => (!envs.length || envs.some((c) => CHIP_TESTS[c](e, ctx))) && rest.every((c) => CHIP_TESTS[c](e, ctx)),
  );
}

const collator = new Intl.Collator(["ru", "en"], { numeric: true, sensitivity: "base" });

export function sortEntries(entries: EntryView[], mode: SortMode, order: string[] = []): EntryView[] {
  const name = (a: EntryView, b: EntryView) => collator.compare(a.title, b.title);
  const position = new Map(order.map((id, i) => [id, i]));
  const place = (e: EntryView) => position.get(e.id) ?? order.length;
  const compare: Record<SortMode, (a: EntryView, b: EntryView) => number> = {
    name,
    recent: (a, b) => lastUsed(b) - lastUsed(a) || name(a, b),
    frequency: (a, b) => b.uses - a.uses || name(a, b),
    modified: (a, b) => Date.parse(b.modified ?? "1970") - Date.parse(a.modified ?? "1970") || name(a, b),
    manual: (a, b) => place(a) - place(b) || name(a, b),
  };
  return [...entries].sort(compare[mode]);
}

export interface BrowseInput extends Context {
  entries: EntryView[];
  view: View;
  chips: Chip[];
  provider: string;
  query: string;
  sort: SortMode;
  order: string[];
}

export function browse(i: BrowseInput): EntryView[] {
  const base = byChips(byView(i.entries, i.view, i), i.chips, i).filter((e) => !i.provider || e.attrs.provider === i.provider);
  const found = search(base, i.query);
  return i.query.trim() ? found : sortEntries(found, i.view.section === "recent" ? "recent" : i.sort, i.order);
}

export interface Section {
  id: string;
  tone: Env | "favorite" | "kind" | "none";
  items: EntryView[];
  /** Готовая подпись, например путь проекта внутри группы. */
  title?: string;
  /** Раздел проекта: id его группы. */
  group?: string;
}

/** Вложенные группы (проекты) в порядке дерева с путём относительно `id`. */
export function projectsOf(groups: Group[], id: string): { id: string; path: string; depth: number }[] {
  const out: { id: string; path: string; depth: number }[] = [];
  const walk = (parent: string, path: string, depth: number) => {
    for (const g of groups.filter((x) => x.parent === parent).sort((a, b) => a.name.localeCompare(b.name))) {
      const label = path ? `${path} / ${g.name}` : g.name;
      out.push({ id: g.id, path: label, depth });
      walk(g.id, label, depth + 1);
    }
  };
  walk(id, "", 0);
  return out;
}

/** Цепочка групп от верхней до `id` включительно, без корня хранилища. */
export function groupTrail(groups: Group[], id: string): Group[] {
  const byId = new Map(groups.map((g) => [g.id, g]));
  const out: Group[] = [];
  for (let g = byId.get(id); g && g.parent !== null; g = g.parent ? byId.get(g.parent) : undefined) out.unshift(g);
  return out;
}

/** Раздел группы: сначала записи прямо в ней, потом по проектам. Если проектов с записями нет, список общий. */
function groupSections(entries: EntryView[], id: string, groups: Group[]): Section[] {
  const here = entries.filter((e) => e.group === id);
  const sections: Section[] = projectsOf(groups, id)
    .map((p) => ({ id: `group:${p.id}`, tone: "none" as const, title: p.path, group: p.id, items: entries.filter((e) => e.group === p.id) }))
    .filter((s) => s.items.length > 0);
  if (!sections.length) return entries.length ? [{ id: "flat", tone: "none", items: entries }] : [];
  return here.length ? [{ id: "here", tone: "none", items: here }, ...sections] : sections;
}

export function sectionsOf(entries: EntryView[], view: View, searching: boolean, groups: Group[] = []): Section[] {
  if (!searching && view.section === "group") return groupSections(entries, view.id, groups);
  if (searching || (view.section !== "library" && view.section !== "all"))
    return entries.length ? [{ id: "flat", tone: "none", items: entries }] : [];
  const buckets = new Map<string, Section>();
  const put = (id: string, tone: Section["tone"], e: EntryView) => {
    const bucket = buckets.get(id) ?? { id, tone, items: [] };
    bucket.items.push(e);
    buckets.set(id, bucket);
  };
  for (const e of entries) {
    if (view.section === "all") put(e.kind, "kind", e);
    else if (e.favorite) put("favorite", "favorite", e);
    else put(envOf(e), envOf(e), e);
  }
  const order = ["favorite", "prod", "stage", "dev", "other", "none", "server", "ssh_key", "password", "token", "env", "certificate", "vpn", "note"];
  return [...buckets.values()].sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
}
