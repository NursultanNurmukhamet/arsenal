import { ChevronRight, Download, FolderInput, FolderKanban, FolderPlus, KeyRound, LayoutGrid, List, Plus, Rows3, Search, Server, Trash2, Upload, Wifi, X } from "lucide-react";
import { useDeferredValue, useMemo, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import { EntryGrid } from "../components/library/EntryGrid";
import { Button, Empty, IconButton, Kbd, Segmented, Select, cx } from "../components/ui/controls";
import { checkServers, setSettings, trash } from "../lib/actions";
import { browse, byView, groupTrail, projectsOf, sectionsOf, type Context } from "../lib/browse";
import { hotkey, showCombo } from "../lib/hotkeys";
import { useT } from "../lib/i18n";
import { suggest } from "../lib/search";
import { navigate, openDialog, set, setPrefs, useStore, type Chip, type SortMode } from "../lib/store";
import type { EntryView, ViewMode } from "../lib/types";

const CHIPS: Chip[] = ["prod", "stage", "dev", "cloud", "home", "recent"];
/** За одно нажатие проверяется не больше стольких серверов. */
const CHECK_LIMIT = 200;
const SORTS: SortMode[] = ["name", "recent", "frequency", "modified", "manual"];

function useTitle() {
  const t = useT();
  const view = useStore((s) => s.view);
  const groups = useStore((s) => s.groups);
  if (view.section === "group") return groups.find((g) => g.id === view.id)?.name ?? "";
  if (view.section === "tag") return `#${view.tag}`;
  if (view.section === "smart") return t(`smart.${view.id}`);
  return t(`nav.${view.section}`);
}

/** Путь к группе и её проекты: «Acme › CRM», ниже карточки проектов и кнопка «Новый проект». */
function GroupTrail({ id }: { id: string }) {
  const t = useT();
  const groups = useStore((s) => s.groups);
  const trail = groupTrail(groups, id).slice(0, -1);
  if (!trail.length) return null;
  return (
    <nav aria-label={t("group.path")} className="-mb-1 flex min-w-0 items-center gap-1 px-5 text-sm text-faint">
      {trail.map((g) => (
        <span key={g.id} className="flex min-w-0 items-center gap-1">
          <button type="button" className="truncate rounded-sm hover:text-text hover:underline" onClick={() => navigate({ section: "group", id: g.id })}>
            {g.name}
          </button>
          <ChevronRight className="size-3.5 shrink-0" aria-hidden />
        </span>
      ))}
    </nav>
  );
}

function GroupProjects({ id }: { id: string }) {
  const t = useT();
  const groups = useStore((s) => s.groups);
  const entries = useStore((s) => s.entries);
  const children = groups.filter((g) => g.parent === id).sort((a, b) => a.name.localeCompare(b.name));
  const counts = useMemo(() => {
    const map = new Map<string, number>();
    for (const c of children) {
      const ids = new Set([c.id, ...projectsOf(groups, c.id).map((p) => p.id)]);
      map.set(c.id, entries.filter((e) => !e.trashed && ids.has(e.group)).length);
    }
    return map;
  }, [children, groups, entries]);
  return (
    <>
      <div className="flex shrink-0 flex-wrap items-center gap-2 px-5 pb-3">
        {children.map((c) => (
          <button
            key={c.id}
            type="button"
            onClick={() => navigate({ section: "group", id: c.id })}
            className="flex h-8 max-w-60 items-center gap-2 rounded-md border border-line bg-surface px-2.5 text-sm transition-colors duration-100 hover:border-edge hover:bg-raised"
          >
            <FolderKanban className="size-4 shrink-0 text-accent" aria-hidden />
            <span className="truncate">{c.name}</span>
            <span className="tabular-nums text-faint">{counts.get(c.id) ?? 0}</span>
          </button>
        ))}
        <Button size="sm" variant="ghost" icon={FolderPlus} onClick={() => openDialog({ type: "group", parent: id })}>
          {t("group.add_child")}
        </Button>
      </div>
    </>
  );
}

function SearchBox({ entries }: { entries: EntryView[] }) {
  const t = useT();
  const query = useStore((s) => s.query);
  const [focused, setFocused] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const hints = useMemo(() => (focused ? suggest(entries, query) : []), [entries, query, focused]);
  const apply = (hint: string) => {
    set({ query: `${query.replace(/\S*$/, "")}${hint} ` });
    input.current?.focus();
  };
  return (
    <div className="relative min-w-0 max-w-xl flex-1" onFocus={() => setFocused(true)} onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && setFocused(false)}>
      <Search className="pointer-events-none absolute left-3 top-2.5 size-4 text-faint" aria-hidden />
      <input
        ref={input}
        type="search"
        value={query}
        aria-label={t("search.placeholder")}
        placeholder={t("search.placeholder")}
        spellCheck={false}
        autoComplete="off"
        onChange={(e) => set({ query: e.target.value })}
        onKeyDown={(e) => {
          if (e.key !== "Escape" || !query) return;
          e.preventDefault();
          set({ query: "" });
        }}
        className="h-9 w-full rounded-md border border-line bg-surface pl-9 pr-20 hover:border-edge focus-visible:border-accent focus-visible:outline-1 focus-visible:outline-offset-0 [&::-webkit-search-cancel-button]:hidden"
      />
      {query ? (
        <IconButton icon={X} label={t("search.clear")} className="absolute right-1 top-1 size-7" onClick={() => set({ query: "" })} />
      ) : (
        <button type="button" className="absolute right-2 top-1.5" aria-label={t("palette.label")} title={t("palette.label")} onClick={() => set({ palette: true })}>
          <Kbd>{showCombo(hotkey("palette"))}</Kbd>
        </button>
      )}
      {hints.length > 0 && (
        <ul className="absolute inset-x-0 top-10 z-20 animate-in rounded-lg border border-line bg-surface p-1 shadow-(--shadow)">
          {hints.map((hint) => (
            <li key={hint}>
              <button
                type="button"
                onClick={() => apply(hint)}
                className="flex h-8 w-full items-center rounded-sm px-2.5 text-left font-mono text-sm text-muted outline-offset-[-2px] hover:bg-raised hover:text-text"
              >
                {hint}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Chips({ entries }: { entries: EntryView[] }) {
  const t = useT();
  const chips = useStore((s) => s.chips);
  const provider = useStore((s) => s.provider);
  const providers = useMemo(() => [...new Set(entries.map((e) => e.attrs.provider ?? "").filter(Boolean))].sort(), [entries]);
  const toggle = (chip: Chip) => set({ chips: chips.includes(chip) ? chips.filter((c) => c !== chip) : [...chips, chip] });
  return (
    <div role="group" aria-label={t("filter.label")} className="flex shrink-0 flex-wrap items-center gap-1.5 px-5 pb-3">
      {CHIPS.map((chip) => (
        <button
          key={chip}
          type="button"
          aria-pressed={chips.includes(chip)}
          onClick={() => toggle(chip)}
          className={cx(
            "h-7 rounded-full border px-3 text-sm transition-colors duration-100",
            chips.includes(chip) ? "border-accent bg-accent-soft text-text" : "border-line text-muted hover:border-edge hover:text-text",
          )}
        >
          {t(`chip.${chip}`)}
        </button>
      ))}
      {providers.length > 1 && (
        <Select
          aria-label={t("field.provider")}
          value={provider}
          onValue={(value) => set({ provider: value })}
          options={[{ value: "", label: t("filter.any_provider") }, ...providers.map((p) => ({ value: p, label: p }))]}
          className="h-7 w-40! rounded-full text-sm"
        />
      )}
    </div>
  );
}

function ViewControls({ servers }: { servers: EntryView[] }) {
  const t = useT();
  const { sort, autoCheck } = useStore((s) => s.prefs);
  const { view, card_size } = useStore((s) => s.settings);
  const checking = useStore((s) => s.checking.length > 0);
  const recentView = useStore((s) => s.view.section === "recent");
  return (
    <div className="ml-auto flex items-center gap-2">
      {servers.length > 0 && (
        <IconButton
          icon={Wifi}
          label={t(autoCheck ? "online.check_auto" : "online.check")}
          disabled={checking}
          active={autoCheck}
          onClick={() => void checkServers(servers.slice(0, CHECK_LIMIT).map((e) => e.id))}
        />
      )}
      {!recentView && (
        <Select
          aria-label={t("sort.label")}
          value={sort}
          onValue={(value) => setPrefs({ sort: value })}
          options={SORTS.map((s) => ({ value: s, label: t(`sort.${s}`) }))}
          className="h-7.5 w-36! text-sm"
        />
      )}
      {view === "grid" && (
        <Segmented
          label={t("size.label")}
          value={card_size}
          onValue={(value) => void setSettings({ card_size: value })}
          options={[
            { value: "s", label: "S" },
            { value: "m", label: "M" },
            { value: "l", label: "L" },
          ]}
        />
      )}
      <Segmented<ViewMode>
        label={t("view.label")}
        value={view}
        onValue={(value) => void setSettings({ view: value })}
        options={[
          { value: "grid", label: t("view.grid"), icon: LayoutGrid },
          { value: "list", label: t("view.list"), icon: List },
          { value: "compact", label: t("view.compact"), icon: Rows3 },
        ]}
      />
    </div>
  );
}

function MarkedBar() {
  const t = useT();
  const marked = useStore((s) => s.marked);
  if (!marked.length) return null;
  return (
    <div className="mx-5 mb-3 flex shrink-0 animate-in flex-wrap items-center gap-2 rounded-md border border-line bg-surface px-3 py-1.5">
      <span className="mr-auto">{t("marked.count", { n: marked.length })}</span>
      <Button size="sm" icon={Upload} onClick={() => openDialog({ type: "export", ids: marked })}>
        {t("menu.export")}
      </Button>
      <Button size="sm" icon={FolderInput} onClick={() => openDialog({ type: "move", ids: marked })}>
        {t("menu.move")}
      </Button>
      <Button size="sm" variant="quiet_danger" icon={Trash2} onClick={() => void trash(marked)}>
        {t("menu.trash")}
      </Button>
      <IconButton icon={X} label={t("marked.clear")} onClick={() => set({ marked: [] })} />
    </div>
  );
}

function Nothing({ filtered }: { filtered: boolean }) {
  const t = useT();
  const section = useStore((s) => s.view.section);
  if (filtered)
    return (
      <Empty icon={Search} title={t("empty.filtered")} text={t("empty.filtered_text")}>
        <Button onClick={() => set({ query: "", chips: [], provider: "" })}>{t("empty.reset")}</Button>
      </Empty>
    );
  if (section === "library" || section === "all")
    return (
      <Empty icon={Server} title={t("empty.library")} text={t("empty.library_text")}>
        <Button variant="primary" icon={Download} onClick={() => openDialog({ type: "import" })}>
          {t("import")}
        </Button>
        <Button icon={Plus} onClick={() => openDialog({ type: "new", kind: "server" })}>
          {t("empty.create_server")}
        </Button>
        <Button icon={KeyRound} onClick={() => openDialog({ type: "import", source: "ssh_dir" })}>
          {t("empty.scan_ssh")}
        </Button>
      </Empty>
    );
  const text = section === "favorites" ? t("empty.favorites") : section === "recent" ? t("empty.recent") : t("empty.section");
  return <Empty icon={Search} title={t("empty.title")} text={text} />;
}

export function Browse() {
  const t = useT();
  const title = useTitle();
  const { entries, groups, health, view, chips, provider, query, loading } = useStore(
    useShallow(({ entries, groups, health, view, chips, provider, query, loading }) => ({ entries, groups, health, view, chips, provider, query, loading })),
  );
  const { sort, order } = useStore((s) => s.prefs);
  const needle = useDeferredValue(query);

  const base = useMemo(() => {
    const ctx: Context = { groups, health, now: Date.now() };
    return byView(entries, view, ctx);
  }, [entries, groups, health, view]);
  const found = useMemo(
    () => browse({ entries, groups, health, view, chips, provider, query: needle, sort, order, now: Date.now() }),
    [entries, groups, health, view, chips, provider, needle, sort, order],
  );
  const sections = useMemo(() => sectionsOf(found, view, needle.trim() !== "", groups), [found, view, needle, groups]);
  const servers = useMemo(() => found.filter((e) => e.kind === "server"), [found]);
  const filtered = needle.trim() !== "" || chips.length > 0 || provider !== "";

  return (
    <>
      <header className="flex h-13 shrink-0 items-center gap-2 px-5">
        <SearchBox entries={base} />
        <Button className="ml-auto" icon={Download} onClick={() => openDialog({ type: "import" })}>
          {t("import")}
        </Button>
        <Button variant="primary" icon={Plus} onClick={() => openDialog({ type: "new" })}>
          {t("new_entry")}
        </Button>
      </header>
      {view.section === "group" && <GroupTrail id={view.id} />}
      <div className="flex shrink-0 flex-wrap items-center gap-x-2.5 gap-y-2 px-5 pb-3 pt-1">
        <h1 className="min-w-0 truncate text-xl font-semibold">{title}</h1>
        <span aria-live="polite" className="whitespace-nowrap text-sm text-faint">
          {t(filtered ? "count.filtered" : "count.entries", { n: found.length })}
        </span>
        {base.length > 0 && <ViewControls servers={servers} />}
      </div>
      {view.section === "group" && <GroupProjects id={view.id} />}
      {base.length > 0 && <Chips entries={base} />}
      <MarkedBar />
      {found.length > 0 ? <EntryGrid sections={sections} /> : !loading && <Nothing filtered={filtered && base.length > 0} />}
    </>
  );
}
