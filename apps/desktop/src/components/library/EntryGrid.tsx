import { useVirtualizer } from "@tanstack/react-virtual";
import { ChevronDown, FolderKanban } from "lucide-react";
import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { checkServers, connect, trash } from "../../lib/actions";
import type { Section } from "../../lib/browse";
import { matches } from "../../lib/hotkeys";
import { has, useT } from "../../lib/i18n";
import { get, set, setPrefs, useStore } from "../../lib/store";
import type { CardSize, EntryView } from "../../lib/types";
import { Menu, type MenuState } from "../ui/Menu";
import { cx } from "../ui/controls";
import { EntryCard } from "./EntryCard";
import { EntryRow } from "./EntryRow";
import { copyMain } from "./EntryActions";
import { entryMenu, toggleMark } from "./entryMenu";
import { nudge, useDragEntry } from "./useDragEntry";

const CARD: Record<CardSize, { w: number; h: number }> = { s: { w: 11, h: 6.75 }, m: { w: 14.5, h: 11.25 }, l: { w: 18.5, h: 14.25 } };
const GAP = 0.75;
const HEADER = 2.5;
const PADDING = 1.25;
const CHECK_TTL = 300_000;

type Row = { type: "header"; section: Section; folded: boolean } | { type: "items"; items: EntryView[] };

const TONES: Record<string, string> = { prod: "text-prod", stage: "text-stage", dev: "text-dev" };

function SectionHeader({ section, folded }: { section: Section; folded: boolean }) {
  const t = useT();
  const key = `section.${section.id}`;
  const kind = `kind.many.${section.id}`;
  const title = section.title ?? (section.tone === "kind" && has(kind) ? t(kind) : has(key) ? t(key) : section.id);
  const toggle = () => {
    const { collapsed } = get().prefs;
    const id = `section:${section.id}`;
    setPrefs({ collapsed: folded ? collapsed.filter((c) => c !== id) : [...collapsed, id] });
  };
  return (
    <button type="button" aria-expanded={!folded} onClick={toggle} className="flex h-8 w-full items-center gap-2 rounded-md outline-offset-[-2px]">
      <ChevronDown className={cx("size-4 text-faint transition-transform duration-100", folded && "-rotate-90")} aria-hidden />
      {section.group && <FolderKanban className="size-4 shrink-0 text-faint" aria-hidden />}
      <span className={cx("truncate font-semibold", TONES[section.tone])}>{title}</span>
      <span className="text-sm tabular-nums text-faint">{section.items.length}</span>
      <span className="ml-1 h-px flex-1 bg-line" />
    </button>
  );
}

function useSize(ref: React.RefObject<HTMLElement | null>) {
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const read = () => setWidth(el.clientWidth);
    read();
    const observer = new ResizeObserver(read);
    observer.observe(el);
    return () => observer.disconnect();
  }, [ref]);
  return width;
}

/** Автопроверка доступности только видимых серверов и только если пользователь её включил. */
function useAutoCheck(visible: EntryView[]) {
  const enabled = useStore((s) => s.prefs.autoCheck);
  const ids = visible.filter((e) => e.kind === "server").map((e) => e.id).join(",");
  useEffect(() => {
    if (!enabled || !ids) return;
    const timer = setTimeout(() => {
      const { online } = get();
      void checkServers(ids.split(",").filter((id) => Date.now() - (online[id]?.at ?? 0) > CHECK_TTL));
    }, 400);
    return () => clearTimeout(timer);
  }, [enabled, ids]);
}

export const EntryGrid = memo(function EntryGrid({ sections }: { sections: Section[] }) {
  const t = useT();
  const scroller = useRef<HTMLDivElement>(null);
  const { zoom, card_size: size, view } = useStore((s) => s.settings);
  const collapsed = useStore((s) => s.prefs.collapsed);
  const selected = useStore((s) => s.selected);
  const [focused, setFocused] = useState<string | null>(null);
  const [menu, setMenu] = useState<MenuState | null>(null);
  const wantsFocus = useRef(false);
  const width = useSize(scroller);

  const rem = 0.16 * zoom;
  const grid = view === "grid";
  const inner = width - 2 * PADDING * rem;
  const columns = grid ? Math.max(1, Math.floor((inner + GAP * rem) / ((CARD[size].w + GAP) * rem))) : 1;
  const itemHeight = grid ? CARD[size].h + GAP : view === "list" ? 2.75 : 2;

  const rows = useMemo(() => {
    const out: Row[] = [];
    for (const section of sections) {
      const folded = section.id !== "flat" && collapsed.includes(`section:${section.id}`);
      if (section.id !== "flat") out.push({ type: "header", section, folded });
      if (folded) continue;
      for (let i = 0; i < section.items.length; i += columns) out.push({ type: "items", items: section.items.slice(i, i + columns) });
    }
    return out;
  }, [sections, collapsed, columns]);

  const position = useMemo(() => {
    const map = new Map<string, [number, number]>();
    rows.forEach((row, r) => row.type === "items" && row.items.forEach((e, c) => map.set(e.id, [r, c])));
    return map;
  }, [rows]);

  const virtual = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scroller.current,
    estimateSize: (i) => (rows[i]?.type === "header" ? HEADER : itemHeight) * rem,
    overscan: 4,
    paddingStart: 0.25 * rem,
    paddingEnd: PADDING * rem,
  });
  useLayoutEffect(() => virtual.measure(), [virtual, rem, itemHeight, rows]);

  const shown = virtual.getVirtualItems();
  useAutoCheck(shown.flatMap((v) => (rows[v.index]?.type === "items" ? (rows[v.index] as { items: EntryView[] }).items : [])));

  const firstItem = rows.find((r) => r.type === "items");
  const current = focused && position.has(focused) ? focused : selected && position.has(selected) ? selected : firstItem?.items[0]?.id;

  const focusItem = useCallback(
    (id: string) => {
      const row = position.get(id)?.[0];
      if (row === undefined) return;
      wantsFocus.current = true;
      setFocused(id);
      virtual.scrollToIndex(row);
    },
    [position, virtual],
  );

  // Карточка может появиться в DOM только после прокрутки, поэтому фокус ставится после отрисовки.
  useEffect(() => {
    if (!wantsFocus.current || !current) return;
    const el = scroller.current?.querySelector<HTMLElement>(`[data-entry="${CSS.escape(current)}"]`);
    if (el) {
      el.focus({ preventScroll: true });
      wantsFocus.current = false;
    }
  });

  const order = useCallback(() => [...position.keys()], [position]);
  const drag = useDragEntry(order);

  const openMenu = useCallback((e: React.MouseEvent, entry: EntryView) => {
    e.preventDefault();
    const box = e.currentTarget.getBoundingClientRect();
    setMenu({ x: e.clientX || box.left + 16, y: e.clientY || box.top + 16, items: entryMenu(entry) });
  }, []);

  const step = (id: string, key: string): string | undefined => {
    const [row, col] = position.get(id) ?? [0, 0];
    const ids = [...position.keys()];
    const at = ids.indexOf(id);
    const sideways = (dir: 1 | -1) => {
      for (let r = row + dir; r >= 0 && r < rows.length; r += dir) {
        const next = rows[r];
        if (next?.type === "items") return next.items[Math.min(col, next.items.length - 1)]?.id;
      }
      return undefined;
    };
    const page = Math.max(1, Math.floor((scroller.current?.clientHeight ?? 0) / (itemHeight * rem))) * columns;
    switch (key) {
      case "ArrowRight":
        return ids[at + 1];
      case "ArrowLeft":
        return ids[at - 1];
      case "ArrowDown":
        return sideways(1);
      case "ArrowUp":
        return sideways(-1);
      case "Home":
        return ids[0];
      case "End":
        return ids.at(-1);
      case "PageDown":
        return ids[Math.min(at + page, ids.length - 1)];
      case "PageUp":
        return ids[Math.max(at - page, 0)];
      default:
        return undefined;
    }
  };

  const onKeyDown = (e: React.KeyboardEvent, entry: EntryView) => {
    // Кнопки внутри карточки обрабатывают Enter и пробел сами.
    if (e.target !== e.currentTarget) return;
    if (e.altKey && (e.key === "ArrowLeft" || e.key === "ArrowRight") && get().prefs.sort === "manual") {
      e.preventDefault();
      wantsFocus.current = true;
      return nudge(order(), entry.id, e.key === "ArrowRight" ? 1 : -1);
    }
    if (matches(e.nativeEvent, "connect")) {
      e.preventDefault();
      return entry.kind === "server" ? void connect(entry) : set({ selected: entry.id });
    }
    if (matches(e.nativeEvent, "copy")) {
      e.preventDefault();
      return copyMain(entry);
    }
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const next = step(entry.id, e.key);
    if (next) {
      e.preventDefault();
      focusItem(next);
    } else if (e.key === " ") {
      e.preventDefault();
      if (e.shiftKey) toggleMark(entry.id);
      else set({ selected: entry.id });
    } else if (e.key === "Delete") void trash(get().marked.length ? get().marked : [entry.id]);
  };

  const onClick = (e: React.MouseEvent, entry: EntryView) => {
    setFocused(entry.id);
    if (e.ctrlKey || e.metaKey) return toggleMark(entry.id);
    if (e.shiftKey && focused) {
      const ids = order();
      const [a, b] = [ids.indexOf(focused), ids.indexOf(entry.id)].sort((x, y) => x - y);
      return set({ marked: ids.slice(a, (b ?? 0) + 1) });
    }
    set({ selected: entry.id });
  };

  return (
    <div
      ref={scroller}
      role="grid"
      aria-label={t("grid.label")}
      aria-rowcount={rows.length}
      aria-colcount={columns}
      aria-multiselectable="true"
      className="relative min-h-0 flex-1 overflow-y-auto"
    >
      <div className="relative w-full" style={{ height: virtual.getTotalSize() }}>
        {width > 0 &&
          shown.map((v) => {
            const row = rows[v.index];
            if (!row) return null;
            return (
              <div
                key={v.key}
                role="row"
                aria-rowindex={v.index + 1}
                className="absolute inset-x-0 top-0 px-5"
                style={{ height: v.size, transform: `translateY(${v.start}px)` }}
              >
                {row.type === "header" ? (
                  <div role="gridcell" aria-colspan={columns} className="flex h-full items-center">
                    <SectionHeader section={row.section} folded={row.folded} />
                  </div>
                ) : (
                  <div
                    role="presentation"
                    className="grid h-full"
                    style={{ gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))`, columnGap: `${GAP}rem`, paddingBottom: grid ? `${GAP}rem` : 0 }}
                  >
                    {row.items.map((entry) => (
                      <div
                        key={entry.id}
                        role="gridcell"
                        data-entry={entry.id}
                        aria-label={entry.title}
                        aria-selected={selected === entry.id}
                        tabIndex={entry.id === current ? 0 : -1}
                        onFocus={() => setFocused(entry.id)}
                        onKeyDown={(e) => onKeyDown(e, entry)}
                        onClick={(e) => onClick(e, entry)}
                        onDoubleClick={() => entry.kind === "server" && void connect(entry)}
                        onContextMenu={(e) => openMenu(e, entry)}
                        onPointerDown={(e) => drag(e, entry.id)}
                        className="group/cell min-w-0 rounded-lg data-over:outline-2 data-over:outline-dashed data-over:outline-accent"
                      >
                        {grid ? (
                          <EntryCard entry={entry} size={size} active={entry.id === current} onMenu={openMenu} />
                        ) : (
                          <EntryRow entry={entry} size={size} active={entry.id === current} onMenu={openMenu} compact={view === "compact"} />
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
      </div>
      {menu && <Menu menu={menu} onClose={() => setMenu(null)} />}
    </div>
  );
});
