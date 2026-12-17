import {
  ArrowRight,
  Bot,
  Download,
  KeyRound,
  Lock,
  OctagonX,
  Plus,
  Search,
  SquareTerminal,
  Upload,
  type LucideIcon,
} from "lucide-react";
import { useDeferredValue, useEffect, useId, useMemo, useRef, useState } from "react";
import { connect, emergencyStop, lock } from "../../lib/actions";
import { envOf, sortEntries } from "../../lib/browse";
import { showCombo } from "../../lib/hotkeys";
import { useT } from "../../lib/i18n";
import { KIND_ICON } from "../../lib/schema";
import { search } from "../../lib/search";
import { get, navigate, openDialog, set, setPrefs, useStore, type Screen } from "../../lib/store";
import type { EntryView } from "../../lib/types";
import { EnvTag } from "../library/EnvTag";
import { useFocusTrap } from "../ui/Modal";
import { Kbd, cx } from "../ui/controls";

interface Command {
  id: string;
  label: string;
  icon: LucideIcon;
  entry?: EntryView;
  run: () => void;
}

const GOTO: Screen[] = ["library", "all", "favorites", "recent", "agents", "ansible", "health", "audit", "trash", "settings"];

function useCommands(): Command[] {
  const t = useT();
  return [
    { id: "cmd:new_server", label: t("cmd.new_server"), icon: Plus, run: () => openDialog({ type: "new", kind: "server" }) },
    { id: "cmd:new", label: t("cmd.new"), icon: Plus, run: () => openDialog({ type: "new" }) },
    { id: "cmd:generator", label: t("cmd.generator"), icon: KeyRound, run: () => openDialog({ type: "generator" }) },
    { id: "cmd:import", label: t("cmd.import"), icon: Download, run: () => openDialog({ type: "import" }) },
    { id: "cmd:export", label: t("cmd.export"), icon: Upload, run: () => openDialog({ type: "export" }) },
    { id: "cmd:agent", label: t("cmd.agent"), icon: Bot, run: () => openDialog({ type: "agent_new" }) },
    { id: "cmd:lock", label: t("cmd.lock"), icon: Lock, run: () => void lock() },
    { id: "cmd:stop", label: t("cmd.stop"), icon: OctagonX, run: () => void emergencyStop() },
    ...GOTO.map((section) => ({
      id: `go:${section}`,
      label: t("cmd.go", { name: t(`nav.${section}`) }),
      icon: ArrowRight,
      run: () => navigate({ section }),
    })),
  ];
}

function openEntry(e: EntryView) {
  navigate({ section: e.kind === "server" ? "library" : "all" });
  set({ selected: e.id });
}

function useItems(query: string): Command[] {
  const t = useT();
  const commands = useCommands();
  const entries = useStore((s) => s.entries);
  const recent = useStore((s) => s.prefs.commands);
  const live = useMemo(() => entries.filter((e) => !e.trashed), [entries]);

  const fromEntry = (e: EntryView): Command => ({
    id: `entry:${e.id}`,
    label: e.kind === "server" ? t("cmd.connect", { title: e.title }) : e.title,
    icon: e.kind === "server" ? SquareTerminal : KIND_ICON[e.kind],
    entry: e,
    run: () => (e.kind === "server" ? void connect(e) : openEntry(e)),
  });

  const text = query.trim().toLowerCase();
  if (!text) {
    const used = recent.flatMap((key) => {
      const entry = live.find((e) => `entry:${e.id}` === key);
      return entry ? [fromEntry(entry)] : commands.filter((c) => c.id === key);
    });
    const servers = live.filter((e) => e.kind === "server");
    const top = sortEntries(servers, "recent").slice(0, 6).map(fromEntry);
    return [...new Map([...used, ...top, ...commands].map((c) => [c.id, c])).values()];
  }
  // «подключиться к web-1» ищет web-1.
  const prefix = t("cmd.connect", { title: "" }).trim().toLowerCase();
  const forServer = text.startsWith(prefix);
  const found = search(live, forServer ? text.slice(prefix.length) : text).filter((e) => !forServer || e.kind === "server");
  const matched = commands.filter((c) => text.split(/\s+/).every((word) => c.label.toLowerCase().includes(word)));
  return [...found.slice(0, 40).map(fromEntry), ...matched];
}

function Palette() {
  const t = useT();
  const id = useId();
  const close = () => set({ palette: false });
  const ref = useFocusTrap(close);
  const list = useRef<HTMLUListElement>(null);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const items = useItems(useDeferredValue(query));

  useEffect(() => {
    // В новых движках scrollIntoView возвращает Promise, из эффекта его возвращать нельзя.
    void list.current?.children[active]?.scrollIntoView?.({ block: "nearest" });
  }, [active]);

  const choose = (item: Command | undefined, details = false) => {
    if (!item) return;
    setPrefs({ commands: [item.id, ...get().prefs.commands.filter((c) => c !== item.id)].slice(0, 6) });
    close();
    if (details && item.entry) openEntry(item.entry);
    else item.run();
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (step && items.length) {
      e.preventDefault();
      setActive((active + step + items.length) % items.length);
    } else if (e.key === "Enter") {
      e.preventDefault();
      choose(items[active], e.ctrlKey || e.metaKey);
    }
  };

  return (
    <div className="fixed inset-0 z-40 flex justify-center bg-scrim p-4 pt-[12vh]" onMouseDown={(e) => e.target === e.currentTarget && close()}>
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-label={t("palette.label")}
        tabIndex={-1}
        className="flex h-fit max-h-[min(32rem,76vh)] w-full max-w-xl animate-in flex-col overflow-hidden rounded-lg border border-line bg-surface shadow-(--shadow)"
      >
        <div className="flex shrink-0 items-center gap-3 border-b border-line px-4">
          <Search className="size-4 shrink-0 text-faint" aria-hidden />
          <input
            role="combobox"
            aria-expanded="true"
            aria-controls={`${id}-list`}
            aria-activedescendant={items[active] && `${id}-${active}`}
            aria-label={t("palette.placeholder")}
            placeholder={t("palette.placeholder")}
            spellCheck={false}
            autoComplete="off"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(0);
            }}
            onKeyDown={onKeyDown}
            className="h-12 w-full bg-transparent text-lg outline-none"
          />
        </div>
        <ul ref={list} id={`${id}-list`} role="listbox" aria-label={t("palette.label")} className="min-h-0 flex-1 overflow-y-auto p-1.5">
          {items.map((item, i) => (
            <li
              key={item.id}
              id={`${id}-${i}`}
              role="option"
              aria-selected={i === active}
              onMouseMove={() => i !== active && setActive(i)}
              onClick={(e) => choose(item, e.ctrlKey || e.metaKey)}
              className={cx("flex h-9 items-center gap-3 rounded-md px-2.5", i === active ? "bg-raised" : "text-muted")}
            >
              <item.icon className={cx("size-4 shrink-0", i === active && "text-accent")} aria-hidden />
              <span className="min-w-0 truncate">{item.label}</span>
              {item.entry?.attrs.host && <span className="min-w-0 truncate font-mono text-xs text-faint">{item.entry.attrs.host}</span>}
              {item.entry && envOf(item.entry) !== "none" && (
                <span className="ml-auto">
                  <EnvTag entry={item.entry} />
                </span>
              )}
            </li>
          ))}
          {!items.length && <li className="px-3 py-8 text-center text-muted">{t("palette.empty")}</li>}
        </ul>
        <div className="flex shrink-0 gap-4 border-t border-line px-4 py-2 text-xs text-faint">
          <span>
            <Kbd>Enter</Kbd> {t("palette.run")}
          </span>
          <span>
            <Kbd>{showCombo("Ctrl+Enter")}</Kbd> {t("palette.details")}
          </span>
          <span>
            <Kbd>Esc</Kbd> {t("palette.close")}
          </span>
        </div>
      </div>
    </div>
  );
}

export function CommandPalette() {
  return useStore((s) => s.palette) ? <Palette /> : null;
}
