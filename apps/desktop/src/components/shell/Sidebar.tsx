import {
  Bot,
  Boxes,
  CalendarClock,
  ChevronRight,
  Clock,
  Copy,
  Folder,
  FolderInput,
  FolderKanban,
  FolderPlus,
  Hash,
  HeartPulse,
  History,
  KeyRound,
  LayoutGrid,
  List,
  Lock,
  PanelLeftClose,
  PanelLeftOpen,
  Pencil,
  Settings,
  ShieldAlert,
  Star,
  SunMoon,
  Trash2,
  Upload,
  type LucideIcon,
} from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { attempt, lock, refreshEntries, toggleTheme, vaultSwitcher } from "../../lib/actions";
import { api } from "../../lib/api";
import { byView } from "../../lib/browse";
import { useT } from "../../lib/i18n";
import { SMART, navigate, openDialog, setPrefs, toast, useStore, type Screen, type SmartId, type View } from "../../lib/store";
import type { Group } from "../../lib/types";
import { IconButton, cx } from "../ui/controls";
import { Menu, type MenuState } from "../ui/Menu";

const MAIN: [Screen, LucideIcon][] = [
  ["library", LayoutGrid],
  ["all", List],
  ["favorites", Star],
  ["recent", Clock],
  ["agents", Bot],
  ["ansible", Boxes],
  ["health", HeartPulse],
  ["audit", History],
  ["trash", Trash2],
];

const SMART_ICONS: Record<SmartId, LucideIcon> = {
  old_keys: KeyRound,
  expiring: CalendarClock,
  duplicates: Copy,
  weak: ShieldAlert,
};

const same = (a: View, b: View) => JSON.stringify(a) === JSON.stringify(b);

interface NavItemProps {
  icon: LucideIcon;
  label: string;
  to: View;
  badge?: number;
  alert?: boolean;
  collapsed?: boolean;
  depth?: number;
  children?: ReactNode;
  onMenu?: (e: React.MouseEvent) => void;
  groupId?: string;
}

function NavItem({ icon: Icon, label, to, badge, alert, collapsed, depth = 0, children, onMenu, groupId }: NavItemProps) {
  const active = useStore((s) => same(s.view, to));
  return (
    <div
      data-group={groupId}
      onContextMenu={onMenu}
      className={cx(
        "relative flex items-center rounded-md transition-colors duration-100 data-over:bg-accent-soft",
        active ? "bg-raised text-text" : "text-muted hover:bg-raised/60 hover:text-text",
      )}
      style={{ paddingLeft: `${depth * 0.75}rem` }}
    >
      {children}
      <button
        type="button"
        aria-current={active ? "page" : undefined}
        aria-label={collapsed ? label : undefined}
        title={label}
        onClick={() => navigate(to)}
        className={cx("flex h-8 min-w-0 flex-1 items-center gap-2.5 rounded-md outline-offset-[-2px]", collapsed ? "justify-center" : "px-2.5")}
      >
        <Icon className={cx("size-4 shrink-0", active && "text-accent")} aria-hidden />
        {!collapsed && <span className="min-w-0 flex-1 truncate text-left">{label}</span>}
        {badge !== undefined && badge > 0 && (!collapsed || alert) && (
          <span
            className={cx(
              "text-xs tabular-nums",
              alert ? "rounded-full bg-danger px-1.5 font-semibold text-on-danger" : "text-faint",
              collapsed && "absolute right-0 top-0",
            )}
          >
            {badge}
          </span>
        )}
      </button>
    </div>
  );
}

function SectionTitle({ label, action }: { label: string; action?: ReactNode }) {
  return (
    <div className="mb-1 mt-4 flex h-6 items-center justify-between pl-2.5">
      <h2 className="text-xs font-medium text-faint">{label}</h2>
      {action}
    </div>
  );
}

function GroupTree({ openMenu }: { openMenu: (m: MenuState) => void }) {
  const t = useT();
  const groups = useStore((s) => s.groups);
  const collapsed = useStore((s) => s.prefs.collapsed);
  const entries = useStore((s) => s.entries);
  const root = groups.find((g) => g.parent === null);
  const counts = useMemo(() => {
    const map = new Map<string, number>();
    const parents = new Map(groups.map((g) => [g.id, g.parent]));
    // Запись считается во всех вышестоящих группах: раздел группы показывает и вложенные.
    for (const e of entries)
      for (let id: string | null | undefined = e.trashed ? null : e.group; id; id = parents.get(id)) map.set(id, (map.get(id) ?? 0) + 1);
    return map;
  }, [entries, groups]);

  const remove = (g: Group) =>
    attempt(async () => {
      await api("groups.delete", { id: g.id });
      await refreshEntries();
      const undo = async () => {
        await api("groups.create", { parent: g.parent, name: g.name });
        await refreshEntries();
      };
      toast(t("toast.group_deleted", { name: g.name }), { ttl: 10_000, action: { label: t("undo"), run: () => void attempt(undo) } });
    });

  const menuFor = (g: Group) => (e: React.MouseEvent) => {
    e.preventDefault();
    const box = e.currentTarget.getBoundingClientRect();
    openMenu({
      x: e.clientX || box.left + 24,
      y: e.clientY || box.bottom,
      items: [
        { label: t("group.add_child"), icon: FolderPlus, run: () => openDialog({ type: "group", parent: g.id }) },
        { label: t("rename"), icon: Pencil, run: () => openDialog({ type: "group", id: g.id }) },
        { label: t("group.move"), icon: FolderInput, run: () => openDialog({ type: "group_move", id: g.id }) },
        { label: t("group.export"), icon: Upload, run: () => openDialog({ type: "export", group: g.id }) },
        { label: t("delete"), icon: Trash2, danger: true, separated: true, run: () => void remove(g) },
      ],
    });
  };

  const render = (parent: string, depth: number): ReactNode =>
    groups
      .filter((g) => g.parent === parent)
      .map((g) => {
        const key = `group:${g.id}`;
        const folded = collapsed.includes(key);
        const nested = groups.some((c) => c.parent === g.id);
        const toggle = () => setPrefs({ collapsed: folded ? collapsed.filter((c) => c !== key) : [...collapsed, key] });
        return (
          <li key={g.id}>
            <NavItem
              icon={depth > 0 ? FolderKanban : Folder}
              label={g.name}
              to={{ section: "group", id: g.id }}
              badge={counts.get(g.id)}
              depth={depth}
              onMenu={menuFor(g)}
              groupId={g.id}
            >
              {nested && (
                <button
                  type="button"
                  aria-label={t(folded ? "expand" : "collapse")}
                  aria-expanded={!folded}
                  className="absolute z-10 -ml-0.5 flex h-8 w-3.5 items-center justify-center"
                  onClick={toggle}
                >
                  <ChevronRight className={cx("size-3 transition-transform duration-100", !folded && "rotate-90")} aria-hidden />
                </button>
              )}
            </NavItem>
            {nested && !folded && <ul>{render(g.id, depth + 1)}</ul>}
          </li>
        );
      });

  return (
    <>
      <SectionTitle
        label={t("nav.groups")}
        action={<IconButton icon={FolderPlus} label={t("group.new")} className="size-6" onClick={() => openDialog({ type: "group" })} />}
      />
      {root && <ul>{render(root.id, 0)}</ul>}
    </>
  );
}

function TagList() {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const tags = useMemo(() => {
    const map = new Map<string, number>();
    for (const e of entries) if (!e.trashed) for (const tag of e.tags) map.set(tag, (map.get(tag) ?? 0) + 1);
    return [...map].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [entries]);
  if (!tags.length) return null;
  return (
    <>
      <SectionTitle label={t("nav.tags")} />
      {tags.map(([tag, n]) => (
        <NavItem key={tag} icon={Hash} label={tag} to={{ section: "tag", tag }} badge={n} />
      ))}
    </>
  );
}

function useBadges(): Partial<Record<Screen, number>> {
  const entries = useStore((s) => s.entries);
  const approvals = useStore((s) => s.approvals.length);
  const health = useStore((s) => s.health);
  return useMemo(() => {
    const live = entries.filter((e) => !e.trashed);
    return {
      library: live.filter((e) => e.kind === "server").length,
      all: live.length,
      favorites: live.filter((e) => e.favorite).length,
      agents: approvals,
      health: health?.issues.filter((i) => i.level === "critical").length,
      trash: entries.length - live.length,
    };
  }, [entries, approvals, health]);
}

function SmartList() {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const health = useStore((s) => s.health);
  const counts = useMemo(() => {
    const ctx = { groups: [], health, now: Date.now() };
    return SMART.map((id) => byView(entries, { section: "smart", id }, ctx).length);
  }, [entries, health]);
  return (
    <>
      <SectionTitle label={t("nav.smart")} />
      {SMART.map((id, i) => (
        <NavItem key={id} icon={SMART_ICONS[id]} label={t(`smart.${id}`)} to={{ section: "smart", id }} badge={counts[i]} />
      ))}
    </>
  );
}

export function Sidebar({ collapsed }: { collapsed: boolean }) {
  const t = useT();
  const label = useStore((s) => s.status?.label);
  const fileName = useStore((s) => s.status?.name);
  const name = label || fileName;
  const open = useStore((s) => s.prefs.sidebar);
  const badges = useBadges();
  const [menu, setMenu] = useState<MenuState | null>(null);
  const showVaults = (e: React.MouseEvent) => {
    const box = e.currentTarget.getBoundingClientRect();
    setMenu({ x: box.left, y: box.bottom + 4, items: vaultSwitcher() });
  };
  return (
    <nav aria-label={t("nav.label")} className={cx("flex shrink-0 flex-col border-r border-line bg-panel", collapsed ? "w-14" : "w-60")}>
      <div className={cx("flex h-13 shrink-0 items-center gap-1 px-2", collapsed && "justify-center")}>
        {!collapsed && (
          <button
            type="button"
            onClick={showVaults}
            aria-haspopup="menu"
            title={t("vault.switch")}
            className="flex h-9 min-w-0 flex-1 items-center gap-2.5 rounded-md px-2 hover:bg-raised"
          >
            <img src="/icon.svg" alt="" className="size-6 shrink-0" />
            <span className="min-w-0 truncate font-semibold">{name}</span>
          </button>
        )}
        <IconButton
          icon={collapsed ? PanelLeftOpen : PanelLeftClose}
          label={t(collapsed ? "nav.expand" : "nav.collapse")}
          onClick={() => setPrefs({ sidebar: !open })}
        />
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden px-2 pb-3">
        {MAIN.map(([id, icon]) => (
          <NavItem
            key={id}
            icon={icon}
            label={t(`nav.${id}`)}
            to={{ section: id }}
            badge={badges[id]}
            alert={id === "agents" || id === "health"}
            collapsed={collapsed}
          />
        ))}
        {!collapsed && (
          <>
            <SmartList />
            <GroupTree openMenu={setMenu} />
            <TagList />
          </>
        )}
      </div>
      <div className={cx("flex shrink-0 gap-1 border-t border-line p-2", collapsed && "flex-col items-center")}>
        {collapsed ? (
          <IconButton icon={Lock} label={t("lock")} onClick={() => void lock()} />
        ) : (
          <button
            type="button"
            onClick={() => void lock()}
            className="flex h-8 flex-1 items-center gap-2.5 rounded-md px-2.5 text-muted hover:bg-raised hover:text-text"
          >
            <Lock className="size-4" aria-hidden />
            {t("lock")}
          </button>
        )}
        <IconButton icon={SunMoon} label={t("theme.toggle")} onClick={() => void toggleTheme()} />
        <IconButton icon={Settings} label={t("nav.settings")} onClick={() => navigate({ section: "settings" })} />
      </div>
      {menu && <Menu menu={menu} onClose={() => setMenu(null)} />}
    </nav>
  );
}
