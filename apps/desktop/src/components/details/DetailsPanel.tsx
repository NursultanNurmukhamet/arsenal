import { Check, CircleAlert, KeyRound, LoaderCircle, MoreHorizontal, Pencil, SquareTerminal, Star, Unplug, X } from "lucide-react";
import { useState } from "react";
import { connect, loadKey, toggleFavorite, unloadKey } from "../../lib/actions";
import { envOf } from "../../lib/browse";
import { useT } from "../../lib/i18n";
import { set, useStore } from "../../lib/store";
import type { EntryView } from "../../lib/types";
import { EnvTag, OnlineDot } from "../library/EnvTag";
import { entryMenu } from "../library/entryMenu";
import { useEntryState } from "../library/useEntryState";
import { Menu, type MenuState } from "../ui/Menu";
import { Tabs } from "../ui/Tabs";
import { Button, IconButton, cx } from "../ui/controls";
import { AccessTab } from "./AccessTab";
import { AutomationTab } from "./AutomationTab";
import { HistoryTab } from "./HistoryTab";
import { NotesTab } from "./NotesTab";
import { OverviewTab } from "./OverviewTab";
import { AutosaveField } from "./fields";

const TABS = ["overview", "access", "automation", "history", "notes"] as const;
type TabId = (typeof TABS)[number];
const CONTENT = { overview: OverviewTab, access: AccessTab, automation: AutomationTab, history: HistoryTab, notes: NotesTab };

function SavedMark() {
  const t = useT();
  const saving = useStore((s) => s.saving);
  if (saving === "idle") return null;
  const Icon = { saving: LoaderCircle, saved: Check, error: CircleAlert }[saving];
  return (
    <span role="status" className={cx("flex items-center gap-1 text-xs", saving === "error" ? "text-prod" : "text-faint")}>
      <Icon className={cx("size-3.5", saving === "saving" && "animate-spin")} aria-hidden />
      {t(`save.${saving}`)}
    </span>
  );
}

export function DetailsPanel({ entry, overlay }: { entry: EntryView; overlay: boolean }) {
  const t = useT();
  const editing = useStore((s) => s.editing);
  const { online, checking, loaded, key } = useEntryState(entry);
  const [tab, setTab] = useState<TabId>(entry.kind === "note" ? "notes" : "overview");
  const [menu, setMenu] = useState<MenuState | null>(null);
  const Content = CONTENT[tab];
  const prod = envOf(entry) === "prod";
  const server = entry.kind === "server";
  const toggleEditing = () => {
    if (!editing) setTab(entry.kind === "note" ? "notes" : "overview");
    set({ editing: !editing });
  };
  return (
    <aside
      aria-label={entry.title}
      className={cx(
        "flex w-95 shrink-0 animate-slide flex-col border-l bg-surface",
        prod ? "border-prod-strip" : "border-line",
        overlay && "absolute inset-y-0 right-0 z-20 max-w-full shadow-(--shadow)",
      )}
    >
      {prod && <div className="bg-danger px-5 py-1 text-xs font-semibold text-white">{t("prod.banner")}</div>}
      <header className="shrink-0 px-5 pb-4 pt-3">
        <div className="-mr-2 flex h-8 items-center gap-2">
          {server && <OnlineDot state={online} checking={checking} />}
          <span className="text-sm text-faint">{t(`kind.${entry.kind}`)}</span>
          <EnvTag entry={entry} />
          <span className="flex-1" />
          <SavedMark />
          <IconButton
            icon={Star}
            label={t(entry.favorite ? "favorite.remove" : "favorite.add")}
            aria-pressed={entry.favorite}
            className={entry.favorite ? "text-stage [&_svg]:fill-current" : undefined}
            onClick={() => void toggleFavorite(entry)}
          />
          <IconButton icon={X} label={t("close")} onClick={() => set({ selected: null, editing: false })} />
        </div>
        {editing ? (
          <AutosaveField entryId={entry.id} value={entry.title} label={t("field.title")} patch={(title) => ({ title })} required className="mt-1 text-lg font-semibold" />
        ) : (
          <h2 className="selectable mt-1 line-clamp-2 text-xl font-semibold leading-tight break-words">{entry.title}</h2>
        )}
        {server && (
          <Button variant="primary" size="lg" icon={SquareTerminal} onClick={() => void connect(entry)} className="mt-3 w-full">
            {t("connect")}
          </Button>
        )}
        <div className="mt-2 flex gap-1.5">
          {key && (
            <Button
              icon={loaded ? Unplug : KeyRound}
              onClick={() => void (loaded ? unloadKey(key) : loadKey(entry.id))}
              className="flex-1"
            >
              {t(loaded ? "key.unload" : "key.load")}
            </Button>
          )}
          <Button icon={editing ? Check : Pencil} aria-pressed={editing} onClick={toggleEditing} className={key ? undefined : "flex-1"} aria-label={t(editing ? "edit.done" : "edit")} title={t(editing ? "edit.done" : "edit")}>
            {!key && t(editing ? "edit.done" : "edit")}
          </Button>
          <IconButton
            icon={MoreHorizontal}
            label={t("more")}
            aria-haspopup="menu"
            className="bg-raised"
            onClick={(e) => {
              const box = e.currentTarget.getBoundingClientRect();
              setMenu({ x: box.right, y: box.bottom + 4, items: entryMenu(entry) });
            }}
          />
        </div>
      </header>
      <Tabs label={t("details.tabs")} tabs={TABS.map((id) => ({ id, label: t(`tab.${id}`) }))} value={tab} onValue={setTab}>
        <Content entry={entry} />
      </Tabs>
      {menu && <Menu menu={menu} onClose={() => setMenu(null)} />}
    </aside>
  );
}
