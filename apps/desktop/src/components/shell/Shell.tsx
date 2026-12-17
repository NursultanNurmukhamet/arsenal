import { ArrowUpCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { useT } from "../../lib/i18n";
import { isBrowse, useStore, type View } from "../../lib/store";
import { runUpdate } from "../../lib/updater";
import { Button } from "../ui/controls";
import { Agents } from "../../screens/Agents";
import { Ansible } from "../../screens/Ansible";
import { Audit } from "../../screens/Audit";
import { Browse } from "../../screens/Browse";
import { Health } from "../../screens/Health";
import { SettingsScreen } from "../../screens/Settings";
import { Trash } from "../../screens/Trash";
import { DetailsPanel } from "../details/DetailsPanel";
import { Sidebar } from "./Sidebar";
import { StatusBar } from "./StatusBar";

/** Ширина окна в rem: учитывает масштаб интерфейса. */
function useWidth() {
  const zoom = useStore((s) => s.settings.zoom);
  const [width, setWidth] = useState(innerWidth);
  useEffect(() => {
    const onResize = () => setWidth(innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);
  return width / (0.16 * zoom);
}

function ScreenFor({ view }: { view: View }) {
  switch (view.section) {
    case "agents":
      return <Agents />;
    case "ansible":
      return <Ansible />;
    case "health":
      return <Health />;
    case "audit":
      return <Audit />;
    case "trash":
      return <Trash />;
    case "settings":
      return <SettingsScreen />;
    default:
      return <Browse />;
  }
}

/** Полоса сверху, когда вышла новая версия: предлагает обновиться и перезапуститься. */
function UpdateBanner() {
  const t = useT();
  const update = useStore((s) => s.update);
  const updating = useStore((s) => s.updating);
  if (!update) return null;
  return (
    <div className="flex items-center justify-center gap-3 border-b border-line bg-raised px-4 py-1.5 text-sm">
      <ArrowUpCircle size={16} className="shrink-0 text-accent" />
      <span>{t("update.available", { version: update.version })}</span>
      <Button size="sm" disabled={updating} onClick={() => void runUpdate()}>
        {t(updating ? "update.installing" : "update.install")}
      </Button>
    </div>
  );
}

export function Shell() {
  const view = useStore((s) => s.view);
  const selected = useStore((s) => s.selected);
  const entry = useStore((s) => s.entries.find((e) => e.id === selected));
  const open = useStore((s) => s.prefs.sidebar);
  const width = useWidth();
  return (
    <div className="flex h-full flex-col">
      <UpdateBanner />
      <div className="relative flex min-h-0 flex-1">
        <Sidebar collapsed={!open || width < 52} />
        <main className="flex min-w-0 flex-1 flex-col">
          <ScreenFor view={view} />
        </main>
        {entry && isBrowse(view) && <DetailsPanel key={entry.id} entry={entry} overlay={width < 68} />}
      </div>
      <StatusBar />
    </div>
  );
}
