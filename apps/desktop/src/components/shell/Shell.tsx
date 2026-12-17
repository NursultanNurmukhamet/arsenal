import { useEffect, useState } from "react";
import { isBrowse, useStore, type View } from "../../lib/store";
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

export function Shell() {
  const view = useStore((s) => s.view);
  const selected = useStore((s) => s.selected);
  const entry = useStore((s) => s.entries.find((e) => e.id === selected));
  const open = useStore((s) => s.prefs.sidebar);
  const width = useWidth();
  return (
    <div className="flex h-full flex-col">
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
