import { useEffect, useSyncExternalStore } from "react";
import { ApprovalDialog } from "./components/dialogs/ApprovalDialog";
import { DialogHost } from "./components/dialogs/DialogHost";
import { CommandPalette } from "./components/shell/CommandPalette";
import { DropOverlay } from "./components/shell/DropOverlay";
import { Shell } from "./components/shell/Shell";
import { Toasts } from "./components/shell/Toasts";
import { useGlobalHotkeys } from "./components/shell/useGlobalHotkeys";
import { refreshStatus } from "./lib/actions";
import { useStore } from "./lib/store";
import { Unlock } from "./screens/Unlock";

const media = typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: light)") : null;
const systemTheme = () => (media?.matches ? "light" : "dark");
const onSystemTheme = (fn: () => void) => {
  media?.addEventListener("change", fn);
  return () => media?.removeEventListener("change", fn);
};

function useAppearance() {
  const { theme, zoom, animations, language } = useStore((s) => s.settings);
  const system = useSyncExternalStore(onSystemTheme, systemTheme);
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = theme === "system" ? system : theme;
    root.dataset.motion = animations ? "on" : "off";
    root.lang = language;
    // Все размеры в rem, поэтому масштаб задаётся одним числом.
    root.style.fontSize = `${(16 * zoom) / 100}px`;
  }, [theme, zoom, animations, language, system]);
}

/** Когда срок вышел, состояние перечитывается: блокирует ядро, а не интерфейс. */
function useLockDeadline() {
  const locksAt = useStore((s) => s.status?.locks_at);
  useEffect(() => {
    if (!locksAt) return;
    const timer = setTimeout(() => void refreshStatus(), Math.max(1000, Date.parse(locksAt) - Date.now() + 500));
    return () => clearTimeout(timer);
  }, [locksAt]);
}

export function App() {
  useAppearance();
  useLockDeadline();
  useGlobalHotkeys();
  const state = useStore((s) => s.status?.state);
  const modal = useStore((s) => s.dialog !== null || s.palette);
  if (!state) return null;
  return (
    <>
      <div className="h-full" inert={modal && state === "unlocked"}>
        {state === "unlocked" ? <Shell /> : <Unlock />}
      </div>
      {state === "unlocked" && (
        <>
          <DialogHost />
          <CommandPalette />
          <ApprovalDialog />
          <DropOverlay />
        </>
      )}
      <Toasts />
    </>
  );
}
