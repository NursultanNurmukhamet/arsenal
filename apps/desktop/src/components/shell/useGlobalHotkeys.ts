import { useEffect } from "react";
import { lock } from "../../lib/actions";
import { matches, type HotkeyId } from "../../lib/hotkeys";
import { get, isBrowse, navigate, openDialog, set } from "../../lib/store";

const ACTIONS: Partial<Record<HotkeyId, () => void>> = {
  palette: () => set((s) => ({ palette: !s.palette })),
  new: () => openDialog({ type: "new" }),
  lock: () => void lock(),
  import: () => openDialog({ type: "import" }),
  export: () => openDialog({ type: "export" }),
  settings: () => navigate({ section: "settings" }),
};

export function useGlobalHotkeys() {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const { status, dialog, palette, view } = get();
      if (status?.state !== "unlocked" || e.defaultPrevented) return;
      if (e.key === "Escape" && isBrowse(view) && !dialog && !palette) {
        // Сначала снимается отметка, затем закрывается панель.
        return set((s) => (s.marked.length ? { marked: [] } : { selected: null, editing: false }));
      }
      for (const [id, run] of Object.entries(ACTIONS) as [HotkeyId, () => void][]) {
        if (!matches(e, id)) continue;
        e.preventDefault();
        // Открытое окно не подменяется другим, чтобы не потерять ввод. Блокировка работает всегда.
        if (id === "lock" || !dialog) run();
        return;
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}
