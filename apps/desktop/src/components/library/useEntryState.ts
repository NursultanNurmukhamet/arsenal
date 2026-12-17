import { useStore } from "../../lib/store";
import type { EntryView } from "../../lib/types";
import { keyOf } from "./entryMenu";

/** Живое состояние одной записи: карточка перерисовывается только когда меняется её собственное. */
export function useEntryState(e: EntryView) {
  const key = keyOf(e);
  const online = useStore((s) => s.online[e.id]);
  const checking = useStore((s) => s.checking.includes(e.id));
  const marked = useStore((s) => s.marked.includes(e.id));
  const selected = useStore((s) => s.selected === e.id);
  const loaded = useStore((s) => !!key && (s.status?.loaded_keys.some((k) => k.entry === key) ?? false));
  return { online, checking, marked, selected, loaded, key };
}
