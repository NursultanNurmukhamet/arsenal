import { get } from "./store";

export const HOTKEYS = {
  palette: "Ctrl+K",
  new: "Ctrl+N",
  connect: "Enter",
  copy: "Ctrl+C",
  lock: "Ctrl+L",
  import: "Ctrl+I",
  export: "Ctrl+E",
  settings: "Ctrl+,",
  quick_search: "Ctrl+Shift+Space",
} as const;

export type HotkeyId = keyof typeof HOTKEYS;
export const HOTKEY_IDS = Object.keys(HOTKEYS) as HotkeyId[];

const CODES: Record<string, string> = { Comma: ",", Period: ".", Slash: "/", Minus: "-", Equal: "=", Semicolon: ";", Quote: "'" };

/** Берётся физическая клавиша, поэтому сочетания работают и в русской раскладке. */
export function comboOf(e: Pick<KeyboardEvent, "code" | "key" | "ctrlKey" | "metaKey" | "altKey" | "shiftKey">): string | null {
  if (["Control", "Meta", "Alt", "Shift", "AltGraph"].includes(e.key)) return null;
  const key = e.code.replace(/^(Key|Digit)/, "").replace(/^Numpad(?=Enter)/, "");
  return [e.ctrlKey || e.metaKey ? "Ctrl" : "", e.altKey ? "Alt" : "", e.shiftKey ? "Shift" : "", CODES[key] ?? key]
    .filter(Boolean)
    .join("+");
}

export const hotkey = (id: HotkeyId): string => get().settings.hotkeys[id] || HOTKEYS[id];

export const matches = (e: Parameters<typeof comboOf>[0], id: HotkeyId) => comboOf(e) === hotkey(id);

export function showCombo(combo: string): string {
  return get().status?.platform === "macos" ? combo.replace("Ctrl", "Cmd") : combo;
}

/** Обычная клавиша без модификатора сломала бы набор текста, поэтому разрешена только для «connect». */
export function isUsable(combo: string, id: HotkeyId): boolean {
  return id === "connect" || /^(Ctrl|Alt)\+/.test(combo) || /^F\d+$/.test(combo);
}
