import { create } from "zustand";
import type { Key, Params } from "./i18n";
import type { AgentView, Approval, Conflict, EntryView, Group, HealthReport, Kind, Settings, Status } from "./types";

export const SMART = ["old_keys", "expiring", "duplicates", "weak"] as const;
export type SmartId = (typeof SMART)[number];

export type Screen =
  | "library"
  | "all"
  | "favorites"
  | "recent"
  | "agents"
  | "ansible"
  | "health"
  | "audit"
  | "trash"
  | "settings";

export type View =
  | { section: Screen }
  | { section: "group"; id: string }
  | { section: "tag"; tag: string }
  | { section: "smart"; id: SmartId };

export type Dialog =
  | { type: "new"; kind?: Kind }
  | { type: "generator" }
  | { type: "import"; path?: string; source?: string }
  | { type: "export"; ids?: string[]; group?: string }
  | { type: "rotate"; server?: string; key?: string }
  | { type: "copy_id"; server: string }
  | { type: "agent_new" }
  | { type: "agent_edit"; id: string }
  | { type: "agent_extend"; id: string }
  | { type: "whitelist" }
  | { type: "conflicts" }
  | { type: "group"; id?: string; parent?: string }
  | { type: "group_move"; id: string }
  | { type: "move"; ids: string[] }
  | { type: "delete"; id: string }
  | { type: "change_password" }
  | { type: "kdf" }
  | { type: "recovery" }
  | { type: "ssh_config" }
  | { type: "backup_verify" }
  | { type: "welcome" };

export interface Toast {
  id: number;
  tone: "info" | "ok" | "error";
  text: string;
  action?: { label: string; run: () => void };
  ttl: number;
}

export type SortMode = "name" | "recent" | "frequency" | "modified" | "manual";
export type Chip = "prod" | "stage" | "dev" | "cloud" | "home" | "recent";

/** Предпочтения вида, которых нет в Settings. Только идентификаторы, без имён и секретов. */
export interface LocalPrefs {
  sidebar: boolean;
  collapsed: string[];
  sort: SortMode;
  order: string[];
  commands: string[];
  autoCheck: boolean;
}

const PREFS_KEY = "arsenal.ui";
const defaultPrefs: LocalPrefs = { sidebar: true, collapsed: [], sort: "name", order: [], commands: [], autoCheck: false };

function loadPrefs(): LocalPrefs {
  try {
    const raw: unknown = JSON.parse(localStorage.getItem(PREFS_KEY) ?? "{}");
    return typeof raw === "object" && raw !== null ? { ...defaultPrefs, ...raw } : defaultPrefs;
  } catch {
    return defaultPrefs;
  }
}

export const DEFAULT_SETTINGS: Settings = {
  language: "ru",
  theme: "dark",
  zoom: 100,
  animations: true,
  lock_minutes: 30,
  lock_on_minimize: false,
  lock_on_os_lock: true,
  lock_on_network_loss: false,
  clipboard_seconds: 15,
  reveal_seconds: 10,
  key_minutes: 60,
  terminal: "auto",
  backup_folder: null,
  backup_hours: 24,
  backup_keep: 10,
  mcp_enabled: false,
  mcp_port: 47821,
  autostart: false,
  start_hidden: false,
  block_screenshots: false,
  quick_unlock: false,
  confirm_key_use: true,
  cli_access: "ask",
  hotkeys: {},
  card_size: "m",
  view: "grid",
};

/** Данные открытого хранилища. При блокировке сбрасываются целиком. */
interface VaultData {
  entries: EntryView[];
  groups: Group[];
  agents: AgentView[];
  approvals: Approval[];
  health: HealthReport | null;
  conflicts: Conflict[];
  online: Record<string, { online: boolean; ms: number | null; at: number }>;
  checking: string[];
  /** Удаления, которые ещё можно отменить: `запись:поле`. */
  hidden: string[];
  view: View;
  selected: string | null;
  editing: boolean;
  marked: string[];
  query: string;
  chips: Chip[];
  provider: string;
  dialog: Dialog | null;
  palette: boolean;
  snoozed: string[];
  saving: "idle" | "saving" | "saved" | "error";
  auditSeq: number;
}

const emptyVault = (): VaultData => ({
  entries: [],
  groups: [],
  agents: [],
  approvals: [],
  health: null,
  conflicts: [],
  online: {},
  checking: [],
  hidden: [],
  view: { section: "library" },
  selected: null,
  editing: false,
  marked: [],
  query: "",
  chips: [],
  provider: "",
  dialog: null,
  palette: false,
  snoozed: [],
  saving: "idle",
  auditSeq: 0,
});

interface State extends VaultData {
  status: Status | null;
  settings: Settings;
  prefs: LocalPrefs;
  toasts: Toast[];
  dropping: boolean;
  loading: boolean;
  /** Какое хранилище предложить на экране входа; "" = форма открытия файла. */
  nextVault: string | null;
  /** Найденное обновление приложения; null — нет или ещё не проверяли. */
  update: { version: string } | null;
  /** Идёт скачивание и установка обновления. */
  updating: boolean;
}

export const useStore = create<State>(() => ({
  ...emptyVault(),
  status: null,
  settings: DEFAULT_SETTINGS,
  prefs: loadPrefs(),
  toasts: [],
  dropping: false,
  loading: false,
  nextVault: null,
  update: null,
  updating: false,
}));

export const get = useStore.getState;
export const set = useStore.setState;

export const clearVaultData = () => set(emptyVault());

export function setPrefs(patch: Partial<LocalPrefs>) {
  const prefs = { ...get().prefs, ...patch };
  set({ prefs });
  localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
}

export const openDialog = (dialog: Dialog) => set({ dialog, palette: false });
export const closeDialog = () => set({ dialog: null });

export function navigate(view: View) {
  set({ view, marked: [], chips: [], provider: "", query: "", editing: false });
  if (!isBrowse(view)) set({ selected: null });
}

export function isBrowse(view: View): boolean {
  return ["library", "all", "favorites", "recent", "group", "tag", "smart"].includes(view.section);
}

let toastId = 0;

export function toast(text: string, options: Partial<Omit<Toast, "id" | "text">> = {}): number {
  const id = ++toastId;
  const ttl = options.ttl ?? (options.tone === "error" ? 8000 : 4000);
  set((s) => ({ toasts: [...s.toasts.slice(-3), { id, text, tone: "info", ...options, ttl }] }));
  return id;
}

export const dismissToast = (id: number) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));

export type TFunction = (key: Key, params?: Params) => string;
