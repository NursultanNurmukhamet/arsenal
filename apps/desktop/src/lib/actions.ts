import { ApiError, api, native } from "./api";
import { has, lang, tr } from "./i18n";
import { checkForUpdate } from "./updater";
import {
  DEFAULT_SETTINGS,
  clearVaultData,
  dismissToast,
  get,
  navigate,
  openDialog,
  set,
  toast,
  type View,
} from "./store";
import type {
  AgentView,
  Approval,
  BackendEvent,
  Conflict,
  EntryPatch,
  EntryView,
  Group,
  HealthReport,
  Settings,
  Status,
} from "./types";

// --- ошибки ---

/** Текст ядра показываем как есть; в английском интерфейсе известные коды переводим сами. */
export function errorText(e: unknown): string {
  if (!(e instanceof ApiError)) return tr("err.internal");
  const key = `err.${e.code}`;
  if (lang() === "en" && has(key)) return tr(key);
  return e.message || (has(key) ? tr(key) : tr("err.internal"));
}

export const reportError = (e: unknown) => {
  if (e instanceof ApiError && e.code === "locked") void refreshStatus();
  else toast(errorText(e), { tone: "error" });
};

/** Выполнить действие и показать ошибку всплывающим сообщением. */
export async function attempt<T>(work: () => Promise<T>): Promise<T | undefined> {
  try {
    return await work();
  } catch (e) {
    reportError(e);
    return undefined;
  }
}

// --- сессия ---

export function applyStatus(status: Status) {
  const before = get().status?.state;
  if (status.state !== "unlocked" && before === "unlocked") {
    dropDeferred();
    clearVaultData();
  }
  set(status.state === "unlocked" ? { status, nextVault: null } : { status });
  if (status.state === "unlocked" && before !== "unlocked") void loadVault();
}

export async function refreshStatus() {
  await attempt(async () => applyStatus(await api<Status>("status")));
}

export async function loadSettings() {
  const settings = await attempt(() => api<Settings>("settings.get"));
  if (settings) set({ settings: { ...DEFAULT_SETTINGS, ...settings } });
}

async function loadVault() {
  set({ loading: true });
  await Promise.all([loadSettings(), refreshEntries(), refreshAgents(), refreshApprovals()]);
  set({ loading: false });
  void refreshHealth();
  void attempt(async () => set({ conflicts: await api<Conflict[]>("sync.conflicts") }));
}

export async function refreshEntries() {
  await attempt(async () => {
    const [entries, groups] = await Promise.all([api<EntryView[]>("entries.list"), api<Group[]>("groups.list")]);
    set({ entries, groups });
  });
}

export const refreshHealth = () => attempt(async () => set({ health: await api<HealthReport>("health.report") }));
export const refreshAgents = () => attempt(async () => set({ agents: await api<AgentView[]>("agents.list") }));
export const refreshApprovals = () => attempt(async () => set({ approvals: await api<Approval[]>("agents.approvals") }));

const pending = new Set<Promise<unknown>>();

/** Открытые поля с автосохранением. Событию blur доверять нельзя: в окне без фокуса его нет. */
export const openEdits = new Set<() => Promise<void>>();

export async function lock() {
  // Незаконченные правки сохраняются до того, как хранилище закроется.
  await Promise.allSettled([...openEdits].map((commit) => commit()));
  await Promise.allSettled([...pending]);
  await flushDeferred();
  await attempt(async () => applyStatus(await api<Status>("vault.lock")));
}

/** Пункты меню переключения хранилищ. Переход к другому файлу всегда идёт через блокировку. */
export function vaultSwitcher() {
  const status = get().status;
  const go = async (path: string) => {
    await lock();
    set({ nextVault: path });
  };
  return [
    ...(status?.recent ?? []).map((v) => {
      const current = v.path === status?.vault;
      const name = v.label || v.name;
      return { label: current ? tr("vault.current", { name }) : name, run: () => void (current || go(v.path)) };
    }),
    { label: tr("vault.other"), separated: true, run: () => void go("") },
  ];
}

/** Название учётки по пути: своё, иначе имя файла. */
export function accountName(path: string, label?: string | null) {
  if (label) return label;
  return path.split(/[\\/]/).at(-1)?.replace(/\.kdbx$/i, "") ?? path;
}

/** Задать или стереть название и организацию учётки. */
export async function setAccount(path: string, name: string, org: string) {
  await attempt(async () => applyStatus(await api<Status>("vault.set_account", { path, name: name || null, org: org || null })));
}

/** Быстрое переключение темы вне настроек: тёмная ⇄ светлая. «Как в системе» переходит к явной. */
export async function toggleTheme() {
  const theme = get().settings.theme;
  const dark = theme === "dark" || (theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  await setSettings({ theme: dark ? "light" : "dark" });
}

export async function setSettings(patch: Partial<Settings>) {
  const before = get().settings;
  set({ settings: { ...before, ...patch } });
  try {
    const saved = await api<Settings>("settings.set", patch);
    set({ settings: { ...DEFAULT_SETTINGS, ...saved } });
  } catch (e) {
    set({ settings: before });
    reportError(e);
  }
}

// --- записи ---

const replaceEntry = (entry: EntryView) =>
  set((s) => ({ entries: s.entries.some((e) => e.id === entry.id) ? s.entries.map((e) => (e.id === entry.id ? entry : e)) : [...s.entries, entry] }));

export async function saveEntry(id: string, patch: EntryPatch): Promise<boolean> {
  set({ saving: "saving" });
  const work = api<EntryView>("entries.update", { id, patch });
  pending.add(work);
  try {
    replaceEntry(await work);
    set({ saving: "saved" });
    return true;
  } catch (e) {
    set({ saving: "error" });
    reportError(e);
    return false;
  } finally {
    pending.delete(work);
  }
}

export function entryCreated(entry: EntryView) {
  replaceEntry(entry);
  set({ selected: entry.id });
  toast(tr("toast.created", { title: entry.title }), { tone: "ok" });
}

export const toggleFavorite = (e: EntryView) => saveEntry(e.id, { favorite: !e.favorite });

export async function trash(ids: string[]) {
  const titles = get().entries.filter((e) => ids.includes(e.id)).map((e) => e.title);
  const done = await attempt(async () => {
    for (const id of ids) await api("entries.trash", { id });
    return true;
  });
  await refreshEntries();
  if (!done) return;
  set((s) => ({ marked: [], selected: s.selected && ids.includes(s.selected) ? null : s.selected }));
  toast(ids.length === 1 ? tr("toast.trashed", { title: titles[0] ?? "" }) : tr("toast.trashed_many", { n: ids.length }), {
    ttl: UNDO_MS,
    action: { label: tr("undo"), run: () => void restore(ids) },
  });
}

export async function restore(ids: string[]) {
  await attempt(async () => {
    for (const id of ids) await api("entries.restore", { id });
  });
  await refreshEntries();
}

export async function moveTo(ids: string[], group: string) {
  const before = new Map(get().entries.filter((e) => ids.includes(e.id)).map((e) => [e.id, e.group]));
  await attempt(async () => {
    for (const id of ids) await api("entries.move", { id, group });
    const name = get().groups.find((g) => g.id === group)?.name ?? "";
    toast(tr("toast.moved", { group: name }), {
      ttl: UNDO_MS,
      action: {
        label: tr("undo"),
        run: () =>
          void attempt(async () => {
            for (const [id, old] of before) await api("entries.move", { id, group: old });
            await refreshEntries();
          }),
      },
    });
  });
  await refreshEntries();
}

// --- отложенные удаления: у ядра для них нет обратной операции ---

export const UNDO_MS = 10_000;
interface Deferred {
  key: string;
  toast: number;
  timer: ReturnType<typeof setTimeout>;
  commit: () => Promise<unknown>;
}
let deferred: Deferred[] = [];

const unhide = (key: string) => set((s) => ({ hidden: s.hidden.filter((k) => k !== key) }));

async function commitDeferred(item: Deferred) {
  if (!deferred.includes(item)) return;
  deferred = deferred.filter((d) => d !== item);
  clearTimeout(item.timer);
  dismissToast(item.toast);
  await attempt(item.commit);
  unhide(item.key);
}

export function removeLater(key: string, text: string, commit: () => Promise<unknown>) {
  set((s) => ({ hidden: [...s.hidden, key] }));
  const item: Deferred = {
    key,
    commit,
    timer: setTimeout(() => void commitDeferred(item), UNDO_MS),
    toast: toast(text, {
      ttl: UNDO_MS,
      action: {
        label: tr("undo"),
        run: () => {
          clearTimeout(item.timer);
          deferred = deferred.filter((d) => d !== item);
          unhide(key);
        },
      },
    }),
  };
  deferred.push(item);
}

async function flushDeferred() {
  for (const item of [...deferred]) await commitDeferred(item);
}

function dropDeferred() {
  for (const item of deferred) {
    clearTimeout(item.timer);
    dismissToast(item.toast);
  }
  deferred = [];
}

// --- буфер обмена ---

/** Секреты копирует ядро: оно же чистит буфер. Интерфейс значения не видит. */
export const copySecret = (id: string, field: string) =>
  attempt(async () => {
    const { clears_in } = await api<{ clears_in: number }>("entries.copy", { id, field });
    toast(tr("toast.secret_copied", { n: clears_in }), { tone: "ok" });
    reloadEntries();
  });

/** Для значений, которых нет в записях. Тоже через ядро: буфер очистится сам. */
export const copyValue = (value: string) =>
  attempt(async () => {
    const { clears_in } = await api<{ clears_in: number }>("clipboard.copy", { value });
    toast(tr("toast.secret_copied", { n: clears_in }), { tone: "ok" });
  });

/** Текущий код 2FA записи в буфер обмена; секрет остаётся в ядре. */
export const copyTotp = (id: string) =>
  attempt(async () => {
    const { code } = await api<{ code: string }>("totp.code", { id });
    const { clears_in } = await api<{ clears_in: number }>("clipboard.copy", { value: code });
    toast(tr("toast.totp_copied", { n: clears_in }), { tone: "ok" });
  });

// --- SSH ---

export const connect = (e: EntryView) =>
  attempt(async () => {
    await api("ssh.connect", { id: e.id });
    toast(tr("toast.connecting", { title: e.title }), { tone: "ok" });
    reloadEntries();
    await refreshStatus();
  });

export const loadKey = (id: string, minutes?: number) =>
  attempt(async () => {
    applyStatus(await api<Status>("ssh.load_key", minutes ? { id, minutes } : { id }));
    toast(tr("toast.key_loaded"), { tone: "ok" });
    reloadEntries();
  });

export const unloadKey = (id: string) =>
  attempt(async () => {
    applyStatus(await api<Status>("ssh.unload_key", { id }));
    toast(tr("toast.key_unloaded"));
  });

export const copyCommand = (id: string) =>
  attempt(async () => copyValue((await api<{ command: string }>("ssh.command", { id })).command));

export async function checkServers(ids: string[]) {
  const fresh = ids.filter((id) => !get().checking.includes(id));
  if (!fresh.length) return;
  set((s) => ({ checking: [...s.checking, ...fresh] }));
  await attempt(async () => {
    const results = await api<{ id: string; online: boolean; ms: number | null }[]>("ssh.check", { ids: fresh });
    const at = Date.now();
    set((s) => ({ online: { ...s.online, ...Object.fromEntries(results.map((r) => [r.id, { online: r.online, ms: r.ms, at }])) } }));
  });
  set((s) => ({ checking: s.checking.filter((id) => !fresh.includes(id)) }));
}

// --- агенты ---

export const decide = (id: string, decision: "once" | "session" | "deny") =>
  attempt(async () => {
    await api("agents.decide", { id, decision });
    set((s) => ({ approvals: s.approvals.filter((a) => a.id !== id) }));
    await refreshApprovals();
  });

export const emergencyStop = () =>
  attempt(async () => {
    applyStatus(await api<Status>("agents.emergency_stop"));
    await Promise.all([refreshAgents(), refreshApprovals()]);
    toast(tr("toast.stopped"), { tone: "ok" });
  });

export const openLink = (url: string) => attempt(() => native().openUrl(/^https?:\/\//i.test(url) ? url : `https://${url}`));

// --- события ядра ---

const SCREENS = ["library", "all", "favorites", "recent", "agents", "ansible", "health", "audit", "trash", "settings"] as const;

function toView(to: string | undefined): View | null {
  const section = SCREENS.find((s) => s === to);
  return section ? { section } : null;
}

function debounce(fn: () => void, ms: number) {
  let timer: ReturnType<typeof setTimeout>;
  return () => {
    clearTimeout(timer);
    timer = setTimeout(fn, ms);
  };
}

const reloadEntries = debounce(() => {
  void refreshEntries();
  void refreshHealth();
}, 150);
const reloadAudit = debounce(() => set((s) => ({ auditSeq: s.auditSeq + 1 })), 300);

function onEvent(e: BackendEvent) {
  if (e.type === "status") return void refreshStatus();
  if (get().status?.state !== "unlocked") return;
  if (e.type === "entries") reloadEntries();
  else if (e.type === "approvals") void refreshApprovals();
  else if (e.type === "agents") void refreshAgents();
  else if (e.type === "audit") reloadAudit();
  else if (e.type === "quick_search") set({ palette: true });
  else if (e.type === "navigate") {
    const view = toView(e.to);
    if (view) navigate(view);
    else if (e.to === "import") openDialog({ type: "import" });
  }
}

const ACTIVITY_MS = 15_000;

export async function start() {
  native().listen(onEvent);
  native().onDrop(
    (dropping) => set({ dropping: dropping && get().status?.state === "unlocked" }),
    (paths) => {
      if (get().status?.state === "unlocked" && paths[0]) openDialog({ type: "import", path: paths[0] });
    },
  );
  let last = 0;
  const onActivity = () => {
    if (get().status?.state !== "unlocked" || Date.now() - last < ACTIVITY_MS) return;
    last = Date.now();
    void attempt(async () => {
      await api("activity");
      await refreshStatus();
    });
  };
  for (const type of ["pointerdown", "keydown", "wheel"]) window.addEventListener(type, onActivity, { passive: true });
  await loadSettings();
  await refreshStatus();
  void checkForUpdate();
}
