import { ArrowLeft, ChevronRight, Fingerprint, FolderOpen, MoreVertical, Pencil, Plus, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { KeyfilePicker } from "../components/dialogs/VaultDialogs";
import { Menu, type MenuState } from "../components/ui/Menu";
import { Modal } from "../components/ui/Modal";
import { PasswordInput } from "../components/ui/PasswordInput";
import { Button, Field, IconButton, Input, Notice } from "../components/ui/controls";
import { accountName, applyStatus, errorText, setAccount, setSettings } from "../lib/actions";
import { ApiError, api, native } from "../lib/api";
import { useT } from "../lib/i18n";
import { openDialog, setPrefs, useStore } from "../lib/store";
import type { Status } from "../lib/types";

type Recent = Status["recent"][number];

function Frame({ children }: { children: ReactNode }) {
  return (
    <main className="flex h-full overflow-y-auto p-6">
      <div className="m-auto w-full max-w-sm">
        <img src="/icon.svg" alt="" className="mx-auto mb-5 size-14" />
        {children}
      </div>
    </main>
  );
}

function useAttempt() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = async (work: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await work();
    } catch (e) {
      setError(e instanceof ApiError ? errorText(e) : errorText(null));
      setBusy(false);
    }
  };
  return { busy, error, run };
}

/** Окно задания названия и организации учётки. Пустые поля стирают подпись. */
function RenameDialog({ account, onClose }: { account: Recent; onClose: () => void }) {
  const t = useT();
  const [name, setName] = useState(account.label ?? "");
  const [org, setOrg] = useState(account.org ?? "");
  const [busy, setBusy] = useState(false);
  const save = async () => {
    if (busy) return;
    setBusy(true);
    try {
      await setAccount(account.path, name, org);
      onClose();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      title={t("account.edit_title")}
      width="sm"
      onClose={onClose}
      onSubmit={() => void save()}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary" disabled={busy}>
            {t("save")}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label={t("account.name")} hint={t("account.name_hint")}>
          <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={80} autoFocus placeholder={accountName(account.path)} />
        </Field>
        <Field label={t("account.org")}>
          <Input value={org} onChange={(e) => setOrg(e.target.value)} maxLength={80} />
        </Field>
        <p className="truncate font-mono text-xs text-faint" title={account.path}>
          {account.path}
        </p>
      </div>
    </Modal>
  );
}

/** Экран выбора учётки при старте: список сохранённых файлов плюс создание и открытие. */
function Picker({ setMode }: { setMode: (mode: Mode) => void }) {
  const t = useT();
  const status = useStore((s) => s.status);
  const language = useStore((s) => s.settings.language);
  const recent = status?.recent ?? [];
  const quickReady = status?.quick_unlock_available;
  const [menu, setMenu] = useState<MenuState | null>(null);
  const [rename, setRename] = useState<Recent | null>(null);

  const rowMenu = (e: React.MouseEvent, v: Recent) => {
    e.stopPropagation();
    const box = e.currentTarget.getBoundingClientRect();
    setMenu({
      x: box.right - 180,
      y: box.bottom + 4,
      items: [
        { label: t("account.rename"), icon: Pencil, run: () => setRename(v) },
        { label: t("vault.forget"), icon: X, danger: true, run: () => void forget(v.path) },
      ],
    });
  };
  const forget = async (path: string) => {
    try {
      applyStatus(await api<Status>("vault.forget", { path }));
    } catch {
      /* статус обновится при следующем действии */
    }
  };

  return (
    <Frame>
      <h1 className="mb-5 text-center text-xl font-semibold">{t("vault.choose")}</h1>
      <ul className="space-y-2">
        {recent.map((v) => (
          <li key={v.path}>
            <div
              role="button"
              tabIndex={0}
              onClick={() => setMode({ type: "unlock", path: v.path })}
              onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), setMode({ type: "unlock", path: v.path }))}
              className="group flex w-full cursor-pointer items-center gap-3 rounded-lg border border-line bg-panel px-3 py-2.5 text-left hover:border-accent"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5">
                  <span className="truncate font-medium">{v.label || v.name}</span>
                  {v.quick_unlock && quickReady && <Fingerprint className="size-3.5 shrink-0 text-faint" aria-hidden />}
                </div>
                {v.org && <div className="truncate text-sm text-muted">{v.org}</div>}
                <div className="truncate font-mono text-xs text-faint" title={v.path}>
                  {v.path}
                </div>
              </div>
              <IconButton icon={MoreVertical} label={t("account.options")} className="opacity-0 group-hover:opacity-100" onClick={(e) => rowMenu(e, v)} />
              <ChevronRight className="size-4 shrink-0 text-faint" aria-hidden />
            </div>
          </li>
        ))}
      </ul>
      <div className="mt-5 flex gap-2">
        <Button size="lg" icon={FolderOpen} className="flex-1" onClick={() => void openFile(setMode, t("vault.open_file"))}>
          {t("vault.open_file")}
        </Button>
        <Button size="lg" variant="primary" icon={Plus} className="flex-1" onClick={() => setMode({ type: "create" })}>
          {t("vault.create")}
        </Button>
      </div>
      <Button variant="ghost" size="sm" className="mx-auto mt-6 flex" onClick={() => void setSettings({ language: language === "ru" ? "en" : "ru" })}>
        {language === "ru" ? "English" : "Русский"}
      </Button>
      {menu && <Menu menu={menu} onClose={() => setMenu(null)} />}
      {rename && <RenameDialog account={rename} onClose={() => setRename(null)} />}
    </Frame>
  );
}

function UnlockForm({ path, setMode, canBack }: { path: string; setMode: (mode: Mode) => void; canBack: boolean }) {
  const t = useT();
  const status = useStore((s) => s.status);
  const [password, setPassword] = useState("");
  const [keyfile, setKeyfile] = useState("");
  const [showKeyfile, setShowKeyfile] = useState(false);
  const { busy, error, run } = useAttempt();
  const recent = status?.recent ?? [];
  const current = recent.find((v) => v.path === path);
  const quick = current?.quick_unlock && status?.quick_unlock_available;

  const unlock = () =>
    run(async () => {
      try {
        applyStatus(await api<Status>("vault.unlock", { path, password, ...(keyfile && { keyfile }) }));
      } finally {
        setPassword("");
      }
    });
  const quickUnlock = () => run(async () => applyStatus(await api<Status>("vault.quick_unlock", { path })));

  return (
    <Frame>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (password || keyfile) void unlock();
        }}
      >
        <h1 className="sr-only">{t("unlock.title")}</h1>
        {canBack && (
          <Button variant="ghost" size="sm" icon={ArrowLeft} className="mb-2" onClick={() => setMode({ type: "picker" })}>
            {t("vault.choose")}
          </Button>
        )}
        <div className="mb-6 text-center">
          <div className="truncate text-xl font-semibold">{current?.label || accountName(path)}</div>
          {current?.org && <p className="mt-0.5 truncate text-sm text-muted">{current.org}</p>}
          <p className="mt-0.5 truncate font-mono text-xs text-faint" title={path}>
            {path}
          </p>
        </div>
        <div className="space-y-3">
          <Field label={t("master_password")}>
            <PasswordInput key={path} value={password} onValue={setPassword} autoFocus disabled={busy} className="h-10 pr-9" />
          </Field>
          {showKeyfile && <KeyfilePicker value={keyfile} onValue={setKeyfile} />}
          {error && <Notice tone="danger">{error}</Notice>}
          <Button type="submit" variant="primary" size="lg" className="w-full" disabled={busy || (!password && !keyfile)}>
            {t(busy ? "unlock.busy" : "unlock.submit")}
          </Button>
          {quick && (
            <Button size="lg" icon={Fingerprint} className="w-full" disabled={busy} onClick={() => void quickUnlock()}>
              {t(`quick.${status.platform}`)}
            </Button>
          )}
          {!showKeyfile && (
            <Button variant="ghost" size="sm" className="mx-auto flex" onClick={() => setShowKeyfile(true)}>
              {t("unlock.use_keyfile")}
            </Button>
          )}
        </div>
      </form>
    </Frame>
  );
}

function CreateForm({ onBack }: { onBack: () => void }) {
  const t = useT();
  const [path, setPath] = useState("");
  const [name, setName] = useState("");
  const [org, setOrg] = useState("");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [keyfile, setKeyfile] = useState("");
  const { busy, error, run } = useAttempt();
  const pick = async () => {
    const picked = await native().pickSave({ title: t("vault.where"), defaultPath: "Arsenal.kdbx", extensions: ["kdbx"] });
    if (picked) setPath(picked);
  };
  const ready = path !== "" && password !== "" && password === repeat && !busy;
  const create = () =>
    run(async () => {
      applyStatus(await api<Status>("vault.create", { path, password, ...(name && { name }), ...(org && { org }), ...(keyfile && { keyfile }) }));
      setPrefs({ commands: [], order: [] });
      openDialog({ type: "welcome" });
    });
  return (
    <Frame>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) void create();
        }}
      >
        <div className="text-center">
          <h1 className="text-xl font-semibold">{t("vault.create_title")}</h1>
          <p className="mt-1 text-muted">{t("vault.create_text")}</p>
        </div>
        <div>
          <span className="mb-1 block text-sm text-muted">{t("vault.where")}</span>
          <Button onClick={() => void pick()} icon={FolderOpen} className="w-full justify-start!">
            <span className="truncate">{path || t("vault.pick_place")}</span>
          </Button>
        </div>
        <Field label={t("account.name")} hint={t("account.name_hint")}>
          <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={80} />
        </Field>
        <Field label={t("account.org")}>
          <Input value={org} onChange={(e) => setOrg(e.target.value)} maxLength={80} />
        </Field>
        <Field label={t("master_password")}>
          <PasswordInput value={password} onValue={setPassword} meter />
        </Field>
        <Field label={t("password.repeat")} error={repeat && repeat !== password ? t("password.mismatch") : undefined}>
          <PasswordInput value={repeat} onValue={setRepeat} />
        </Field>
        <KeyfilePicker value={keyfile} onValue={setKeyfile} create />
        <Notice tone="warn">{t("vault.no_recovery")}</Notice>
        {error && <Notice tone="danger">{error}</Notice>}
        <div className="flex gap-2">
          <Button size="lg" onClick={onBack}>
            {t("back")}
          </Button>
          <Button type="submit" size="lg" variant="primary" className="flex-1" disabled={!ready}>
            {t(busy ? "vault.creating" : "create")}
          </Button>
        </div>
      </form>
    </Frame>
  );
}

function Start({ setMode }: { setMode: (mode: Mode) => void }) {
  const t = useT();
  const language = useStore((s) => s.settings.language);
  return (
    <Frame>
      <div className="text-center">
        <h1 className="text-2xl font-semibold">Arsenal</h1>
        <p className="mb-7 mt-1.5 text-muted">{t("start.text")}</p>
        <div className="space-y-2.5">
          <Button variant="primary" size="lg" icon={Plus} className="w-full" onClick={() => setMode({ type: "create" })}>
            {t("vault.create")}
          </Button>
          <Button size="lg" icon={FolderOpen} className="w-full" onClick={() => void openFile(setMode, t("vault.open_file"))}>
            {t("vault.open_file")}
          </Button>
        </div>
        <Button variant="ghost" size="sm" className="mt-6" onClick={() => void setSettings({ language: language === "ru" ? "en" : "ru" })}>
          {language === "ru" ? "English" : "Русский"}
        </Button>
      </div>
    </Frame>
  );
}

type Mode = { type: "picker" } | { type: "start" } | { type: "create" } | { type: "unlock"; path: string };

async function openFile(setMode: (mode: Mode) => void, title: string) {
  const path = await native().pickOpen({ title, extensions: ["kdbx"] });
  if (path) setMode({ type: "unlock", path });
}

export function Unlock() {
  const status = useStore((s) => s.status);
  const next = useStore((s) => s.nextVault);
  const recent = status?.recent ?? [];
  const [chosen, setMode] = useState<Mode | null>(null);
  // Переключение хранилища из открытого приложения ведёт прямо к паролю выбранного файла.
  const forced: Mode | null = next ? { type: "unlock", path: next } : null;
  const fallback: Mode = recent.length > 0 ? { type: "picker" } : { type: "start" };
  const mode: Mode = chosen ?? forced ?? fallback;
  if (mode.type === "create") return <CreateForm onBack={() => setMode(recent.length > 0 ? { type: "picker" } : { type: "start" })} />;
  if (mode.type === "start") return <Start setMode={setMode} />;
  if (mode.type === "picker") return <Picker setMode={setMode} />;
  return <UnlockForm key={mode.path} path={mode.path} setMode={setMode} canBack={recent.length > 0} />;
}
