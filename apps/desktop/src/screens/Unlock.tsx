import { ChevronDown, Fingerprint, FolderOpen, Plus, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { KeyfilePicker } from "../components/dialogs/VaultDialogs";
import { Menu, type MenuState } from "../components/ui/Menu";
import { PasswordInput } from "../components/ui/PasswordInput";
import { Button, Field, Notice } from "../components/ui/controls";
import { applyStatus, errorText, setSettings } from "../lib/actions";
import { ApiError, api, native } from "../lib/api";
import { useT } from "../lib/i18n";
import { openDialog, setPrefs, useStore } from "../lib/store";
import type { Status } from "../lib/types";

const fileName = (path: string) => path.split(/[\\/]/).at(-1)?.replace(/\.kdbx$/i, "") ?? path;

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

function UnlockForm({ path, setMode }: { path: string; setMode: (mode: Mode) => void }) {
  const t = useT();
  const status = useStore((s) => s.status);
  const [password, setPassword] = useState("");
  const [keyfile, setKeyfile] = useState("");
  const [showKeyfile, setShowKeyfile] = useState(false);
  const [menu, setMenu] = useState<MenuState | null>(null);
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

  const choose = (e: React.MouseEvent) => {
    const box = e.currentTarget.getBoundingClientRect();
    setMenu({
      x: box.left,
      y: box.bottom + 4,
      items: [
        ...recent.map((v) => ({ label: v.name, run: () => setMode({ type: "unlock", path: v.path }) })),
        { label: t("vault.open_file"), icon: FolderOpen, separated: true, run: () => void openFile(setMode, t("vault.open_file")) },
        { label: t("vault.create"), icon: Plus, run: () => setMode({ type: "create" }) },
        ...(current ? [{ label: t("vault.forget"), icon: X, run: () => void forget() }] : []),
      ],
    });
  };
  const forget = () =>
    run(async () => {
      const next = await api<Status>("vault.forget", { path });
      applyStatus(next);
      setMode(next.recent[0] ? { type: "unlock", path: next.recent[0].path } : { type: "start" });
    });

  return (
    <Frame>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (password || keyfile) void unlock();
        }}
      >
        <h1 className="sr-only">{t("unlock.title")}</h1>
        <div className="mb-6 text-center">
          <button type="button" aria-haspopup="menu" title={t("vault.switch")} onClick={choose} className="inline-flex max-w-full items-center gap-1.5 rounded-md px-2.5 py-1 hover:bg-raised">
            <span className="truncate text-xl font-semibold">{current?.name ?? fileName(path)}</span>
            <ChevronDown className="size-4 shrink-0 text-faint" aria-hidden />
          </button>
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
      {menu && <Menu menu={menu} onClose={() => setMenu(null)} />}
    </Frame>
  );
}

function CreateForm({ onBack }: { onBack: () => void }) {
  const t = useT();
  const [path, setPath] = useState("");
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
      applyStatus(await api<Status>("vault.create", { path, password, ...(keyfile && { keyfile }) }));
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

type Mode = { type: "start" } | { type: "create" } | { type: "unlock"; path: string };

async function openFile(setMode: (mode: Mode) => void, title: string) {
  const path = await native().pickOpen({ title, extensions: ["kdbx"] });
  if (path) setMode({ type: "unlock", path });
}

export function Unlock() {
  const status = useStore((s) => s.status);
  const next = useStore((s) => s.nextVault);
  const known = next ?? status?.vault ?? status?.recent[0]?.path ?? "";
  const [chosen, setMode] = useState<Mode | null>(null);
  const mode: Mode = chosen ?? (known ? { type: "unlock", path: known } : { type: "start" });
  if (mode.type === "create") return <CreateForm onBack={() => setMode(null)} />;
  if (mode.type === "start") return <Start setMode={setMode} />;
  return <UnlockForm key={mode.path} path={mode.path} setMode={setMode} />;
}
