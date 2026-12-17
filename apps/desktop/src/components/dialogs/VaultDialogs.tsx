import { Gauge, KeyRound } from "lucide-react";
import { useEffect, useState } from "react";
import { attempt, errorText, loadSettings, refreshEntries, setSettings } from "../../lib/actions";
import { api, native } from "../../lib/api";
import { useT } from "../../lib/i18n";
import { openDialog, toast, useStore } from "../../lib/store";
import type { VaultInfo } from "../../lib/types";
import { Modal } from "../ui/Modal";
import { PasswordInput } from "../ui/PasswordInput";
import { Button, Field, Input, Notice, Segmented, Toggle } from "../ui/controls";

/** Общая логика небольшой формы: занятость, ошибка, отправка. */
function useSubmit(work: () => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const submit = async () => {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await work();
    } catch (e) {
      setError(errorText(e));
    }
    setBusy(false);
  };
  return { busy, error, submit };
}

export function DeleteDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const t = useT();
  const title = useStore((s) => s.entries.find((e) => e.id === id)?.title) ?? "";
  const remove = async () => {
    onClose();
    await attempt(async () => {
      await api("entries.delete", { id });
      toast(t("toast.deleted", { title }));
    });
    await refreshEntries();
  };
  return (
    <Modal
      title={t("delete.title")}
      width="sm"
      onClose={onClose}
      onSubmit={() => void remove()}
      footer={
        <>
          <Button data-autofocus onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button type="submit" variant="danger">
            {t("delete.submit")}
          </Button>
        </>
      }
    >
      <p className="break-words">{t("delete.text", { title })}</p>
    </Modal>
  );
}

export function KeyfilePicker({ value, onValue, label, create }: { value: string; onValue: (path: string) => void; label?: string; create?: boolean }) {
  const t = useT();
  const pick = async () => {
    const path = await native().pickOpen({ title: t("keyfile") });
    if (path) onValue(path);
  };
  // Новый файл в формате KeePassXC (XML 2.0): его принимают и Arsenal, и KeePassXC, и KeePass.
  const generate = () =>
    attempt(async () => {
      const path = await native().pickSave({ title: t("keyfile.create"), defaultPath: "arsenal.keyx", extensions: ["keyx"] });
      if (!path) return;
      await api("vault.generate_keyfile", { path });
      onValue(path);
      toast(t("keyfile.created"), { tone: "ok", ttl: 12_000 });
    });
  return (
    <div>
      <span className="mb-1 block text-sm text-muted">{label ?? t("keyfile.optional")}</span>
      <div className="flex gap-2">
        <Button onClick={() => void pick()} className="min-w-0 shrink">
          <span className="truncate">{value || t("choose_file")}</span>
        </Button>
        {create && !value && (
          <Button variant="ghost" icon={KeyRound} onClick={() => void generate()}>
            {t("keyfile.create")}
          </Button>
        )}
        {value && (
          <Button variant="ghost" onClick={() => onValue("")}>
            {t("clear")}
          </Button>
        )}
      </div>
      {create && value && <span className="mt-1 block text-xs text-faint">{t("keyfile.keep_copy")}</span>}
    </div>
  );
}

export function ChangePasswordDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const [old, setOld] = useState("");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [oldKeyfile, setOldKeyfile] = useState("");
  const [keyfile, setKeyfile] = useState("");
  const form = useSubmit(async () => {
    await api("vault.change_password", { old, password, ...(oldKeyfile && { old_keyfile: oldKeyfile }), ...(keyfile && { keyfile }) });
    const quick = useStore.getState().settings.quick_unlock;
    // Ядро выключает быструю разблокировку: старый пароль в системном хранилище больше не подходит.
    await loadSettings();
    toast(t(quick ? "password.changed_quick" : "password.changed"), {
      tone: "ok",
      ...(quick && { ttl: 10_000, action: { label: t("turn_on"), run: () => void setSettings({ quick_unlock: true }) } }),
    });
    onClose();
  });
  const ready = old !== "" && password !== "" && password === repeat && !form.busy;
  return (
    <Modal
      title={t("settings.change_password")}
      width="sm"
      onClose={onClose}
      onSubmit={() => ready && void form.submit()}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary" disabled={!ready}>
            {t(form.busy ? "working" : "password.change")}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label={t("password.current")}>
          <PasswordInput value={old} onValue={setOld} />
        </Field>
        <KeyfilePicker value={oldKeyfile} onValue={setOldKeyfile} label={t("keyfile.current")} />
        <Field label={t("password.new")}>
          <PasswordInput value={password} onValue={setPassword} meter />
        </Field>
        <Field label={t("password.repeat")} error={repeat && repeat !== password ? t("password.mismatch") : undefined}>
          <PasswordInput value={repeat} onValue={setRepeat} />
        </Field>
        <KeyfilePicker value={keyfile} onValue={setKeyfile} label={t("keyfile.new")} create />
        <Notice>{t("password.quick_unlock_reset")}</Notice>
        {form.error && <Notice tone="danger">{form.error}</Notice>}
      </div>
    </Modal>
  );
}

/** Готовые уровни. Память важнее итераций: она мешает подбору на видеокартах. Все совместимы с KeePassXC. */
const PRESETS = {
  standard: { memory_mib: 64, iterations: 3, parallelism: 4 },
  strong: { memory_mib: 256, iterations: 4, parallelism: 4 },
  maximum: { memory_mib: 1024, iterations: 4, parallelism: 4 },
} as const;
type Preset = keyof typeof PRESETS;

export function KdfDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const [memory, setMemory] = useState("64");
  const [iterations, setIterations] = useState("3");
  const [parallelism, setParallelism] = useState("4");
  const [info, setInfo] = useState<VaultInfo | null>(null);
  useEffect(() => {
    let live = true;
    void attempt(async () => {
      const next = await api<VaultInfo>("vault.info");
      if (!live) return;
      setInfo(next);
      if (!next.kdf) return;
      setMemory(String(next.kdf.memory_mib));
      setIterations(String(next.kdf.iterations));
      setParallelism(String(next.kdf.parallelism));
    });
    return () => {
      live = false;
    };
  }, []);
  const [measured, setMeasured] = useState<{ key: string; ms: number } | null>(null);
  const [measuring, setMeasuring] = useState(false);
  const preset = (Object.keys(PRESETS) as Preset[]).find(
    (k) => PRESETS[k].memory_mib === Number(memory) && PRESETS[k].iterations === Number(iterations) && PRESETS[k].parallelism === Number(parallelism),
  );
  const choose = (k: Preset | "custom") => {
    if (k === "custom") return;
    setMemory(String(PRESETS[k].memory_mib));
    setIterations(String(PRESETS[k].iterations));
    setParallelism(String(PRESETS[k].parallelism));
  };
  const unchanged = info?.kdf?.memory_mib === Number(memory) && info.kdf.iterations === Number(iterations) && info.kdf.parallelism === Number(parallelism);
  const params = { memory_mib: Number(memory), iterations: Number(iterations), parallelism: Number(parallelism) };
  const valid = params.memory_mib >= 64 && params.iterations >= 3 && params.parallelism >= 1;
  const key = `${memory}/${iterations}/${parallelism}`;
  const measure = () =>
    attempt(async () => {
      setMeasuring(true);
      try {
        setMeasured({ key, ms: (await api<{ ms: number }>("vault.kdf_benchmark", params)).ms });
      } finally {
        setMeasuring(false);
      }
    });
  const form = useSubmit(async () => {
    await api("vault.change_kdf", params);
    toast(t("kdf.changed"), { tone: "ok" });
    onClose();
  });
  return (
    <Modal
      title={t("settings.kdf")}
      width="sm"
      onClose={onClose}
      onSubmit={() => valid && !unchanged && void form.submit()}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary" disabled={!valid || unchanged || form.busy}>
            {t(form.busy ? "working" : "apply")}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-muted">{t("kdf.text")}</p>
        <Segmented
          label={t("kdf.level")}
          value={preset ?? "custom"}
          onValue={choose}
          options={[
            { value: "standard", label: t("kdf.standard") },
            { value: "strong", label: t("kdf.strong") },
            { value: "maximum", label: t("kdf.maximum") },
            { value: "custom", label: t("kdf.custom") },
          ]}
        />
        <div className="grid grid-cols-3 gap-3">
          <Field label={t("kdf.memory")}>
            <Input type="number" min={64} max={4096} value={memory} onChange={(e) => setMemory(e.target.value)} />
          </Field>
          <Field label={t("kdf.iterations")}>
            <Input type="number" min={3} max={100} value={iterations} onChange={(e) => setIterations(e.target.value)} />
          </Field>
          <Field label={t("kdf.parallelism")}>
            <Input type="number" min={1} max={64} value={parallelism} onChange={(e) => setParallelism(e.target.value)} />
          </Field>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Button size="sm" icon={Gauge} disabled={!valid || measuring} onClick={() => void measure()}>
            {t(measuring ? "working" : "kdf.measure")}
          </Button>
          {measured?.key === key && (
            <span className={measured.ms > 5000 ? "text-sm text-stage" : "text-sm text-muted"}>
              {t("kdf.measured", { s: (measured.ms / 1000).toLocaleString(undefined, { maximumFractionDigits: 1 }) })}
            </span>
          )}
        </div>
        {preset === "maximum" && <Notice tone="warn">{t("kdf.maximum_hint")}</Notice>}
        {info && !info.kdf && <Notice>{t("kdf.other")}</Notice>}
        {!valid && <Notice tone="warn">{t("kdf.minimum")}</Notice>}
        {form.error && <Notice tone="danger">{form.error}</Notice>}
      </div>
    </Modal>
  );
}

export function BackupVerifyDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const [path, setPath] = useState("");
  const [password, setPassword] = useState("");
  const [entries, setEntries] = useState<number | null>(null);
  const pick = async () => {
    const picked = await native().pickOpen({ title: t("backup.verify"), extensions: ["kdbx"] });
    if (picked) setPath(picked);
  };
  const form = useSubmit(async () => {
    setEntries(null);
    setEntries((await api<{ entries: number }>("backup.verify", { path, ...(password && { password }) })).entries);
    setPassword("");
  });
  const ready = path !== "" && !form.busy;
  return (
    <Modal
      title={t("backup.verify")}
      width="sm"
      onClose={onClose}
      onSubmit={() => ready && void form.submit()}
      footer={
        <>
          <Button onClick={onClose}>{t("close")}</Button>
          <Button type="submit" variant="primary" disabled={!ready}>
            {t(form.busy ? "working" : "backup.verify_submit")}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-muted">{t("backup.verify_text")}</p>
        <Button onClick={() => void pick()} className="max-w-full">
          <span className="truncate">{path || t("choose_file")}</span>
        </Button>
        <Field label={t("backup.password")} hint={t("backup.password_hint")}>
          <PasswordInput value={password} onValue={setPassword} />
        </Field>
        {entries !== null && <Notice tone="ok">{t("backup.verified", { n: entries })}</Notice>}
        {form.error && <Notice tone="danger">{form.error}</Notice>}
      </div>
    </Modal>
  );
}

export function QuickUnlockToggle() {
  const t = useT();
  const on = useStore((s) => s.settings.quick_unlock);
  const status = useStore((s) => s.status);
  const available = status?.quick_unlock_available ?? false;
  const hint = !available
    ? (status?.quick_unlock_reason ?? t("quick.unavailable"))
    : t(status?.platform === "linux" ? "quick.linux_warning" : "quick.hint");
  return (
    <Toggle
      checked={on && available}
      disabled={!available}
      onChange={(quick_unlock) => void setSettings({ quick_unlock })}
      label={t("settings.quick_unlock")}
      hint={hint}
    />
  );
}

/** После создания хранилища: копия, быстрая разблокировка, первый импорт. */
export function WelcomeDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const folder = useStore((s) => s.settings.backup_folder);
  const pick = async () => {
    const path = await native().pickOpen({ title: t("backup.folder"), directory: true });
    if (!path) return;
    await setSettings({ backup_folder: path });
    await attempt(async () => {
      await api("backup.run");
      toast(t("backup.created"), { tone: "ok" });
    });
  };
  return (
    <Modal title={t("welcome.title")} onClose={onClose} footer={<Button onClick={onClose}>{t("welcome.skip")}</Button>}>
      <div className="space-y-6">
        <section>
          <h3 className="font-semibold">{t("welcome.backup")}</h3>
          <p className="mb-2 mt-0.5 text-muted">{t("welcome.backup_text")}</p>
          <Button onClick={() => void pick()} className="max-w-full">
            <span className="truncate">{folder ?? t("choose_folder")}</span>
          </Button>
        </section>
        <QuickUnlockToggle />
        <p className="text-sm text-faint">{t("welcome.recovery")}</p>
        <section>
          <h3 className="font-semibold">{t("welcome.import")}</h3>
          <p className="mb-2 mt-0.5 text-muted">{t("welcome.import_text")}</p>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={() => openDialog({ type: "import", source: "ssh_dir" })}>
              {t("empty.scan_ssh")}
            </Button>
            <Button onClick={() => openDialog({ type: "import" })}>{t("welcome.import_file")}</Button>
            <Button onClick={() => openDialog({ type: "new", kind: "server" })}>{t("empty.create_server")}</Button>
          </div>
        </section>
      </div>
    </Modal>
  );
}
