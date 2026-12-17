import { TriangleAlert } from "lucide-react";
import { useState } from "react";
import { errorText } from "../../lib/actions";
import { api, native } from "../../lib/api";
import { browse, groupTree } from "../../lib/browse";
import { useT } from "../../lib/i18n";
import { get, isBrowse, useStore } from "../../lib/store";
import { Modal, Steps } from "../ui/Modal";
import { PasswordInput } from "../ui/PasswordInput";
import { Button, Checkbox, Field, Notice, Select, cx } from "../ui/controls";
import { KeyfilePicker } from "./VaultDialogs";
import { groupPaths } from "./GroupDialogs";

type Format = "kdbx" | "arsenal_json" | "csv" | "bitwarden_json" | "ssh_config" | "ansible" | "dotenv" | "ppk";

/** encrypted: файл под паролем; plain: открытые секреты; open: секретов в файле нет. */
type Safety = "encrypted" | "plain" | "open";

const FORMATS: Record<Format, { safety: Safety; ext: string }> = {
  kdbx: { safety: "encrypted", ext: "kdbx" },
  arsenal_json: { safety: "encrypted", ext: "json" },
  csv: { safety: "plain", ext: "csv" },
  bitwarden_json: { safety: "plain", ext: "json" },
  dotenv: { safety: "plain", ext: "env" },
  ppk: { safety: "plain", ext: "ppk" },
  ssh_config: { safety: "open", ext: "config" },
  ansible: { safety: "open", ext: "yml" },
};
const FORMAT_IDS = Object.keys(FORMATS) as Format[];
const SAFETY_TONE: Record<Safety, string> = { encrypted: "text-dev", plain: "text-prod", open: "text-faint" };

type ScopeId = "all" | "marked" | "found" | "group";

/** То, что сейчас видно в списке: результат поиска и фильтров. */
function visibleIds(): string[] {
  const s = get();
  if (!isBrowse(s.view)) return [];
  return browse({ ...s, sort: s.prefs.sort, order: s.prefs.order, now: Date.now() }).map((e) => e.id);
}

export function ExportWizard({ ids, group: initialGroup, onClose }: { ids?: string[]; group?: string; onClose: () => void }) {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const groups = useStore((s) => s.groups);
  const live = entries.filter((e) => !e.trashed);
  const paths = groupPaths(groups);
  const [found] = useState(visibleIds);
  const [marked] = useState(() => ids ?? get().marked);
  const [scope, setScope] = useState<ScopeId>(marked.length ? "marked" : initialGroup ? "group" : "all");
  const [group, setGroup] = useState(initialGroup ?? paths[0]?.value ?? "");
  const [format, setFormat] = useState<Format>("kdbx");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [master, setMaster] = useState("");
  const [keyfile, setKeyfile] = useState("");
  const [agreed, setAgreed] = useState(false);
  const [step, setStep] = useState(0);
  const [done, setDone] = useState<{ path: string; count: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const { safety, ext } = FORMATS[format];
  const inGroup = groupTree(groups, group);
  const counts: Record<ScopeId, number> = {
    all: live.length,
    marked: marked.length,
    found: found.length,
    group: live.filter((e) => inGroup.has(e.group)).length,
  };
  const scopes = (["all", "marked", "found", "group"] as const).filter((s) => s === "all" || (s === "group" ? paths.length : counts[s]));
  const ready = { encrypted: password !== "" && password === repeat && master !== "", plain: master !== "" && agreed, open: true }[safety];

  const run = async () => {
    setError("");
    const path = await native().pickSave({ title: t("export.title"), defaultPath: `arsenal.${ext}`, extensions: [ext] });
    if (!path) return;
    setBusy(true);
    try {
      const target = { all: { all: true }, group: { group }, marked: { ids: marked }, found: { ids: found } }[scope];
      const result = await api<{ path: string; count: number }>("export.run", {
        format,
        path,
        scope: target,
        ...(safety === "encrypted" && { password }),
        ...(safety !== "open" && { master_password: master, ...(keyfile && { master_keyfile: keyfile }) }),
      });
      setPassword("");
      setRepeat("");
      setMaster("");
      setDone(result);
    } catch (e) {
      setError(errorText(e));
    }
    setBusy(false);
  };
  const submit = () => {
    if (done) onClose();
    else if (step === 0) setStep(1);
    else if (ready && !busy) void run();
  };

  return (
    <Modal
      title={t("export.title")}
      onClose={onClose}
      onSubmit={submit}
      footer={
        done ? (
          <Button type="submit" variant="primary">
            {t("done")}
          </Button>
        ) : (
          <>
            <Button onClick={step === 0 ? onClose : () => setStep(0)}>{t(step === 0 ? "cancel" : "back")}</Button>
            <Button
              type="submit"
              variant={step === 1 && safety === "plain" ? "danger" : "primary"}
              disabled={step === 0 ? counts[scope] === 0 : !ready || busy}
            >
              {t(busy ? "working" : step === 0 ? "next" : "export.submit")}
            </Button>
          </>
        )
      }
    >
      <Steps steps={[t("export.step1"), t("export.step2")]} current={step} />
      {done && (
        <Notice tone="ok">
          {t("export.done", { n: done.count })}
          <span className="selectable mt-1 block font-mono break-all">{done.path}</span>
        </Notice>
      )}
      {!done && step === 0 && (
        <div className="space-y-5">
          <Field label={t("export.scope")}>
            <Select value={scope} onValue={setScope} options={scopes.map((s) => ({ value: s, label: `${t(`scope.${s}`)} (${counts[s]})` }))} />
          </Field>
          {scope === "group" && (
            <Field label={t("field.group")}>
              <Select value={group} onValue={setGroup} options={paths} />
            </Field>
          )}
          <fieldset>
            <legend className="mb-1 text-sm text-muted">{t("export.format")}</legend>
            <div className="divide-y divide-line rounded-md border border-line">
              {FORMAT_IDS.map((id) => (
                <label key={id} className={cx("flex items-center gap-3 px-3 py-2", id === format && "bg-raised")}>
                  <input type="radio" name="format" checked={id === format} onChange={() => setFormat(id)} />
                  <span className="min-w-0 flex-1">{t(`format.${id}`)}</span>
                  <span className={cx("text-sm", SAFETY_TONE[FORMATS[id].safety])}>{t(`safety.${FORMATS[id].safety}`)}</span>
                </label>
              ))}
            </div>
          </fieldset>
        </div>
      )}
      {!done && step === 1 && safety === "encrypted" && (
        <div className="space-y-4">
          <p className="text-muted">{t("export.encrypted_text")}</p>
          <Field label={t("export.password")}>
            <PasswordInput value={password} onValue={setPassword} meter />
          </Field>
          <Field label={t("password.repeat")} error={repeat && repeat !== password ? t("password.mismatch") : undefined}>
            <PasswordInput value={repeat} onValue={setRepeat} />
          </Field>
          <Field label={t("master_password")} hint={t("export.master_hint")}>
            <PasswordInput value={master} onValue={setMaster} />
          </Field>
          <KeyfilePicker value={keyfile} onValue={setKeyfile} label={t("keyfile.if_used")} />
        </div>
      )}
      {!done && step === 1 && safety === "plain" && (
        <div className="space-y-4">
          <Notice tone="danger">
            <TriangleAlert className="mr-1.5 inline size-4 text-prod" aria-hidden />
            {t("export.plain_text")}
          </Notice>
          <Field label={t("master_password")}>
            <PasswordInput value={master} onValue={setMaster} />
          </Field>
          <KeyfilePicker value={keyfile} onValue={setKeyfile} label={t("keyfile.if_used")} />
          <Checkbox checked={agreed} onChange={setAgreed} label={t("export.agree")} />
        </div>
      )}
      {!done && step === 1 && safety === "open" && <p className="text-muted">{t("export.open_text")}</p>}
      {error && (
        <Notice tone="danger" className="mt-4">
          {error}
        </Notice>
      )}
    </Modal>
  );
}
