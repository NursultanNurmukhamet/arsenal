import { FileUp, FolderSearch, TriangleAlert } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { errorText, refreshEntries } from "../../lib/actions";
import { api, native } from "../../lib/api";
import { useT } from "../../lib/i18n";
import { KIND_ICON } from "../../lib/schema";
import { toast, useStore } from "../../lib/store";
import type { ImportAction, ImportPreview, ImportResult, ImportRow } from "../../lib/types";
import { TARGETS, guessMapping } from "./importMapping";
import { Modal, Steps } from "../ui/Modal";
import { PasswordInput } from "../ui/PasswordInput";
import { useFieldName } from "../details/useFieldName";
import { Button, Field, Input, Notice, Select, cx } from "../ui/controls";

const SOURCES = [
  "auto",
  "kdbx",
  "keepass_xml",
  "keepass_csv",
  "bitwarden_json",
  "bitwarden_csv",
  "onepassword_1pux",
  "onepassword_csv",
  "lastpass_csv",
  "browser_csv",
  "ssh_dir",
  "known_hosts",
  "putty",
  "ansible",
  "dotenv",
  "gitlab",
  "csv",
  "json",
] as const;
type Source = (typeof SOURCES)[number];

/** Источники, для которых файл не нужен: ядро само знает, где искать. */
const PATHLESS = ["ssh_dir", "known_hosts", "putty"] as const;
const pathlessOf = (s: Source) => PATHLESS.find((p) => p === s);

const isSource = (s: string | undefined): s is Source => SOURCES.some((x) => x === s);

interface SourceForm {
  source: Source;
  path: string;
  password: string;
  /** GitLab: запись с адресом и токеном, путь проекта или группы. */
  account: string;
  project: string;
  target: "project" | "group";
}

const GITLAB_TARGETS = ["project", "group"] as const;

/** Переменные GitLab запрашивает само приложение: значения не проходят через файл и буфер обмена. */
function GitlabStep({ form, onChange }: { form: SourceForm; onChange: (patch: Partial<SourceForm>) => void }) {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const accounts = entries.filter((e) => !e.trashed && /^https?:\/\//i.test(e.url.trim()) && e.secrets.length > 0);
  return (
    <>
      <Notice>{t("gitlab.about")}</Notice>
      {accounts.length === 0 ? (
        <Notice tone="warn">{t("gitlab.no_accounts")}</Notice>
      ) : (
        <Field label={t("gitlab.account")} hint={t("gitlab.account_hint")}>
          <Select
            value={form.account}
            onValue={(account) => onChange({ account })}
            options={[{ value: "", label: t("gitlab.pick") }, ...accounts.map((e) => ({ value: e.id, label: `${e.title} · ${e.url}` }))]}
          />
        </Field>
      )}
      <Field label={t("gitlab.target")}>
        <Select value={form.target} onValue={(target) => onChange({ target })} options={GITLAB_TARGETS.map((value) => ({ value, label: t(`gitlab.target.${value}`) }))} />
      </Field>
      <Field label={t("gitlab.project")} hint={t("gitlab.project_hint")}>
        <Input mono value={form.project} onChange={(e) => onChange({ project: e.target.value })} placeholder="group/project" />
      </Field>
    </>
  );
}

function SourceStep({ form, onChange }: { form: SourceForm; onChange: (patch: Partial<SourceForm>) => void }) {
  const t = useT();
  const { source, path, password } = form;
  const pathless = pathlessOf(source);
  const pick = async () => {
    const picked = await native().pickOpen({ title: t("import.pick") });
    if (picked) onChange({ path: picked });
  };
  const maybeProtected = ["kdbx", "bitwarden_json", "auto"].includes(source);
  return (
    <div className="space-y-4">
      <Field label={t("import.source")}>
        <Select value={source} onValue={(s) => onChange({ source: s })} options={SOURCES.map((s) => ({ value: s, label: t(`source.${s}`) }))} />
      </Field>
      {pathless && (
        <Notice>
          <FolderSearch className="mr-1.5 inline size-4" aria-hidden />
          {t(`import.where.${pathless}`)}
        </Notice>
      )}
      {source === "gitlab" && <GitlabStep form={form} onChange={onChange} />}
      <div hidden={source === "gitlab"}>
        <span className="mb-1 block text-sm text-muted">{t(pathless ? "import.other_path" : "import.file")}</span>
        <button
          type="button"
          onClick={() => void pick()}
          className="flex w-full items-center gap-3 rounded-md border border-dashed border-edge px-4 py-4 text-left hover:border-accent"
        >
          <FileUp className="size-5 shrink-0 text-faint" aria-hidden />
          <span className={cx("min-w-0 truncate", path ? "font-mono text-sm" : "text-muted")}>{path || t("import.drop_hint")}</span>
        </button>
      </div>
      {maybeProtected && (
        <Field label={t("import.password")} hint={t("import.password_hint")}>
          <PasswordInput value={password} onValue={(p) => onChange({ password: p })} />
        </Field>
      )}
    </div>
  );
}

interface MappingProps {
  columns: string[];
  mapping: Record<string, string>;
  onChange: (mapping: Record<string, string>) => void;
}

function Mapping({ columns, mapping, onChange }: MappingProps) {
  const t = useT();
  const current = Object.keys(mapping).length ? mapping : guessMapping(columns);
  return (
    <fieldset className="mb-4">
      <legend className="mb-2 font-semibold">{t("import.mapping")}</legend>
      <div className="grid max-h-52 grid-cols-3 gap-3 overflow-y-auto p-0.5">
        {Object.entries(current).map(([column, target]) => (
          <Field key={column} label={column}>
            <Select
              value={target}
              onValue={(next) => onChange({ ...current, [column]: next })}
              options={[
                ...TARGETS.map((value) => ({ value: value as string, label: t(`field.${value}`) })),
                { value: `secret.${column}`, label: t("import.secret_column") },
                { value: "", label: t("import.no_column") },
              ]}
            />
          </Field>
        ))}
      </div>
    </fieldset>
  );
}

function PreviewRow({ row, action, onAction }: { row: ImportRow; action: ImportAction; onAction: (a: ImportAction) => void }) {
  const t = useT();
  const fieldName = useFieldName();
  const twin = useStore((s) => s.entries.find((e) => e.id === row.duplicate_of)?.title);
  const Icon = KIND_ICON[row.kind];
  const choices: ImportAction[] = row.duplicate_of ? ["skip", "merge", "copy"] : ["add", "skip"];
  return (
    <tr className={cx("border-b border-line/60", action === "skip" && "text-faint")}>
      <td className="py-1.5 pr-3">
        <div className="flex items-center gap-2">
          <Icon className="size-4 shrink-0 text-faint" aria-label={t(`kind.${row.kind}`)} />
          <span className="truncate" title={row.title}>
            {row.title}
          </span>
        </div>
        {row.error && <div className="pl-6 text-sm text-prod">{row.error}</div>}
        {row.duplicate_of && <div className="truncate pl-6 text-sm text-stage">{t("import.duplicate", { title: twin ?? "" })}</div>}
      </td>
      <td className="truncate py-1.5 pr-3 font-mono text-sm">{[row.username, row.host].filter(Boolean).join("@")}</td>
      <td className="truncate py-1.5 pr-3 text-sm">{row.secrets.map(fieldName).join(", ")}</td>
      <td className="py-1.5">
        {row.error ? (
          <span className="text-sm">{t("action.skip")}</span>
        ) : (
          <Select
            aria-label={t("import.action_for", { title: row.title })}
            value={action}
            onValue={onAction}
            options={choices.map((a) => ({ value: a, label: t(`action.${a}`) }))}
            className="h-7 text-sm"
          />
        )}
      </td>
    </tr>
  );
}

const ROWS_SHOWN = 300;
type Actions = Record<number, ImportAction>;

interface PreviewStepProps {
  preview: ImportPreview;
  actions: Actions;
  setActions: (a: Actions) => void;
  mapping: Record<string, string>;
  onMapping: (m: Record<string, string>) => void;
}

function PreviewStep({ preview, actions, setActions, mapping, onMapping }: PreviewStepProps) {
  const t = useT();
  const duplicates = preview.rows.filter((r) => r.duplicate_of).length;
  const setAll = (action: "add" | "skip") =>
    setActions(Object.fromEntries(preview.rows.map((r) => [r.index, r.error ? "skip" : action === "add" && r.duplicate_of ? "copy" : action])));
  return (
    <>
      {preview.plaintext_source && (
        <Notice tone="warn" className="mb-4">
          <TriangleAlert className="mr-1.5 inline size-4 text-stage" aria-hidden />
          {t("import.plaintext")}
        </Notice>
      )}
      {preview.columns && <Mapping columns={preview.columns} mapping={mapping} onChange={onMapping} />}
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <span className="mr-auto">
          {t("import.found", { n: preview.rows.length })}
          {duplicates > 0 && `, ${t("import.duplicates", { n: duplicates })}`}
        </span>
        <Button size="sm" variant="ghost" onClick={() => setAll("add")}>
          {t("import.all_add")}
        </Button>
        <Button size="sm" variant="ghost" onClick={() => setAll("skip")}>
          {t("import.all_skip")}
        </Button>
      </div>
      <table className="w-full table-fixed text-left">
        <thead className="text-sm text-faint">
          <tr className="border-b border-line">
            <th className="w-[36%] py-1.5 font-normal">{t("field.title")}</th>
            <th className="w-[26%] py-1.5 font-normal">{t("import.login_host")}</th>
            <th className="w-[16%] py-1.5 font-normal">{t("import.secrets")}</th>
            <th className="py-1.5 font-normal">{t("import.action")}</th>
          </tr>
        </thead>
        <tbody>
          {preview.rows.slice(0, ROWS_SHOWN).map((row) => (
            <PreviewRow key={row.index} row={row} action={actions[row.index] ?? "skip"} onAction={(a) => setActions({ ...actions, [row.index]: a })} />
          ))}
        </tbody>
      </table>
      {preview.rows.length > ROWS_SHOWN && <p className="mt-2 text-sm text-faint">{t("import.more_rows", { n: preview.rows.length - ROWS_SHOWN })}</p>}
    </>
  );
}

function Report({ result, plaintextPath }: { result: ImportResult; plaintextPath: string }) {
  const t = useT();
  const cells = [
    ["added", result.added],
    ["merged", result.merged],
    ["skipped", result.skipped],
    ["errors", result.errors.length],
  ] as const;
  return (
    <>
      <dl className="grid grid-cols-4 gap-3">
        {cells.map(([name, n]) => (
          <div key={name} className={cx("flex flex-col-reverse rounded-md px-3 py-2.5", name === "errors" && n ? "bg-prod-soft" : "bg-raised")}>
            <dt className="text-sm text-muted">{t(`import.${name}`)}</dt>
            <dd className="text-2xl font-semibold tabular-nums">{n}</dd>
          </div>
        ))}
      </dl>
      {result.errors.length > 0 && (
        <ul className="mt-3 max-h-40 list-disc space-y-1 overflow-y-auto pl-5 text-sm text-prod">
          {result.errors.map((e, i) => (
            <li key={i}>{e}</li>
          ))}
        </ul>
      )}
      {plaintextPath && (
        <Notice tone="warn" className="mt-4">
          {t("import.delete_source")}
          <span className="selectable mt-1 block font-mono break-all">{plaintextPath}</span>
        </Notice>
      )}
    </>
  );
}

const defaultAction = (row: ImportRow): ImportAction => (row.error || row.duplicate_of ? "skip" : "add");

export function ImportWizard({ path: initialPath, source: initialSource, onClose }: { path?: string; source?: string; onClose: () => void }) {
  const t = useT();
  const [form, setForm] = useState<SourceForm>({
    source: isSource(initialSource) ? initialSource : "auto",
    path: initialPath ?? "",
    password: "",
    account: "",
    project: "",
    target: "project",
  });
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [mapping, setMapping] = useState<Record<string, string>>({});
  const [actions, setActions] = useState<Actions>({});
  const [result, setResult] = useState<ImportResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const guard = async (work: () => Promise<void>) => {
    setBusy(true);
    setError("");
    try {
      await work();
    } catch (e) {
      setError(errorText(e));
    }
    setBusy(false);
  };

  const load = (map: Record<string, string> = mapping) =>
    guard(async () => {
      const next =
        form.source === "gitlab"
          ? await api<ImportPreview>("import.gitlab", { account: form.account, project: form.project.trim(), target: form.target })
          : await api<ImportPreview>("import.preview", {
              source: form.source,
              ...(form.path && { path: form.path }),
              ...(form.password && { password: form.password }),
              ...(Object.keys(map).length > 0 && { mapping: map }),
            });
      setPreview(next);
      setActions(Object.fromEntries(next.rows.map((r) => [r.index, defaultAction(r)])));
    });

  // Перетащенный файл и «Сканировать ~/.ssh» сразу открывают предпросмотр.
  const auto = useRef(Boolean(initialPath || initialSource));
  useEffect(() => {
    if (!auto.current) return;
    auto.current = false;
    void load();
  });

  const apply = () =>
    guard(async () => {
      if (!preview) return;
      const rows = preview.rows.map((r) => ({ index: r.index, action: actions[r.index] ?? "skip" }));
      setResult(await api<ImportResult>("import.apply", { token: preview.token, rows }));
      setForm((f) => ({ ...f, password: "" }));
      await refreshEntries();
    });
  const undo = () =>
    guard(async () => {
      const { removed, kept } = await api<{ removed: number; kept: number }>("import.undo", { undo: result?.undo });
      await refreshEntries();
      toast(t("import.undone", { n: removed }));
      if (kept) toast(t("import.kept", { n: kept }));
      onClose();
    });

  const step = result ? 2 : preview ? 1 : 0;
  const chosen = preview?.rows.filter((r) => actions[r.index] !== "skip").length ?? 0;
  const fileless = form.source === "gitlab" ? !form.account || !form.project.trim() : !form.path && !pathlessOf(form.source);
  const submit = () => {
    if (busy) return;
    if (step === 2) onClose();
    else if (step === 1) chosen > 0 && void apply();
    else if (!fileless) void load();
  };

  return (
    <Modal
      title={t("import.title")}
      width={step === 1 ? "lg" : "md"}
      onClose={onClose}
      onSubmit={submit}
      footer={
        <>
          {step === 0 && <Button onClick={onClose}>{t("cancel")}</Button>}
          {step === 1 && <Button onClick={() => setPreview(null)}>{t("back")}</Button>}
          {step === 2 && (
            <Button disabled={busy} onClick={() => void undo()}>
              {t("import.undo")}
            </Button>
          )}
          <Button type="submit" variant="primary" disabled={busy || (step === 0 && fileless) || (step === 1 && chosen === 0)}>
            {step === 2 ? t("done") : busy ? t("import.reading") : step === 1 ? t("import.submit", { n: chosen }) : t("next")}
          </Button>
        </>
      }
    >
      <Steps steps={[t("import.step1"), t("import.step2"), t("import.step3")]} current={step} />
      {step === 0 && <SourceStep form={form} onChange={(patch) => setForm({ ...form, ...patch })} />}
      {step === 1 && preview && (
        <PreviewStep
          preview={preview}
          actions={actions}
          setActions={setActions}
          mapping={mapping}
          onMapping={(m) => {
            setMapping(m);
            void load(m);
          }}
        />
      )}
      {result && <Report result={result} plaintextPath={preview?.plaintext_source ? form.path : ""} />}
      {error && (
        <Notice tone="danger" className="mt-4">
          {error}
        </Notice>
      )}
    </Modal>
  );
}
