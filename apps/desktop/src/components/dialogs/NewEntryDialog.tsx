import { Paperclip, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { entryCreated, errorText } from "../../lib/actions";
import { api, native } from "../../lib/api";
import { useT } from "../../lib/i18n";
import { KIND_ICON, SCHEMA, secretName, toPatch, type FieldSpec } from "../../lib/schema";
import { get, navigate, useStore } from "../../lib/store";
import { KINDS, type EntryPatch, type EntryView, type Kind } from "../../lib/types";
import { VPN_FILES } from "../details/VpnActions";
import { Modal } from "../ui/Modal";
import { PasswordInput } from "../ui/PasswordInput";
import { Button, Field, IconButton, Input, Notice, Segmented, Select, Textarea, cx } from "../ui/controls";
import { GroupSelect } from "./GroupDialogs";

type Values = Record<string, string>;

function FieldInput({ spec, value, onValue }: { spec: FieldSpec; value: string; onValue: (v: string) => void }) {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const label = t(spec.label);
  if (secretName(spec.source) !== null)
    return (
      <Field label={label}>
        <PasswordInput value={value} onValue={onValue} generate meter={spec.source === "secret:Password" && value !== ""} />
      </Field>
    );
  if (spec.ref) {
    const options = entries.filter((e) => e.kind === spec.ref && !e.trashed).map((e) => ({ value: e.id, label: e.title }));
    return (
      <Field label={label}>
        <Select value={value} onValue={onValue} options={[{ value: "", label: t("not_set") }, ...options]} />
      </Field>
    );
  }
  return (
    <Field label={label} className={spec.source === "url" || spec.source === "attr:urls" ? "col-span-2" : undefined}>
      <Input mono={spec.mono} value={value} options={spec.options} placeholder={spec.placeholder} onChange={(e) => onValue(e.target.value)} />
    </Field>
  );
}

function EnvRows({ rows, setRows }: { rows: [string, string][]; setRows: (rows: [string, string][]) => void }) {
  const t = useT();
  const edit = (at: number, row: [string, string]) => setRows(rows.map((r, i) => (i === at ? row : r)));
  return (
    <fieldset className="col-span-2 space-y-2">
      <legend className="mb-1 text-sm text-muted">{t("env.vars")}</legend>
      {rows.map(([name, value], i) => (
        <div key={i} className="flex items-start gap-2">
          <div className="w-2/5">
            <Input mono aria-label={t("field.name")} placeholder="DATABASE_URL" value={name} onChange={(e) => edit(i, [e.target.value, value])} />
          </div>
          <div className="min-w-0 flex-1">
            <PasswordInput aria-label={t("field.value")} placeholder={t("field.value")} value={value} onValue={(v) => edit(i, [name, v])} />
          </div>
          <IconButton icon={Trash2} label={t("delete")} disabled={rows.length === 1} onClick={() => setRows(rows.filter((_, j) => j !== i))} />
        </div>
      ))}
      <Button size="sm" variant="ghost" icon={Plus} onClick={() => setRows([...rows, ["", ""]])}>
        {t("field.add_env")}
      </Button>
    </fieldset>
  );
}

interface KeyForm {
  mode: "generate" | "import";
  algorithm: "ed25519" | "rsa4096";
  comment: string;
  passphrase: string;
  text: string;
}

function KeyFields({ form, setForm }: { form: KeyForm; setForm: (patch: Partial<KeyForm>) => void }) {
  const t = useT();
  return (
    <>
      <div className="col-span-2">
        <Segmented
          label={t("key.source")}
          value={form.mode}
          onValue={(mode) => setForm({ mode })}
          options={[
            { value: "generate", label: t("key.generate") },
            { value: "import", label: t("key.import") },
          ]}
        />
      </div>
      {form.mode === "generate" ? (
        <>
          <Field label={t("field.algorithm")}>
            <Select
              value={form.algorithm}
              onValue={(algorithm) => setForm({ algorithm })}
              options={[
                { value: "ed25519", label: t("alg.ed25519") },
                { value: "rsa4096", label: "RSA 4096" },
              ]}
            />
          </Field>
          <Field label={t("field.comment")}>
            <Input mono value={form.comment} placeholder="user@laptop" onChange={(e) => setForm({ comment: e.target.value })} />
          </Field>
        </>
      ) : (
        <Field label={t("field.private_key")} hint={t("key.paste_hint")} className="col-span-2">
          <Textarea
            mono
            value={form.text}
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            onChange={(e) => setForm({ text: e.target.value })}
            className="min-h-32"
          />
        </Field>
      )}
      <Field label={t(form.mode === "generate" ? "key.new_passphrase" : "key.old_passphrase")} className="col-span-2">
        <PasswordInput value={form.passphrase} onValue={(passphrase) => setForm({ passphrase })} generate={form.mode === "generate"} />
      </Field>
    </>
  );
}

const merge = (patches: EntryPatch[]): EntryPatch =>
  patches.reduce((all, p) => ({ ...all, ...p, attrs: { ...all.attrs, ...p.attrs }, secrets: { ...all.secrets, ...p.secrets } }), {});

export function NewEntryDialog({ kind: initial, onClose }: { kind?: Kind; onClose: () => void }) {
  const t = useT();
  const view = useStore((s) => s.view);
  const [kind, setKind] = useState<Kind>(initial ?? "server");
  const [title, setTitle] = useState("");
  const [group, setGroup] = useState(view.section === "group" ? view.id : "");
  const [values, setValues] = useState<Values>({});
  const [vars, setVars] = useState<[string, string][]>([["", ""]]);
  const [note, setNote] = useState("");
  const [file, setFile] = useState("");
  const [expires, setExpires] = useState("");
  const [key, setKey] = useState<KeyForm>({ mode: "generate", algorithm: "ed25519", comment: "", passphrase: "", text: "" });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const create = async (): Promise<EntryView> => {
    const place = group ? { group } : {};
    if (kind === "ssh_key") {
      const pass = key.passphrase ? { passphrase: key.passphrase } : {};
      return key.mode === "generate"
        ? api<EntryView>("keys.generate", { title, algorithm: key.algorithm, comment: key.comment, ...pass, ...place })
        : api<EntryView>("keys.import", { title, text: key.text, ...pass, ...place });
    }
    const patch = merge([
      { title: title.trim() },
      ...SCHEMA[kind].filter((f) => values[f.source]).map((f) => toPatch(f.source, values[f.source] ?? "")),
      ...(kind === "env" ? vars.filter(([name]) => name.trim()).map(([name, value]) => ({ secrets: { [`env.${name.trim()}`]: value } })) : []),
      ...(kind === "note" && note ? [{ secrets: { Notes: note } }] : []),
      ...(expires ? [{ expires: `${expires}T00:00:00Z` }] : []),
    ]);
    if (kind === "vpn" && file) return api<EntryView>("vpn.import", { path: file, ...place, patch });
    const entry = await api<EntryView>("entries.create", { kind, ...place, patch });
    return file && kind === "certificate" ? api<EntryView>("entries.attach", { id: entry.id, path: file }) : entry;
  };

  const submit = async () => {
    if (!title.trim() || busy) return;
    setBusy(true);
    setError("");
    try {
      const entry = await create();
      onClose();
      const { section } = get().view;
      if (section !== "group" && (section !== "library" || entry.kind !== "server")) navigate({ section: entry.kind === "server" ? "library" : "all" });
      entryCreated(entry);
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  };

  const pickFile = async () => {
    const path =
      kind === "vpn"
        ? await native().pickOpen({ title: t("vpn.file"), extensions: VPN_FILES })
        : await native().pickOpen({ title: t("cert.file"), extensions: ["pem", "crt", "cer", "p12", "pfx", "key"] });
    if (!path) return;
    setFile(path);
    if (kind === "vpn" && !title.trim()) setTitle(path.split(/[\\/]/).pop()?.replace(/\.(conf|ovpn)$/i, "") ?? "");
  };

  const fileField = (
          <div className="col-span-2">
            <span className="mb-1 block text-sm text-muted">{t(kind === "vpn" ? "vpn.file" : "cert.file")}</span>
            <Button icon={Paperclip} onClick={() => void pickFile()} className="max-w-full">
              <span className="truncate">{file || t("choose_file")}</span>
            </Button>
            {kind === "vpn" && <span className="mt-1 block text-xs text-faint">{t("vpn.file_hint")}</span>}
          </div>
  );

  return (
    <Modal
      title={t("new_entry")}
      onClose={onClose}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary" disabled={!title.trim() || busy || (kind === "ssh_key" && key.mode === "import" && !key.text.trim())}>
            {t(busy ? "working" : "create")}
          </Button>
        </>
      }
    >
      <div role="group" aria-label={t("field.kind")} className="mb-4 grid grid-cols-4 gap-1.5">
        {KINDS.map((k) => {
          const Icon = KIND_ICON[k];
          return (
            <button
              key={k}
              type="button"
              aria-pressed={k === kind}
              onClick={() => {
                setKind(k);
                setFile("");
              }}
              className={cx(
                "flex h-8.5 min-w-0 items-center gap-2 rounded-md border px-2.5 text-sm transition-colors duration-100",
                k === kind ? "border-accent bg-accent-soft text-text" : "border-line text-muted hover:border-edge hover:text-text",
              )}
            >
              <Icon className="size-4 shrink-0" aria-hidden />
              <span className="truncate">{t(`kind.${k}`)}</span>
            </button>
          );
        })}
      </div>
      <div className="grid grid-cols-2 gap-x-3 gap-y-3.5">
        <Field label={t("field.title")} className="col-span-2">
          <Input data-autofocus value={title} placeholder={t(`new.example.${kind}`)} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        {kind === "vpn" && fileField}
        {kind === "ssh_key" ? (
          <KeyFields form={key} setForm={(patch) => setKey({ ...key, ...patch })} />
        ) : (
          SCHEMA[kind].filter((spec) => !spec.readonly).map((spec) => (
            <FieldInput key={spec.source} spec={spec} value={values[spec.source] ?? ""} onValue={(v) => setValues({ ...values, [spec.source]: v })} />
          ))
        )}
        {kind === "env" && <EnvRows rows={vars} setRows={setVars} />}
        {kind === "note" && (
          <Field label={t("note.text")} hint={t("note.secret_hint")} className="col-span-2">
            <Textarea value={note} onChange={(e) => setNote(e.target.value)} className="min-h-32" />
          </Field>
        )}
        {kind === "certificate" && fileField}
        {(kind === "token" || kind === "certificate") && (
          <Field label={t("field.expires")}>
            <Input type="date" value={expires} onChange={(e) => setExpires(e.target.value)} />
          </Field>
        )}
        <Field label={t("field.group")} className={kind === "token" || kind === "certificate" ? undefined : "col-span-2"}>
          <GroupSelect value={group} onValue={setGroup} />
        </Field>
      </div>
      {error && (
        <Notice tone="danger" className="mt-4">
          {error}
        </Notice>
      )}
    </Modal>
  );
}
