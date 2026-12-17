import { ExternalLink, Plus } from "lucide-react";
import { useState } from "react";
import { openLink, saveEntry } from "../../lib/actions";
import { formatDate, useT } from "../../lib/i18n";
import { SCHEMA, customFields, readField, secretLabel, secretName, toPatch, type FieldSpec, type Source } from "../../lib/schema";
import { set, useStore } from "../../lib/store";
import type { EntryView } from "../../lib/types";
import { Button, Checkbox, IconButton, Input, Select } from "../ui/controls";
import { PasswordInput } from "../ui/PasswordInput";
import { AppearanceFields, ExpiryField, TagEditor } from "./metaFields";
import { AutosaveField, RemoveField, Row, SecretEdit, SecretRow, ValueRow, useHidden } from "./fields";
import { TotpSection } from "./TotpRow";
import { VpnActions } from "./VpnActions";

export function RefSelect({ entry, source, kind, label }: { entry: EntryView; source: Source; kind: EntryView["kind"]; label: string }) {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const options = entries.filter((e) => e.kind === kind && !e.trashed && e.id !== entry.id).map((e) => ({ value: e.id, label: e.title }));
  return (
    <Select
      aria-label={label}
      value={readField(entry, source)}
      onValue={(value) => void saveEntry(entry.id, toPatch(source, value))}
      options={[{ value: "", label: t("not_set") }, ...options]}
    />
  );
}

function RefValue({ id, label }: { id: string; label: string }) {
  const t = useT();
  const target = useStore((s) => s.entries.find((e) => e.id === id));
  return (
    <Row label={label}>
      {target ? (
        <button type="button" className="max-w-full truncate rounded-sm text-accent hover:underline" onClick={() => set({ selected: id })}>
          {target.title}
        </button>
      ) : (
        <span className="text-faint">{t("missing_entry")}</span>
      )}
    </Row>
  );
}

function SchemaField({ entry, spec, editing }: { entry: EntryView; spec: FieldSpec; editing: boolean }) {
  const t = useT();
  const label = t(spec.label);
  const secret = secretName(spec.source);
  const value = readField(entry, spec.source);
  const frozen = !editing || spec.readonly;
  const hidden = useHidden(entry, spec.source);
  if (hidden) return null;
  if (secret !== null) {
    if (!frozen)
      return (
        <Row label={label} actions={entry.secrets.includes(secret) && <RemoveField entry={entry} source={spec.source} label={label} />}>
          <SecretEdit entry={entry} field={secret} label={label} />
        </Row>
      );
    return entry.secrets.includes(secret) ? <SecretRow entry={entry} field={secret} label={label} multiline={spec.multiline} /> : null;
  }
  if (!frozen)
    return (
      <Row label={label}>
        {spec.ref ? (
          <RefSelect entry={entry} source={spec.source} kind={spec.ref} label={label} />
        ) : (
          <AutosaveField
            entryId={entry.id}
            value={value}
            label={label}
            patch={(v) => toPatch(spec.source, v)}
            mono={spec.mono}
            options={spec.options}
            placeholder={spec.placeholder}
          />
        )}
      </Row>
    );
  if (!value) return null;
  if (spec.ref) return <RefValue id={value} label={label} />;
  const open = spec.source === "url" && <IconButton icon={ExternalLink} label={t("menu.open_url")} onClick={() => void openLink(value)} />;
  return <ValueRow label={label} value={value} mono={spec.mono} multiline={spec.multiline} extra={open || undefined} />;
}

function CustomField({ entry, source, editing }: { entry: EntryView; source: Source; editing: boolean }) {
  const hidden = useHidden(entry, source);
  const name = source.slice(source.indexOf(":") + 1);
  const label = secretLabel(name);
  if (hidden) return null;
  if (source.startsWith("secret:"))
    return editing ? (
      <Row label={label} actions={<RemoveField entry={entry} source={source} label={label} />}>
        <SecretEdit entry={entry} field={name} label={label} />
      </Row>
    ) : (
      <SecretRow entry={entry} field={name} label={label} />
    );
  const value = entry.attrs[name] ?? "";
  return editing ? (
    <Row label={label} actions={<RemoveField entry={entry} source={source} label={label} />}>
      <AutosaveField entryId={entry.id} value={value} label={label} patch={(v) => toPatch(source, v)} />
    </Row>
  ) : (
    <ValueRow label={label} value={value} />
  );
}

function AddField({ entry }: { entry: EntryView }) {
  const t = useT();
  const env = entry.kind === "env";
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [value, setValue] = useState("");
  const [secret, setSecret] = useState(true);
  const reset = () => {
    setOpen(false);
    setName("");
    setValue("");
  };
  const field = env ? `env.${name.trim()}` : name.trim();
  const taken = env ? entry.secrets.includes(field) : entry.secrets.includes(field) || field in entry.attrs;
  const add = async () => {
    if (!name.trim() || !value || taken) return;
    if (await saveEntry(entry.id, secret || env ? { secrets: { [field]: value } } : { attrs: { [field]: value } })) reset();
  };
  if (!open)
    return (
      <Button size="sm" variant="ghost" icon={Plus} className="mt-2 -ml-2" onClick={() => setOpen(true)}>
        {t(env ? "field.add_env" : "field.add")}
      </Button>
    );
  return (
    <div className="mt-3 space-y-2 rounded-md border border-line p-3">
      <Input
        autoFocus
        mono={env}
        aria-label={t("field.name")}
        placeholder={env ? "DATABASE_URL" : t("field.name")}
        value={name}
        onChange={(e) => setName(e.target.value)}
      />
      {secret || env ? (
        <PasswordInput aria-label={t("field.value")} placeholder={t("field.value")} value={value} onValue={setValue} generate />
      ) : (
        <Input aria-label={t("field.value")} placeholder={t("field.value")} value={value} onChange={(e) => setValue(e.target.value)} />
      )}
      {!env && <Checkbox checked={secret} onChange={setSecret} label={t("field.is_secret")} />}
      {taken && <p className="text-sm text-prod">{t("field.taken")}</p>}
      <div className="flex justify-end gap-2">
        <Button size="sm" variant="ghost" onClick={reset}>
          {t("cancel")}
        </Button>
        <Button size="sm" variant="primary" disabled={!name.trim() || !value || taken} onClick={() => void add()}>
          {t("add")}
        </Button>
      </div>
    </div>
  );
}

export function OverviewTab({ entry }: { entry: EntryView }) {
  const t = useT();
  const editing = useStore((s) => s.editing);
  const custom = customFields(entry);
  const sources: Source[] = [...custom.attrs.map((n): Source => `attr:${n}`), ...custom.secrets.map((n): Source => `secret:${n}`)];
  return (
    <>
      {SCHEMA[entry.kind].map((spec) => (
        <SchemaField key={spec.source} entry={entry} spec={spec} editing={editing} />
      ))}
      {entry.kind === "vpn" && <VpnActions entry={entry} editing={editing} />}
      <TotpSection entry={entry} editing={editing} />
      {sources.map((source) => (
        <CustomField key={source} entry={entry} source={source} editing={editing} />
      ))}
      <TagEditor entry={entry} editing={editing} />
      <ExpiryField entry={entry} editing={editing} />
      {editing && <AppearanceFields entry={entry} />}
      <AddField entry={entry} />
      <p className="mt-4 text-xs text-faint">
        {t("dates.created", { date: formatDate(entry.created) })}
        <br />
        {t("dates.modified", { date: formatDate(entry.modified, true) })}
        {entry.last_used && (
          <>
            <br />
            {t("dates.used", { date: formatDate(entry.last_used, true), times: t("times", { n: entry.uses }) })}
          </>
        )}
      </p>
    </>
  );
}
