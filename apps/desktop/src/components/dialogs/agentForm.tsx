import { Search } from "lucide-react";
import { useMemo, useState } from "react";
import { useT } from "../../lib/i18n";
import { search } from "../../lib/search";
import { useStore } from "../../lib/store";
import { OPERATIONS, type Operation, type Scope } from "../../lib/types";
import { Checkbox, Field, Input, Notice, Select, Toggle } from "../ui/controls";
import { groupPaths } from "./GroupDialogs";

export const DURATIONS = [5, 15, 60, 240, 480, 1440, 10080, 43200] as const;

export function DurationSelect({ value, onValue }: { value: number; onValue: (minutes: number) => void }) {
  const t = useT();
  const label = (m: number) =>
    m < 60 ? t("minutes", { n: m }) : m < 1440 ? t("hours", { n: m / 60 }) : t("days", { n: m / 1440 });
  return (
    <Select
      value={String(value)}
      onValue={(v) => onValue(Number(v))}
      options={DURATIONS.map((m) => ({ value: String(m), label: label(m) }))}
    />
  );
}

const toggled = (list: string[], id: string) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);

const LIMIT = 100;

export function ScopePicker({ scope, onChange }: { scope: Scope; onChange: (scope: Scope) => void }) {
  const t = useT();
  const groups = useStore((s) => s.groups);
  const entries = useStore((s) => s.entries);
  const [query, setQuery] = useState("");
  const live = useMemo(() => entries.filter((e) => !e.trashed), [entries]);
  const tags = useMemo(() => [...new Set(live.flatMap((e) => e.tags))].sort(), [live]);
  const found = useMemo(() => search(live, query).slice(0, LIMIT), [live, query]);
  const list = "max-h-44 space-y-1.5 overflow-y-auto rounded-md border border-line p-3";
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <fieldset className="min-w-0">
          <legend className="mb-1 text-sm text-muted">{t("nav.groups")}</legend>
          <div className={list}>
            {groupPaths(groups).map((g) => (
              <Checkbox key={g.value} checked={scope.groups.includes(g.value)} onChange={() => onChange({ ...scope, groups: toggled(scope.groups, g.value) })} label={g.label} />
            ))}
          </div>
        </fieldset>
        <fieldset className="min-w-0">
          <legend className="mb-1 text-sm text-muted">{t("nav.tags")}</legend>
          <div className={list}>
            {tags.map((tag) => (
              <Checkbox key={tag} checked={scope.tags.includes(tag)} onChange={() => onChange({ ...scope, tags: toggled(scope.tags, tag) })} label={tag} />
            ))}
          </div>
        </fieldset>
      </div>
      <fieldset>
        <legend className="mb-1 text-sm text-muted">{t("agent.entries")}</legend>
        <div className="relative mb-2">
          <Search className="absolute left-2.5 top-2 size-4 text-faint" aria-hidden />
          <Input aria-label={t("search.placeholder")} placeholder={t("search.placeholder")} value={query} onChange={(e) => setQuery(e.target.value)} className="pl-8" />
        </div>
        <div className={list}>
          {found.map((e) => (
            <Checkbox key={e.id} checked={scope.ids.includes(e.id)} onChange={() => onChange({ ...scope, ids: toggled(scope.ids, e.id) })} label={e.title} />
          ))}
        </div>
      </fieldset>
    </div>
  );
}

interface AccessProps {
  operations: Operation[];
  readOnly: boolean;
  onChange: (patch: { operations?: Operation[]; read_only?: boolean }) => void;
}

export function AccessFields({ operations, readOnly, onChange }: AccessProps) {
  const t = useT();
  return (
    <div className="space-y-4">
      <fieldset className="space-y-2.5">
        <legend className="mb-2 text-sm text-muted">{t("agent.operations")}</legend>
        {OPERATIONS.map((op) => (
          <Checkbox
            key={op}
            checked={operations.includes(op)}
            onChange={(on) => onChange({ operations: OPERATIONS.filter((o) => (o === op ? on : operations.includes(o))) })}
            label={t(`op.${op}`)}
            hint={t(`op.${op}.hint`)}
          />
        ))}
      </fieldset>
      {operations.includes("secret") && <Notice tone="danger">{t("agent.secret_warning")}</Notice>}
      {(operations.includes("auth") || operations.includes("secret") || operations.includes("sign")) && <Notice>{t("agent.grants_where")}</Notice>}
      <Toggle checked={readOnly} onChange={(read_only) => onChange({ read_only })} label={t("agent.read_only")} hint={t("agent.read_only_hint")} />
    </div>
  );
}

export const emptyScope = (s: Scope) => !s.ids.length && !s.groups.length && !s.tags.length;

export function NumberField({ label, value, min, max, onValue }: { label: string; value: number; min: number; max: number; onValue: (n: number) => void }) {
  return (
    <Field label={label}>
      <Input type="number" min={min} max={max} value={value} onChange={(e) => onValue(Math.min(max, Number(e.target.value)))} onBlur={() => onValue(Math.max(min, value))} />
    </Field>
  );
}
