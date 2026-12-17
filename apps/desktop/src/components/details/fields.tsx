import { Copy, Eye, EyeOff, Trash2 } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { copyValue, copySecret, removeLater, saveEntry } from "../../lib/actions";
import { matches } from "../../lib/hotkeys";
import { useT } from "../../lib/i18n";
import { toPatch, type Source } from "../../lib/schema";
import { useReveal } from "../../lib/secret";
import { useStore } from "../../lib/store";
import type { EntryPatch, EntryView } from "../../lib/types";
import { PasswordInput } from "../ui/PasswordInput";
import { IconButton, Input, Textarea, cx } from "../ui/controls";
import { useOpenEdit } from "./useOpenEdit";

/** Строка «подпись, значение, кнопки». */
export function Row({ label, children, actions }: { label: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <div className="group/row flex min-h-11 items-center gap-2 border-b border-line/60 py-1.5 last:border-0">
      <div className="min-w-0 flex-1">
        <div className="truncate text-xs text-faint">{label}</div>
        {children}
      </div>
      {actions && <div className="flex shrink-0">{actions}</div>}
    </div>
  );
}

const copyKey = (copy: () => void) => (e: React.KeyboardEvent) => {
  if (!matches(e.nativeEvent, "copy") || getSelection()?.toString()) return;
  e.preventDefault();
  copy();
};

interface ValueProps {
  label: string;
  value: string;
  mono?: boolean;
  multiline?: boolean;
  extra?: ReactNode;
}

/** Несекретное значение: клик или Ctrl+C копирует. */
export function ValueRow({ label, value, mono, multiline, extra }: ValueProps) {
  const t = useT();
  const copy = () => void copyValue(value);
  return (
    <Row label={label} actions={extra}>
      <button
        type="button"
        title={t("click_to_copy")}
        aria-label={`${label}: ${value}. ${t("click_to_copy")}`}
        onClick={copy}
        onKeyDown={copyKey(copy)}
        className="group/value -mx-1 flex w-full items-center gap-2 rounded-sm px-1 text-left hover:bg-raised"
      >
        <span className={cx("min-w-0 flex-1", mono && "font-mono text-sm", multiline ? "line-clamp-3 break-all" : "truncate")}>{value}</span>
        <Copy className="size-3.5 shrink-0 text-faint opacity-0 group-hover/value:opacity-100 group-focus-visible/value:opacity-100" aria-hidden />
      </button>
    </Row>
  );
}

/** Полоска оставшегося времени показа. */
function RevealTimer({ until }: { until: number }) {
  const t = useT();
  const [left, setLeft] = useState(() => until - Date.now());
  useEffect(() => {
    setLeft(until - Date.now());
    const timer = setInterval(() => setLeft(until - Date.now()), 250);
    return () => clearInterval(timer);
  }, [until]);
  return <span className="text-xs tabular-nums text-stage">{t("hides_in", { n: Math.max(0, Math.ceil(left / 1000)) })}</span>;
}

interface SecretRowProps {
  entry: EntryView;
  field: string;
  label: string;
  multiline?: boolean;
}

export function SecretRow({ entry, field, label, multiline }: SecretRowProps) {
  const t = useT();
  const secret = useReveal(entry.id, field);
  const shown = secret.value !== null;
  const copy = () => void copySecret(entry.id, field);
  return (
    <Row
      label={label}
      actions={
        <>
          <IconButton icon={shown ? EyeOff : Eye} label={t(shown ? "hide" : "show")} onClick={() => (shown ? secret.hide() : void secret.show())} />
          <IconButton icon={Copy} label={t("copy_named", { name: label })} onClick={copy} />
        </>
      }
    >
      {shown ? (
        <>
          <div
            tabIndex={0}
            onKeyDown={copyKey(copy)}
            className={cx("selectable rounded-sm font-mono text-sm break-all", multiline && "max-h-48 overflow-y-auto whitespace-pre-wrap")}
          >
            {secret.value}
          </div>
          <RevealTimer until={secret.until} />
        </>
      ) : (
        <button
          type="button"
          onClick={copy}
          onKeyDown={copyKey(copy)}
          title={t("click_to_copy")}
          aria-label={`${label}. ${t("click_to_copy")}`}
          className="-mx-1 block w-full rounded-sm px-1 text-left font-mono tracking-widest text-muted hover:bg-raised"
        >
          {"•".repeat(10)}
        </button>
      )}
    </Row>
  );
}

interface AutosaveProps {
  entryId: string;
  value: string;
  label: string;
  patch: (value: string) => EntryPatch;
  mono?: boolean;
  multiline?: boolean;
  options?: string[];
  placeholder?: string;
  required?: boolean;
  autoFocus?: boolean;
  className?: string;
}

const AUTOSAVE_MS = 1500;

/** Поле сохраняется по blur, Enter или после паузы в наборе. Esc возвращает прежнее значение. */
export function AutosaveField({ entryId, value, label, patch, mono, multiline, options, placeholder, required, autoFocus, className }: AutosaveProps) {
  const [draft, setDraft] = useState(value);
  const saved = useRef(value);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const latest = useRef(draft);
  const makePatch = useRef(patch);
  useEffect(() => {
    makePatch.current = patch;
  });

  // Значение могло измениться снаружи: откат версии, слияние.
  useEffect(() => {
    if (value === saved.current) return;
    saved.current = value;
    latest.current = value;
    setDraft(value);
  }, [value]);

  const commit = async () => {
    clearTimeout(timer.current);
    const next = multiline ? latest.current : latest.current.trim();
    if (next === saved.current) return;
    if (required && !next) return update(saved.current);
    const before = saved.current;
    saved.current = next;
    if (!(await saveEntry(entryId, makePatch.current(next)))) saved.current = before;
  };
  const update = (next: string) => {
    latest.current = next;
    setDraft(next);
    clearTimeout(timer.current);
    if (next !== saved.current) timer.current = setTimeout(() => void commit(), AUTOSAVE_MS);
  };

  const commitRef = useOpenEdit(commit);
  useEffect(() => () => void commitRef.current(), [commitRef]);

  const shared = {
    "aria-label": label,
    value: draft,
    placeholder,
    autoFocus,
    mono,
    className,
    onBlur: () => void commit(),
    onKeyDown: (e: React.KeyboardEvent) => {
      if (e.key === "Enter" && !multiline) void commit();
      if (e.key === "Escape" && draft !== saved.current) {
        e.preventDefault();
        e.stopPropagation();
        update(saved.current);
      }
    },
  };
  return multiline ? (
    <Textarea {...shared} onChange={(e) => update(e.target.value)} />
  ) : (
    <Input {...shared} options={options} onChange={(e) => update(e.target.value)} />
  );
}

/** Новое значение секрета. Старое не запрашивается; введённое стирается сразу после сохранения. */
export function SecretEdit({ entry, field, label }: { entry: EntryView; field: string; label: string }) {
  const t = useT();
  const [draft, setDraft] = useState("");
  const saving = useRef(false);
  const commit = async () => {
    if (!draft || saving.current) return;
    saving.current = true;
    if (await saveEntry(entry.id, { secrets: { [field]: draft } })) setDraft("");
    saving.current = false;
  };
  useOpenEdit(commit);
  const exists = entry.secrets.includes(field);
  return (
    <div
      onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && void commit()}
      onKeyDown={(e) => e.key === "Enter" && e.target instanceof HTMLInputElement && void commit()}
    >
      <PasswordInput
        aria-label={label}
        value={draft}
        onValue={setDraft}
        placeholder={t(exists ? "secret.replace" : "secret.empty")}
        generate
        meter={draft !== ""}
      />
    </div>
  );
}

/** Удаление поля с отменой: до истечения 10 секунд поле только скрыто. */
export function RemoveField({ entry, source, label }: { entry: EntryView; source: Source; label: string }) {
  const t = useT();
  const remove = () =>
    removeLater(`${entry.id}:${source}`, t("toast.field_removed", { name: label }), () => saveEntry(entry.id, toPatch(source, "")));
  return <IconButton icon={Trash2} label={t("delete_named", { name: label })} onClick={remove} />;
}

export const useHidden = (entry: EntryView, source: Source) => useStore((s) => s.hidden.includes(`${entry.id}:${source}`));
