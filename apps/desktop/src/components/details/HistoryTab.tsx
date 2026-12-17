import { ChevronDown, FileText, Lock, RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";
import { attempt, refreshEntries, reportError } from "../../lib/actions";
import { api } from "../../lib/api";
import { formatDate, useT } from "../../lib/i18n";
import { toast, useStore } from "../../lib/store";
import type { AuditEvent, EntryView, HistoryItem, VersionChange } from "../../lib/types";
import { Button, cx } from "../ui/controls";
import { useFieldName } from "./useFieldName";
import { useAuditText } from "../../screens/auditText";

export function HistoryTab({ entry }: { entry: EntryView }) {
  const t = useT();
  const auditText = useAuditText();
  const seq = useStore((s) => s.auditSeq);
  const [versions, setVersions] = useState<HistoryItem[]>([]);
  const [events, setEvents] = useState<AuditEvent[]>([]);

  useEffect(() => {
    let live = true;
    api<HistoryItem[]>("entries.history", { id: entry.id }).then((v) => live && setVersions(v), reportError);
    return () => {
      live = false;
    };
  }, [entry]);
  useEffect(() => {
    let live = true;
    api<AuditEvent[]>("audit.list", { limit: 500 }).then((all) => live && setEvents(all.filter((e) => e.entry === entry.id).slice(0, 30)), reportError);
    return () => {
      live = false;
    };
  }, [entry.id, seq]);

  return (
    <div className="space-y-6">
      <Versions entry={entry} versions={versions} />
      <section>
        <h3 className="mb-1.5 font-semibold">{t("history.usage")}</h3>
        {events.length === 0 && <p className="text-muted">{t("history.usage_none")}</p>}
        <ul className="space-y-2">
          {events.map((e) => (
            <li key={e.seq} className="text-sm">
              <span className="text-faint">{formatDate(e.time, true)}</span>
              <br />
              {auditText.actor(e)}: {auditText.action(e)}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}

/** Шкала версий: текущая сверху, у каждой прежней видно, что отличается, и её можно вернуть. Возврат тоже версия, поэтому отменяется. */
function Versions({ entry, versions }: { entry: EntryView; versions: HistoryItem[] }) {
  const t = useT();
  const fieldName = useFieldName();
  const [open, setOpen] = useState<number | null>(null);
  useEffect(() => setOpen(null), [entry.id, versions.length]);

  const restore = (index: number) =>
    attempt(async () => {
      await api("entries.restore_version", { id: entry.id, index });
      await refreshEntries();
      // Прежнее текущее состояние теперь версия 0: «Отменить» возвращает его.
      const undo = () =>
        attempt(async () => {
          await api("entries.restore_version", { id: entry.id, index: 0 });
          await refreshEntries();
          toast(t("toast.version_undone"), { tone: "ok" });
        });
      toast(t("toast.version_restored"), { tone: "ok", ttl: 10_000, action: { label: t("undo"), run: () => void undo() } });
    });

  const ordered = [...versions].sort((a, b) => (b.modified ?? "").localeCompare(a.modified ?? ""));
  return (
    <section>
      <h3 className="mb-1 font-semibold">{t("history.versions")}</h3>
      {ordered.length === 0 ? (
        <p className="text-muted">{t("history.versions_none")}</p>
      ) : (
        <p className="mb-3 text-sm text-faint">{t("history.hint")}</p>
      )}
      {ordered.length > 0 && (
        <ol className="relative ml-1.5 border-l border-line">
          <li className="relative pb-3 pl-5">
            <span className="absolute -left-[5px] top-1.5 size-2.5 rounded-full bg-accent ring-4 ring-surface" aria-hidden />
            <div className="font-medium">{t("history.current")}</div>
            <div className="text-sm text-faint">{formatDate(entry.modified, true)}</div>
          </li>
          {ordered.map((v) => {
            const expanded = open === v.index;
            const summary = v.changed.length ? v.changed.map(fieldName).join(", ") : t("history.no_changes");
            return (
              <li key={v.index} className="relative pb-3 pl-5 last:pb-0">
                <span className="absolute -left-[4.5px] top-2 size-2 rounded-full border border-edge bg-surface ring-4 ring-surface" aria-hidden />
                <div className="flex items-start gap-2">
                  <button
                    type="button"
                    aria-expanded={expanded}
                    onClick={() => setOpen(expanded ? null : v.index)}
                    className="-mx-1.5 flex min-w-0 flex-1 items-start gap-1.5 rounded-sm px-1.5 py-0.5 text-left hover:bg-raised"
                  >
                    <ChevronDown className={cx("mt-1 size-3.5 shrink-0 text-faint transition-transform duration-100", !expanded && "-rotate-90")} aria-hidden />
                    <span className="min-w-0">
                      <span className="block">{formatDate(v.modified, true)}</span>
                      <span className={cx("block text-sm text-faint", !expanded && "truncate")} title={summary}>
                        {summary}
                      </span>
                    </span>
                  </button>
                  <Button size="sm" icon={RotateCcw} onClick={() => void restore(v.index)}>
                    {t("history.restore")}
                  </Button>
                </div>
                {expanded && <Diff entry={entry} index={v.index} />}
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}

function Diff({ entry, index }: { entry: EntryView; index: number }) {
  const t = useT();
  const fieldName = useFieldName();
  const [changes, setChanges] = useState<VersionChange[] | null>(null);
  useEffect(() => {
    let live = true;
    api<VersionChange[]>("entries.compare", { id: entry.id, index }).then((c) => live && setChanges(c), reportError);
    return () => {
      live = false;
    };
  }, [entry.id, entry.modified, index]);
  if (!changes) return null;
  if (!changes.length) return <p className="mt-2 text-sm text-faint">{t("history.same")}</p>;
  const value = (text: string | null | undefined) =>
    text ? <span className="selectable break-words font-mono text-[13px]">{text}</span> : <span className="italic text-faint">{t("history.empty")}</span>;
  return (
    <div className="mt-2 overflow-hidden rounded-md border border-line text-sm">
      <div className="grid grid-cols-[minmax(6rem,auto)_1fr_1fr] gap-x-3 border-b border-line bg-panel px-3 py-1.5 text-xs text-faint">
        <span>{t("history.field")}</span>
        <span>{t("history.in_version")}</span>
        <span>{t("history.now")}</span>
      </div>
      {changes.map((c) => (
        <div key={`${c.file ? "file" : "field"}:${c.field}`} className="grid grid-cols-[minmax(6rem,auto)_1fr_1fr] items-baseline gap-x-3 border-b border-line/60 px-3 py-1.5 last:border-0">
          <span className="flex items-center gap-1.5 text-muted">
            {c.secret && <Lock className="size-3.5 shrink-0" aria-hidden />}
            {c.file && <FileText className="size-3.5 shrink-0" aria-hidden />}
            {c.file ? c.field : c.field === "tags" ? t("field.tags") : fieldName(c.field)}
          </span>
          {c.secret || c.file ? (
            <span className="col-span-2 text-muted">
              {c.added ? t("history.was_absent") : c.removed ? t("history.now_absent") : t(c.file ? "history.file_changed" : "history.secret_changed")}
            </span>
          ) : (
            <>
              <span className="min-w-0 text-prod/90">{value(c.before)}</span>
              <span className="min-w-0 text-dev">{value(c.after)}</span>
            </>
          )}
        </div>
      ))}
    </div>
  );
}
