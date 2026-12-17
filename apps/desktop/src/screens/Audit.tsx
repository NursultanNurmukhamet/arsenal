import { useVirtualizer } from "@tanstack/react-virtual";
import { Download, Search, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Button, Empty, Input, Notice, Select, cx } from "../components/ui/controls";
import { attempt } from "../lib/actions";
import { api, native } from "../lib/api";
import { formatDate, useT } from "../lib/i18n";
import { navigate, set, toast, useStore } from "../lib/store";
import type { AuditEvent } from "../lib/types";
import { isBad, useAuditText } from "./auditText";

const PAGE = 200;
const COLUMNS = "grid grid-cols-[9.5rem_8.5rem_11rem_minmax(0,1fr)_7rem] items-center gap-3 px-6";

function useEvents(agent: string) {
  const seq = useStore((s) => s.auditSeq);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [more, setMore] = useState(false);
  const filter = useMemo(() => (agent ? { agent } : {}), [agent]);
  const loading = useRef(false);
  useEffect(() => {
    let live = true;
    void attempt(async () => {
      const page = await api<AuditEvent[]>("audit.list", { limit: PAGE, ...filter });
      if (!live) return;
      setEvents(page);
      setMore(page.length === PAGE);
    });
    return () => {
      live = false;
    };
  }, [filter, seq]);
  const last = events.at(-1)?.seq;
  const next = useCallback(async () => {
    if (loading.current || last === undefined) return;
    loading.current = true;
    const page = await attempt(() => api<AuditEvent[]>("audit.list", { limit: PAGE, before: last, ...filter }));
    if (page) {
      setEvents((old) => (old.at(-1)?.seq === last ? [...old, ...page] : old));
      setMore(page.length === PAGE);
    }
    loading.current = false;
  }, [last, filter]);
  return { events, more, next };
}

function EventRow({ event }: { event: AuditEvent }) {
  const t = useT();
  const text = useAuditText();
  const entry = useStore((s) => s.entries.find((e) => e.id === event.entry && !e.trashed));
  const open = () => {
    if (!entry) return;
    navigate({ section: "all" });
    set({ selected: entry.id });
  };
  const detail = [event.entry_title, text.detail(event)].filter(Boolean).join(": ");
  return (
    <div role="row" className={cx(COLUMNS, "h-full border-b border-line/60")}>
      <span role="cell" className="truncate text-sm tabular-nums text-faint">
        {formatDate(event.time, true)}
      </span>
      <span role="cell" className="truncate">
        {text.actor(event)}
      </span>
      <span role="cell" className="truncate" title={text.action(event)}>
        {text.action(event)}
      </span>
      <span role="cell" className="min-w-0 truncate text-muted" title={detail}>
        {entry ? (
          <button type="button" onClick={open} className="rounded-sm text-text hover:text-accent">
            {event.entry_title}
          </button>
        ) : (
          event.entry_title
        )}
        {event.detail && <span className={cx(event.entry_title && "ml-2", event.action !== "lock" && "font-mono text-sm")}>{text.detail(event)}</span>}
      </span>
      <span role="cell" className={cx("truncate text-sm", isBad(event) ? "text-prod" : "text-faint")}>
        {text.outcome(event)}
        {event.approved && `, ${t("audit.approved")}`}
      </span>
    </div>
  );
}

export function Audit() {
  const t = useT();
  const text = useAuditText();
  const agents = useStore((s) => s.agents);
  const zoom = useStore((s) => s.settings.zoom);
  const [agent, setAgent] = useState("");
  const [query, setQuery] = useState("");
  const [verified, setVerified] = useState<{ ok: boolean; count: number } | null>(null);
  const { events, more, next } = useEvents(agent);
  const scroller = useRef<HTMLDivElement>(null);

  const needle = query.trim().toLowerCase();
  const shown = needle
    ? events.filter((e) => [text.actor(e), text.action(e), e.entry_title ?? "", text.detail(e)].join("\n").toLowerCase().includes(needle))
    : events;
  const rowHeight = 2.25 * 0.16 * zoom;
  const virtual = useVirtualizer({ count: shown.length, getScrollElement: () => scroller.current, estimateSize: () => rowHeight, overscan: 10 });
  useEffect(() => virtual.measure(), [virtual, rowHeight]);

  const items = virtual.getVirtualItems();
  const lastShown = items.at(-1)?.index ?? 0;
  useEffect(() => {
    if (more && lastShown >= shown.length - 20) void next();
  }, [more, lastShown, shown.length, next]);

  const verify = () => attempt(async () => setVerified(await api<{ ok: boolean; count: number }>("audit.verify")));
  const save = (format: "csv" | "json") =>
    attempt(async () => {
      const path = await native().pickSave({ title: t("audit.export"), defaultPath: `arsenal-audit.${format}`, extensions: [format] });
      if (!path) return;
      const { count } = await api<{ count: number }>("audit.export", { path, format });
      toast(t("audit.exported", { n: count }), { tone: "ok" });
    });

  return (
    <>
      <header className="flex min-h-13 shrink-0 flex-wrap items-center gap-2 px-6 py-2.5">
        <h1 className="mr-auto text-xl font-semibold">{t("nav.audit")}</h1>
        <Button icon={ShieldCheck} onClick={() => void verify()}>
          {t("audit.verify")}
        </Button>
        <Button icon={Download} onClick={() => void save("csv")}>
          CSV
        </Button>
        <Button icon={Download} onClick={() => void save("json")}>
          JSON
        </Button>
      </header>
      <div className="flex shrink-0 gap-2 px-6 pb-3">
        <div className="relative w-80 max-w-full">
          <Search className="absolute left-2.5 top-2 size-4 text-faint" aria-hidden />
          <Input aria-label={t("audit.filter")} placeholder={t("audit.filter")} value={query} onChange={(e) => setQuery(e.target.value)} className="pl-8" />
        </div>
        <Select
          aria-label={t("audit.who")}
          value={agent}
          onValue={setAgent}
          options={[{ value: "", label: t("audit.everyone") }, ...agents.map((a) => ({ value: a.id, label: a.name }))]}
          className="w-auto max-w-56"
        />
      </div>
      {verified && (
        <Notice tone={verified.ok ? "ok" : "danger"} className="mx-6 mb-3">
          {verified.ok ? t("audit.ok", { n: verified.count }) : t("audit.broken")}
        </Notice>
      )}
      {shown.length === 0 ? (
        <Empty icon={Search} title={t("audit.empty")} />
      ) : (
        <div role="table" aria-label={t("nav.audit")} aria-rowcount={shown.length} className="flex min-h-0 flex-1 flex-col">
          <div role="row" className={cx(COLUMNS, "h-8 shrink-0 border-b border-line text-sm text-faint")}>
            {(["time", "who", "what", "details", "result"] as const).map((c) => (
              <span key={c} role="columnheader">
                {t(`audit.${c}`)}
              </span>
            ))}
          </div>
          <div ref={scroller} role="rowgroup" tabIndex={0} aria-label={t("nav.audit")} className="min-h-0 flex-1 overflow-y-auto outline-offset-[-2px]">
            <div className="relative" style={{ height: virtual.getTotalSize() }}>
              {items.map((v) => {
                const event = shown[v.index];
                return (
                  event && (
                    <div key={event.seq} role="presentation" className="absolute inset-x-0 top-0" style={{ height: v.size, transform: `translateY(${v.start}px)` }}>
                      <EventRow event={event} />
                    </div>
                  )
                );
              })}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
