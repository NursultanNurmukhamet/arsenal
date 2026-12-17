import { Bot, ListChecks, OctagonX, Plus, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { ApprovalText } from "../components/dialogs/ApprovalDialog";
import { Button, Empty, Notice, cx } from "../components/ui/controls";
import { attempt, emergencyStop, refreshAgents, refreshStatus, setSettings } from "../lib/actions";
import { api } from "../lib/api";
import { formatDate, formatRelative, formatTime, useT } from "../lib/i18n";
import { openDialog, set, useStore } from "../lib/store";
import type { AgentState, AgentView, AuditEvent } from "../lib/types";
import { Page } from "./Page";
import { isBad, useAuditText } from "./auditText";

const STATE_TONE: Record<AgentState, string> = {
  active: "bg-dev-soft text-dev",
  waiting: "bg-stage-soft text-stage",
  suspended: "bg-raised text-muted",
  expired: "bg-raised text-muted",
  revoked: "bg-raised text-muted",
};
const alive = (a: AgentView) => a.state === "active" || a.state === "waiting" || a.state === "suspended";

function Pending() {
  const t = useT();
  const approvals = useStore((s) => s.approvals);
  if (!approvals.length) return null;
  return (
    <section className="mb-6">
      <h2 className="mb-2 font-semibold">{t("agents.pending")}</h2>
      <ul className="space-y-2">
        {approvals.map((a) => (
          <li key={a.id} className={cx("flex items-center gap-4 rounded-md border bg-surface px-4 py-2.5", a.dangerous ? "border-prod-strip" : "border-line")}>
            <div className="min-w-0 flex-1">
              <div className="truncate">
                <ApprovalText approval={a} />
              </div>
              <div className="truncate font-mono text-sm text-faint">{a.detail}</div>
            </div>
            <Button size="sm" variant="primary" onClick={() => set((s) => ({ snoozed: s.snoozed.filter((id) => id !== a.id) }))}>
              {t("agents.review")}
            </Button>
          </li>
        ))}
      </ul>
    </section>
  );
}

function useScopeText() {
  const t = useT();
  const groups = useStore((s) => s.groups);
  return ({ scope }: AgentView) =>
    [
      ...scope.groups.map((id) => groups.find((g) => g.id === id)?.name ?? ""),
      ...scope.tags.map((tag) => `#${tag}`),
      ...(scope.ids.length ? [t("count.entries", { n: scope.ids.length })] : []),
    ]
      .filter(Boolean)
      .join(", ");
}

function AgentCard({ agent }: { agent: AgentView }) {
  const t = useT();
  const scopeText = useScopeText();
  const live = alive(agent);
  const revoke = () =>
    attempt(async () => {
      await api("agents.revoke", { id: agent.id });
      await Promise.all([refreshAgents(), refreshStatus()]);
    });
  return (
    <li className={cx("rounded-lg border border-line bg-surface p-4", !live && "text-muted")}>
      <div className="flex items-center gap-2.5">
        <h3 className="min-w-0 truncate font-semibold">{agent.name}</h3>
        <span className={cx("shrink-0 rounded-sm px-1.5 text-xs font-semibold leading-5", STATE_TONE[agent.state])}>{t(`state.${agent.state}`)}</span>
        {agent.read_only && <span className="shrink-0 rounded-sm bg-accent-soft px-1.5 text-xs leading-5 text-accent">{t("agent.read_only")}</span>}
        <span className="ml-auto shrink-0 text-sm text-faint" title={formatDate(agent.expires, true)}>
          {agent.state === "revoked" ? "" : live ? t("agent.until", { when: formatRelative(agent.expires) }) : t("agent.ended", { when: formatRelative(agent.expires) })}
        </span>
      </div>
      {agent.description && <p className="mt-1 truncate text-sm text-muted">{agent.description}</p>}
      <dl className="mt-2.5 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-sm">
        <dt className="text-faint">{t("agent.scope")}</dt>
        <dd className="truncate">{scopeText(agent)}</dd>
        <dt className="text-faint">{t("agent.operations")}</dt>
        <dd>{agent.operations.map((o) => t(`op.${o}`)).join(", ")}</dd>
        <dt className="text-faint">{t("agent.requests")}</dt>
        <dd className="tabular-nums">{t("agent.requests_limit", { n: agent.requests, limit: agent.per_minute })}</dd>
      </dl>
      {live && (
        <div className="mt-3 flex flex-wrap gap-2">
          <Button size="sm" variant="quiet_danger" onClick={() => void revoke()}>
            {t("agent.revoke")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => openDialog({ type: "agent_extend", id: agent.id })}>
            {t("agent.extend")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => openDialog({ type: "agent_edit", id: agent.id })}>
            {t("agent.edit")}
          </Button>
        </div>
      )}
    </li>
  );
}

const FEED = 40;

/** Лента собирается запросами audit.list по каждому агенту: общего фильтра «только агенты» в контракте нет. */
function useFeed(agents: AgentView[]) {
  const seq = useStore((s) => s.auditSeq);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const ids = agents.slice(0, 20).map((a) => a.id).join(",");
  useEffect(() => {
    if (!ids) return setEvents([]);
    let live = true;
    const load = () =>
      attempt(async () => {
        const parts = await Promise.all(ids.split(",").map((agent) => api<AuditEvent[]>("audit.list", { limit: FEED, agent })));
        const unique = new Map(parts.flat().map((e) => [e.seq, e]));
        if (live) setEvents([...unique.values()].sort((a, b) => b.seq - a.seq).slice(0, FEED));
      });
    void load();
    return () => {
      live = false;
    };
  }, [ids, seq]);
  return events;
}

function Feed({ agents }: { agents: AgentView[] }) {
  const t = useT();
  const text = useAuditText();
  const events = useFeed(agents);
  return (
    <section aria-label={t("agents.feed")} className="min-w-0">
      <h2 className="mb-2 font-semibold">{t("agents.feed")}</h2>
      {events.length === 0 && <p className="text-muted">{t("agents.feed_empty")}</p>}
      <ol aria-live="polite" className="space-y-3">
        {events.map((e) => (
          <li key={e.seq} className={cx("border-l-2 pl-3", isBad(e) ? "border-prod-strip" : "border-line")}>
            <div className="flex gap-2 text-sm text-faint">
              <span className="tabular-nums">{formatTime(e.time)}</span>
              <span className="truncate">{text.actor(e)}</span>
            </div>
            <div className="break-words">
              {text.action(e)}
              {e.entry_title && <span className="text-muted">{` · ${e.entry_title}`}</span>}
            </div>
            {e.detail && <div className="line-clamp-3 font-mono text-sm break-all text-muted">{e.detail}</div>}
            {isBad(e) && <div className="text-sm text-prod">{text.outcome(e)}</div>}
          </li>
        ))}
      </ol>
    </section>
  );
}

export function Agents() {
  const t = useT();
  const agents = useStore((s) => s.agents);
  const mcp = useStore((s) => s.settings.mcp_enabled);
  const ordered = [...agents].sort((a, b) => Number(alive(b)) - Number(alive(a)) || b.created.localeCompare(a.created));
  return (
    <Page
      title={t("nav.agents")}
      actions={
        <>
          <Button icon={ListChecks} onClick={() => openDialog({ type: "whitelist" })}>
            {t("whitelist.title")}
          </Button>
          <Button variant="primary" icon={Plus} onClick={() => openDialog({ type: "agent_new" })}>
            {t("agent.new")}
          </Button>
        </>
      }
    >
      <div className="mb-6 flex flex-wrap items-center gap-4 rounded-lg border border-prod-strip/50 bg-prod-soft p-4">
        <ShieldAlert className="size-6 shrink-0 text-prod" strokeWidth={1.5} aria-hidden />
        <p className="min-w-48 flex-1 text-sm">{t("agents.stop_text")}</p>
        <Button variant="danger" size="lg" icon={OctagonX} onClick={() => void emergencyStop()}>
          {t("agents.stop")}
        </Button>
      </div>
      {!mcp && (
        <Notice className="mb-6">
          <div className="flex items-center justify-between gap-3">
            {t("agent.mcp_off")}
            <Button size="sm" onClick={() => void setSettings({ mcp_enabled: true })}>
              {t("turn_on")}
            </Button>
          </div>
        </Notice>
      )}
      <Pending />
      {agents.length === 0 ? (
        <Empty icon={Bot} title={t("agents.none")} text={t("agents.none_text")}>
          <Button variant="primary" icon={Plus} onClick={() => openDialog({ type: "agent_new" })}>
            {t("agent.new")}
          </Button>
        </Empty>
      ) : (
        <div className="@container">
          <div className="grid gap-8 @3xl:grid-cols-[minmax(0,1fr)_20rem]">
            <section>
              <h2 className="mb-2 font-semibold">{t("agents.list")}</h2>
              <ul className="space-y-3">
                {ordered.map((a) => (
                  <AgentCard key={a.id} agent={a} />
                ))}
              </ul>
            </section>
            <Feed agents={ordered} />
          </div>
        </div>
      )}
    </Page>
  );
}
