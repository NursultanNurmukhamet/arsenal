import { CircleAlert, Info, RefreshCw, ShieldCheck, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Button, Empty, Notice, cx } from "../components/ui/controls";
import { attempt, refreshHealth } from "../lib/actions";
import { api } from "../lib/api";
import { useT } from "../lib/i18n";
import { get, navigate, openDialog, set, useStore } from "../lib/store";
import type { HealthIssue, IssueLevel } from "../lib/types";
import { Page } from "./Page";

const LEVELS: { id: IssueLevel; icon: typeof Info; tone: string }[] = [
  { id: "critical", icon: CircleAlert, tone: "text-prod" },
  { id: "warning", icon: TriangleAlert, tone: "text-stage" },
  { id: "advice", icon: Info, tone: "text-accent" },
];

const FIX = { new_key: "health.fix_key", new_password: "health.fix_password", edit: "health.fix_edit" } as const;

function Score({ score }: { score: number }) {
  const t = useT();
  const radius = 44;
  const length = 2 * Math.PI * radius;
  const tone = score >= 80 ? "text-dev" : score >= 50 ? "text-stage" : "text-prod";
  return (
    <div className="relative size-28 shrink-0" role="img" aria-label={t("health.score", { n: score })}>
      <svg viewBox="0 0 100 100" className="size-full -rotate-90">
        <circle cx="50" cy="50" r={radius} fill="none" strokeWidth="7" className="stroke-line" />
        <circle
          cx="50"
          cy="50"
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth="7"
          strokeLinecap="round"
          strokeDasharray={`${(length * score) / 100} ${length}`}
          className={tone}
        />
      </svg>
      <span className="absolute inset-0 flex items-center justify-center text-3xl font-semibold tabular-nums">{score}</span>
    </div>
  );
}

const openEntry = (id: string, editing: boolean) => {
  navigate({ section: "all" });
  set({ selected: id, editing });
};

function fix(issue: HealthIssue) {
  if (issue.fix !== "new_key") return openEntry(issue.entry, true);
  // Ключ меняется вместе с сервером. Если он нигде не привязан, достаточно создать новый.
  const used = get().entries.some((e) => e.kind === "server" && !e.trashed && e.attrs.key === issue.entry);
  openDialog(used ? { type: "rotate", key: issue.entry } : { type: "new", kind: "ssh_key" });
}

function Issue({ issue }: { issue: HealthIssue }) {
  const t = useT();
  return (
    <li className="flex items-center gap-4 border-b border-line/60 py-2.5 last:border-0">
      <div className="min-w-0 flex-1">
        <button type="button" onClick={() => openEntry(issue.entry, false)} className="max-w-full truncate rounded-sm font-medium hover:text-accent">
          {issue.title}
        </button>
        <p className="text-sm text-muted">{issue.message}</p>
      </div>
      {issue.fix && (
        <Button size="sm" onClick={() => fix(issue)}>
          {t(FIX[issue.fix])}
        </Button>
      )}
    </li>
  );
}

function Breaches() {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ checked: number; breached: string[] } | null>(null);
  const check = async () => {
    setBusy(true);
    const found = await attempt(() => api<{ checked: number; breached: string[] }>("health.check_breaches"));
    if (found) setResult(found);
    setBusy(false);
    await refreshHealth();
  };
  const titles = entries.filter((e) => result?.breached.includes(e.id));
  return (
    <section className="mt-8 rounded-lg border border-line bg-surface p-4">
      <div className="flex flex-wrap items-center gap-4">
        <div className="min-w-60 flex-1">
          <h2 className="font-semibold">{t("breach.title")}</h2>
          <p className="mt-0.5 text-sm text-muted">{t("breach.text")}</p>
        </div>
        <Button disabled={busy} onClick={() => void check()}>
          {t(busy ? "breach.busy" : "breach.check")}
        </Button>
      </div>
      {result && (
        <Notice tone={result.breached.length ? "danger" : "ok"} className="mt-3">
          {result.breached.length ? t("breach.found", { n: result.breached.length }) : t("breach.clean", { n: result.checked })}
          {titles.map((e) => (
            <button key={e.id} type="button" onClick={() => openEntry(e.id, true)} className="block rounded-sm underline">
              {e.title}
            </button>
          ))}
        </Notice>
      )}
    </section>
  );
}

export function Health() {
  const t = useT();
  const health = useStore((s) => s.health);
  return (
    <Page
      title={t("nav.health")}
      actions={
        <Button icon={RefreshCw} onClick={() => void refreshHealth()}>
          {t("refresh")}
        </Button>
      }
    >
      {health && (
        <>
          <div className="mb-6 flex flex-wrap items-center gap-7">
            <Score score={health.score} />
            <dl className="flex gap-7">
              {LEVELS.map(({ id, tone }) => (
                <div key={id} className="flex flex-col-reverse">
                  <dt className="text-sm text-muted">{t(`level.${id}`)}</dt>
                  <dd className={cx("text-2xl font-semibold tabular-nums", tone)}>{health.issues.filter((i) => i.level === id).length}</dd>
                </div>
              ))}
            </dl>
          </div>
          {health.issues.length === 0 && <Empty icon={ShieldCheck} title={t("health.clean")} text={t("health.clean_text")} />}
          <div className="space-y-6">
            {LEVELS.map(({ id, icon: Icon, tone }) => {
              const issues = health.issues.filter((i) => i.level === id);
              if (!issues.length) return null;
              return (
                <section key={id}>
                  <h2 className="mb-1 flex items-center gap-2 font-semibold">
                    <Icon className={cx("size-4", tone)} aria-hidden />
                    {t(`level.${id}`)}
                  </h2>
                  <ul>
                    {issues.map((issue) => (
                      <Issue key={`${issue.code}:${issue.entry}`} issue={issue} />
                    ))}
                  </ul>
                </section>
              );
            })}
          </div>
        </>
      )}
      <Breaches />
    </Page>
  );
}
