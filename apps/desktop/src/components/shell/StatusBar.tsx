import { Bot, GitMerge, KeyRound, LockOpen } from "lucide-react";
import { useEffect, useState } from "react";
import { useT } from "../../lib/i18n";
import { navigate, openDialog, useStore } from "../../lib/store";

function useNow(ms: number) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(timer);
  }, [ms]);
  return now;
}

function Countdown({ until }: { until: string }) {
  const t = useT();
  const now = useNow(1000);
  const seconds = Math.max(0, Math.ceil((Date.parse(until) - now) / 1000));
  const left = seconds >= 60 ? t("minutes", { n: Math.ceil(seconds / 60) }) : t("seconds", { n: seconds });
  return <span className={seconds < 60 ? "text-stage" : undefined}>{t("status.locks_in", { left })}</span>;
}

export function StatusBar() {
  const t = useT();
  const status = useStore((s) => s.status);
  const conflicts = useStore((s) => s.conflicts.length);
  const pending = useStore((s) => s.approvals.length);
  if (!status) return null;
  const item = "flex h-full shrink-0 items-center gap-1.5 whitespace-nowrap rounded-sm px-1.5 hover:text-text";
  return (
    <footer className="flex h-7 shrink-0 items-center gap-3 overflow-hidden border-t border-line bg-panel px-3 text-xs text-muted">
      <span className="flex shrink-0 items-center gap-1.5 whitespace-nowrap">
        {/* Слово уступает место отсчёту и кнопкам, когда окно узкое или масштаб крупный. */}
        <LockOpen className="size-3.5 text-dev" aria-hidden />
        <span className="sr-only lg:not-sr-only">{t("status.unlocked")}</span>
      </span>
      {status.locks_at && (
        <span className="min-w-0 truncate tabular-nums">
          <Countdown until={status.locks_at} />
        </span>
      )}
      <span className="flex-1" />
      {conflicts > 0 && (
        <button type="button" className={`${item} text-stage`} onClick={() => openDialog({ type: "conflicts" })}>
          <GitMerge className="size-3.5" aria-hidden />
          {t("status.conflicts", { n: conflicts })}
        </button>
      )}
      <span className="flex shrink-0 items-center gap-1.5 whitespace-nowrap" title={status.loaded_keys.map((k) => k.comment).join("\n")}>
        <KeyRound className="size-3.5" aria-hidden />
        {t("status.keys", { n: status.loaded_keys.length })}
      </span>
      <button type="button" className={item} onClick={() => navigate({ section: "agents" })}>
        <Bot className="size-3.5" aria-hidden />
        {t("status.agents", { n: status.active_agents })}
        {pending > 0 && <span className="text-stage">{t("status.pending", { n: pending })}</span>}
      </button>
    </footer>
  );
}
