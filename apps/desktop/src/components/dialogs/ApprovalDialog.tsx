import { KeyRound, TriangleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { decide } from "../../lib/actions";
import { has, useT } from "../../lib/i18n";
import { set, useStore } from "../../lib/store";
import type { Approval } from "../../lib/types";
import { useFocusTrap } from "../ui/Modal";
import { Button, Notice, cx } from "../ui/controls";
import { ENV_TONE } from "../library/EnvTag";

/** Операция встроенного ssh-agent: ключом хочет воспользоваться локальная программа, а не агент ИИ. */
const KEY_USE = "key_use";
/** Пауза перед кнопками согласия: окно всплывает само, случайный клик не должен ничего разрешить. */
const ARM_MS = 600;
const HIDDEN_CHARS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;

function useNow() {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

export function ApprovalText({ approval }: { approval: Approval }) {
  const t = useT();
  const params = { agent: approval.agent_name, entry: approval.entry_title };
  if (approval.operation === KEY_USE) return <>{t("approval.key_use", params)}</>;
  const key = `approval.${approval.operation}`;
  return <>{has(key) ? t(key, params) : t("approval.other", { ...params, operation: approval.operation })}</>;
}

function Card({ approval, rest }: { approval: Approval; rest: number }) {
  const t = useT();
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const now = useNow();
  const snooze = () => set((s) => ({ snoozed: [...s.snoozed, approval.id] }));
  const ref = useFocusTrap(snooze, "container");
  const prod = approval.env.toLowerCase() === "prod";
  const tone = ENV_TONE[prod ? "prod" : approval.env === "stage" || approval.env === "dev" ? approval.env : "other"];
  const left = Math.max(0, Math.ceil((Date.parse(approval.expires) - now) / 1000));

  useEffect(() => {
    const timer = setTimeout(() => setArmed(true), ARM_MS);
    return () => clearTimeout(timer);
  }, []);

  const answer = async (decision: "once" | "session" | "deny") => {
    setBusy(true);
    await decide(approval.id, decision);
    setBusy(false);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim p-4">
      <div
        ref={ref}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="approval-title"
        aria-describedby="approval-text"
        tabIndex={-1}
        className={cx(
          "flex max-h-full w-full max-w-2xl animate-in flex-col overflow-hidden rounded-lg border-2 bg-surface shadow-(--shadow) outline-none",
          approval.dangerous || prod ? "border-prod-strip" : "border-line",
        )}
      >
        {prod && <div className="shrink-0 bg-danger px-5 py-1 text-xs font-semibold text-white">{t("prod.banner")}</div>}
        <div className="min-h-0 flex-1 overflow-y-auto p-5">
          <div className="flex items-center gap-2 text-sm text-muted">
            {approval.operation === KEY_USE && <KeyRound className="size-4" aria-hidden />}
            <span className="font-semibold text-text">{approval.agent_name}</span>
            {approval.env && <span className={cx("rounded-sm px-1.5 text-xs font-semibold leading-5", tone)}>{approval.env}</span>}
            <span className="ml-auto tabular-nums">{left > 0 ? t("approval.expires", { left: `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` }) : t("approval.expired")}</span>
          </div>
          <h2 id="approval-title" className="mt-2 text-lg font-semibold break-words">
            <ApprovalText approval={approval} />
          </h2>
          <pre
            id="approval-text"
            tabIndex={0}
            dir="ltr"
            style={{ unicodeBidi: "bidi-override" }}
            className={cx(
              "selectable mt-3 max-h-72 overflow-auto rounded-md border bg-panel p-3 font-mono text-base whitespace-pre-wrap break-all",
              approval.dangerous ? "border-prod-strip text-prod" : "border-line",
            )}
          >
            {approval.detail}
          </pre>
          {HIDDEN_CHARS.test(approval.detail) && (
            <Notice tone="warn" className="mt-3">
              {t("approval.hidden_chars")}
            </Notice>
          )}
          {approval.dangerous && (
            <Notice tone="danger" className="mt-3">
              <TriangleAlert className="mr-1.5 inline size-4 text-prod" aria-hidden />
              {t("approval.dangerous")}
            </Notice>
          )}
        </div>
        <footer className="flex shrink-0 flex-wrap items-center gap-2 border-t border-line px-5 py-3">
          <Button variant="ghost" onClick={snooze}>
            {t("approval.later")}
          </Button>
          {rest > 0 && <span className="text-sm text-faint">{t("approval.more", { n: rest })}</span>}
          <Button className="ml-auto" disabled={busy} onClick={() => void answer("deny")}>
            {t("approval.deny")}
          </Button>
          {approval.allow_session && !approval.dangerous && (
            <Button disabled={!armed || busy || left === 0} onClick={() => void answer("session")}>
              {t("approval.session")}
            </Button>
          )}
          <Button variant={approval.dangerous ? "danger" : "primary"} disabled={!armed || busy || left === 0} onClick={() => void answer("once")}>
            {t("approval.once")}
          </Button>
        </footer>
      </div>
    </div>
  );
}

export function ApprovalDialog() {
  const approvals = useStore((s) => s.approvals);
  const snoozed = useStore((s) => s.snoozed);
  const waiting = approvals.filter((a) => !snoozed.includes(a.id));
  const first = waiting[0];
  return first ? <Card key={first.id} approval={first} rest={waiting.length - 1} /> : null;
}
