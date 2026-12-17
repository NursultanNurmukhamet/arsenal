import { has, useT } from "../lib/i18n";
import { useStore } from "../lib/store";
import type { AuditEvent } from "../lib/types";

/** Подписи для журнала. Незнакомые имена действий показываются как есть. */
export function useAuditText() {
  const t = useT();
  const agents = useStore((s) => s.agents);
  return {
    actor: (e: AuditEvent) => {
      // Имя агенту даёт человек, но агент с именем owner не должен выглядеть как владелец.
      if (e.agent) return agents.find((a) => a.id === e.agent)?.name ?? e.actor;
      const key = `actor.${e.actor}`;
      return has(key) ? t(key) : e.actor;
    },
    action: (e: AuditEvent) => {
      const key = `event.${e.action}`;
      return has(key) ? t(key) : e.action;
    },
    /** Причина блокировки приходит кодом, остальные детали показываются как есть. */
    detail: (e: AuditEvent) => {
      const key = `lock_reason.${e.detail}`;
      return e.action === "lock" && has(key) ? t(key) : e.detail;
    },
    outcome: (e: AuditEvent) => {
      const exit = /^exit (-?\d+)$/.exec(e.outcome)?.[1];
      if (exit) return t("outcome.exit", { n: exit });
      const key = `outcome.${e.outcome}`;
      return has(key) ? t(key) : e.outcome;
    },
  };
}

export const isBad = (e: AuditEvent) => e.approved === false || /^(denied|error|timeout|exit)/.test(e.outcome);
