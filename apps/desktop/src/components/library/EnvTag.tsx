import { envOf, type Env } from "../../lib/browse";
import { useT } from "../../lib/i18n";
import type { EntryView } from "../../lib/types";
import { cx } from "../ui/controls";

export const ENV_TONE: Record<Env, string> = {
  prod: "bg-prod-soft text-prod",
  stage: "bg-stage-soft text-stage",
  dev: "bg-dev-soft text-dev",
  other: "bg-raised text-muted",
  none: "bg-raised text-muted",
};

export function EnvTag({ entry }: { entry: EntryView }) {
  const env = envOf(entry);
  if (env === "none") return null;
  return (
    <span className={cx("inline-flex h-5 max-w-24 shrink-0 items-center truncate rounded-sm px-1.5 text-xs font-semibold", ENV_TONE[env])}>
      {env === "other" ? entry.attrs.env : env === "prod" ? "Prod" : env === "stage" ? "Stage" : "Dev"}
    </span>
  );
}

export interface Availability {
  online: boolean;
  ms: number | null;
}

export function OnlineDot({ state, checking }: { state: Availability | undefined; checking: boolean }) {
  const t = useT();
  const label = checking
    ? t("online.checking")
    : !state
      ? t("online.unknown")
      : state.online
        ? t("online.yes", { ms: state.ms ?? 0 })
        : t("online.no");
  return (
    <span
      role="img"
      aria-label={label}
      title={label}
      className={cx(
        "inline-block size-2 shrink-0 rounded-full",
        checking ? "animate-pulse bg-edge" : !state ? "border border-edge" : state.online ? "bg-dev" : "bg-prod-strip",
      )}
    />
  );
}
