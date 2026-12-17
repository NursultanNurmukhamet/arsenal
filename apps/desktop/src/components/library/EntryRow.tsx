import { Check, KeyRound, Star } from "lucide-react";
import { memo, useState } from "react";
import { envOf } from "../../lib/browse";
import { formatDate, formatRelative, useT } from "../../lib/i18n";
import { KIND_ICON } from "../../lib/schema";
import { cx } from "../ui/controls";
import { EnvTag, OnlineDot } from "./EnvTag";
import type { ItemProps } from "./EntryCard";
import { EntryActions } from "./EntryActions";
import { useEntryState } from "./useEntryState";

export const EntryRow = memo(function EntryRow({ entry, size, active, onMenu, compact }: ItemProps & { compact: boolean }) {
  const t = useT();
  const state = useEntryState(entry);
  // Кнопки появляются в DOM при первом наведении: при тысячах карточек это вдвое меньше узлов.
  const [touched, setTouched] = useState(false);
  const Icon = KIND_ICON[entry.kind];
  const prod = envOf(entry) === "prod";
  return (
    <div
      data-size={size}
      onPointerEnter={() => setTouched(true)}
      className={cx(
        "group/card relative flex h-full items-center gap-3 overflow-hidden rounded-md px-3 transition-colors duration-100",
        state.selected || state.marked ? "bg-accent-soft" : "hover:bg-surface",
      )}
    >
      {prod && <span className="absolute inset-y-1 left-0 w-1 rounded-full bg-prod-strip" aria-hidden />}
      {state.marked ? (
        <Check className="size-4 shrink-0 text-accent" strokeWidth={3} aria-label={t("marked")} />
      ) : (
        <Icon className="size-4 shrink-0 text-faint" aria-label={t(`kind.${entry.kind}`)} />
      )}
      {entry.kind === "server" && <OnlineDot state={state.online} checking={state.checking} />}
      <span className="flex w-[32%] min-w-28 shrink-0 items-center gap-2">
        <span className={cx("truncate", !compact && "font-semibold")}>{entry.title}</span>
        {entry.favorite && <Star className="size-3.5 shrink-0 text-stage" fill="currentColor" aria-label={t("nav.favorites")} />}
        {state.loaded && <KeyRound className="size-3.5 shrink-0 text-accent" aria-label={t("key.in_agent")} />}
      </span>
      <span className="min-w-0 flex-1 truncate font-mono text-xs text-faint">
        {[entry.username, entry.attrs.host || entry.url || entry.attrs.service].filter(Boolean).join(entry.attrs.host ? "@" : "  ")}
      </span>
      <span className="flex shrink-0 items-center gap-3 group-focus-within/card:hidden group-hover/card:hidden">
        <EnvTag entry={entry} />
        <span className="w-22 truncate text-right text-xs text-faint" title={entry.modified ? t("dates.modified", { date: formatDate(entry.modified, true) }) : undefined}>{entry.modified && formatRelative(entry.modified)}</span>
      </span>
      <span className="hidden shrink-0 group-focus-within/card:block group-hover/card:block">
        {(active || touched) && <EntryActions entry={entry} loaded={state.loaded} compact={compact} tabIndex={active ? 0 : -1} onMenu={(e) => onMenu(e, entry)} />}
      </span>
    </div>
  );
});
