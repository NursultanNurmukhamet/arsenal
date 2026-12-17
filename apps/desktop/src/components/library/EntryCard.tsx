import { Check, KeyRound, Star } from "lucide-react";
import { memo, useState } from "react";
import { toggleFavorite } from "../../lib/actions";
import { envOf } from "../../lib/browse";
import { useT } from "../../lib/i18n";
import type { CardSize, EntryView } from "../../lib/types";
import { cx } from "../ui/controls";
import { Cover } from "./Cover";
import { EnvTag, OnlineDot } from "./EnvTag";
import { EntryActions } from "./EntryActions";
import { useEntryState } from "./useEntryState";

export interface ItemProps {
  entry: EntryView;
  size: CardSize;
  active: boolean;
  onMenu: (e: React.MouseEvent, entry: EntryView) => void;
}

const COVER = { s: "h-12", m: "h-22", l: "h-34" };
const GLYPH = { s: "size-5", m: "size-7", l: "size-10" };

export const EntryCard = memo(function EntryCard({ entry, size, active, onMenu }: ItemProps) {
  const t = useT();
  const state = useEntryState(entry);
  // Кнопки появляются в DOM при первом наведении: при тысячах карточек это вдвое меньше узлов.
  const [touched, setTouched] = useState(false);
  const prod = envOf(entry) === "prod";
  const tabIndex = active ? 0 : -1;
  const subtitle = entry.attrs.host || entry.username || entry.url || t(`kind.${entry.kind}`);
  return (
    <div
      onPointerEnter={() => setTouched(true)}
      className={cx(
        "group/card relative flex h-full flex-col overflow-hidden rounded-lg border bg-surface transition-[border-color,box-shadow] duration-150",
        state.selected || state.marked
          ? "border-accent ring-1 ring-accent"
          : prod
            ? "border-prod-strip/45 hover:border-prod-strip"
            : "border-line hover:border-edge",
      )}
    >
      {prod && <div className="absolute inset-x-0 top-0 z-10 h-1 bg-prod-strip" aria-hidden />}
      <Cover entry={entry} className={COVER[size]} glyph={GLYPH[size]} />
      <div
        className={cx(
          "absolute inset-x-2 flex flex-col justify-end opacity-0 transition-opacity duration-100 group-hover/card:opacity-100 group-focus-within/card:opacity-100 in-focus-visible:opacity-100",
          size === "s" ? "top-2.5" : size === "m" ? "top-11" : "top-23",
        )}
      >
        {(active || touched) && <EntryActions entry={entry} loaded={state.loaded} compact={size === "s"} tabIndex={tabIndex} onMenu={(e) => onMenu(e, entry)} solid />}
      </div>
      {state.marked && (
        <span className="absolute left-2 top-2.5 z-10 flex size-5 items-center justify-center rounded-sm bg-accent text-on-accent">
          <Check className="size-3.5" strokeWidth={3} aria-label={t("marked")} />
        </span>
      )}
      <div className="flex min-h-0 flex-1 flex-col px-3 py-2">
        <div className="flex items-center gap-2">
          {entry.kind === "server" && <OnlineDot state={state.online} checking={state.checking} />}
          <span className="min-w-0 flex-1 truncate font-semibold" title={entry.title}>
            {entry.title}
          </span>
          <button
            type="button"
            tabIndex={tabIndex}
            aria-label={t(entry.favorite ? "favorite.remove" : "favorite.add")}
            aria-pressed={entry.favorite}
            onPointerDown={(e) => e.stopPropagation()}
            onClick={(e) => {
              e.stopPropagation();
              void toggleFavorite(entry);
            }}
            className={cx(
              "-mr-1 flex size-6 shrink-0 items-center justify-center rounded-sm transition-opacity duration-100",
              entry.favorite
                ? "text-stage"
                : "text-faint opacity-0 hover:text-text focus-visible:opacity-100 group-hover/card:opacity-100",
            )}
          >
            <Star className="size-4" fill={entry.favorite ? "currentColor" : "none"} aria-hidden />
          </button>
        </div>
        <span className="truncate font-mono text-xs text-faint" title={subtitle}>
          {subtitle}
        </span>
        {size !== "s" && (
          <div className="mt-auto flex min-w-0 items-center gap-1.5 overflow-hidden">
            <EnvTag entry={entry} />
            {state.loaded && (
              <span className="inline-flex h-5 shrink-0 items-center gap-1 rounded-sm bg-accent-soft px-1.5 text-xs text-accent" title={t("key.in_agent")}>
                <KeyRound className="size-3" aria-hidden />
                {t("key.badge")}
              </span>
            )}
            {entry.tags.length > 0 && <span className="min-w-0 truncate text-xs text-faint">{entry.tags.join(", ")}</span>}
          </div>
        )}
        {size === "s" && state.loaded && <KeyRound className="absolute right-2 top-3 size-3.5 text-accent" aria-label={t("key.in_agent")} />}
      </div>
    </div>
  );
});
