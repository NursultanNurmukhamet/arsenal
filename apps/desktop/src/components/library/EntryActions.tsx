import { Copy, KeyRound, MoreHorizontal, SquareTerminal, Unplug, type LucideIcon } from "lucide-react";
import { connect, copyValue, copySecret, loadKey, unloadKey } from "../../lib/actions";
import { useT } from "../../lib/i18n";
import type { EntryView } from "../../lib/types";
import { Button, IconButton, cx } from "../ui/controls";
import { keyOf, mainSecret } from "./entryMenu";

/** Главное значение записи для кнопки «Копировать». */
export function copyMain(e: EntryView) {
  if (e.kind === "server") return void copyValue(e.attrs.host ?? "");
  if (e.kind === "ssh_key") return void copyValue(e.attrs.public_key ?? "");
  const field = e.secrets.includes(mainSecret(e)) ? mainSecret(e) : e.secrets[0];
  if (field) void copySecret(e.id, field);
}

interface Props {
  entry: EntryView;
  loaded: boolean;
  compact: boolean;
  tabIndex: number;
  onMenu: (e: React.MouseEvent) => void;
  solid?: boolean;
}

export function EntryActions({ entry, loaded, compact, tabIndex, onMenu, solid }: Props) {
  const t = useT();
  const key = keyOf(entry);
  const back = solid ? "bg-surface text-text" : "";
  const main: { label: string; icon: LucideIcon; run: () => void } | null =
    entry.kind === "server" ? { label: t("connect"), icon: SquareTerminal, run: () => void connect(entry) } : null;
  return (
    <div
      className="flex items-center gap-1"
      onClick={(e) => e.stopPropagation()}
      onDoubleClick={(e) => e.stopPropagation()}
      onPointerDown={(e) => e.stopPropagation()}
    >
      {main && (
        <Button variant="primary" size={compact ? "sm" : "md"} icon={main.icon} tabIndex={tabIndex} onClick={main.run} className={cx("min-w-0", solid && "flex-1")}>
          <span className="truncate">{main.label}</span>
        </Button>
      )}
      {key && !compact && (
        <IconButton
          icon={loaded ? Unplug : KeyRound}
          label={t(loaded ? "key.unload" : "key.load")}
          tabIndex={tabIndex}
          className={back}
          onClick={() => void (loaded ? unloadKey(key) : loadKey(entry.id))}
        />
      )}
      {!compact && (entry.kind === "server" || entry.kind === "ssh_key" || entry.secrets.length > 0) && (
        <IconButton icon={Copy} label={t("copy")} tabIndex={tabIndex} className={back} onClick={() => copyMain(entry)} />
      )}
      <IconButton icon={MoreHorizontal} label={t("more")} tabIndex={tabIndex} className={cx(back, compact && "size-7")} onClick={onMenu} />
    </div>
  );
}
