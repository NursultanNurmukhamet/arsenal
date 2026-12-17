import { RotateCcw, Trash2 } from "lucide-react";
import { Button, Empty } from "../components/ui/controls";
import { restore } from "../lib/actions";
import { formatDate, useT } from "../lib/i18n";
import { KIND_ICON } from "../lib/schema";
import { openDialog, useStore } from "../lib/store";
import { Page } from "./Page";

export function Trash() {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const trashed = entries.filter((e) => e.trashed);
  return (
    <Page title={t("nav.trash")} text={t("trash.text")}>
      {trashed.length === 0 ? (
        <Empty icon={Trash2} title={t("trash.empty")} />
      ) : (
        <ul>
          {trashed.map((e) => {
            const Icon = KIND_ICON[e.kind];
            return (
              <li key={e.id} className="flex items-center gap-3 border-b border-line/60 py-2">
                <Icon className="size-4 shrink-0 text-faint" aria-label={t(`kind.${e.kind}`)} />
                <div className="min-w-0 flex-1">
                  <div className="truncate">{e.title}</div>
                  <div className="truncate text-sm text-faint">{[e.attrs.host || e.username || e.url, formatDate(e.modified)].filter(Boolean).join(", ")}</div>
                </div>
                <Button size="sm" icon={RotateCcw} onClick={() => void restore([e.id])}>
                  {t("restore")}
                </Button>
                <Button size="sm" variant="quiet_danger" onClick={() => openDialog({ type: "delete", id: e.id })}>
                  {t("delete.submit")}
                </Button>
              </li>
            );
          })}
        </ul>
      )}
    </Page>
  );
}
