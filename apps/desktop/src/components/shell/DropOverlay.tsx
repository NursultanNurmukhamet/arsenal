import { FileDown } from "lucide-react";
import { useT } from "../../lib/i18n";
import { useStore } from "../../lib/store";

export function DropOverlay() {
  const t = useT();
  const dropping = useStore((s) => s.dropping);
  if (!dropping) return null;
  return (
    <div className="pointer-events-none fixed inset-0 z-50 bg-scrim p-6">
      <div className="flex h-full flex-col items-center justify-center gap-3 rounded-lg border-2 border-dashed border-accent bg-surface/90">
        <FileDown className="size-10 text-accent" strokeWidth={1.4} aria-hidden />
        <p className="text-lg font-semibold">{t("drop.title")}</p>
        <p className="text-muted">{t("drop.text")}</p>
      </div>
    </div>
  );
}
