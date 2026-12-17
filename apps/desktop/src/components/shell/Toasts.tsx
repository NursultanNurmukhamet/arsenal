import { CircleAlert, CircleCheck, Info, X } from "lucide-react";
import { useEffect } from "react";
import { useT } from "../../lib/i18n";
import { dismissToast, useStore, type Toast } from "../../lib/store";
import { Button, IconButton, cx } from "../ui/controls";

const ICONS = { info: Info, ok: CircleCheck, error: CircleAlert };
const TONES = { info: "text-muted", ok: "text-dev", error: "text-prod" };

function ToastItem({ toast }: { toast: Toast }) {
  const t = useT();
  useEffect(() => {
    const timer = setTimeout(() => dismissToast(toast.id), toast.ttl);
    return () => clearTimeout(timer);
  }, [toast]);
  const Icon = ICONS[toast.tone];
  return (
    <div
      role={toast.tone === "error" ? "alert" : "status"}
      className="pointer-events-auto flex w-full animate-in items-center gap-3 rounded-lg border border-line bg-surface py-2 pl-3.5 pr-2 shadow-(--shadow)"
    >
      <Icon className={cx("size-4 shrink-0", TONES[toast.tone])} aria-hidden />
      <span className="min-w-0 flex-1 break-words">{toast.text}</span>
      {toast.action && (
        <Button
          size="sm"
          onClick={() => {
            toast.action?.run();
            dismissToast(toast.id);
          }}
        >
          {toast.action.label}
        </Button>
      )}
      <IconButton icon={X} label={t("close")} className="size-7" onClick={() => dismissToast(toast.id)} />
    </div>
  );
}

export function Toasts() {
  const toasts = useStore((s) => s.toasts);
  return (
    <div className="pointer-events-none fixed bottom-11 left-1/2 z-60 flex w-[28rem] max-w-[calc(100vw-2rem)] -translate-x-1/2 flex-col gap-2">
      {toasts.map((item) => (
        <ToastItem key={item.id} toast={item} />
      ))}
    </div>
  );
}
