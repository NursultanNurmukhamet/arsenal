import { X } from "lucide-react";
import { useEffect, useId, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useT } from "../../lib/i18n";
import { IconButton, cx } from "./controls";

const FOCUSABLE =
  'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])';

const stack: symbol[] = [];

/** Ловушка фокуса, Esc и возврат фокуса. Работает и для вложенных окон. */
export function useFocusTrap(onClose: (() => void) | undefined, initial: "first" | "container" = "first") {
  const ref = useRef<HTMLDivElement>(null);
  const close = useRef(onClose);
  useEffect(() => {
    close.current = onClose;
  });

  useEffect(() => {
    const box = ref.current;
    if (!box) return;
    const token = Symbol();
    stack.push(token);
    const before = document.activeElement;
    const visible = () => [...box.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.tabIndex >= 0);
    if (!box.contains(document.activeElement)) {
      const target =
        initial === "first" ? (box.querySelector<HTMLElement>("[data-autofocus]") ?? box.querySelector<HTMLElement>("input, select, textarea, [role=combobox]")) : null;
      (target ?? box).focus();
    }

    const onKey = (e: KeyboardEvent) => {
      if (stack.at(-1) !== token) return;
      if (e.key === "Escape" && close.current) {
        e.preventDefault();
        e.stopPropagation();
        close.current();
      }
      if (e.key !== "Tab") return;
      const items = visible();
      const [first, last] = [items[0], items.at(-1)];
      const active = document.activeElement;
      if (!first || !last) return e.preventDefault();
      if (!box.contains(active) || (e.shiftKey ? active === first || active === box : active === last)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("keydown", onKey, true);
      stack.splice(stack.indexOf(token), 1);
      if (before instanceof HTMLElement && before.isConnected) before.focus();
    };
  }, [initial]);
  return ref;
}

interface ModalProps {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  width?: "sm" | "md" | "lg";
  onSubmit?: () => void;
}

const WIDTHS = { sm: "max-w-md", md: "max-w-xl", lg: "max-w-3xl" };

export function Modal({ title, onClose, children, footer, width = "md", onSubmit }: ModalProps) {
  const t = useT();
  const id = useId();
  const ref = useFocusTrap(onClose);
  return createPortal(
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-scrim p-4"
      onMouseDown={(e) => e.target === e.currentTarget && e.preventDefault()}
    >
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={id}
        tabIndex={-1}
        className={cx("flex max-h-full w-full animate-in flex-col rounded-lg border border-line bg-surface shadow-(--shadow) outline-none", WIDTHS[width])}
      >
        <form
          className="flex min-h-0 flex-col"
          onSubmit={(e) => {
            e.preventDefault();
            onSubmit?.();
          }}
        >
          <header className="flex shrink-0 items-center justify-between gap-4 py-3 pl-5 pr-3">
            <h2 id={id} className="min-w-0 truncate text-lg font-semibold">
              {title}
            </h2>
            <IconButton icon={X} label={t("close")} onClick={onClose} />
          </header>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 pb-5 pt-1">{children}</div>
          {footer && <footer className="flex shrink-0 items-center justify-end gap-2 border-t border-line px-5 py-3">{footer}</footer>}
        </form>
      </div>
    </div>,
    document.body,
  );
}

export function Steps({ steps, current }: { steps: string[]; current: number }) {
  return (
    <ol className="mb-5 flex gap-2">
      {steps.map((step, i) => (
        <li key={step} aria-current={i === current ? "step" : undefined} className="min-w-0 flex-1">
          <div className={cx("h-0.5 rounded-full", i <= current ? "bg-accent" : "bg-line")} />
          <div className={cx("mt-1.5 truncate text-sm", i === current ? "text-text" : "text-faint")}>{`${i + 1}. ${step}`}</div>
        </li>
      ))}
    </ol>
  );
}
