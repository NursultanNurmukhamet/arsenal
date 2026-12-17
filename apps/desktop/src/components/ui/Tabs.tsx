import { useId, type ReactNode } from "react";
import { cx } from "./controls";

interface TabsProps<T extends string> {
  tabs: { id: T; label: string }[];
  value: T;
  onValue: (id: T) => void;
  children: ReactNode;
  label: string;
}

export function Tabs<T extends string>({ tabs, value, onValue, children, label }: TabsProps<T>) {
  const id = useId();
  const move = (e: React.KeyboardEvent) => {
    const at = tabs.findIndex((tab) => tab.id === value);
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    const next = step && tabs[(at + step + tabs.length) % tabs.length];
    if (!next) return;
    e.preventDefault();
    onValue(next.id);
    document.getElementById(`${id}-${next.id}`)?.focus();
  };
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div role="tablist" aria-label={label} onKeyDown={move} className="flex shrink-0 gap-x-3 border-b border-line px-5">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            id={`${id}-${tab.id}`}
            type="button"
            role="tab"
            aria-selected={tab.id === value}
            aria-controls={`${id}-panel`}
            tabIndex={tab.id === value ? 0 : -1}
            onClick={() => onValue(tab.id)}
            className={cx(
              "-mb-px h-9 whitespace-nowrap border-b-2 text-sm transition-colors duration-100",
              tab.id === value ? "border-accent text-text" : "border-transparent text-faint hover:text-text",
            )}
          >
            {tab.label}
          </button>
        ))}
      </div>
      <div id={`${id}-panel`} role="tabpanel" aria-labelledby={`${id}-${value}`} className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
        {children}
      </div>
    </div>
  );
}
