import type { ReactNode } from "react";

export function Page({ title, text, actions, children }: { title: string; text?: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <>
      <header className="flex min-h-13 shrink-0 flex-wrap items-center gap-2 px-6 py-2.5">
        <div className="mr-auto min-w-0">
          <h1 className="text-xl font-semibold">{title}</h1>
          {text && <p className="text-sm text-faint">{text}</p>}
        </div>
        {actions}
      </header>
      <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-6 pb-6">{children}</div>
    </>
  );
}
