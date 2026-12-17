import { Component, type ReactNode } from "react";
import { tr } from "../../lib/i18n";
import { Button } from "../ui/controls";

/** Ошибка отрисовки не должна оставлять пустое окно. Текст ошибки не показывается и не пишется: в нём могут быть данные. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  override state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div role="alert" className="flex h-full flex-col items-center justify-center gap-4">
        <p>{tr("crash.text")}</p>
        <Button variant="primary" onClick={() => location.reload()}>
          {tr("crash.reload")}
        </Button>
      </div>
    );
  }
}
