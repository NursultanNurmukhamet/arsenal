import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { ErrorBoundary } from "./components/shell/ErrorBoundary";
import { start } from "./lib/actions";
import { initBackend } from "./lib/api";
import { tr } from "./lib/i18n";
import "./styles.css";

const root = document.getElementById("root") as HTMLElement;

// Обычное меню браузера в окне приложения не нужно, кроме полей ввода.
window.addEventListener("contextmenu", (e) => {
  if (!(e.target instanceof Element) || !e.target.closest("input, textarea, .selectable")) e.preventDefault();
});

if (await initBackend()) {
  createRoot(root).render(
    <StrictMode>
      <ErrorBoundary>
        <App />
      </ErrorBoundary>
    </StrictMode>,
  );
  await start();
} else {
  root.textContent = tr("err.no_backend");
}
