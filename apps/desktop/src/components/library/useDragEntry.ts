import { useCallback } from "react";
import { moveTo } from "../../lib/actions";
import { get, setPrefs } from "../../lib/store";

const THRESHOLD = 6;

/**
 * Перетаскивание указателем, а не через HTML5 DnD: в окне Tauri его перехватывает приём файлов.
 * На группу слева: переместить запись. На другую карточку при ручной сортировке: поменять порядок.
 */
export function useDragEntry(order: () => string[]) {
  return useCallback(
    (e: React.PointerEvent, id: string) => {
      if (e.button !== 0 || e.pointerType === "touch") return;
      const start = { x: e.clientX, y: e.clientY };
      const source = e.currentTarget as HTMLElement;
      let over: HTMLElement | null = null;
      let dragging = false;

      const targetAt = (x: number, y: number) => {
        const el = document.elementFromPoint(x, y);
        const group = el?.closest<HTMLElement>("[data-group]");
        if (group) return group;
        const card = get().prefs.sort === "manual" ? el?.closest<HTMLElement>("[data-entry]") : null;
        return card && card !== source ? card : null;
      };
      const mark = (el: HTMLElement | null) => {
        over?.removeAttribute("data-over");
        over = el;
        over?.setAttribute("data-over", "");
      };
      const onMove = (m: PointerEvent) => {
        if (!dragging && Math.hypot(m.clientX - start.x, m.clientY - start.y) < THRESHOLD) return;
        dragging = true;
        document.body.style.cursor = "grabbing";
        source.style.opacity = "0.5";
        mark(targetAt(m.clientX, m.clientY));
      };
      const finish = () => {
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", finish);
        document.body.style.cursor = "";
        source.style.opacity = "";
        mark(null);
      };
      const onUp = () => {
        const target = over;
        finish();
        if (!dragging) return;
        // Клик после перетаскивания не должен открывать запись.
        const swallow = (c: MouseEvent) => c.stopPropagation();
        window.addEventListener("click", swallow, true);
        setTimeout(() => window.removeEventListener("click", swallow, true), 0);
        const { group, entry } = target?.dataset ?? {};
        const marked = get().marked;
        if (group) void moveTo(marked.includes(id) ? marked : [id], group);
        else if (entry) reorder(order(), id, entry);
      };
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", finish);
    },
    [order],
  );
}

export function reorder(ids: string[], id: string, before: string) {
  const from = ids.indexOf(id);
  const to = ids.indexOf(before);
  const next = ids.filter((i) => i !== id);
  next.splice(next.indexOf(before) + (from !== -1 && from < to ? 1 : 0), 0, id);
  const rest = get().prefs.order.filter((i) => !next.includes(i));
  setPrefs({ order: [...next, ...rest] });
}

/** То же с клавиатуры: Alt и стрелки. */
export function nudge(ids: string[], id: string, step: 1 | -1) {
  const neighbour = ids[ids.indexOf(id) + step];
  if (neighbour) reorder(ids, id, neighbour);
}
