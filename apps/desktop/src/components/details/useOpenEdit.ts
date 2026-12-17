import { useEffect, useRef } from "react";
import { openEdits } from "../../lib/actions";

/** Незаконченная правка сохранится перед блокировкой. Возвращает ссылку на свежую версию commit. */
export function useOpenEdit(commit: () => Promise<void>) {
  const latest = useRef(commit);
  useEffect(() => {
    latest.current = commit;
  });
  useEffect(() => {
    const run = () => latest.current();
    openEdits.add(run);
    return () => void openEdits.delete(run);
  }, []);
  return latest;
}
