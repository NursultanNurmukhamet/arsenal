import { useCallback, useEffect, useState } from "react";
import { attempt } from "./actions";
import { api } from "./api";
import { useStore } from "./store";

export interface Reveal {
  value: string | null;
  until: number;
  show: () => Promise<void>;
  hide: () => void;
  /** Продлить показ, пока пользователь правит значение. */
  keep: () => void;
  change: (value: string) => void;
}

/**
 * Значение секрета живёт только в состоянии компонента: стирается через reveal_seconds,
 * при размонтировании, смене записи и блокировке.
 */
export function useReveal(id: string, field: string): Reveal {
  const seconds = useStore((s) => s.settings.reveal_seconds);
  const unlocked = useStore((s) => s.status?.state === "unlocked");
  const [shown, setShown] = useState<{ value: string; key: string; until: number } | null>(null);
  const key = `${id}:${field}`;
  const hide = useCallback(() => setShown(null), []);

  useEffect(() => {
    if (!shown) return;
    const timer = setTimeout(hide, shown.until - Date.now());
    return () => clearTimeout(timer);
  }, [shown, hide]);

  useEffect(() => hide, [hide, key]);
  useEffect(() => {
    if (!unlocked) hide();
  }, [unlocked, hide]);

  const show = useCallback(async () => {
    const result = await attempt(() => api<{ value: string }>("entries.secret", { id, field }));
    if (result && useStore.getState().status?.state === "unlocked")
      setShown({ value: result.value, key: `${id}:${field}`, until: Date.now() + seconds * 1000 });
  }, [id, field, seconds]);

  const keep = useCallback(() => setShown((s) => s && { ...s, until: Date.now() + seconds * 1000 }), [seconds]);
  const change = useCallback(
    (value: string) => setShown((s) => s && { ...s, value, until: Date.now() + seconds * 1000 }),
    [seconds],
  );
  const visible = shown?.key === key ? shown : null;
  return { value: visible?.value ?? null, until: visible?.until ?? 0, show, hide, keep, change };
}
