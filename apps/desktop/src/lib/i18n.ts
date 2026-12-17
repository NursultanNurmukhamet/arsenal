import en from "../locales/en.json";
import ru from "../locales/ru.json";
import { useStore } from "./store";

export type Key = keyof typeof ru;
type Message = string | Record<string, string>;
export type Params = Record<string, string | number>;

const tables: Record<"ru" | "en", Record<string, Message>> = { ru, en };
const plurals = { ru: new Intl.PluralRules("ru"), en: new Intl.PluralRules("en") };

export function has(key: string): key is Key {
  return key in ru;
}

export function translate(lang: "ru" | "en", key: Key, params: Params = {}): string {
  const message: Message = tables[lang][key] ?? ru[key];
  const text =
    typeof message === "string" ? message : (message[plurals[lang].select(Number(params.n ?? 0))] ?? message.many ?? message.other ?? "");
  return text.replace(/\{(\w+)\}/g, (_, name: string) => String(params[name] ?? ""));
}

export const lang = () => useStore.getState().settings.language;
/** Перевод вне компонентов. */
export const tr = (key: Key, params?: Params) => translate(lang(), key, params);

export function useT() {
  const language = useStore((s) => s.settings.language);
  return (key: Key, params?: Params) => translate(language, key, params);
}

export function formatDate(iso: string | null | undefined, withTime = false): string {
  if (!iso) return "";
  const options: Intl.DateTimeFormatOptions = { day: "numeric", month: "short", year: "numeric" };
  return new Intl.DateTimeFormat(lang(), withTime ? { ...options, hour: "2-digit", minute: "2-digit" } : options).format(new Date(iso));
}

export function formatTime(iso: string): string {
  return new Intl.DateTimeFormat(lang(), { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(new Date(iso));
}

const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["day", 86_400_000],
  ["hour", 3_600_000],
  ["minute", 60_000],
];

export function formatRelative(iso: string | number, now = Date.now()): string {
  const diff = new Date(iso).getTime() - now;
  const [unit, size] = UNITS.find(([, ms]) => Math.abs(diff) >= ms) ?? ["minute" as const, 60_000];
  return new Intl.RelativeTimeFormat(lang(), { numeric: "auto" }).format(Math.round(diff / size), unit);
}
