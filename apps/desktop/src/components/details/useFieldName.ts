import { has, useT } from "../../lib/i18n";
import { secretLabel } from "../../lib/schema";

/** Стандартные поля KeePass называются иначе, чем в EntryView. */
const ALIASES: Record<string, string> = {
  Title: "title",
  UserName: "username",
  Password: "password",
  URL: "url",
  Notes: "notes",
  value: "token_value",
  type: "kind",
};

/** Имя поля из ядра (arsenal.host, UserName, env.PATH) на языке интерфейса. Свои поля остаются как есть. */
export function useFieldName() {
  const t = useT();
  return (raw: string) => {
    const name = raw.replace(/^(arsenal|attrs|secrets)\./, "");
    const key = `field.${ALIASES[name] ?? name}`;
    return has(key) ? t(key) : secretLabel(name);
  };
}
