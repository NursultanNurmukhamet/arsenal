/** Поля, с которыми ядро умеет сопоставить столбец. Другие столбцы становятся секретными полями `secret.ИМЯ`. */
export const TARGETS = [
  "title",
  "username",
  "password",
  "url",
  "notes",
  "tags",
  "group",
  "host",
  "port",
  "expires",
  "otp",
  "private_key",
  "passphrase",
  "value",
] as const;
type Target = (typeof TARGETS)[number];

const NAMES: Record<Target, RegExp> = {
  title: /^(title|name|account|название|имя)$/,
  username: /^(username|user|login|user_name|login_name|логин|пользователь)$/,
  password: /^(password|pass|pwd|пароль)$/,
  url: /^(url|uri|website|web_site|site|сайт|адрес)$/,
  notes: /^(notes?|comments?|description|заметки|комментарий)$/,
  tags: /^(tags|labels|теги)$/,
  group: /^(group|folder|grouping|category|группа|папка)$/,
  host: /^(host|hostname|ip|ip_address|server|хост|сервер)$/,
  port: /^(port|порт)$/,
  expires: /^(expires|expiry|expiration)$/,
  otp: /^(totp|otp|otpauth)$/,
  private_key: /^(private_key|privatekey)$/,
  passphrase: /^passphrase$/,
  value: /^(token|api_key|value)$/,
};

/**
 * Повторяет догадку ядра, чтобы показать её до первой правки: ядро возвращает только имена столбцов.
 * Сопоставление отправляется целиком, потому что не упомянутые в нём столбцы ядро пропускает.
 */
export function guessMapping(columns: string[]): Record<string, string> {
  const used = new Set<string>();
  return Object.fromEntries(
    columns.filter(Boolean).map((column) => {
      const name = (column.split(".").at(-1) ?? column).toLowerCase().replace(/[ -]/g, "_");
      const target = TARGETS.find((t) => NAMES[t].test(name));
      if (!target || used.has(target)) return [column, `secret.${column}`];
      used.add(target);
      return [column, target];
    }),
  );
}
