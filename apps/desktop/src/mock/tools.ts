import { ApiError } from "../lib/api";
import type { EntryView, HealthIssue, HealthReport, ImportPreview, ImportRow } from "../lib/types";
import type { Stored } from "./data";

const below = (n: number) => (crypto.getRandomValues(new Uint32Array(1))[0] ?? 0) % n;
const pick = (chars: string) => chars[below(chars.length)] ?? "";

const SETS = { lower: "abcdefghijklmnopqrstuvwxyz", upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", digits: "0123456789", symbols: "!@#$%^&*()-_=+[]{};:,.?/" };

export function generatePassword(p: Record<string, unknown>) {
  let chars = Object.entries(SETS).flatMap(([name, set]) => (p[name] ? [set] : [])).join("");
  if (p.exclude_ambiguous) chars = chars.replace(/[0O1lI|]/g, "");
  if (!chars) throw new ApiError("invalid", "не выбран ни один набор символов");
  const length = Number(p.length);
  return { value: Array.from({ length }, () => pick(chars)).join(""), bits: length * Math.log2(chars.length) };
}

export function passphrase(words: number, separator: string) {
  const word = () => Array.from({ length: 3 }, () => pick("bdfgklmnprstvz") + pick("aeiou")).join("");
  return { value: Array.from({ length: words }, word).join(separator), bits: words * 3 * Math.log2(70) };
}

export function randomToken(bytes: number) {
  const raw = String.fromCharCode(...crypto.getRandomValues(new Uint8Array(bytes)));
  return { value: btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, ""), bits: bytes * 8 };
}

export function strength(password: string) {
  const pool = Object.values(SETS).reduce((sum, set) => sum + ([...password].some((c) => set.includes(c)) ? set.length : 0), 0) || 40;
  const bits = Math.min(password.length, new Set(password).size * 1.6) * Math.log2(pool);
  return { bits, score: bits < 28 ? 0 : bits < 45 ? 1 : bits < 65 ? 2 : bits < 90 ? 3 : 4 };
}

const DAY = 86_400_000;
const WEIGHT = { critical: 12, warning: 5, advice: 2 };

export function healthReport(entries: Stored[]): HealthReport {
  const issues: HealthIssue[] = [];
  const live = entries.filter((e) => !e.view.trashed);
  const seen = new Map<string, number>();
  for (const { secrets } of live) if (secrets.Password) seen.set(secrets.Password, (seen.get(secrets.Password) ?? 0) + 1);
  for (const { view, secrets } of live) {
    const add = (level: HealthIssue["level"], code: string, message: string, fix: HealthIssue["fix"]) =>
      issues.push({ level, code, entry: view.id, title: view.title, message, fix });
    const password = secrets.Password;
    if (view.kind === "password" && password && password.length < 10) add("critical", "weak_password", "Слабый пароль", "new_password");
    if (password && (seen.get(password) ?? 0) > 1) add("warning", "reused_password", "Такой же пароль есть в другой записи", "new_password");
    if (view.attrs.algorithm === "ssh-rsa") add("critical", "weak_key", "RSA 2048 бит, рекомендуется не меньше 3072", "new_key");
    if (view.kind === "ssh_key" && !password) add("advice", "no_passphrase", "Ключ без парольной фразы", "edit");
    if (view.kind === "ssh_key" && Date.now() - Date.parse(view.created ?? "") > 365 * DAY) add("warning", "old_key", "Ключ старше года", "new_key");
    if (view.expires && Date.parse(view.expires) - Date.now() < 30 * DAY) add("warning", "expiring", "Срок действия скоро закончится", "edit");
  }
  return { score: Math.max(0, 100 - issues.reduce((sum, i) => sum + WEIGHT[i.level], 0)), issues };
}

export function importPreview(token: string, source: string, path: string, twin: string | null): ImportPreview {
  const row = (index: number, kind: ImportRow["kind"], title: string, username: string, host: string, secrets: string[], rest: Partial<ImportRow> = {}): ImportRow => ({
    index,
    kind,
    title,
    username,
    host,
    secrets,
    duplicate_of: null,
    error: null,
    ...rest,
  });
  const fromSsh = [
    row(0, "ssh_key", "id_ed25519", "", "", ["private_key"]),
    row(1, "ssh_key", "id_rsa_old", "", "", ["private_key"], { error: "Ключ зашифрован, нужна парольная фраза" }),
    row(2, "server", "web-1", "deploy", "10.0.1.11", [], { duplicate_of: twin }),
    row(3, "server", "backup-host", "root", "198.51.100.4", []),
  ];
  const fromFile = [
    row(0, "password", "Jira", "dev@example.net", "jira.example.net", ["Password"]),
    row(1, "password", "Docker Hub", "example", "hub.example.com", ["Password"]),
    row(2, "server", "web-1", "deploy", "10.0.1.11", ["Password"], { duplicate_of: twin }),
    row(3, "note", "Коды восстановления", "", "", ["Notes"]),
  ];
  const tabular = source === "csv" || source === "json" || (source === "auto" && /\.csv$/i.test(path));
  return {
    token,
    source: source === "auto" ? "csv" : source,
    columns: tabular ? ["Name", "Login", "Secret", "Address", "Comment"] : null,
    rows: source === "ssh_dir" ? fromSsh : fromFile,
    plaintext_source: !["kdbx", "ssh_dir", "known_hosts", "putty"].includes(source),
  };
}

const hosts = (entries: EntryView[]) => entries.filter((e) => e.kind === "server" && !e.trashed);

function ansibleGroups(entries: EntryView[]): Map<string, EntryView[]> {
  const groups = new Map<string, EntryView[]>();
  for (const e of hosts(entries))
    for (const name of (e.attrs.ansible_groups ?? "ungrouped").split(",").map((s) => s.trim())) groups.set(name, [...(groups.get(name) ?? []), e]);
  return groups;
}

const vars = (e: EntryView) => ({ ansible_host: e.attrs.host ?? "", ansible_user: e.username, ansible_port: Number(e.attrs.port ?? 22) });

export function inventory(entries: EntryView[]) {
  return {
    _meta: { hostvars: Object.fromEntries(hosts(entries).map((e) => [e.title, vars(e)])) },
    ...Object.fromEntries([...ansibleGroups(entries)].map(([name, list]) => [name, { hosts: list.map((e) => e.title) }])),
  };
}

export function inventoryYaml(entries: EntryView[]): string {
  const lines = ["all:", "  children:"];
  for (const [name, list] of ansibleGroups(entries)) {
    lines.push(`    ${name}:`, "      hosts:");
    for (const e of list) lines.push(`        ${e.title}:`, ...Object.entries(vars(e)).map(([k, v]) => `          ${k}: ${v}`));
  }
  return lines.join("\n");
}

// --- TOTP: тот же расчёт, что в ядре (RFC 6238), через WebCrypto ---

function base32(text: string): Uint8Array {
  const clean = text.replace(/[\s=-]/g, "").toUpperCase();
  if (!/^[A-Z2-7]+$/.test(clean)) throw new Error("секрет должен быть в base32: буквы A–Z и цифры 2–7");
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const c of clean) {
    buffer = (buffer << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  if (out.length < 10) throw new Error("секрет слишком короткий: нужно не меньше 16 символов base32");
  return new Uint8Array(out);
}

export function parseTotp(value: string) {
  const text = value.trim();
  if (!/^otpauth:\/\//i.test(text)) return { secret: base32(text), algorithm: "SHA1", digits: 6, period: 30, issuer: null as string | null, label: null as string | null };
  const url = new URL(text);
  if (url.host.toLowerCase() !== "totp") throw new Error("поддерживаются только коды по времени (totp)");
  const name = decodeURIComponent(url.pathname.slice(1));
  const [prefix, account] = name.includes(":") ? name.split(/:(.*)/s) : [null, name];
  const q = url.searchParams;
  const secret = q.get("secret");
  if (!secret) throw new Error("в ссылке нет секрета");
  const digits = Number(q.get("digits") ?? 6);
  const period = Number(q.get("period") ?? 30);
  const algorithm = (q.get("algorithm") ?? "SHA1").toUpperCase();
  if (!(digits >= 6 && digits <= 10)) throw new Error("длина кода от 6 до 10 цифр");
  if (!(period >= 1 && period <= 300)) throw new Error("период от 1 до 300 секунд");
  if (!["SHA1", "SHA256", "SHA512"].includes(algorithm)) throw new Error("неизвестный алгоритм, нужен SHA1, SHA256 или SHA512");
  return { secret: base32(secret), algorithm, digits, period, issuer: q.get("issuer") || prefix?.trim() || null, label: account?.trim() || null };
}

export async function totpCode(value: string, now = Date.now()) {
  const t = parseTotp(value);
  const unix = Math.floor(now / 1000);
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(Math.floor(unix / t.period)));
  const hash = t.algorithm.replace("SHA", "SHA-");
  const key = await crypto.subtle.importKey("raw", t.secret as BufferSource, { name: "HMAC", hash }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter.buffer));
  const at = mac[mac.length - 1]! & 0x0f;
  const bin = ((mac[at]! & 0x7f) << 24) | (mac[at + 1]! << 16) | (mac[at + 2]! << 8) | mac[at + 3]!;
  const code = String(bin % 10 ** t.digits).padStart(t.digits, "0");
  return { code, remaining: t.period - (unix % t.period), period: t.period, digits: t.digits, issuer: t.issuer, label: t.label, algorithm: t.algorithm };
}
