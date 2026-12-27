import { Braces, FileBadge, KeyRound, KeySquare, Network, Server, StickyNote, Ticket, type LucideIcon } from "lucide-react";
import type { Key } from "./i18n";
import type { EntryPatch, EntryView, Kind } from "./types";

export const KIND_ICON: Record<Kind, LucideIcon> = {
  server: Server,
  ssh_key: KeyRound,
  password: KeySquare,
  token: Ticket,
  env: Braces,
  note: StickyNote,
  certificate: FileBadge,
  vpn: Network,
};

/** Где лежит значение: в самой записи, в attrs или среди секретов. */
export type Source = "username" | "url" | `attr:${string}` | `secret:${string}`;

export interface FieldSpec {
  source: Source;
  label: Key;
  mono?: boolean;
  /** Подсказки для свободного ввода. */
  options?: string[];
  /** Ссылка на другую запись. */
  ref?: Kind;
  readonly?: boolean;
  multiline?: boolean;
  placeholder?: string;
}

const ENVS = ["prod", "stage", "dev"];
const SYSTEMS = ["Ubuntu", "Debian", "Rocky Linux", "AlmaLinux", "CentOS", "Alpine", "Arch", "FreeBSD", "Windows Server", "macOS"];
const PROVIDERS = ["AWS", "Azure", "GCP", "Hetzner", "DigitalOcean", "Yandex Cloud", "Selectel", "ps.kz", "Home"];

const PASSWORD: FieldSpec = { source: "secret:Password", label: "field.password", mono: true };

export const SCHEMA: Record<Kind, FieldSpec[]> = {
  server: [
    { source: "attr:host", label: "field.host", mono: true, placeholder: "10.0.0.12" },
    { source: "attr:port", label: "field.port", mono: true, placeholder: "22" },
    { source: "username", label: "field.username", mono: true, placeholder: "root" },
    PASSWORD,
    { source: "attr:env", label: "field.env", options: ENVS },
    { source: "attr:os", label: "field.os", options: SYSTEMS },
    { source: "attr:provider", label: "field.provider", options: PROVIDERS },
    { source: "attr:key", label: "field.key", ref: "ssh_key" },
    { source: "attr:jump", label: "field.jump", ref: "server" },
    { source: "attr:ansible_groups", label: "field.ansible_groups", mono: true, placeholder: "web, db" },
    { source: "attr:command", label: "field.command", mono: true, placeholder: "tmux attach" },
  ],
  ssh_key: [
    { source: "attr:algorithm", label: "field.algorithm", mono: true, readonly: true },
    { source: "attr:fingerprint", label: "field.fingerprint", mono: true, readonly: true },
    { source: "attr:public_key", label: "field.public_key", mono: true, readonly: true, multiline: true },
    { source: "secret:private_key", label: "field.private_key", mono: true, readonly: true, multiline: true },
    { source: "secret:Password", label: "field.passphrase", mono: true, readonly: true },
  ],
  password: [
    { source: "username", label: "field.login", mono: true },
    PASSWORD,
    { source: "url", label: "field.url", placeholder: "https://example.com" },
    { source: "attr:urls", label: "field.urls", mono: true, placeholder: "jira.example.com, wiki.example.com" },
  ],
  token: [
    { source: "attr:service", label: "field.service" },
    { source: "secret:value", label: "field.token_value", mono: true },
    { source: "url", label: "field.url" },
  ],
  env: [{ source: "url", label: "field.url" }],
  note: [],
  certificate: [PASSWORD, { source: "url", label: "field.url" }],
  vpn: [
    { source: "attr:vpn_type", label: "field.vpn_type", options: ["WireGuard", "OpenVPN", "IPsec", "L2TP"] },
    { source: "attr:server", label: "field.vpn_server", mono: true, placeholder: "vpn.example.com:51820" },
    { source: "username", label: "field.login", mono: true },
    PASSWORD,
    { source: "secret:config", label: "field.vpn_config", mono: true, multiline: true, readonly: true },
  ],
};

export const secretName = (source: Source) => (source.startsWith("secret:") ? source.slice(7) : null);

export function readField(e: EntryView, source: Source): string {
  if (source === "username" || source === "url") return e[source];
  return source.startsWith("attr:") ? (e.attrs[source.slice(5)] ?? "") : "";
}

export function toPatch(source: Source, value: string): EntryPatch {
  if (source === "username" || source === "url") return { [source]: value };
  const [bag, name] = [source.slice(0, source.indexOf(":")), source.slice(source.indexOf(":") + 1)];
  return bag === "attr" ? { attrs: { [name]: value } } : { secrets: { [name]: value } };
}

const INTERNAL = new Set(["ai", "cover"]);

/** Поля записи, которых нет в схеме: их добавил пользователь или другой менеджер. */
export function customFields(e: EntryView): { attrs: string[]; secrets: string[] } {
  const known = new Set<string>(SCHEMA[e.kind].map((f) => f.source));
  return {
    attrs: Object.keys(e.attrs).filter((name) => !known.has(`attr:${name}`) && !INTERNAL.has(name)),
    secrets: e.secrets.filter((name) => !known.has(`secret:${name}`) && name !== "otp" && !(e.kind === "note" && name === "Notes")),
  };
}

export const secretLabel = (name: string) => name.replace(/^env\./, "");
