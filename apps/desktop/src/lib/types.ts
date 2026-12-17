// Типы контракта из docs/api.md. Значений секретов здесь нет, кроме явных ответов на запрос.
export const KINDS = ["server", "ssh_key", "password", "token", "env", "note", "certificate", "vpn"] as const;
export type Kind = (typeof KINDS)[number];

export interface EntryView {
  id: string;
  kind: Kind;
  title: string;
  username: string;
  url: string;
  notes: string;
  tags: string[];
  group: string;
  favorite: boolean;
  color: string | null;
  expires: string | null;
  attrs: Record<string, string>;
  secrets: string[];
  attachments: string[];
  created: string | null;
  modified: string | null;
  history: number;
  trashed: boolean;
  last_used: string | null;
  uses: number;
}

export interface EntryPatch {
  title?: string;
  username?: string;
  url?: string;
  notes?: string;
  tags?: string[];
  favorite?: boolean;
  color?: string;
  expires?: string | null;
  attrs?: Record<string, string>;
  secrets?: Record<string, string>;
}

export interface Group {
  id: string;
  parent: string | null;
  name: string;
}

export interface LoadedKey {
  entry: string;
  comment: string;
  expires: string;
}

export interface Status {
  state: "no_vault" | "locked" | "unlocked";
  vault: string | null;
  name: string | null;
  label: string | null;
  org: string | null;
  recent: { path: string; name: string; label: string | null; org: string | null; quick_unlock: boolean }[];
  locks_at: string | null;
  loaded_keys: LoadedKey[];
  active_agents: number;
  quick_unlock_available: boolean;
  quick_unlock_reason: string | null;
  platform: "windows" | "macos" | "linux";
  version: string;
}

export interface Generated {
  value: string;
  bits: number;
}

export interface Strength {
  score: number;
  bits: number;
}

export interface KeyInfo {
  algorithm: string;
  bits: number | null;
  fingerprint: string;
  public_key: string;
  comment: string;
  encrypted: boolean;
  weakness: string | null;
}

export interface HostTrust {
  fingerprints: string[];
  known: boolean;
}

export interface TotpCode {
  code: string;
  remaining: number;
  period: number;
  digits: number;
}

export interface TotpPreview extends TotpCode {
  issuer: string | null;
  label: string | null;
  algorithm: string;
}

export interface VersionChange {
  field: string;
  secret: boolean;
  file?: boolean;
  /** Значение в версии; у секретов null. */
  before?: string | null;
  /** Значение сейчас; у секретов null. */
  after?: string | null;
  /** В версии поля не было. */
  added: boolean;
  /** Сейчас поля нет. */
  removed: boolean;
}

export interface HistoryItem {
  index: number;
  modified: string | null;
  changed: string[];
}

export interface ImportRow {
  index: number;
  kind: Kind;
  title: string;
  username: string;
  host: string;
  secrets: string[];
  duplicate_of: string | null;
  error: string | null;
}

export interface ImportPreview {
  token: string;
  source: string;
  columns: string[] | null;
  rows: ImportRow[];
  plaintext_source: boolean;
}

export type ImportAction = "add" | "skip" | "merge" | "copy";

export interface ImportResult {
  added: number;
  merged: number;
  skipped: number;
  errors: string[];
  undo: string;
}

export const OPERATIONS = ["list", "exec", "auth", "sign", "secret"] as const;
export type Operation = (typeof OPERATIONS)[number];
export type AgentState = "active" | "waiting" | "suspended" | "expired" | "revoked";

export interface Scope {
  ids: string[];
  groups: string[];
  tags: string[];
}

export interface AgentView {
  id: string;
  name: string;
  description: string;
  state: AgentState;
  created: string;
  expires: string;
  requests: number;
  read_only: boolean;
  scope: Scope;
  operations: Operation[];
  per_minute: number;
  max_output: number;
  timeout_secs: number;
}

export interface Approval {
  id: string;
  /** null у запросов встроенного ssh-agent. */
  agent: string | null;
  agent_name: string;
  entry: string | null;
  entry_title: string;
  env: string;
  operation: string;
  detail: string;
  dangerous: boolean;
  allow_session: boolean;
  created: string;
  expires: string;
}

export type IssueLevel = "critical" | "warning" | "advice";

export interface HealthIssue {
  level: IssueLevel;
  code: string;
  entry: string;
  title: string;
  message: string;
  fix: "new_key" | "new_password" | "edit" | null;
}

export interface HealthReport {
  score: number;
  issues: HealthIssue[];
}

export interface AuditEvent {
  seq: number;
  time: string;
  actor: string;
  action: string;
  entry: string | null;
  entry_title: string | null;
  detail: string;
  outcome: string;
  approved: boolean | null;
  /** Агент ИИ, если действие выполнил он. */
  agent?: string | null;
}

export interface Conflict {
  path: string;
  modified: string;
}

export interface SyncChange {
  entry: string;
  title: string;
  change: "added" | "updated" | "removed" | "conflict";
  fields: string[];
}

export type CardSize = "s" | "m" | "l";
export type ViewMode = "grid" | "list" | "compact";

export interface Settings {
  language: "ru" | "en";
  theme: "dark" | "light" | "system";
  zoom: number;
  animations: boolean;
  lock_minutes: number;
  lock_on_minimize: boolean;
  lock_on_os_lock: boolean;
  lock_on_network_loss: boolean;
  clipboard_seconds: number;
  reveal_seconds: number;
  key_minutes: number;
  terminal: string;
  backup_folder: string | null;
  backup_hours: number;
  backup_keep: number;
  mcp_enabled: boolean;
  mcp_port: number;
  autostart: boolean;
  start_hidden: boolean;
  block_screenshots: boolean;
  quick_unlock: boolean;
  confirm_key_use: boolean;
  cli_access: "ask" | "allow" | "off";
  hotkeys: Record<string, string>;
  card_size: CardSize;
  view: ViewMode;
}

export interface BackendEvent {
  type: string;
  to?: string;
}

export interface VaultInfo {
  cipher: string;
  /** null, если файл создан не на Argon2. */
  kdf: { memory_mib: number; iterations: number; parallelism: number } | null;
}

/** qr_svg содержит мастер-пароль: хранить только в состоянии окна печати. */
export interface RecoverySheet {
  name: string;
  path: string;
  keyfile: boolean;
  created: string;
  qr_svg: string;
}
