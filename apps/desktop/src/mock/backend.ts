import { groupTree } from "../lib/browse";
import { ApiError, type Backend, type PickOptions } from "../lib/api";
import { DEFAULT_SETTINGS } from "../lib/store";
import type {
  AgentView,
  Approval,
  AuditEvent,
  BackendEvent,
  Conflict,
  EntryPatch,
  EntryView,
  Group,
  LoadedKey,
  Settings,
  Status,
  VersionChange,
} from "../lib/types";
import { ago, demoAgents, demoApprovals, demoAudit, demoVault, isKind, keyUseApproval, makeEntry, makeKey, manyServers, uid, type Stored } from "./data";
import { generatePassword, healthReport, totpCode, importPreview, inventory, inventoryYaml, passphrase, randomToken, strength } from "./tools";

type Params = Record<string, unknown>;
type Preview = ReturnType<typeof importPreview>;

const VAULT = "C:\\Users\\demo\\Documents\\Arsenal.kdbx";
const text = (p: Params, name: string) => (typeof p[name] === "string" ? p[name] : "");
const num = (p: Params, name: string, fallback: number) => (typeof p[name] === "number" ? p[name] : fallback);
const baseName = (path: string) => path.split(/[\\/]/).at(-1) ?? path;
const vaultName = (path: string) => baseName(path).replace(/\.kdbx$/, "");
const fail = (code: string, message: string): never => {
  throw new ApiError(code, message);
};

const OPEN_METHODS = new Set([
  "status",
  "vault.create",
  "vault.unlock",
  "vault.quick_unlock",
  "vault.forget",
  "vault.set_account",
  "vault.lock",
  "settings.get",
  "settings.set",
  "password.strength",
  "vault.kdf_benchmark",
  "vault.generate_keyfile",
]);

const SLOW: Record<string, number> = {
  "vault.unlock": 500,
  "vault.create": 700,
  "ssh.check": 500,
  "ssh.copy_id": 600,
  "rotate.start": 900,
  "rotate.finish": 500,
  "health.check_breaches": 700,
};

/** Бэкенд в памяти для разработки и тестов. В рабочую сборку не попадает. */
export class MockBackend implements Backend {
  private state: Status["state"];
  private path: string | null;
  private recent: Status["recent"];
  private entries: Stored[] = [];
  private groups: Group[] = [];
  private agents: AgentView[] = [];
  private approvals: Approval[] = [];
  private audit: AuditEvent[] = [];
  private loaded: LoadedKey[] = [];
  private conflicts: Conflict[] = [];
  private settings: Settings = { ...DEFAULT_SETTINGS, mcp_enabled: true, terminal: "wt", confirm_key_use: false };
  private whitelist = ["uptime", "df -h", "free -m", "docker ps", "systemctl status *", "journalctl -u * -n *"];
  private locksAt = 0;
  private kdf = { memory_mib: 128, iterations: 4, parallelism: 4 };
  private failures = 0;
  private throttledUntil = 0;
  private trusted = new Set<string>();
  private imports = new Map<string, Preview>();
  private undo = new Map<string, string[]>();
  private listeners: ((e: BackendEvent) => void)[] = [];
  private many: number;

  constructor(options: URLSearchParams = new URLSearchParams()) {
    const fresh = options.get("state") === "no_vault";
    this.many = Number(options.get("many") ?? 0);
    this.state = fresh ? "no_vault" : "locked";
    this.path = fresh ? null : VAULT;
    this.recent = fresh
      ? []
      : [
          { path: VAULT, name: "Arsenal", label: "Рабочая", org: "Acme", quick_unlock: true },
          { path: "D:\\Sync\\team.kdbx", name: "team", label: null, org: null, quick_unlock: false },
        ];
    const theme = options.get("theme");
    if (theme === "light" || theme === "system") this.settings.theme = theme;
    if (options.get("lang") === "en") this.settings.language = "en";
    if (options.has("zoom")) this.settings.zoom = Number(options.get("zoom"));
    if (options.has("unlocked")) this.open(VAULT, true);
  }

  // --- оболочка ---

  listen(fn: (e: BackendEvent) => void) {
    this.listeners.push(fn);
  }

  emit(type: string, to?: string) {
    const event: BackendEvent = to ? { type, to } : { type };
    for (const fn of this.listeners) setTimeout(() => fn(event), 0);
  }

  async pickOpen(o: PickOptions) {
    return o.directory ? "D:\\Backups\\Arsenal" : `C:\\Users\\demo\\Downloads\\export.${o.extensions?.[0] ?? "csv"}`;
  }

  async pickSave(o: PickOptions) {
    return `C:\\Users\\demo\\Documents\\${o.defaultPath ?? "file"}`;
  }

  onDrop(hover: (over: boolean) => void, drop: (paths: string[]) => void) {
    window.addEventListener("dragover", (e) => {
      e.preventDefault();
      if (e.dataTransfer?.types.includes("Files")) hover(true);
    });
    window.addEventListener("dragleave", (e) => e.relatedTarget === null && hover(false));
    window.addEventListener("drop", (e) => {
      e.preventDefault();
      hover(false);
      drop([...(e.dataTransfer?.files ?? [])].map((f) => `C:\\Users\\demo\\Desktop\\${f.name}`));
    });
  }

  async openUrl() {}

  async call(method: string, params: Params): Promise<unknown> {
    const handler = this.methods[method];
    if (!handler) return fail("unsupported", `Неизвестный метод ${method}`);
    if (this.state === "unlocked" && Date.now() > this.locksAt) this.lock("idle");
    if (this.state !== "unlocked" && !OPEN_METHODS.has(method)) return fail("locked", "Хранилище заблокировано");
    await new Promise((r) => setTimeout(r, SLOW[method] ?? 8));
    // Как и настоящий мост: ответ это копия, а не ссылка на внутренние данные.
    return structuredClone(await handler(params)) ?? null;
  }

  /** Для ручной проверки: запросы подтверждения приходят спустя паузу, как в жизни. */
  raiseApprovals() {
    const agent = this.agents[0];
    if (this.state !== "unlocked" || !agent) return;
    this.approvals = demoApprovals(agent, this.views());
    this.emit("approvals");
  }

  // --- состояние ---

  private views = () => this.entries.map((e) => e.view);

  private open(path: string, demo: boolean) {
    this.path = path;
    this.state = "unlocked";
    this.touch();
    if (this.groups.length) return;
    if (!demo) {
      this.groups = [{ id: uid(), parent: null, name: vaultName(path) }];
      return;
    }
    const vault = demoVault(vaultName(path));
    this.groups = vault.groups;
    this.entries = vault.entries;
    this.agents = demoAgents(vault.dev, this.views().filter((e) => e.title === "web-1").map((e) => e.id));
    this.audit = demoAudit(this.views(), this.agents);
    this.conflicts = [{ path: "C:\\Users\\demo\\Documents\\Arsenal.sync-conflict-20261214-201500-K7Q2.kdbx", modified: ago(5 * 3_600_000) }];
    if (this.many) this.entries.push(...manyServers(this.many, vault.groups.slice(1), vault.entries[0]?.view.id ?? ""));
  }

  private touch() {
    this.locksAt = Date.now() + this.settings.lock_minutes * 60_000;
  }

  private lock(reason = "owner") {
    this.log("lock", null, { detail: reason });
    this.state = "locked";
    this.loaded = [];
    this.emit("status");
  }

  private status = (): Status => {
    const unlocked = this.state === "unlocked";
    return {
      state: this.state,
      vault: this.path,
      name: this.recent.find((v) => v.path === this.path)?.name ?? null,
      label: this.recent.find((v) => v.path === this.path)?.label ?? null,
      org: this.recent.find((v) => v.path === this.path)?.org ?? null,
      recent: this.recent,
      locks_at: unlocked ? new Date(this.locksAt).toISOString() : null,
      loaded_keys: this.loaded,
      active_agents: unlocked ? this.agents.filter((a) => a.state === "active").length : 0,
      quick_unlock_available: true,
      quick_unlock_reason: null,
      platform: "windows",
      version: "0.1.0",
    };
  };

  private find(p: Params): Stored {
    return this.entries.find((e) => (p.id ? e.view.id === p.id : e.view.title === p.name)) ?? fail("not_found", "Запись не найдена");
  }

  private log(action: string, entry: EntryView | null, rest: Partial<AuditEvent> = {}) {
    this.audit.unshift({
      seq: (this.audit[0]?.seq ?? 0) + 1,
      time: ago(0),
      actor: "owner",
      agent: null,
      action,
      entry: entry?.id ?? null,
      entry_title: entry?.title ?? null,
      detail: "",
      outcome: "ok",
      approved: null,
      ...rest,
    });
    this.emit("audit");
  }

  private use(e: Stored, action: string) {
    e.view = { ...e.view, last_used: ago(0), uses: e.view.uses + 1 };
    this.log(action, e.view);
  }

  private patch(e: Stored, patch: EntryPatch): EntryView {
    const { attrs = {}, secrets = {}, color, ...plain } = patch;
    const changed = [...Object.keys(plain), ...(color === undefined ? [] : ["color"]), ...Object.keys(attrs), ...Object.keys(secrets)];
    e.versions.unshift({ view: e.view, secrets: { ...e.secrets }, changed });
    const filled = (bag: Record<string, string>) => Object.fromEntries(Object.entries(bag).filter(([, v]) => v !== ""));
    e.secrets = filled({ ...e.secrets, ...secrets });
    e.view = {
      ...e.view,
      ...plain,
      color: color === undefined ? e.view.color : color || null,
      attrs: filled({ ...e.view.attrs, ...attrs }),
      secrets: Object.keys(e.secrets).sort(),
      modified: ago(0),
      history: e.versions.length,
    };
    return e.view;
  }

  private change(p: Params, patch: Partial<EntryView>): EntryView {
    const e = this.find(p);
    e.view = { ...e.view, ...patch };
    return e.view;
  }

  private add(e: Stored): EntryView {
    this.entries.push(e);
    this.log("create", e.view);
    return e.view;
  }

  private place = (p: Params) => text(p, "group") || (this.groups[0]?.id ?? "");

  private unlock(p: Params): Status {
    const path = text(p, "path");
    const wait = Math.ceil((this.throttledUntil - Date.now()) / 1000);
    if (wait > 0) fail("throttled", `Слишком много попыток. Повторите через ${wait} с`);
    if (p.password === "wrong") {
      this.failures += 1;
      if (this.failures >= 3) this.throttledUntil = Date.now() + 2 ** this.failures * 1000;
      fail("wrong_key", "Неверный пароль или ключевой файл");
    }
    this.failures = 0;
    if (!this.recent.some((v) => v.path === path)) this.recent.unshift({ path, name: vaultName(path), label: null, org: null, quick_unlock: false });
    this.open(path, true);
    return this.status();
  }

  private requireTrust(id: string) {
    if (!this.trusted.has(id)) fail("unknown_host", "Ключ сервера ещё не подтверждён");
  }

  private applyImport(p: Params) {
    const preview = this.imports.get(text(p, "token")) ?? fail("invalid", "Предпросмотр устарел");
    const actions = new Map((p.rows as { index: number; action: string }[]).map((r) => [r.index, r.action]));
    const chosen = preview.rows.filter((r) => ["add", "copy"].includes(actions.get(r.index) ?? ""));
    const made = chosen.map((r) =>
      makeEntry(r.kind, this.place({}), {
        title: r.title,
        username: r.username,
        age: 0,
        values: Object.fromEntries(r.secrets.map((s) => [s, "mock-imported"])),
        attrs: r.host && r.kind === "server" ? { host: r.host } : {},
      }),
    );
    this.entries.push(...made);
    const undo = uid();
    this.undo.set(undo, made.map((e) => e.view.id));
    const merged = [...actions.values()].filter((a) => a === "merge").length;
    this.log("import", null, { detail: String(made.length) });
    return {
      added: made.length,
      merged,
      skipped: preview.rows.length - made.length - merged,
      errors: preview.rows.flatMap((r) => (r.error ? [`${r.title}: ${r.error}`] : [])),
      undo,
    };
  }

  private changeAgent(id: unknown, patch: Partial<AgentView>): AgentView {
    const old = this.agents.find((a) => a.id === id) ?? fail("not_found", "Агент не найден");
    const next = { ...old, ...patch };
    this.agents = this.agents.map((a) => (a === old ? next : a));
    this.emit("agents");
    return next;
  }

  private loadKey(p: Params): Status {
    const e = this.find(p);
    const key = e.view.kind === "ssh_key" ? e : this.find({ id: e.view.attrs.key });
    const expires = ago(-num(p, "minutes", this.settings.key_minutes) * 60_000);
    this.loaded = [...this.loaded.filter((k) => k.entry !== key.view.id), { entry: key.view.id, comment: key.view.title, expires }];
    this.use(key, "load_key");
    if (this.settings.confirm_key_use) {
      this.approvals = [...this.approvals, keyUseApproval(key.view)];
      this.emit("approvals");
    }
    return this.status();
  }

  // --- методы контракта ---

  private session: Record<string, (p: Params) => unknown> = {
    status: this.status,
    "vault.create": (p) => {
      const path = text(p, "path");
      this.recent.unshift({ path, name: vaultName(path), label: text(p, "name") || null, org: text(p, "org") || null, quick_unlock: false });
      this.open(path, false);
      return this.status();
    },
    "vault.unlock": (p) => this.unlock(p),
    "vault.quick_unlock": (p) => {
      this.open(text(p, "path"), true);
      return this.status();
    },
    "vault.lock": () => {
      this.lock();
      return this.status();
    },
    "vault.forget": (p) => {
      this.recent = this.recent.filter((v) => v.path !== p.path);
      this.path = this.recent[0]?.path ?? null;
      if (!this.path) this.state = "no_vault";
      return this.status();
    },
    "vault.set_account": (p) => {
      const account = this.recent.find((v) => v.path === text(p, "path"));
      if (account) {
        account.label = text(p, "name") || null;
        account.org = text(p, "org") || null;
      }
      return this.status();
    },
    "vault.change_password": (p) => {
      if (p.old === "wrong") fail("wrong_key", "Неверный текущий пароль");
      this.settings.quick_unlock = false;
    },
    "vault.kdf_benchmark": (p) => ({ ms: Math.round(num(p, "memory_mib", 64) * num(p, "iterations", 3) * 2.5) }),
    "vault.generate_keyfile": () => null,
    "vault.change_kdf": (p) => {
      this.kdf = { memory_mib: num(p, "memory_mib", 64), iterations: num(p, "iterations", 3), parallelism: num(p, "parallelism", 4) };
    },
    "vault.info": () => ({ cipher: "AES256", kdf: this.kdf }),
    "vault.recovery_sheet": (p) => {
      if (p.master_password === "wrong") fail("wrong_key", "Неверный мастер-пароль или ключевой файл");
      this.log("recovery_sheet", null);
      const cells = Array.from({ length: 441 }, (_, i) => (i * 7919) % 5 < 2 && `M${i % 21} ${Math.floor(i / 21)}h1v1h-1z`).filter(Boolean).join("");
      const qr_svg = `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" width="252" height="252" viewBox="0 0 21 21"><path fill="#fff" d="M0 0h21v21H0z"/><path d="${cells}"/></svg>`;
      return { name: baseName(this.path ?? ""), path: this.path, keyfile: Boolean(p.master_keyfile), created: ago(0), qr_svg };
    },
    "clipboard.copy": () => ({ clears_in: this.settings.clipboard_seconds }),
    activity: () => this.touch(),
    "settings.get": () => this.settings,
    "settings.set": (p) => (this.settings = { ...this.settings, ...p }),
    "terminals.list": () => [
      { id: "wt", name: "Windows Terminal" },
      { id: "powershell", name: "PowerShell" },
      { id: "cmd", name: "cmd" },
    ],
  };

  private records: Record<string, (p: Params) => unknown> = {
    "entries.list": () => this.views(),
    "entries.get": (p) => this.find(p).view,
    "entries.create": (p) => {
      if (!isKind(p.kind)) return fail("invalid", "Неизвестный тип записи");
      const e = makeEntry(p.kind, this.place(p), { title: "", age: 0 });
      this.patch(e, p.patch as EntryPatch);
      e.versions = [];
      e.view.history = 0;
      return this.add(e);
    },
    "vpn.import": (p) => {
      const name = text(p, "path").split(/[\\/]/).pop() ?? "vpn.conf";
      const openvpn = name.endsWith(".ovpn");
      const e = makeEntry("vpn", this.place(p), { title: "", age: 0 });
      this.patch(e, p.patch as EntryPatch);
      if (!e.view.title) e.view.title = name.replace(/\.(conf|ovpn)$/, "");
      e.view.attrs = { vpn_type: openvpn ? "OpenVPN" : "WireGuard", server: openvpn ? "vpn.example.org:1194" : "vpn.example.com:51820", ...e.view.attrs };
      e.secrets.config = openvpn ? "client\nremote vpn.example.org 1194\n" : "[Interface]\nPrivateKey = mock-private-key\n[Peer]\nEndpoint = vpn.example.com:51820\n";
      e.view.secrets = [...new Set([...e.view.secrets, "config"])].sort();
      return this.add(e);
    },
    "vpn.replace": (p) => {
      const e = this.find(p);
      e.secrets = { ...e.secrets, config: "[Interface]\nPrivateKey = mock-private-key-2\n" };
      e.view = { ...e.view, secrets: [...new Set([...e.view.secrets, "config"])].sort(), modified: ago(0) };
      return e.view;
    },
    "vpn.export": (p) => void this.use(this.find(p), "export_vpn"),
    "vpn.qr": (p) => {
      this.use(this.find(p), "read_secret");
      return { svg: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 21 21"><rect width="21" height="21" fill="#fff"/><path d="M1 1h7v7H1zM13 1h7v7h-7zM1 13h7v7H1zM10 10h2v2h-2z"/></svg>' };
    },
    "vpn.suggest_name": (p) => {
      const e = this.find(p);
      return { name: `${e.view.title || "vpn"}.${e.view.attrs.vpn_type === "OpenVPN" ? "ovpn" : "conf"}` };
    },
    "entries.update": (p) => {
      const view = this.patch(this.find(p), p.patch as EntryPatch);
      this.log("update", view);
      return view;
    },
    "entries.secret": (p) => {
      const e = this.find(p);
      const value = e.secrets[text(p, "field")];
      if (value === undefined && p.field !== "Notes") return fail("not_found", "Поле не найдено");
      this.use(e, "read_secret");
      return { value: value ?? "" };
    },
    "totp.code": async (p) => {
      const value = this.find(p).secrets.otp;
      if (value === undefined) return fail("not_found", "Поле не найдено");
      const { code, remaining, period, digits } = await totpCode(value);
      return { code, remaining, period, digits };
    },
    "totp.preview": async (p) => {
      try {
        return await totpCode(text(p, "value"));
      } catch (e) {
        return fail("invalid", (e as Error).message);
      }
    },
    "entries.copy": (p) => {
      this.use(this.find(p), "copy_secret");
      return { clears_in: this.settings.clipboard_seconds };
    },
    "entries.history": (p) => this.find(p).versions.map((v, index) => ({ index, modified: v.view.modified, changed: v.changed })),
    "entries.compare": (p) => {
      const e = this.find(p);
      const old = e.versions[num(p, "index", -1)] ?? fail("not_found", "Версия не найдена");
      const plain = (v: EntryView): Record<string, string> => ({
        Title: v.title,
        UserName: v.username,
        URL: v.url,
        Notes: v.notes,
        ...Object.fromEntries(Object.entries(v.attrs).map(([k, x]) => [`arsenal.${k}`, x])),
      });
      const [a, b] = [plain(old.view), plain(e.view)];
      const out: VersionChange[] = [];
      for (const field of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort())
        if ((a[field] ?? "") !== (b[field] ?? ""))
          out.push({ field: field.replace(/^arsenal\./, ""), secret: false, before: a[field] ?? "", after: b[field] ?? "", added: !a[field], removed: !b[field] });
      for (const field of [...new Set([...Object.keys(old.secrets), ...Object.keys(e.secrets)])].sort())
        if (old.secrets[field] !== e.secrets[field])
          out.push({ field, secret: true, before: null, after: null, added: !old.secrets[field], removed: !e.secrets[field] });
      return out;
    },
    "entries.restore_version": (p) => {
      const e = this.find(p);
      const version = e.versions[num(p, "index", -1)] ?? fail("not_found", "Версия не найдена");
      e.versions.unshift({ view: e.view, secrets: e.secrets, changed: version.changed });
      e.secrets = { ...version.secrets };
      e.view = { ...version.view, modified: ago(0), history: e.versions.length };
      return e.view;
    },
    "entries.trash": (p) => void this.log("trash", this.change(p, { trashed: true })),
    "entries.restore": (p) => void this.log("restore", this.change(p, { trashed: false })),
    "entries.delete": (p) => {
      const e = this.find(p);
      this.entries = this.entries.filter((x) => x !== e);
      this.log("delete", null, { entry_title: e.view.title });
    },
    "entries.move": (p) => void this.change(p, { group: text(p, "group") }),
    "entries.attach": (p) => this.change(p, { attachments: [...this.find(p).view.attachments, baseName(text(p, "path"))] }),
    "entries.detach": (p) => this.change(p, { attachments: this.find(p).view.attachments.filter((a) => a !== p.name) }),
    "entries.save_attachment": () => null,
    "groups.list": () => this.groups,
    "groups.create": (p) => {
      this.groups = [...this.groups, { id: uid(), parent: text(p, "parent") || (this.groups[0]?.id ?? null), name: text(p, "name") }];
      return this.groups;
    },
    "groups.move": (p) => {
      const root = this.groups.find((g) => g.parent === null)?.id ?? null;
      const target = text(p, "parent") || root;
      if (target && groupTree(this.groups, String(p.id)).has(target)) fail("invalid", "Группу нельзя перенести внутрь неё самой");
      return (this.groups = this.groups.map((g) => (g.id === p.id ? { ...g, parent: target } : g)));
    },
    "groups.rename": (p) => (this.groups = this.groups.map((g) => (g.id === p.id ? { ...g, name: text(p, "name") } : g))),
    "groups.delete": (p) => {
      if (this.entries.some((e) => e.view.group === p.id) || this.groups.some((g) => g.parent === p.id)) fail("invalid", "Группа не пуста");
      return (this.groups = this.groups.filter((g) => g.id !== p.id));
    },
    "generate.password": generatePassword,
    "generate.passphrase": (p) => passphrase(num(p, "words", 6), text(p, "separator")),
    "generate.token": (p) => randomToken(num(p, "bytes", 32)),
    "password.strength": (p) => strength(text(p, "password")),
    "keys.generate": (p) => {
      const pass = text(p, "passphrase");
      const algorithm = p.algorithm === "rsa4096" ? "ssh-rsa" : "ssh-ed25519";
      return this.add(makeKey(this.place(p), text(p, "title"), algorithm, text(p, "comment"), { age: 0, values: pass ? { Password: pass } : {} }));
    },
    "keys.import": (p) => {
      if (!text(p, "text").includes("PRIVATE KEY")) fail("invalid", "Это не похоже на приватный ключ");
      return this.add(makeKey(this.place(p), text(p, "title"), "ssh-ed25519", "imported", { age: 0 }));
    },
    "keys.inspect": (p) => {
      const { attrs, secrets } = this.find(p).view;
      const rsa = attrs.algorithm === "ssh-rsa";
      return {
        algorithm: attrs.algorithm,
        bits: rsa ? 2048 : null,
        fingerprint: attrs.fingerprint,
        public_key: attrs.public_key,
        comment: attrs.public_key?.split(" ")[2] ?? "",
        encrypted: secrets.includes("Password"),
        weakness: rsa ? "RSA 2048 бит, рекомендуется не меньше 3072" : null,
      };
    },
  };

  private ssh: Record<string, (p: Params) => unknown> = {
    "ssh.load_key": (p) => this.loadKey(p),
    "ssh.unload_key": (p) => {
      this.loaded = this.loaded.filter((k) => k.entry !== p.id);
      return this.status();
    },
    "ssh.command": (p) => {
      const { attrs, username } = this.find(p).view;
      const args = ["-p", attrs.port ?? "22", `${username}@${attrs.host}`];
      return { command: `ssh ${args.join(" ")}`, program: "ssh", args, agent: "\\\\.\\pipe\\arsenal-agent" };
    },
    "ssh.connect": (p) => {
      const e = this.find(p);
      if (e.view.attrs.key) this.loadKey({ id: e.view.attrs.key });
      this.use(e, "connect");
    },
    "ssh.check": (p) =>
      (p.ids as string[]).map((id, i) => {
        const online = this.find({ id }).view.title !== "stage-db";
        return { id, online, ms: online ? 12 + ((i * 13) % 70) : null };
      }),
    "ssh.config_preview": () => ({
      path: "C:\\Users\\demo\\.ssh\\config",
      diff: " Host *\n   ServerAliveInterval 30\n-Host old-web\n-  HostName 10.0.0.5\n+\n+# >>> arsenal >>>\n+Host web-1\n+  HostName 10.0.1.11\n+  User deploy\n+  ProxyJump bastion\n+# <<< arsenal <<<",
      text: "Host *\n  ServerAliveInterval 30\n",
    }),
    "ssh.config_apply": () => ({ backup: "C:\\Users\\demo\\.ssh\\config.bak" }),
    "ssh.copy_id": (p) => {
      this.requireTrust(text(p, "id"));
      return { output: "Ключ добавлен в ~/.ssh/authorized_keys" };
    },
    "ssh.trust_host": (p) => {
      const { id } = this.find(p).view;
      if (p.confirm === true) this.trusted.add(id);
      return {
        fingerprints: ["SHA256:MockHostEd25519kq8Tn2vYw5Rz7Lm3Px (ED25519)", "SHA256:MockHostEcdsaBv4Jd9Qs1Hf6Ga0Uc (ECDSA)"],
        known: this.trusted.has(id),
      };
    },
    "rotate.start": (p) => {
      const server = this.find({ id: p.server });
      this.requireTrust(server.view.id);
      const key = makeKey(server.view.group, `${server.view.title}-key`, p.algorithm === "rsa4096" ? "ssh-rsa" : "ssh-ed25519", "arsenal", { age: 0 });
      this.add(key);
      this.patch(server, { attrs: { key: key.view.id } });
      this.log("rotate_start", server.view);
      return { new_key: key.view.id, verified: true, output: "Новый ключ добавлен\nПроверка входа: успешно" };
    },
    "rotate.finish": (p) => {
      this.requireTrust(text(p, "server"));
      return { output: "Старый ключ удалён из authorized_keys" };
    },
    "ansible.inventory": () => inventory(this.views()),
    "ansible.preview": () => ({ yaml: inventoryYaml(this.views()), command: "ansible-playbook -i arsenal.yml site.yml" }),
  };

  private access: Record<string, (p: Params) => unknown> = {
    "agents.list": () => this.agents,
    "agents.create": ({ minutes, ...rest }) => {
      const fields = rest as Omit<AgentView, "id" | "state" | "created" | "expires" | "requests">;
      const agent: AgentView = { ...fields, id: uid(), state: "active", created: ago(0), expires: ago(-Number(minutes) * 60_000), requests: 0 };
      this.agents = [...this.agents, agent];
      this.emit("agents");
      const token = `ars_mock_${randomToken(24).value}`;
      const server = { type: "http", url: `http://127.0.0.1:${this.settings.mcp_port}/mcp`, headers: { Authorization: `Bearer ${token}` } };
      return { agent, token, config: JSON.stringify({ mcpServers: { arsenal: server } }, null, 2) };
    },
    "agents.revoke": (p) => this.changeAgent(p.id, { state: "revoked" }),
    "agents.extend": (p) => this.changeAgent(p.id, { expires: ago(-num(p, "minutes", 60) * 60_000) }),
    "agents.update": ({ id, ...patch }) => this.changeAgent(id, patch),
    "agents.emergency_stop": () => {
      this.agents = this.agents.map((a) => ({ ...a, state: "revoked" }));
      this.approvals = [];
      this.loaded = [];
      this.log("emergency_stop", null);
      this.emit("agents");
      return this.status();
    },
    "agents.approvals": () => this.approvals,
    "agents.decide": (p) => {
      const approval = this.approvals.find((a) => a.id === p.id) ?? fail("not_found", "Запрос уже закрыт");
      this.approvals = this.approvals.filter((a) => a !== approval);
      const approved = p.decision !== "deny";
      const entry = this.views().find((e) => e.id === approval.entry) ?? null;
      this.log(approval.operation, entry, { detail: approval.detail, outcome: approved ? "ok" : "denied", approved, ...(approval.agent && { agent: approval.agent, actor: approval.agent_name }) });
    },
    "agents.whitelist": () => this.whitelist,
    "agents.set_whitelist": (p) => (this.whitelist = p.rules as string[]),
  };

  private care: Record<string, (p: Params) => unknown> = {
    "import.preview": (p) => {
      const twin = this.views().find((e) => e.title === "web-1")?.id ?? null;
      const preview = importPreview(uid(), text(p, "source"), text(p, "path"), twin);
      this.imports.set(preview.token, preview);
      return preview;
    },
    "import.gitlab": (p) => {
      const preview = importPreview(uid(), "gitlab", text(p, "project"), null);
      this.imports.set(preview.token, preview);
      return preview;
    },
    "import.apply": (p) => this.applyImport(p),
    "import.undo": (p) => {
      const ids = this.undo.get(text(p, "undo")) ?? [];
      this.entries = this.entries.filter((e) => !ids.includes(e.view.id));
      return { removed: ids.length, kept: 0 };
    },
    "export.run": (p) => {
      if (p.master_password === "wrong") fail("wrong_key", "Неверный мастер-пароль");
      const scope = p.scope as { all?: true; group?: string; ids?: string[] };
      const live = this.views().filter((e) => !e.trashed);
      const count = scope.ids?.length ?? (scope.group ? live.filter((e) => groupTree(this.groups, scope.group ?? "").has(e.group)) : live).length;
      this.log("export", null, { detail: `${text(p, "format")}, ${count}` });
      return { path: p.path, count };
    },
    "health.report": () => healthReport(this.entries),
    "health.check_breaches": () => {
      const passwords = this.entries.filter((e) => e.secrets.Password && e.view.kind === "password" && !e.view.trashed);
      return { checked: passwords.length, breached: passwords.filter((e) => e.secrets.Password === "qwerty12").map((e) => e.view.id) };
    },
    "audit.list": (p) =>
      this.audit.filter((e) => e.seq < num(p, "before", Infinity) && (!p.agent || e.agent === p.agent)).slice(0, num(p, "limit", 100)),
    "audit.export": () => ({ count: this.audit.length }),
    "audit.verify": () => ({ ok: true, count: this.audit.length }),
    "sync.conflicts": () => this.conflicts,
    "sync.preview": () => {
      const [a, b, c] = this.views().filter((e) => e.kind === "server");
      if (!a || !b || !c) return [];
      return [
        { entry: a.id, title: a.title, change: "updated", fields: ["notes", "tags"] },
        { entry: b.id, title: b.title, change: "conflict", fields: ["Password", "host"] },
        { entry: uid(), title: "redis-stage", change: "added", fields: [] },
        { entry: c.id, title: c.title, change: "removed", fields: [] },
      ];
    },
    "sync.merge": (p) => {
      this.conflicts = this.conflicts.filter((c) => c.path !== p.path);
      this.emit("entries");
      return { changed: 4 };
    },
    "backup.list": () => [4, 3, 2].map((day) => ({ path: `D:\\Backups\\Arsenal\\Arsenal-2026121${day}-0300.kdbx` })),
    "backup.run": () => ({ path: "D:\\Backups\\Arsenal\\Arsenal-20261215-0300.kdbx" }),
    "backup.verify": (p) => (p.password === "wrong" ? fail("wrong_key", "Неверный пароль") : { entries: this.entries.length }),
  };

  private methods = { ...this.session, ...this.records, ...this.ssh, ...this.access, ...this.care };
}

export function createMockBackend(options: URLSearchParams): MockBackend {
  const backend = new MockBackend(options);
  if (options.has("approvals")) setTimeout(() => backend.raiseApprovals(), 1500);
  Object.assign(window, { arsenalMock: backend });
  return backend;
}
