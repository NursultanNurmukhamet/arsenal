// Демонстрационные данные. Все значения выдуманы, адреса из документационных диапазонов.
import { KINDS, type AgentView, type Approval, type AuditEvent, type EntryView, type Group, type Kind } from "../lib/types";

const DAY = 86_400_000;
export const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

let counter = 0;
export const uid = () => `00000000-0000-4000-8000-${(++counter).toString(16).padStart(12, "0")}`;

export interface Stored {
  view: EntryView;
  secrets: Record<string, string>;
  versions: { view: EntryView; secrets: Record<string, string>; changed: string[] }[];
}

type Seed = Partial<Omit<EntryView, "id" | "kind">> & { title: string; values?: Record<string, string>; age?: number; usedHours?: number };

export function makeEntry(kind: Kind, group: string, { values = {}, age = 90, usedHours, ...rest }: Seed): Stored {
  return {
    secrets: values,
    versions: [],
    view: {
      id: uid(),
      kind,
      username: "",
      url: "",
      notes: "",
      tags: [],
      group,
      favorite: false,
      color: null,
      expires: null,
      attrs: {},
      secrets: Object.keys(values).sort(),
      attachments: [],
      created: ago(age * DAY),
      modified: ago((age / 3) * DAY),
      history: 0,
      trashed: false,
      last_used: usedHours === undefined ? null : ago(usedHours * 3_600_000),
      uses: usedHours === undefined ? 0 : Math.max(1, Math.round(400 / (usedHours + 4))),
      ...rest,
    },
  };
}

const pem = (name: string) => `-----BEGIN OPENSSH PRIVATE KEY-----\nMOCK-${name}-NOT-A-REAL-KEY\n-----END OPENSSH PRIVATE KEY-----`;

export function makeKey(group: string, title: string, algorithm: string, comment: string, extra: Partial<Seed> = {}): Stored {
  const mark = title.replace(/\W/g, "").padEnd(12, "x").slice(0, 12);
  return makeEntry("ssh_key", group, {
    title,
    attrs: {
      algorithm,
      public_key: `${algorithm} AAAAC3NzaC1lZDI1NTE5AAAAIMock${mark}0000000000000000000000000 ${comment}`,
      fingerprint: `SHA256:${mark}Mock7hQ2vT9sKpW4nXcR1bZ8`,
    },
    ...extra,
    values: { private_key: pem(title), ...extra.values },
  });
}

export function demoVault(name: string) {
  const root: Group = { id: uid(), parent: null, name };
  const group = (title: string, parent = root.id): Group => ({ id: uid(), parent, name: title });
  const work = group("Работа");
  const prod = group("Production", work.id);
  const stage = group("Stage", work.id);
  const dev = group("Dev", work.id);
  const home = group("Домашняя сеть");
  const personal = group("Личное");
  const groups = [root, work, prod, stage, dev, home, personal];

  const main = makeKey(work.id, "deploy-ed25519", "ssh-ed25519", "deploy@arsenal", { age: 120, usedHours: 1, values: { Password: "mock-passphrase-1" } });
  const legacy = makeKey(work.id, "legacy-rsa", "ssh-rsa", "admin@old-laptop", { age: 1480, usedHours: 300 });
  const homeKey = makeKey(home.id, "homelab", "ssh-ed25519", "me@home", { age: 500, usedHours: 20 });

  const server = (g: Group, title: string, host: string, env: string, os: string, provider: string, seed: Partial<Seed> = {}) =>
    makeEntry("server", g.id, {
      title,
      username: "deploy",
      ...seed,
      attrs: { host, port: "22", ...(env && { env }), os, provider, key: main.view.id, ...seed.attrs },
    });

  const bastion = server(prod, "bastion", "203.0.113.10", "prod", "Debian", "Hetzner", { tags: ["bastion"], usedHours: 3, favorite: true });
  const jump = { jump: bastion.view.id };
  const servers = [
    bastion,
    server(prod, "web-1", "10.0.1.11", "prod", "Ubuntu", "Hetzner", {
      tags: ["web", "nginx"],
      favorite: true,
      usedHours: 2,
      attrs: { ...jump, ansible_groups: "web", ai: "always" },
      notes: "Основной веб-сервер. Перед перезапуском nginx снять с балансировщика.",
    }),
    server(prod, "web-2", "10.0.1.12", "prod", "Ubuntu", "Hetzner", { tags: ["web", "nginx"], usedHours: 26, attrs: { ...jump, ansible_groups: "web" } }),
    server(prod, "postgres-prod", "10.0.1.20", "prod", "Rocky Linux", "Hetzner", {
      tags: ["db", "postgres"],
      usedHours: 50,
      attrs: { ...jump, ansible_groups: "db", key: legacy.view.id },
      values: { Password: "mock-db-root" },
    }),
    server(stage, "stage-app", "stage.example.net", "stage", "Ubuntu", "DigitalOcean", { tags: ["web"], usedHours: 8, attrs: { ansible_groups: "web", ai: "session" } }),
    server(stage, "stage-db", "10.1.0.20", "stage", "Debian", "DigitalOcean", { tags: ["db"], usedHours: 190, attrs: { ansible_groups: "db" } }),
    server(dev, "dev-1", "10.2.0.11", "dev", "Ubuntu", "Yandex Cloud", { tags: ["docker"], usedHours: 5, attrs: { ai: "auto", ansible_groups: "dev" } }),
    server(dev, "ci-runner", "10.2.0.30", "dev", "Debian", "Yandex Cloud", { tags: ["ci", "docker"], usedHours: 70, attrs: { ai: "auto", ansible_groups: "dev" } }),
    server(dev, "gitlab", "git.example.net", "dev", "Ubuntu", "AWS", { tags: ["ci"], url: "https://git.example.net", usedHours: 30, attrs: { command: "tmux attach || tmux" } }),
    server(home, "nas", "192.168.1.10", "", "Debian", "Home", { username: "me", tags: ["дом"], favorite: true, usedHours: 20, attrs: { key: homeKey.view.id } }),
    server(home, "proxmox", "192.168.1.2", "", "Debian", "Home", { username: "root", tags: ["дом"], usedHours: 400, attrs: { key: homeKey.view.id, port: "2222" } }),
    server(work, "monitoring", "203.0.113.77", "shared", "Alpine", "Hetzner", { tags: ["grafana"], usedHours: 12 }),
  ];

  const others = [
    makeEntry("password", work.id, { title: "Grafana", username: "admin", url: "https://grafana.example.net", tags: ["grafana"], usedHours: 12, values: { Password: "mock-grafana", otp: "otpauth://totp/Grafana:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Grafana" } }),
    makeEntry("password", work.id, { title: "Консоль Hetzner", username: "ops@example.net", url: "https://console.example.net", favorite: true, usedHours: 90, values: { Password: "qwerty12", Recovery: "mock-recovery-codes", otp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" } }),
    makeEntry("vpn", work.id, {
      title: "Офис, Алматы",
      attrs: { vpn_type: "WireGuard", server: "vpn.example.com:51820" },
      usedHours: 30,
      values: { config: "[Interface]\nPrivateKey = mock-wg-private-key\nAddress = 10.8.0.2/32\n\n[Peer]\nPublicKey = mock-peer\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n" },
    }),
    makeEntry("password", personal.id, { title: "Почта", username: "me@example.org", url: "https://mail.example.org", usedHours: 40, values: { Password: "qwerty12" } }),
    makeEntry("password", work.id, { title: "ansible-vault", usedHours: 60, tags: ["ansible"], values: { Password: "mock-vault-password" } }),
    makeEntry("token", work.id, { title: "GitLab API", expires: ago(-12 * DAY), usedHours: 6, attrs: { service: "GitLab" }, tags: ["ci"], values: { value: "mock-token-gitlab" } }),
    makeEntry("token", work.id, { title: "Cloudflare DNS", expires: ago(-200 * DAY), attrs: { service: "Cloudflare", zone: "example.net" }, values: { value: "mock-token-cf" } }),
    makeEntry("env", dev.id, {
      title: "billing .env",
      tags: ["docker"],
      usedHours: 100,
      values: { "env.DATABASE_URL": "postgres://mock", "env.REDIS_URL": "redis://mock", "env.STRIPE_KEY": "mock-stripe" },
    }),
    makeEntry("note", work.id, { title: "План аварийного восстановления", values: { Notes: "1. Поднять базу из копии.\n2. Переключить DNS.\n3. Проверить мониторинг." } }),
    makeEntry("certificate", prod.id, {
      title: "*.example.net",
      expires: ago(-21 * DAY),
      age: 340,
      attachments: ["example.net.pfx"],
      values: { Password: "mock-cert-password" },
    }),
    makeEntry("password", personal.id, { title: "Старый хостинг", username: "me", url: "https://hosting.example.org", trashed: true, values: { Password: "mock-old" } }),
  ];
  return { groups, entries: [main, legacy, homeKey, ...servers, ...others], dev: dev.id };
}

export function manyServers(count: number, groups: Group[], key: string): Stored[] {
  const envs = ["prod", "stage", "dev", ""];
  const systems = ["Ubuntu", "Debian", "Rocky Linux", "Alpine"];
  const providers = ["AWS", "Hetzner", "GCP", "Azure", "Home", "Selectel"];
  const roles = ["web", "db", "cache", "queue", "worker"];
  const pick = <T,>(list: T[], i: number): T => list[i % list.length] as T;
  return Array.from({ length: count }, (_, i) =>
    makeEntry("server", pick(groups, i).id, {
      title: `${pick(roles, i)}-${i + 1}`,
      username: "deploy",
      tags: [pick(roles, i)],
      favorite: i % 211 === 0,
      usedHours: i % 9 === 0 ? i : undefined,
      attrs: { host: `10.${(i >> 8) % 256}.${i % 256}.10`, port: "22", env: pick(envs, i + (i >> 3)), os: pick(systems, i), provider: pick(providers, i >> 1), key },
    }),
  );
}

export function demoAgents(dev: string, servers: string[]): AgentView[] {
  const base = { per_minute: 30, max_output: 65536, timeout_secs: 60 };
  return [
    {
      ...base,
      id: uid(),
      name: "Claude Code",
      description: "Отладка на dev-серверах",
      state: "active",
      created: ago(40 * 60_000),
      expires: ago(-80 * 60_000),
      requests: 37,
      read_only: false,
      scope: { ids: servers, groups: [dev], tags: [] },
      operations: ["list", "exec"],
    },
    {
      ...base,
      id: uid(),
      name: "Отчёт по дискам",
      description: "Ежедневная проверка свободного места",
      state: "waiting",
      created: ago(3 * DAY),
      expires: ago(-4 * DAY),
      requests: 212,
      read_only: true,
      scope: { ids: [], groups: [], tags: ["docker", "db"] },
      operations: ["list", "exec"],
    },
    {
      ...base,
      id: uid(),
      name: "Старый токен CI",
      description: "",
      state: "revoked",
      created: ago(60 * DAY),
      expires: ago(30 * DAY),
      requests: 1804,
      read_only: false,
      scope: { ids: [], groups: [dev], tags: [] },
      operations: ["list", "exec", "sign"],
    },
  ];
}

export function demoApprovals(agent: AgentView, entries: EntryView[]): Approval[] {
  const web = entries.find((e) => e.title === "web-1");
  const dev = entries.find((e) => e.title === "dev-1");
  if (!web || !dev) return [];
  const common = { agent: agent.id, agent_name: agent.name, created: ago(0), expires: ago(-5 * 60_000) };
  return [
    { ...common, id: uid(), entry: web.id, entry_title: web.title, env: "prod", operation: "exec", detail: "systemctl restart nginx", dangerous: true, allow_session: false },
    { ...common, id: uid(), entry: dev.id, entry_title: dev.title, env: "dev", operation: "exec", detail: "docker compose logs --tail 200 api", dangerous: false, allow_session: true },
  ];
}

export function keyUseApproval(key: EntryView): Approval {
  return {
    id: uid(),
    agent: null,
    agent_name: "ssh-agent",
    entry: null,
    entry_title: key.title,
    env: "",
    operation: "key_use",
    detail: "Программа просит подписать вход этим ключом",
    dangerous: false,
    allow_session: false,
    created: ago(0),
    expires: ago(-60_000),
  };
}

export function demoAudit(entries: EntryView[], agents: AgentView[]): AuditEvent[] {
  const servers = entries.filter((e) => e.kind === "server");
  const commands = ["df -h", "uptime", "docker ps", "journalctl -u api -n 100", "cat /etc/os-release", "free -m"];
  const events: AuditEvent[] = [];
  for (let i = 0; i < 420; i++) {
    const entry = servers[(i * 7) % Math.max(1, servers.length)];
    const agent = agents[i % 2];
    const byAgent = i % 3 !== 0 && agent;
    const denied = i % 41 === 5;
    events.push({
      seq: 421 - i,
      time: ago(i * 47 * 60_000 + 90_000),
      agent: byAgent ? agent.id : null,
      actor: byAgent ? agent.name : i % 12 === 0 ? "cli" : "owner",
      action: byAgent ? "exec" : (["connect", "copy_secret", "update", "unlock"][(i / 3) % 4] ?? "connect"),
      entry: entry && (byAgent || (i / 3) % 4 !== 3) ? entry.id : null,
      entry_title: entry && (byAgent || (i / 3) % 4 !== 3) ? entry.title : null,
      detail: byAgent ? (commands[i % commands.length] ?? "") : "",
      outcome: denied ? "denied" : "ok",
      approved: byAgent ? (denied ? false : i % 5 === 0 ? true : null) : null,
    });
  }
  return events;
}

export const isKind = (value: unknown): value is Kind => KINDS.some((k) => k === value);
