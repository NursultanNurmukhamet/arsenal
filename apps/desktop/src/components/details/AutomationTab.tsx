import { Copy } from "lucide-react";
import { useEffect, useState } from "react";
import { copyValue, saveEntry } from "../../lib/actions";
import { api } from "../../lib/api";
import { groupTree } from "../../lib/browse";
import { formatRelative, useT } from "../../lib/i18n";
import { navigate, useStore } from "../../lib/store";
import type { AgentView, EntryView, Group } from "../../lib/types";
import { Code, IconButton, Notice, Select } from "../ui/controls";
import { AiGrants } from "./AiGrants";

export function inScope(agent: AgentView, e: EntryView, groups: Group[]): boolean {
  const { ids, groups: scoped, tags } = agent.scope;
  return ids.includes(e.id) || tags.some((tag) => e.tags.includes(tag)) || scoped.some((g) => groupTree(groups, g).has(e.group));
}

const LEVELS = ["auto", "session", "always"] as const;
type Level = (typeof LEVELS)[number];

/** Имена Ansible без кавычек и обратных слешей внутри строки. */
const quoted = (text: string) => text.replaceAll("\\", "\\\\").replaceAll("'", "\\'");

function lookupField(e: EntryView): string {
  const name = e.kind === "token" ? "value" : (e.secrets[0] ?? "password");
  return name === "Password" ? "password" : name;
}

function groupsOf(inventory: Record<string, unknown>, host: string): string[] {
  return Object.entries(inventory).flatMap(([name, body]) => {
    const hosts = typeof body === "object" && body !== null && "hosts" in body ? body.hosts : null;
    return name !== "all" && Array.isArray(hosts) && hosts.includes(host) ? [name] : [];
  });
}

function AnsibleUse({ entry }: { entry: EntryView }) {
  const t = useT();
  const [groups, setGroups] = useState<string[]>([]);
  const server = entry.kind === "server";
  useEffect(() => {
    if (!server) return;
    let live = true;
    api<Record<string, unknown>>("ansible.inventory").then(
      (inventory) => live && setGroups(groupsOf(inventory, entry.title)),
      () => live && setGroups([]),
    );
    return () => {
      live = false;
    };
  }, [server, entry]);
  const snippet = server
    ? `ansible '${quoted(entry.title)}' -m ping`
    : `{{ lookup('arsenal', '${quoted(entry.title)}', field='${quoted(lookupField(entry))}') }}`;
  return (
    <section>
      <h3 className="mb-1.5 font-semibold">Ansible</h3>
      {server && <p className="mb-2 text-muted">{groups.length ? t("automation.groups", { names: groups.join(", ") }) : t("automation.no_groups")}</p>}
      <div className="flex items-start gap-1">
        <Code className="min-w-0 flex-1 whitespace-pre-wrap break-all">{snippet}</Code>
        <IconButton icon={Copy} label={t("copy")} onClick={() => void copyValue(snippet)} />
      </div>
    </section>
  );
}

export function AutomationTab({ entry }: { entry: EntryView }) {
  const t = useT();
  const agents = useStore((s) => s.agents);
  const groups = useStore((s) => s.groups);
  const level: Level = LEVELS.find((l) => l === entry.attrs.ai) ?? "always";
  const allowed = agents.filter((a) => a.state !== "revoked" && a.state !== "expired" && inScope(a, entry, groups));
  return (
    <div className="space-y-6">
      <section>
        <h3 className="mb-1.5 font-semibold">{t("automation.agents")}</h3>
        {allowed.length === 0 && <p className="text-muted">{t("automation.agents_none")}</p>}
        {allowed.map((a) => (
          <button
            key={a.id}
            type="button"
            onClick={() => navigate({ section: "agents" })}
            className="-mx-2 block w-[calc(100%+1rem)] rounded-md px-2 py-1.5 text-left hover:bg-raised"
          >
            <span className="block truncate">{a.name}</span>
            <span className="block text-sm text-faint">
              {a.operations.map((o) => t(`op.${o}`)).join(", ")}
              {a.read_only && `, ${t("agent.read_only").toLowerCase()}`}. {t("agent.until", { when: formatRelative(a.expires) })}
            </span>
          </button>
        ))}
      </section>
      <section>
        <h3 className="mb-1.5 font-semibold">{t("automation.level")}</h3>
        <Select
          aria-label={t("automation.level")}
          value={level}
          onValue={(value) => void saveEntry(entry.id, { attrs: { ai: value } })}
          options={LEVELS.map((value) => ({ value, label: t(`level.${value}`) }))}
        />
        <p className="mt-1.5 text-sm text-faint">{t(`level.${level}.hint`)}</p>
        {level === "auto" && entry.attrs.env === "prod" && (
          <Notice tone="warn" className="mt-2">
            {t("level.auto.prod")}
          </Notice>
        )}
      </section>
      <AiGrants entry={entry} />
      <AnsibleUse entry={entry} />
    </div>
  );
}
