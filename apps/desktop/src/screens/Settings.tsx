import { useEffect, useState, type ReactNode } from "react";
import { QuickUnlockToggle } from "../components/dialogs/VaultDialogs";
import { Button, Code, Field, Input, Notice, Select, Toggle, cx } from "../components/ui/controls";
import { attempt, copyValue, reportError, setSettings } from "../lib/actions";
import { api, native } from "../lib/api";
import { HOTKEYS, HOTKEY_IDS, comboOf, hotkey, isUsable, showCombo, type HotkeyId } from "../lib/hotkeys";
import { useT } from "../lib/i18n";
import { openDialog, setPrefs, toast, useStore } from "../lib/store";
import type { Settings } from "../lib/types";
import { checkForUpdate, runUpdate } from "../lib/updater";
import { Page } from "./Page";

const TABS = ["general", "security", "ssh", "backup", "agents", "browser", "hotkeys", "system"] as const;
type Tab = (typeof TABS)[number];

type NumberKey = { [K in keyof Settings]: Settings[K] extends number ? K : never }[keyof Settings];

function Section({ title, children }: { title?: string; children: ReactNode }) {
  return (
    <section className="mb-8 max-w-2xl">
      {title && <h2 className="mb-3 font-semibold">{title}</h2>}
      <div className="space-y-5">{children}</div>
    </section>
  );
}

function Line({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-6">
      <div className="min-w-0">
        <div>{label}</div>
        {hint && <div className="mt-0.5 text-sm break-words text-faint">{hint}</div>}
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  );
}

interface NumberLineProps {
  name: NumberKey;
  label: string;
  unit: string;
  min: number;
  max: number;
  hint?: string;
}

/** Сохраняется по blur и Enter: промежуточные цифры в настройки не уходят. */
function NumberLine({ name, label, unit, min, max, hint }: NumberLineProps) {
  const value = useStore((s) => s.settings[name]);
  const [draft, setDraft] = useState(String(value));
  useEffect(() => setDraft(String(value)), [value]);
  const commit = () => {
    const next = Math.round(Math.min(max, Math.max(min, Number(draft))));
    if (!draft || Number.isNaN(next)) return setDraft(String(value));
    setDraft(String(next));
    if (next !== value) void setSettings({ [name]: next });
  };
  return (
    <Line label={label} hint={hint}>
      <div className="flex items-center gap-2">
        <Input
          type="number"
          aria-label={label}
          min={min}
          max={max}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={commit}
          onKeyDown={(e) => e.key === "Enter" && commit()}
          className="w-24 text-right"
        />
        <span className="w-10 text-sm text-faint">{unit}</span>
      </div>
    </Line>
  );
}

type BooleanKey = { [K in keyof Settings]: Settings[K] extends boolean ? K : never }[keyof Settings];

function Switch({ name, label, hint }: { name: BooleanKey; label: string; hint?: string }) {
  const checked = useStore((s) => s.settings[name]);
  return <Toggle checked={checked} onChange={(on) => void setSettings({ [name]: on })} label={label} hint={hint} />;
}

const ZOOMS = [80, 90, 100, 110, 125, 150];

function General() {
  const t = useT();
  const s = useStore((st) => st.settings);
  const select = "w-48";
  return (
    <Section>
      <Line label={t("settings.language")}>
        <Select
          aria-label={t("settings.language")}
          className={select}
          value={s.language}
          onValue={(language) => void setSettings({ language })}
          options={[
            { value: "ru", label: "Русский" },
            { value: "en", label: "English" },
          ]}
        />
      </Line>
      <Line label={t("settings.theme")}>
        <Select
          aria-label={t("settings.theme")}
          className={select}
          value={s.theme}
          onValue={(theme) => void setSettings({ theme })}
          options={(["dark", "light", "system"] as const).map((value) => ({ value, label: t(`theme.${value}`) }))}
        />
      </Line>
      <Line label={t("settings.zoom")}>
        <Select
          aria-label={t("settings.zoom")}
          className={select}
          value={String(s.zoom)}
          onValue={(zoom) => void setSettings({ zoom: Number(zoom) })}
          options={[...new Set([...ZOOMS, s.zoom])].sort((a, b) => a - b).map((z) => ({ value: String(z), label: `${z}%` }))}
        />
      </Line>
      <Switch name="animations" label={t("settings.animations")} hint={t("settings.animations_hint")} />
    </Section>
  );
}

function Security() {
  const t = useT();
  return (
    <>
      <Section title={t("settings.locking")}>
        <NumberLine name="lock_minutes" label={t("settings.lock_minutes")} unit={t("unit.min")} min={1} max={1440} />
        <Switch name="lock_on_minimize" label={t("settings.lock_on_minimize")} />
        <Switch name="lock_on_os_lock" label={t("settings.lock_on_os_lock")} />
        <Switch name="lock_on_network_loss" label={t("settings.lock_on_network_loss")} hint={t("settings.lock_on_network_loss_hint")} />
        <QuickUnlockToggle />
      </Section>
      <Section title={t("settings.secrets")}>
        <NumberLine name="reveal_seconds" label={t("settings.reveal_seconds")} unit={t("unit.sec")} min={3} max={120} />
        <NumberLine name="clipboard_seconds" label={t("settings.clipboard_seconds")} unit={t("unit.sec")} min={5} max={300} />
        <Switch name="block_screenshots" label={t("settings.block_screenshots")} hint={t("settings.block_screenshots_hint")} />
      </Section>
      <Section title={t("settings.vault")}>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => openDialog({ type: "change_password" })}>{t("settings.change_password")}</Button>
          <Button onClick={() => openDialog({ type: "kdf" })}>{t("settings.kdf")}</Button>
          <Button onClick={() => openDialog({ type: "recovery" })}>{t("recovery.title")}</Button>
        </div>
      </Section>
    </>
  );
}

function Ssh() {
  const t = useT();
  const terminal = useStore((s) => s.settings.terminal);
  const cliAccess = useStore((s) => s.settings.cli_access);
  const autoCheck = useStore((s) => s.prefs.autoCheck);
  const [terminals, setTerminals] = useState<{ id: string; name: string }[]>([]);
  useEffect(() => {
    api<{ id: string; name: string }[]>("terminals.list").then(setTerminals, reportError);
  }, []);
  return (
    <>
      <Section>
        <Line label={t("settings.terminal")}>
          <Select
            aria-label={t("settings.terminal")}
            className="w-56"
            value={terminal}
            onValue={(value) => void setSettings({ terminal: value })}
            options={[{ value: "auto", label: t("settings.terminal_default") }, ...terminals.map((x) => ({ value: x.id, label: x.name }))]}
          />
        </Line>
        <NumberLine name="key_minutes" label={t("settings.key_minutes")} hint={t("settings.key_minutes_hint")} unit={t("unit.min")} min={1} max={43200} />
        <Switch name="confirm_key_use" label={t("settings.confirm_key_use")} hint={t("settings.confirm_key_use_hint")} />
        <Line label={t("settings.cli_access")} hint={t("settings.cli_access_hint")}>
          <Select
            aria-label={t("settings.cli_access")}
            className="w-56"
            value={cliAccess}
            onValue={(value) => void setSettings({ cli_access: value as "ask" | "allow" | "off" })}
            options={(["ask", "allow", "off"] as const).map((value) => ({ value, label: t(`cli_access.${value}`) }))}
          />
        </Line>
        <Toggle checked={autoCheck} onChange={(on) => setPrefs({ autoCheck: on })} label={t("settings.auto_check")} hint={t("settings.auto_check_hint")} />
      </Section>
      <Section title={t("settings.ssh_programs")}>
        <p className="text-sm text-muted">{t("settings.ssh_programs_text")}</p>
        <div>
          <Code>eval "$(arsenal agent-env)"</Code>
          <Button size="sm" variant="ghost" className="mt-1" onClick={() => void copyValue('eval "$(arsenal agent-env)"')}>
            {t("copy")}
          </Button>
        </div>
        <Button onClick={() => openDialog({ type: "ssh_config" })}>{t("ssh_config.title")}</Button>
      </Section>
    </>
  );
}

/** Форма ответа backup.list в контракте не описана, поэтому из неё берётся только путь. */
function backupPaths(list: unknown): string[] {
  if (!Array.isArray(list)) return [];
  return list.flatMap((item: unknown) => {
    if (typeof item === "string") return [item];
    return typeof item === "object" && item !== null && "path" in item && typeof item.path === "string" ? [item.path] : [];
  });
}

function Backup() {
  const t = useT();
  const folder = useStore((s) => s.settings.backup_folder);
  const [list, setList] = useState<string[]>([]);
  const load = () => attempt(async () => setList(backupPaths(await api("backup.list"))));
  useEffect(() => void load(), [folder]);
  const pick = async () => {
    const path = await native().pickOpen({ title: t("backup.folder"), directory: true });
    if (path) void setSettings({ backup_folder: path });
  };
  const run = () =>
    attempt(async () => {
      await api("backup.run");
      toast(t("backup.created"), { tone: "ok" });
      await load();
    });
  return (
    <>
      <Section>
        <Line label={t("backup.folder")} hint={folder ?? t("backup.no_folder")}>
          <div className="flex gap-2">
            <Button onClick={() => void pick()}>{t("choose_folder")}</Button>
            {folder && (
              <Button variant="ghost" onClick={() => void setSettings({ backup_folder: null })}>
                {t("turn_off")}
              </Button>
            )}
          </div>
        </Line>
        <NumberLine name="backup_hours" label={t("backup.hours")} unit={t("unit.hour")} min={1} max={720} />
        <NumberLine name="backup_keep" label={t("backup.keep")} unit={t("unit.pcs")} min={1} max={200} />
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" onClick={() => void run()}>
            {t("backup.run")}
          </Button>
          <Button onClick={() => openDialog({ type: "backup_verify" })}>{t("backup.verify")}</Button>
        </div>
      </Section>
      <Section title={t("backup.list")}>
        {list.length === 0 ? (
          <p className="text-muted">{t("backup.none")}</p>
        ) : (
          <ul className="selectable space-y-1 font-mono text-sm break-all text-muted">
            {list.map((path) => (
              <li key={path}>{path}</li>
            ))}
          </ul>
        )}
      </Section>
    </>
  );
}

function AgentAccess() {
  const t = useT();
  return (
    <Section>
      <Switch name="mcp_enabled" label={t("settings.mcp_enabled")} hint={t("settings.mcp_enabled_hint")} />
      <NumberLine name="mcp_port" label={t("settings.mcp_port")} unit="" min={1024} max={65535} />
      <Button onClick={() => openDialog({ type: "whitelist" })}>{t("whitelist.title")}</Button>
    </Section>
  );
}

function HotkeyLine({ id }: { id: HotkeyId }) {
  const t = useT();
  const hotkeys = useStore((s) => s.settings.hotkeys);
  const [recording, setRecording] = useState(false);
  const [error, setError] = useState("");
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (!recording || e.key === "Tab") return;
    e.preventDefault();
    e.stopPropagation();
    if (e.key === "Escape") return setRecording(false);
    const combo = comboOf(e.nativeEvent);
    if (!combo) return;
    const taken = HOTKEY_IDS.find((other) => other !== id && hotkey(other) === combo);
    if (!isUsable(combo, id)) return setError(t("hotkeys.needs_modifier"));
    if (taken) return setError(t("hotkeys.taken", { name: t(`hotkey.${taken}`) }));
    setError("");
    setRecording(false);
    void setSettings({ hotkeys: { ...hotkeys, [id]: combo } });
  };
  const changed = hotkey(id) !== HOTKEYS[id];
  const reset = () => {
    const { [id]: _, ...rest } = hotkeys;
    void setSettings({ hotkeys: { ...rest, [id]: HOTKEYS[id] } });
  };
  return (
    <Line label={t(`hotkey.${id}`)} hint={error || undefined}>
      <div className="flex items-center gap-2">
        {changed && (
          <Button size="sm" variant="ghost" onClick={reset}>
            {t("hotkeys.reset")}
          </Button>
        )}
        <Button
          aria-label={`${t(`hotkey.${id}`)}: ${showCombo(hotkey(id))}. ${t("hotkeys.change")}`}
          title={t("hotkeys.change")}
          onClick={() => {
            setError("");
            setRecording(true);
          }}
          onKeyDown={onKeyDown}
          onBlur={() => setRecording(false)}
          className={cx("min-w-40", recording && "outline-2 outline-accent")}
        >
          {recording ? t("hotkeys.press") : showCombo(hotkey(id))}
        </Button>
      </div>
    </Line>
  );
}

function Hotkeys() {
  const t = useT();
  return (
    <Section>
      <p className="text-sm text-muted">{t("hotkeys.text")}</p>
      {HOTKEY_IDS.map((id) => (
        <HotkeyLine key={id} id={id} />
      ))}
    </Section>
  );
}

const BROWSER_STEPS = ["install", "load", "import"] as const;

/** Расширение браузера: как связать его с Arsenal и перенести пароли из Google. */
function BrowserExtension() {
  const t = useT();
  return (
    <Section title={t("browser.title")}>
      <p className="text-muted">{t("browser.text")}</p>
      <ol className="space-y-4">
        {BROWSER_STEPS.map((step, i) => (
          <li key={step} className="flex gap-3">
            <span className="grid size-6 shrink-0 place-items-center rounded-full bg-accent-soft text-sm font-semibold text-accent">{i + 1}</span>
            <div className="min-w-0 flex-1 space-y-2">
              <div>{t(`browser.step.${step}`)}</div>
              <div className="text-sm text-faint">{t(`browser.step.${step}_hint`)}</div>
              {step === "install" && (
                <div className="flex items-start gap-2">
                  <Code className="flex-1">arsenal browser install</Code>
                  <Button onClick={() => void copyValue("arsenal browser install")}>{t("copy")}</Button>
                </div>
              )}
              {step === "import" && (
                <Button onClick={() => openDialog({ type: "import" })}>{t("browser.open_import")}</Button>
              )}
            </div>
          </li>
        ))}
      </ol>
      <Notice>{t("browser.safety")}</Notice>
    </Section>
  );
}

function System() {
  const t = useT();
  const status = useStore((s) => s.status);
  const update = useStore((s) => s.update);
  const updating = useStore((s) => s.updating);
  const [checking, setChecking] = useState(false);
  const check = async () => {
    setChecking(true);
    await checkForUpdate(true);
    setChecking(false);
  };
  return (
    <>
      <Section>
        <Switch name="autostart" label={t("settings.autostart")} />
        <Switch name="start_hidden" label={t("settings.start_hidden")} />
        {status?.platform === "linux" && <Notice>{t("settings.wayland")}</Notice>}
      </Section>
      <Section title={t("settings.about")}>
        <p className="text-muted">
          {t("settings.version", { version: status?.version ?? "" })}
          <br />
          {t("settings.offline")}
        </p>
        <div className="flex items-center gap-3">
          {update ? (
            <Button disabled={updating} onClick={() => void runUpdate()}>
              {t(updating ? "update.installing" : "update.install")}
            </Button>
          ) : (
            <Button variant="ghost" disabled={checking} onClick={() => void check()}>
              {t(checking ? "update.checking" : "update.check")}
            </Button>
          )}
          {update && <span className="text-sm text-muted">{t("update.available", { version: update.version })}</span>}
        </div>
        {status?.vault && (
          <Field label={t("settings.vault_path")}>
            <Input mono readOnly value={status.vault} />
          </Field>
        )}
      </Section>
    </>
  );
}

const CONTENT: Record<Tab, () => ReactNode> = {
  general: General,
  security: Security,
  ssh: Ssh,
  backup: Backup,
  agents: AgentAccess,
  browser: BrowserExtension,
  hotkeys: Hotkeys,
  system: System,
};

export function SettingsScreen() {
  const t = useT();
  const [tab, setTab] = useState<Tab>("general");
  const Content = CONTENT[tab];
  return (
    <Page title={t("nav.settings")}>
      <div className="flex gap-8 pt-1">
        <nav aria-label={t("nav.settings")} className="sticky top-0 w-40 shrink-0 self-start">
          {TABS.map((id) => (
            <button
              key={id}
              type="button"
              aria-current={id === tab ? "page" : undefined}
              onClick={() => setTab(id)}
              className={cx("block h-8 w-full truncate rounded-md px-2.5 text-left", id === tab ? "bg-raised text-text" : "text-muted hover:text-text")}
            >
              {t(`settings.tab.${id}`)}
            </button>
          ))}
        </nav>
        <div className="min-w-0 flex-1">
          <Content />
        </div>
      </div>
    </Page>
  );
}
