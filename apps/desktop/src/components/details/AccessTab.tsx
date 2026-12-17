import { KeyRound, RefreshCw, TriangleAlert, Unplug, Upload } from "lucide-react";
import { useEffect, useState } from "react";
import { copyCommand, loadKey, reportError, unloadKey } from "../../lib/actions";
import { api } from "../../lib/api";
import { formatTime, useT } from "../../lib/i18n";
import { openDialog, set, useStore } from "../../lib/store";
import type { EntryView, KeyInfo } from "../../lib/types";
import { Button, Notice } from "../ui/controls";
import { RefSelect } from "./OverviewTab";
import { Row, ValueRow } from "./fields";

function AgentState({ keyId, loadId }: { keyId: string; loadId: string }) {
  const t = useT();
  const loaded = useStore((s) => s.status?.loaded_keys.find((k) => k.entry === keyId));
  return (
    <Row
      label={t("access.agent")}
      actions={
        loaded ? (
          <Button size="sm" icon={Unplug} onClick={() => void unloadKey(keyId)}>
            {t("key.unload")}
          </Button>
        ) : (
          <Button size="sm" icon={KeyRound} onClick={() => void loadKey(loadId)}>
            {t("key.load")}
          </Button>
        )
      }
    >
      {loaded ? <span className="text-accent">{t("access.loaded_until", { time: formatTime(loaded.expires) })}</span> : t("access.not_loaded")}
    </Row>
  );
}

function KeyDetails({ id }: { id: string }) {
  const t = useT();
  const [info, setInfo] = useState<KeyInfo | null>(null);
  const modified = useStore((s) => s.entries.find((e) => e.id === id)?.modified);
  useEffect(() => {
    let live = true;
    setInfo(null);
    api<KeyInfo>("keys.inspect", { id }).then((i) => live && setInfo(i), reportError);
    return () => {
      live = false;
    };
  }, [id, modified]);
  if (!info) return null;
  return (
    <>
      <ValueRow label={t("field.algorithm")} value={[info.algorithm, info.bits && t("bits", { n: info.bits })].filter(Boolean).join(", ")} mono />
      <ValueRow label={t("field.fingerprint")} value={info.fingerprint} mono />
      {info.comment && <ValueRow label={t("field.comment")} value={info.comment} mono />}
      <Row label={t("field.passphrase")}>{t(info.encrypted ? "access.encrypted" : "access.not_encrypted")}</Row>
      {info.weakness && (
        <Notice tone="warn" className="mt-3">
          <TriangleAlert className="mr-1.5 inline size-4 text-stage" aria-hidden />
          {info.weakness}
        </Notice>
      )}
    </>
  );
}

function UsedBy({ id }: { id: string }) {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const users = entries.filter((e) => !e.trashed && (e.attrs.key === id || e.attrs.jump === id));
  return (
    <section className="mt-5">
      <h3 className="mb-1.5 font-semibold">{t("access.used_by")}</h3>
      {users.length === 0 && <p className="text-faint">{t("access.used_by_none")}</p>}
      {users.map((e) => (
        <button key={e.id} type="button" onClick={() => set({ selected: e.id })} className="block max-w-full truncate rounded-sm py-0.5 text-accent hover:underline">
          {e.title}
        </button>
      ))}
    </section>
  );
}

export function AccessTab({ entry }: { entry: EntryView }) {
  const t = useT();
  const jump = useStore((s) => s.entries.find((e) => e.id === entry.attrs.jump));
  if (entry.kind === "ssh_key")
    return (
      <>
        <AgentState keyId={entry.id} loadId={entry.id} />
        <KeyDetails id={entry.id} />
        <UsedBy id={entry.id} />
        <div className="mt-5">
          <Button icon={RefreshCw} onClick={() => openDialog({ type: "rotate", key: entry.id })}>
            {t("menu.rotate")}
          </Button>
        </div>
      </>
    );
  if (entry.kind !== "server") return <p className="text-muted">{t("access.not_applicable")}</p>;
  const key = entry.attrs.key;
  return (
    <>
      <Row label={t("field.key")}>
        <RefSelect entry={entry} source="attr:key" kind="ssh_key" label={t("field.key")} />
      </Row>
      {key && <AgentState keyId={key} loadId={entry.id} />}
      {key && <KeyDetails id={key} />}
      <Row label={t("field.jump")}>
        <RefSelect entry={entry} source="attr:jump" kind="server" label={t("field.jump")} />
      </Row>
      {jump && <p className="mt-1 text-sm text-faint">{t("access.jump_hint", { via: jump.title, title: entry.title })}</p>}
      <UsedBy id={entry.id} />
      <div className="mt-5 flex flex-wrap gap-2">
        <Button onClick={() => void copyCommand(entry.id)}>{t("menu.copy_command")}</Button>
        <Button icon={Upload} onClick={() => openDialog({ type: "copy_id", server: entry.id })}>
          {t("menu.copy_id")}
        </Button>
        {key && (
          <Button icon={RefreshCw} onClick={() => openDialog({ type: "rotate", server: entry.id })}>
            {t("menu.rotate")}
          </Button>
        )}
      </div>
    </>
  );
}
