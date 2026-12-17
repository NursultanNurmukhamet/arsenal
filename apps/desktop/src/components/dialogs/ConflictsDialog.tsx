import { useEffect, useState } from "react";
import { attempt, errorText, refreshEntries } from "../../lib/actions";
import { api } from "../../lib/api";
import { formatDate, useT } from "../../lib/i18n";
import { set, toast, useStore } from "../../lib/store";
import type { Conflict, SyncChange } from "../../lib/types";
import { Modal } from "../ui/Modal";
import { useFieldName } from "../details/useFieldName";
import { Button, Notice, cx } from "../ui/controls";

const TONES = { added: "text-dev", updated: "text-accent", removed: "text-prod", conflict: "text-stage" };

export function ConflictsDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const fieldName = useFieldName();
  const conflicts = useStore((s) => s.conflicts);
  const [path, setPath] = useState(conflicts[0]?.path ?? "");
  const [changes, setChanges] = useState<SyncChange[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!path) return;
    let live = true;
    setChanges(null);
    setError("");
    api<SyncChange[]>("sync.preview", { path }).then(
      (c) => live && setChanges(c),
      (e: unknown) => live && setError(errorText(e)),
    );
    return () => {
      live = false;
    };
  }, [path]);

  const merge = async () => {
    setBusy(true);
    await attempt(async () => {
      const { changed } = await api<{ changed: number }>("sync.merge", { path });
      const left = await api<Conflict[]>("sync.conflicts");
      set({ conflicts: left });
      await refreshEntries();
      toast(t("sync.merged", { n: changed }), { tone: "ok" });
      if (left[0]) setPath(left[0].path);
      else onClose();
    });
    setBusy(false);
  };

  return (
    <Modal
      title={t("sync.title")}
      width="lg"
      onClose={onClose}
      onSubmit={() => void merge()}
      footer={
        <>
          <Button onClick={onClose}>{t("sync.later")}</Button>
          <Button type="submit" variant="primary" disabled={!changes || busy}>
            {t(busy ? "working" : "sync.merge")}
          </Button>
        </>
      }
    >
      <p className="mb-3 text-muted">{t("sync.text")}</p>
      <div role="radiogroup" aria-label={t("sync.files")} className="mb-4 space-y-1.5">
        {conflicts.map((c) => (
          <label key={c.path} className={cx("flex items-center gap-3 rounded-md border px-3 py-2", c.path === path ? "border-accent" : "border-line")}>
            <input type="radio" name="conflict" checked={c.path === path} onChange={() => setPath(c.path)} />
            <span className="min-w-0 flex-1 truncate font-mono text-sm" title={c.path}>
              {c.path.split(/[\\/]/).at(-1)}
            </span>
            <span className="text-sm text-faint">{formatDate(c.modified, true)}</span>
          </label>
        ))}
      </div>
      {error && <Notice tone="danger">{error}</Notice>}
      {changes?.length === 0 && <Notice>{t("sync.same")}</Notice>}
      {changes && changes.length > 0 && (
        <table className="w-full table-fixed text-left">
          <thead className="text-sm text-faint">
            <tr className="border-b border-line">
              <th className="w-2/5 py-1.5 pr-3 font-normal">{t("sync.entry")}</th>
              <th className="w-1/4 py-1.5 pr-3 font-normal">{t("sync.change")}</th>
              <th className="py-1.5 font-normal">{t("sync.fields")}</th>
            </tr>
          </thead>
          <tbody>
            {changes.map((c) => (
              <tr key={c.entry} className="border-b border-line/60">
                <td className="truncate py-2 pr-3">{c.title}</td>
                <td className={cx("py-2 pr-3", TONES[c.change])}>{t(`sync.${c.change}`)}</td>
                <td className="truncate py-2 text-muted" title={c.fields.map(fieldName).join(", ")}>
                  {c.fields.map(fieldName).join(", ")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Modal>
  );
}
