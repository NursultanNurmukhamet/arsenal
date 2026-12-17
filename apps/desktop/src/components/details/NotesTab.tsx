import { Download, Eye, EyeOff, Paperclip, Trash2 } from "lucide-react";
import { useEffect, useRef } from "react";
import { attempt, refreshEntries, removeLater, saveEntry } from "../../lib/actions";
import { api, native } from "../../lib/api";
import { useT } from "../../lib/i18n";
import { useReveal } from "../../lib/secret";
import { toast, useStore } from "../../lib/store";
import type { EntryView } from "../../lib/types";
import { Button, IconButton, Textarea } from "../ui/controls";
import { AutosaveField } from "./fields";
import { useOpenEdit } from "./useOpenEdit";

/** Текст защищённой заметки: это секрет, поэтому показывается по запросу и сам скрывается. */
function SecretNote({ entry }: { entry: EntryView }) {
  const t = useT();
  const note = useReveal(entry.id, "Notes");
  const exists = entry.secrets.includes("Notes");
  const dirty = useRef<string | null>(null);
  const shown = note.value !== null;

  const save = async () => {
    const text = dirty.current;
    dirty.current = null;
    if (text !== null) await saveEntry(entry.id, { secrets: { Notes: text } });
  };
  const saveRef = useOpenEdit(save);
  // Правка сохраняется до того, как текст скроется или карточка закроется.
  useEffect(() => {
    if (!shown) void saveRef.current();
  }, [shown, saveRef]);
  useEffect(() => () => void saveRef.current(), [saveRef]);

  if (!shown)
    return (
      <div className="rounded-md border border-line bg-panel px-4 py-6 text-center">
        <p className="mb-3 text-muted">{t(exists ? "note.hidden" : "note.empty")}</p>
        <Button icon={Eye} onClick={() => void note.show()}>
          {t(exists ? "note.show" : "note.write")}
        </Button>
      </div>
    );
  return (
    <div>
      <Textarea
        autoFocus
        aria-label={t("kind.note")}
        value={note.value ?? ""}
        onChange={(e) => {
          dirty.current = e.target.value;
          note.change(e.target.value);
        }}
        onScroll={note.keep}
        onBlur={() => void save()}
        className="min-h-60"
      />
      <div className="mt-2 flex items-center justify-between gap-2">
        <span className="text-xs text-faint">{t("note.autohide")}</span>
        <Button size="sm" variant="ghost" icon={EyeOff} onClick={note.hide}>
          {t("hide")}
        </Button>
      </div>
    </div>
  );
}

function Files({ entry }: { entry: EntryView }) {
  const t = useT();
  const hidden = useStore((s) => s.hidden);
  const files = entry.attachments.filter((name) => !hidden.includes(`${entry.id}:file:${name}`));
  const attach = () =>
    attempt(async () => {
      const path = await native().pickOpen({ title: t("files.add") });
      if (!path) return;
      await api("entries.attach", { id: entry.id, path });
      await refreshEntries();
    });
  const save = (name: string) =>
    attempt(async () => {
      const path = await native().pickSave({ title: t("files.save"), defaultPath: name });
      if (!path) return;
      await api("entries.save_attachment", { id: entry.id, name, path });
      toast(t("toast.file_saved", { name }), { tone: "ok" });
    });
  const remove = (name: string) =>
    removeLater(`${entry.id}:file:${name}`, t("toast.file_removed", { name }), async () => {
      await api("entries.detach", { id: entry.id, name });
      await refreshEntries();
    });
  return (
    <section>
      <div className="mb-1.5 flex items-center justify-between">
        <h3 className="font-semibold">{t("files.title")}</h3>
        <Button size="sm" variant="ghost" icon={Paperclip} onClick={() => void attach()}>
          {t("files.add")}
        </Button>
      </div>
      {files.length === 0 && <p className="text-muted">{t("files.none")}</p>}
      {files.map((name) => (
        <div key={name} className="flex items-center border-b border-line/60 py-0.5 last:border-0">
          <span className="min-w-0 flex-1 truncate font-mono text-sm" title={name}>
            {name}
          </span>
          <IconButton icon={Download} label={t("files.save_named", { name })} onClick={() => void save(name)} />
          <IconButton icon={Trash2} label={t("delete_named", { name })} onClick={() => remove(name)} />
        </div>
      ))}
    </section>
  );
}

export function NotesTab({ entry }: { entry: EntryView }) {
  const t = useT();
  return (
    <div className="space-y-6">
      <section>
        <h3 className="mb-1.5 font-semibold">{t(entry.kind === "note" ? "kind.note" : "field.notes")}</h3>
        {entry.kind === "note" ? (
          <SecretNote entry={entry} />
        ) : (
          <>
            <AutosaveField
              entryId={entry.id}
              value={entry.notes}
              label={t("field.notes")}
              patch={(notes) => ({ notes })}
              placeholder={t("notes.placeholder")}
              multiline
              className="min-h-40"
            />
            <p className="mt-1 text-xs text-faint">{t("notes.hint")}</p>
          </>
        )}
      </section>
      <Files entry={entry} />
    </div>
  );
}
