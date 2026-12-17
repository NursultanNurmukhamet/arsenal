import { ImagePlus, X } from "lucide-react";
import { useRef, useState } from "react";
import { saveEntry } from "../../lib/actions";
import { isExpiring } from "../../lib/browse";
import { formatDate, formatRelative, useT } from "../../lib/i18n";
import { navigate, toast, useStore } from "../../lib/store";
import type { EntryView } from "../../lib/types";
import { coverFromFile, isImage } from "../library/Cover";
import { Button, Input, cx } from "../ui/controls";
import { Row } from "./fields";
import { useOpenEdit } from "./useOpenEdit";

export function TagEditor({ entry, editing }: { entry: EntryView; editing: boolean }) {
  const t = useT();
  const all = useStore((s) => s.entries);
  const [draft, setDraft] = useState("");
  const save = (tags: string[]) => void saveEntry(entry.id, { tags });
  const add = () => {
    const tag = draft.trim().replace(/^#/, "").replaceAll(",", "");
    setDraft("");
    if (tag && !entry.tags.includes(tag)) save([...entry.tags, tag]);
  };
  useOpenEdit(async () => add());
  if (!editing && !entry.tags.length) return null;
  return (
    <Row label={t("field.tags")}>
      <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
        {entry.tags.map((tag) => (
          <span key={tag} className="inline-flex h-6 items-center rounded-sm bg-raised text-sm">
            <button type="button" className="h-full max-w-48 truncate rounded-sm px-2 hover:text-accent" onClick={() => navigate({ section: "tag", tag })}>
              {tag}
            </button>
            {editing && (
              <button
                type="button"
                aria-label={t("delete_named", { name: tag })}
                className="flex h-full w-5 items-center rounded-sm text-faint hover:text-text"
                onClick={() => save(entry.tags.filter((x) => x !== tag))}
              >
                <X className="size-3" aria-hidden />
              </button>
            )}
          </span>
        ))}
        {editing && (
          <Input
            aria-label={t("tags.add")}
            placeholder={t("tags.add")}
            value={draft}
            options={[...new Set(all.flatMap((e) => e.tags))].filter((x) => !entry.tags.includes(x))}
            onChange={(e) => setDraft(e.target.value)}
            onBlur={add}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === ",") {
                e.preventDefault();
                add();
              }
            }}
            className="h-7 w-36"
          />
        )}
      </div>
    </Row>
  );
}

export function ExpiryField({ entry, editing }: { entry: EntryView; editing: boolean }) {
  const t = useT();
  if (editing)
    return (
      <Row label={t("field.expires")}>
        <Input
          type="date"
          aria-label={t("field.expires")}
          value={entry.expires?.slice(0, 10) ?? ""}
          onChange={(e) => void saveEntry(entry.id, { expires: e.target.value ? `${e.target.value}T00:00:00Z` : null })}
        />
      </Row>
    );
  if (!entry.expires) return null;
  return (
    <Row label={t("field.expires")}>
      <span className={cx(isExpiring(entry) && "text-stage")}>
        {formatDate(entry.expires)}, {formatRelative(entry.expires)}
      </span>
    </Row>
  );
}

const COLORS = ["#4f7a94", "#4d8a86", "#5f7d5a", "#8a7a4a", "#94664a", "#8c5560", "#6d6f8f", "#6b737c"];

export function AppearanceFields({ entry }: { entry: EntryView }) {
  const t = useT();
  const file = useRef<HTMLInputElement>(null);
  const pick = async (picked: File | undefined) => {
    if (!picked) return;
    const cover = await coverFromFile(picked).catch(() => null);
    if (cover) void saveEntry(entry.id, { attrs: { cover } });
    else toast(t("cover.failed"), { tone: "error" });
  };
  return (
    <>
      <Row label={t("field.color")}>
        <div className="mt-1 flex flex-wrap items-center gap-2">
          <button
            type="button"
            aria-label={t("color.auto")}
            aria-pressed={!entry.color}
            title={t("color.auto")}
            onClick={() => void saveEntry(entry.id, { color: "" })}
            className={cx("flex size-6 items-center justify-center rounded-full border border-edge", !entry.color && "ring-2 ring-accent")}
          >
            <X className="size-3" aria-hidden />
          </button>
          {COLORS.map((color, i) => (
            <button
              key={color}
              type="button"
              aria-label={t("color.n", { n: i + 1 })}
              aria-pressed={entry.color === color}
              onClick={() => void saveEntry(entry.id, { color })}
              className={cx("size-6 rounded-full", entry.color === color && "ring-2 ring-accent ring-offset-2 ring-offset-surface")}
              style={{ background: color }}
            />
          ))}
        </div>
      </Row>
      <Row label={t("field.cover")}>
        <div className="mt-1 flex gap-2">
          <Button size="sm" icon={ImagePlus} onClick={() => file.current?.click()}>
            {t("cover.pick")}
          </Button>
          {isImage(entry.attrs.cover) && (
            <Button size="sm" variant="ghost" onClick={() => void saveEntry(entry.id, { attrs: { cover: "" } })}>
              {t("cover.remove")}
            </Button>
          )}
          <input
            ref={file}
            type="file"
            accept="image/png,image/jpeg,image/webp"
            className="hidden"
            tabIndex={-1}
            onChange={(e) => {
              void pick(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
        </div>
      </Row>
    </>
  );
}
