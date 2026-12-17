import { Cloud, House, Server, type LucideIcon } from "lucide-react";
import { useId } from "react";
import { KIND_ICON } from "../../lib/schema";
import type { EntryView } from "../../lib/types";
import { cx } from "../ui/controls";

function hash(text: string): number {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 16777619);
  return h >>> 0;
}

// Короткие холодно-нейтральные оттенки: красный, жёлтый и зелёный заняты окружениями.
const HUES = [200, 212, 188, 172, 28, 206, 38, 150];

const glyphFor = (e: EntryView): LucideIcon => {
  if (e.kind !== "server") return KIND_ICON[e.kind];
  const provider = e.attrs.provider ?? "";
  if (/home|дом|proxmox/i.test(provider)) return House;
  return provider ? Cloud : Server;
};

/** Рисунок выбирается по id, поэтому у записи он всегда один и тот же. */
function Pattern({ seed }: { seed: number }) {
  const id = useId();
  const kind = seed % 4;
  const step = 9 + (seed % 5);
  return (
    <svg className="absolute inset-0 size-full text-text opacity-[0.09]" aria-hidden>
      <defs>
        <pattern id={id} width={step} height={step} patternUnits="userSpaceOnUse" patternTransform={kind === 1 ? "rotate(45)" : kind === 2 ? "rotate(-30)" : undefined}>
          {kind === 0 && <circle cx="1.5" cy="1.5" r="1.1" fill="currentColor" />}
          {(kind === 1 || kind === 2) && <path d={`M0 0H${step}`} stroke="currentColor" strokeWidth="1.2" />}
          {kind === 3 && <path d={`M${step} 0H0V${step}`} fill="none" stroke="currentColor" strokeWidth="0.8" />}
        </pattern>
      </defs>
      <rect width="100%" height="100%" fill={`url(#${id})`} />
    </svg>
  );
}

export const isImage = (cover: string | undefined): cover is string => /^data:image\/(webp|png|jpeg);base64,/.test(cover ?? "");

export function Cover({ entry, className, glyph = "size-8" }: { entry: EntryView; className?: string; glyph?: string }) {
  const { cover, provider = "", os = "" } = entry.attrs;
  const seed = hash(entry.id);
  // Один провайдер даёт один тон, чтобы серверы узнавались группами.
  const hue = HUES[hash((provider || os || entry.kind).toLowerCase()) % HUES.length] ?? 206;
  const Glyph = glyphFor(entry);
  const tone = /^#[0-9a-f]{6}$/i.test(entry.color ?? "") ? entry.color : null;
  return (
    <div
      className={cx("relative shrink-0 overflow-hidden", className)}
      style={{
        background: tone
          ? `color-mix(in oklab, ${tone} 55%, var(--c-surface))`
          : `linear-gradient(${110 + (seed % 60)}deg, hsl(${hue} var(--cover-s) var(--cover-l)), hsl(${hue - 12} var(--cover-s) calc(var(--cover-l) - 10%)))`,
      }}
    >
      {isImage(cover) ? (
        <img src={cover} alt="" className="size-full object-cover" draggable={false} />
      ) : (
        <>
          <Pattern seed={seed} />
          <Glyph className={cx("absolute bottom-2 left-3 text-text opacity-75 transition-opacity duration-100 group-focus-within/card:opacity-0 group-hover/card:opacity-0 in-focus-visible:opacity-0", glyph)} strokeWidth={1.5} aria-hidden />
          {(provider || os) && (
            <span className="absolute bottom-2.5 right-3 max-w-[60%] truncate text-right text-xs font-medium text-text opacity-85 group-focus-within/card:opacity-0 group-hover/card:opacity-0 in-focus-visible:opacity-0">{provider || os}</span>
          )}
        </>
      )}
    </div>
  );
}

const COVER_W = 480;
const COVER_H = 200;
const COVER_LIMIT = 40_000;

/** Картинка пересохраняется через canvas: остаются только пиксели, размер ограничен. */
export async function coverFromFile(file: File): Promise<string | null> {
  if (!/^image\/(png|jpeg|webp)$/.test(file.type)) return null;
  const bitmap = await createImageBitmap(file);
  const scale = Math.max(COVER_W / bitmap.width, COVER_H / bitmap.height);
  const canvas = document.createElement("canvas");
  canvas.width = COVER_W;
  canvas.height = COVER_H;
  const [w, h] = [bitmap.width * scale, bitmap.height * scale];
  canvas.getContext("2d")?.drawImage(bitmap, (COVER_W - w) / 2, (COVER_H - h) / 2, w, h);
  bitmap.close();
  for (const quality of [0.8, 0.6, 0.4, 0.2]) {
    const url = canvas.toDataURL("image/webp", quality);
    if (url.length <= COVER_LIMIT) return url;
  }
  return null;
}
