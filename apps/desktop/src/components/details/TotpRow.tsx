import { Copy, KeyRound, Plus, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { copyTotp, saveEntry } from "../../lib/actions";
import { api } from "../../lib/api";
import { useT } from "../../lib/i18n";
import type { EntryView, TotpCode, TotpPreview } from "../../lib/types";
import { Button, IconButton, Input, cx } from "../ui/controls";
import { RemoveField, Row, useHidden } from "./fields";

export const TOTP_FIELD = "otp";

/** «123456» → «123 456», «12345678» → «1234 5678»: так код легче читать и вводить. */
export function groupCode(code: string) {
  const half = Math.ceil(code.length / 2);
  return code.length > 5 ? `${code.slice(0, half)} ${code.slice(half)}` : code;
}

/** Код обновляется сам: запрос раз в секунду, пока запись открыта и окно видно. */
export function useTotp(id: string | null) {
  const [code, setCode] = useState<TotpCode | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!id) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      if (document.visibilityState === "visible") {
        try {
          const next = await api<TotpCode>("totp.code", { id });
          if (!live) return;
          setCode(next);
          setError(null);
        } catch (e) {
          if (!live) return;
          setError(e instanceof Error ? e.message : String(e));
        }
      }
      // Следующий запрос к началу следующей секунды, чтобы смена кода не опаздывала.
      if (live) timer = setTimeout(() => void tick(), 1000 - (Date.now() % 1000) + 20);
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [id]);
  return { code, error };
}

/** Кольцо обратного отсчёта; в последние 5 секунд жёлтое. */
export function Countdown({ remaining, period, size = 22 }: { remaining: number; period: number; size?: number }) {
  const r = size / 2 - 2.5;
  const length = 2 * Math.PI * r;
  const soon = remaining <= 5;
  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="shrink-0 -rotate-90" aria-hidden>
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" strokeWidth="2.5" className="stroke-line" />
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeDasharray={length}
        strokeDashoffset={length * (1 - remaining / period)}
        className={cx("transition-[stroke-dashoffset] duration-1000 ease-linear", soon ? "stroke-stage" : "stroke-accent")}
      />
    </svg>
  );
}

export function TotpRow({ entry }: { entry: EntryView }) {
  const t = useT();
  const { code, error } = useTotp(entry.id);
  const copy = () => void copyTotp(entry.id);
  const label = t("totp.label");
  return (
    <Row label={label} actions={<IconButton icon={Copy} label={t("copy_named", { name: label })} onClick={copy} disabled={!code} />}>
      {error ? (
        <span className="text-sm text-prod">{error}</span>
      ) : (
        <button
          type="button"
          onClick={copy}
          title={t("click_to_copy")}
          aria-label={code ? `${label} ${code.code}. ${t("click_to_copy")}` : label}
          className="-mx-1 flex items-center gap-3 rounded-sm px-1 hover:bg-raised"
        >
          <span
            className={cx(
              "font-mono text-xl font-semibold tracking-wider tabular-nums",
              code && code.remaining <= 5 ? "text-stage" : "text-text",
              !code && "text-faint",
            )}
          >
            {code ? groupCode(code.code) : "··· ···"}
          </span>
          {code && (
            <span className="flex items-center gap-1.5 text-sm text-faint tabular-nums">
              <Countdown remaining={code.remaining} period={code.period} />
              {t("totp.seconds", { n: code.remaining })}
            </span>
          )}
        </button>
      )}
    </Row>
  );
}

/** Добавление или замена секрета 2FA: ссылка otpauth:// из QR-кода или ключ base32. Перед сохранением показывает код для сверки. */
function TotpForm({ entry, onDone }: { entry: EntryView; onDone: () => void }) {
  const t = useT();
  const [value, setValue] = useState("");
  const [preview, setPreview] = useState<TotpPreview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const asked = useRef(0);

  useEffect(() => {
    const text = value.trim();
    setPreview(null);
    setError(null);
    if (!text) return;
    const ask = ++asked.current;
    const run = async () => {
      try {
        const next = await api<TotpPreview>("totp.preview", { value: text });
        if (ask === asked.current) setPreview(next);
      } catch (e) {
        if (ask === asked.current) setError(e instanceof Error ? e.message : String(e));
      }
    };
    const timer = setTimeout(() => void run(), 250);
    // Код меняется раз в период: пересчитываем, пока форма открыта.
    const again = setInterval(() => void run(), 1000);
    return () => {
      clearTimeout(timer);
      clearInterval(again);
    };
  }, [value]);

  const save = async () => {
    if (!preview) return;
    if (await saveEntry(entry.id, { secrets: { [TOTP_FIELD]: value.trim() } })) onDone();
  };

  return (
    <div className="space-y-2 rounded-md border border-line p-3">
      <Input
        autoFocus
        mono
        type="password"
        aria-label={t("totp.secret")}
        placeholder={t("totp.placeholder")}
        value={value}
        onChange={(e) => setValue(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            void save();
          }
          if (e.key === "Escape") {
            e.preventDefault();
            e.stopPropagation();
            onDone();
          }
        }}
      />
      <p className="text-xs text-faint">{t("totp.hint")}</p>
      {error && <p className="text-sm text-prod">{error}</p>}
      {preview && (
        <div className="flex items-center gap-3 rounded-md bg-raised px-3 py-2">
          <Countdown remaining={preview.remaining} period={preview.period} />
          <span className="font-mono text-lg font-semibold tracking-wider tabular-nums">{groupCode(preview.code)}</span>
          <span className="min-w-0 truncate text-sm text-muted">{[preview.issuer, preview.label].filter(Boolean).join(" · ") || t("totp.check")}</span>
        </div>
      )}
      <div className="flex justify-end gap-2">
        <Button size="sm" variant="ghost" onClick={onDone}>
          {t("cancel")}
        </Button>
        <Button size="sm" variant="primary" disabled={!preview} onClick={() => void save()}>
          {t("totp.save")}
        </Button>
      </div>
    </div>
  );
}

/** Раздел 2FA в карточке записи: код, а в режиме правки добавление, замена и удаление секрета. */
export function TotpSection({ entry, editing }: { entry: EntryView; editing: boolean }) {
  const t = useT();
  const [form, setForm] = useState(false);
  const has = entry.secrets.includes(TOTP_FIELD);
  const hidden = useHidden(entry, `secret:${TOTP_FIELD}`);
  useEffect(() => setForm(false), [entry.id, editing]);
  if (hidden) return null;
  if (!editing) return has ? <TotpRow entry={entry} /> : null;
  const label = t("totp.label");
  if (form)
    return (
      <Row label={label}>
        <TotpForm entry={entry} onDone={() => setForm(false)} />
      </Row>
    );
  if (!has)
    return (
      <Button size="sm" variant="ghost" icon={Plus} className="mt-2 -ml-2" onClick={() => setForm(true)}>
        {t("totp.add")}
      </Button>
    );
  return (
    <Row
      label={label}
      actions={
        <>
          <IconButton icon={RefreshCw} label={t("totp.replace")} onClick={() => setForm(true)} />
          <RemoveField entry={entry} source={`secret:${TOTP_FIELD}`} label={label} />
        </>
      }
    >
      <span className="flex items-center gap-2 text-muted">
        <KeyRound className="size-4" aria-hidden />
        {t("totp.stored")}
      </span>
    </Row>
  );
}
