import { useEffect, useState } from "react";
import { saveEntry } from "../../lib/actions";
import { formatRelative, useT } from "../../lib/i18n";
import type { EntryView } from "../../lib/types";
import { Checkbox, Field, Input, Notice, Select } from "../ui/controls";

/** Сроки разрешений: доступ всегда временный, бессрочного нет. */
const DURATIONS = [
  { value: "1", hours: 1 },
  { value: "8", hours: 8 },
  { value: "24", hours: 24 },
  { value: "168", hours: 168 },
  { value: "720", hours: 720 },
] as const;
type Duration = (typeof DURATIONS)[number]["value"];

const SCHEMES = ["bearer", "basic", "header"] as const;
type Scheme = (typeof SCHEMES)[number];

const PRIVATE_KEY = "private_key";

export const isOn = (until: string | undefined, now = Date.now()) => !!until && Date.parse(until) > now;

const until = (hours: number) => new Date(Date.now() + hours * 3_600_000).toISOString();

function Expiry({ value }: { value?: string }) {
  const t = useT();
  if (!isOn(value)) return null;
  return <div className="ml-6.5 text-sm text-accent">{t("grant.until", { when: formatRelative(value!) })}</div>;
}

/**
 * Что агентам ИИ можно делать с этой записью. Каждое разрешение временное и включается отдельно.
 * Агент получит его, только если и сам токен агента включает нужную операцию.
 */
export function AiGrants({ entry }: { entry: EntryView }) {
  const t = useT();
  const a = entry.attrs;
  const [duration, setDuration] = useState<Duration>("8");
  const [header, setHeader] = useState(a.ai_auth_header ?? "");
  useEffect(() => setHeader(a.ai_auth_header ?? ""), [a.ai_auth_header]);

  const save = (attrs: Record<string, string>) => void saveEntry(entry.id, { attrs });
  const hours = DURATIONS.find((d) => d.value === duration)!.hours;
  const toggle = (name: string, on: boolean, extra: Record<string, string> = {}) => save({ [name]: on ? until(hours) : "", ...(on ? extra : {}) });

  const fields = entry.secrets.filter((f) => f !== PRIVATE_KEY && f !== "otp");
  // Без сохранённого списка ядро не выдаёт ни одного поля. При включении разрешения список
  // записывается явно: все поля, пока владелец не сузит выбор.
  const shown = a.ai_secret_fields === undefined ? (isOn(a.ai_secret_until) ? [] : fields) : a.ai_secret_fields.split(",").filter(Boolean);
  const scheme: Scheme = SCHEMES.find((s) => s === a.ai_auth) ?? "bearer";
  const authField = a.ai_auth_field || (entry.secrets.includes("Password") ? "Password" : (fields[0] ?? "Password"));
  const hasUrl = /^https?:\/\//i.test(entry.url.trim());
  const hasOtp = entry.secrets.includes("otp");
  const isKey = entry.kind === "ssh_key";
  const anyOn = ["ai_auth_until", "ai_totp_until", "ai_secret_until", "ai_sign_until"].some((k) => isOn(a[k]));

  return (
    <section className="space-y-4">
      <div>
        <h3 className="font-semibold">{t("grant.title")}</h3>
        <p className="mt-1 text-sm text-faint">{t("grant.text")}</p>
      </div>

      <Field label={t("grant.duration")}>
        <Select
          aria-label={t("grant.duration")}
          value={duration}
          onValue={setDuration}
          options={DURATIONS.map((d) => ({ value: d.value, label: t(`grant.hours.${d.value}`) }))}
        />
      </Field>

      {!isKey && (
        <div className="space-y-3 rounded-lg border border-line p-3">
          <div className="space-y-1">
            <Checkbox
              checked={isOn(a.ai_auth_until)}
              disabled={!hasUrl || !entry.secrets.length}
              onChange={(on) => toggle("ai_auth_until", on, { ai_auth: scheme, ai_auth_field: authField })}
              label={t("grant.auth")}
              hint={hasUrl ? t("grant.auth_hint") : t("grant.auth_no_url")}
            />
            <Expiry value={a.ai_auth_until} />
          </div>
          {isOn(a.ai_auth_until) && (
            <div className="ml-6 grid gap-3 sm:grid-cols-2">
              <Field label={t("grant.scheme")}>
                <Select
                  aria-label={t("grant.scheme")}
                  value={scheme}
                  onValue={(value) => save({ ai_auth: value })}
                  options={SCHEMES.map((value) => ({ value, label: t(`grant.scheme.${value}`) }))}
                />
              </Field>
              {scheme === "header" && (
                <Field label={t("grant.header")}>
                  <Input
                    mono
                    value={header}
                    placeholder="X-API-Key"
                    onChange={(e) => setHeader(e.target.value)}
                    onBlur={() => header.trim() !== (a.ai_auth_header ?? "") && save({ ai_auth_header: header.trim() })}
                  />
                </Field>
              )}
              {scheme !== "basic" && entry.secrets.length > 1 && (
                <Field label={t("grant.field")}>
                  <Select
                    aria-label={t("grant.field")}
                    value={authField}
                    onValue={(value) => save({ ai_auth_field: value })}
                    options={fields.map((value) => ({ value, label: value === "Password" ? t("field.password") : value }))}
                  />
                </Field>
              )}
              {scheme === "header" && !a.ai_auth_header && <Notice tone="warn">{t("grant.header_missing")}</Notice>}
            </div>
          )}
        </div>
      )}

      {hasOtp && (
        <div className="space-y-1 rounded-lg border border-line p-3">
          <Checkbox checked={isOn(a.ai_totp_until)} onChange={(on) => toggle("ai_totp_until", on)} label={t("grant.totp")} hint={t("grant.totp_hint")} />
          <Expiry value={a.ai_totp_until} />
        </div>
      )}

      {fields.length > 0 && (
        <div className="space-y-3 rounded-lg border border-line p-3">
          <div className="space-y-1">
            <Checkbox
              checked={isOn(a.ai_secret_until)}
              onChange={(on) => toggle("ai_secret_until", on, { ai_secret_fields: shown.join(",") })}
              label={t("grant.secret")}
              hint={t("grant.secret_hint")}
            />
            <Expiry value={a.ai_secret_until} />
          </div>
          {isOn(a.ai_secret_until) && (
            <fieldset className="ml-6 space-y-2">
              <legend className="mb-1 text-sm text-muted">{t("grant.fields")}</legend>
              {fields.map((f) => (
                <Checkbox
                  key={f}
                  checked={shown.includes(f)}
                  onChange={(on) => save({ ai_secret_fields: fields.filter((x) => (x === f ? on : shown.includes(x))).join(",") })}
                  label={f === "Password" ? t("field.password") : f}
                />
              ))}
              {shown.length === 0 && <Notice tone="warn">{t("grant.no_fields")}</Notice>}
            </fieldset>
          )}
        </div>
      )}

      {isKey && (
        <div className="space-y-3 rounded-lg border border-line p-3">
          <div className="space-y-1">
            <Checkbox
              checked={isOn(a.ai_sign_until)}
              onChange={(on) => toggle("ai_sign_until", on, { ai_sign_namespace: a.ai_sign_namespace || "git" })}
              label={t("grant.sign")}
              hint={t("grant.sign_hint")}
            />
            <Expiry value={a.ai_sign_until} />
          </div>
          {isOn(a.ai_sign_until) && (
            <div className="ml-6">
              <Field label={t("grant.namespace")}>
                <Select
                  aria-label={t("grant.namespace")}
                  value={a.ai_sign_namespace || "git"}
                  onValue={(value) => save({ ai_sign_namespace: value })}
                  options={["git", "file"].map((value) => ({ value, label: value }))}
                />
              </Field>
            </div>
          )}
        </div>
      )}

      {anyOn && <p className="text-sm text-faint">{t("grant.agent_needs_op")}</p>}
    </section>
  );
}
