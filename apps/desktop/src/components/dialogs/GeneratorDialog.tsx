import { Copy, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { copyValue, entryCreated, errorText } from "../../lib/actions";
import { api } from "../../lib/api";
import { useT } from "../../lib/i18n";
import { navigate } from "../../lib/store";
import type { EntryView, Generated } from "../../lib/types";
import { Modal } from "../ui/Modal";
import {
  Button,
  Checkbox,
  Field,
  Input,
  Notice,
  Segmented,
} from "../ui/controls";

type Mode = "password" | "passphrase" | "token";
const SETS = [
  "lower",
  "upper",
  "digits",
  "symbols",
  "exclude_ambiguous",
] as const;

function Slider({
  label,
  value,
  min,
  max,
  onValue,
}: {
  label: string;
  value: number;
  min: number;
  max: number;
  onValue: (n: number) => void;
}) {
  return (
    <label className="block">
      <span className="mb-1 flex justify-between text-sm text-muted">
        {label}
        <span className="tabular-nums text-text">{value}</span>
      </span>
      <input
        type="range"
        min={min}
        max={max}
        value={value}
        onChange={(e) => onValue(Number(e.target.value))}
        style={
          {
            "--fill": `${((value - min) / (max - min)) * 100}%`,
          } as React.CSSProperties
        }
        className="w-full"
      />
    </label>
  );
}

/** Результат живёт только в этом окне, пока его не скопируют или не сохранят записью. */
export function GeneratorDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const [mode, setMode] = useState<Mode>("password");
  const [length, setLength] = useState(24);
  const [words, setWords] = useState(6);
  const [separator, setSeparator] = useState("-");
  const [bytes, setBytes] = useState(32);
  const [sets, setSets] = useState({
    lower: true,
    upper: true,
    digits: true,
    symbols: true,
    exclude_ambiguous: false,
  });
  const [made, setMade] = useState<Generated | null>(null);
  const [title, setTitle] = useState("");
  const [error, setError] = useState("");

  const roll = useCallback(async () => {
    const [method, params] = {
      password: ["generate.password", { length, ...sets }] as const,
      passphrase: ["generate.passphrase", { words, separator }] as const,
      token: ["generate.token", { bytes }] as const,
    }[mode];
    try {
      setMade(await api<Generated>(method, params));
      setError("");
    } catch (e) {
      setMade(null);
      setError(errorText(e));
    }
  }, [mode, length, words, separator, bytes, sets]);
  useEffect(() => void roll(), [roll]);

  const save = async () => {
    if (!made || !title.trim()) return;
    const token = mode === "token";
    try {
      const patch = {
        title: title.trim(),
        secrets: { [token ? "value" : "Password"]: made.value },
      };
      const entry = await api<EntryView>("entries.create", {
        kind: token ? "token" : "password",
        patch,
      });
      onClose();
      navigate({ section: "all" });
      entryCreated(entry);
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <Modal
      title={t("generator.title")}
      onClose={onClose}
      onSubmit={() => void save()}
      footer={
        <>
          <Button onClick={onClose}>{t("close")}</Button>
          <Button
            type="submit"
            variant="primary"
            disabled={!made || !title.trim()}
          >
            {t("generator.save")}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Segmented
          label={t("generator.mode")}
          value={mode}
          onValue={setMode}
          options={[
            { value: "password", label: t("kind.password") },
            { value: "passphrase", label: t("generator.passphrase") },
            { value: "token", label: t("kind.token") },
          ]}
        />
        <div className="rounded-md border border-line bg-panel p-3">
          <output className="selectable block min-h-12 font-mono text-lg break-all">
            {made?.value}
          </output>
          <div className="mt-2 flex items-center justify-between text-sm text-faint">
            <span>{made && t("bits", { n: Math.round(made.bits) })}</span>
            <span className="flex gap-1">
              <Button
                size="sm"
                variant="ghost"
                icon={RefreshCw}
                onClick={() => void roll()}
              >
                {t("generator.again")}
              </Button>
              <Button
                size="sm"
                variant="ghost"
                icon={Copy}
                disabled={!made}
                onClick={() => made && void copyValue(made.value)}
              >
                {t("copy")}
              </Button>
            </span>
          </div>
        </div>
        {mode === "password" && (
          <>
            <Slider
              label={t("generator.length")}
              value={length}
              min={8}
              max={128}
              onValue={setLength}
            />
            <div className="grid grid-cols-2 gap-2">
              {SETS.map((name) => (
                <Checkbox
                  key={name}
                  checked={sets[name]}
                  onChange={(on) => setSets({ ...sets, [name]: on })}
                  label={t(`generator.${name}`)}
                />
              ))}
            </div>
          </>
        )}
        {mode === "passphrase" && (
          <>
            <Slider
              label={t("generator.words")}
              value={words}
              min={4}
              max={20}
              onValue={setWords}
            />
            <Field label={t("generator.separator")} className="w-32">
              <Input
                mono
                maxLength={3}
                value={separator}
                onChange={(e) => setSeparator(e.target.value)}
              />
            </Field>
          </>
        )}
        {mode === "token" && (
          <Slider
            label={t("generator.bytes")}
            value={bytes}
            min={16}
            max={128}
            onValue={setBytes}
          />
        )}
        {error && <Notice tone="danger">{error}</Notice>}
        <Field label={t("generator.entry_title")} hint={t("generator.hint")}>
          <Input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder={t("new.example.password")}
          />
        </Field>
      </div>
    </Modal>
  );
}
