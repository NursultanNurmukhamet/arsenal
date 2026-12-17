import { Dices, Eye, EyeOff } from "lucide-react";
import { useEffect, useState, type ComponentProps } from "react";
import { api } from "../../lib/api";
import { useT, type Key } from "../../lib/i18n";
import type { Generated, Strength } from "../../lib/types";
import { attempt } from "../../lib/actions";
import { IconButton, Input, cx } from "./controls";

const TONES = ["bg-prod-strip", "bg-prod-strip", "bg-stage", "bg-dev", "bg-dev"];

export function StrengthMeter({ password }: { password: string }) {
  const t = useT();
  const [strength, setStrength] = useState<Strength | null>(null);
  useEffect(() => {
    if (!password) return setStrength(null);
    let live = true;
    const timer = setTimeout(() => {
      api<Strength>("password.strength", { password }).then(
        (s) => live && setStrength(s),
        () => live && setStrength(null),
      );
    }, 150);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [password]);
  const score = strength ? Math.max(0, Math.min(4, strength.score)) : -1;
  return (
    <div aria-live="polite" className="mt-1.5 flex items-center gap-3">
      <div className="flex flex-1 gap-1" aria-hidden>
        {TONES.slice(1).map((_, i) => (
          <span key={i} className={cx("h-1 flex-1 rounded-full", i < Math.max(score, strength ? 1 : 0) ? TONES[score] : "bg-line")} />
        ))}
      </div>
      <span className="min-w-32 text-right text-xs text-muted">
        {strength ? `${t(`strength.${score}` as Key)}, ${t("bits", { n: Math.round(strength.bits) })}` : t("strength.empty")}
      </span>
    </div>
  );
}

interface PasswordInputProps extends Omit<ComponentProps<typeof Input>, "onChange" | "value"> {
  value: string;
  onValue: (value: string) => void;
  meter?: boolean;
  generate?: boolean;
}

/** Значение хранит родитель в своём локальном состоянии, наружу оно не уходит. */
export function PasswordInput({ value, onValue, meter, generate, ...rest }: PasswordInputProps) {
  const t = useT();
  const [visible, setVisible] = useState(false);
  const roll = async () => {
    const options = { length: 24, lower: true, upper: true, digits: true, symbols: true, exclude_ambiguous: true };
    const made = await attempt(() => api<Generated>("generate.password", options));
    if (made) {
      onValue(made.value);
      setVisible(true);
    }
  };
  return (
    <div>
      <div className="relative flex items-center">
        <Input
          mono
          type={visible ? "text" : "password"}
          value={value}
          onChange={(e) => onValue(e.target.value)}
          className={generate ? "pr-16" : "pr-9"}
          {...rest}
        />
        <div className="absolute right-0.5 flex">
          {generate && <IconButton icon={Dices} label={t("generate")} className="size-7" onClick={() => void roll()} />}
          <IconButton
            icon={visible ? EyeOff : Eye}
            label={visible ? t("hide") : t("show")}
            className="size-7"
            onClick={() => setVisible(!visible)}
          />
        </div>
      </div>
      {meter && <StrengthMeter password={value} />}
    </div>
  );
}
