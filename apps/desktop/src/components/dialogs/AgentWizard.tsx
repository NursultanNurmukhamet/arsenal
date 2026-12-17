import { Copy } from "lucide-react";
import { useState } from "react";
import { copyValue, errorText, refreshAgents, refreshStatus, setSettings } from "../../lib/actions";
import { api } from "../../lib/api";
import { useT } from "../../lib/i18n";
import { useStore } from "../../lib/store";
import type { AgentView, Operation, Scope } from "../../lib/types";
import { Modal, Steps } from "../ui/Modal";
import { Button, Code, Field, Input, Notice } from "../ui/controls";
import { AccessFields, DurationSelect, NumberField, ScopePicker, emptyScope } from "./agentForm";

interface Created {
  agent: AgentView;
  token: string;
  config: string;
}

/** Токен и конфигурация: показываются один раз, живут только в этом окне. */
function SecretText({ label, text }: { label: string; text: string }) {
  const t = useT();
  return (
    <div>
      <div className="mb-1 flex items-center justify-between">
        <span className="text-sm text-muted">{label}</span>
        <Button size="sm" variant="ghost" icon={Copy} aria-label={t("copy_named", { name: label })} onClick={() => void copyValue(text)}>
          {t("copy")}
        </Button>
      </div>
      <Code className="max-h-48 break-all whitespace-pre-wrap">{text}</Code>
    </div>
  );
}

export function AgentWizard({ onClose }: { onClose: () => void }) {
  const t = useT();
  const mcp = useStore((s) => s.settings.mcp_enabled);
  const [step, setStep] = useState(0);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [minutes, setMinutes] = useState(60);
  const [scope, setScope] = useState<Scope>({ ids: [], groups: [], tags: [] });
  const [access, setAccess] = useState<{ operations: Operation[]; read_only: boolean }>({ operations: ["list", "exec"], read_only: false });
  const [limits, setLimits] = useState({ per_minute: 30, max_output: 65536, timeout_secs: 60 });
  const [created, setCreated] = useState<Created | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const create = async () => {
    setBusy(true);
    setError("");
    try {
      setCreated(await api<Created>("agents.create", { name: name.trim(), description: description.trim(), minutes, scope, ...access, ...limits }));
      setStep(3);
      await Promise.all([refreshAgents(), refreshStatus()]);
    } catch (e) {
      setError(errorText(e));
    }
    setBusy(false);
  };

  const ready = [name.trim() !== "", !emptyScope(scope), access.operations.length > 0, true][step] ?? false;
  const submit = () => {
    if (!ready || busy) return;
    if (step === 3) onClose();
    else if (step === 2) void create();
    else setStep(step + 1);
  };

  return (
    <Modal
      title={t("agent.new")}
      onClose={onClose}
      onSubmit={submit}
      footer={
        <>
          {step < 3 && <Button onClick={step === 0 ? onClose : () => setStep(step - 1)}>{t(step === 0 ? "cancel" : "back")}</Button>}
          <Button type="submit" variant="primary" disabled={!ready || busy}>
            {t(busy ? "working" : step === 3 ? "done" : step === 2 ? "agent.create" : "next")}
          </Button>
        </>
      }
    >
      <Steps steps={[t("agent.step1"), t("agent.step2"), t("agent.step3"), t("agent.step4")]} current={step} />
      {step === 0 && (
        <div className="space-y-4">
          <Field label={t("field.title")}>
            <Input value={name} placeholder="Claude Code" onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label={t("agent.description")}>
            <Input value={description} placeholder={t("agent.description_example")} onChange={(e) => setDescription(e.target.value)} />
          </Field>
          <Field label={t("agent.duration")} hint={t("agent.duration_hint")}>
            <DurationSelect value={minutes} onValue={setMinutes} />
          </Field>
        </div>
      )}
      {step === 1 && (
        <>
          <p className="mb-4 text-muted">{t("agent.scope_text")}</p>
          <ScopePicker scope={scope} onChange={setScope} />
        </>
      )}
      {step === 2 && (
        <div className="space-y-5">
          <AccessFields operations={access.operations} readOnly={access.read_only} onChange={(patch) => setAccess({ ...access, ...patch })} />
          <div className="grid grid-cols-3 gap-3">
            <NumberField label={t("agent.per_minute")} value={limits.per_minute} min={1} max={600} onValue={(per_minute) => setLimits({ ...limits, per_minute })} />
            <NumberField label={t("agent.max_output")} value={Math.round(limits.max_output / 1024)} min={1} max={1024} onValue={(kb) => setLimits({ ...limits, max_output: kb * 1024 })} />
            <NumberField label={t("agent.timeout")} value={limits.timeout_secs} min={1} max={3600} onValue={(timeout_secs) => setLimits({ ...limits, timeout_secs })} />
          </div>
          <p className="text-sm text-faint">{t("agent.levels_hint")}</p>
        </div>
      )}
      {created && (
        <div className="space-y-4">
          <Notice tone="warn">{t("agent.once")}</Notice>
          <SecretText label={t("agent.token")} text={created.token} />
          <SecretText label={t("agent.config")} text={created.config} />
          {!mcp && (
            <Notice>
              <div className="flex items-center justify-between gap-3">
                {t("agent.mcp_off")}
                <Button size="sm" onClick={() => void setSettings({ mcp_enabled: true })}>
                  {t("turn_on")}
                </Button>
              </div>
            </Notice>
          )}
          <p className="text-sm text-faint">{t("agent.bypass")}</p>
        </div>
      )}
      {error && (
        <Notice tone="danger" className="mt-4">
          {error}
        </Notice>
      )}
    </Modal>
  );
}
