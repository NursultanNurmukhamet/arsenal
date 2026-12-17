import { useEffect, useState } from "react";
import { errorText, refreshAgents } from "../../lib/actions";
import { api } from "../../lib/api";
import { useT } from "../../lib/i18n";
import { toast, useStore } from "../../lib/store";
import { Modal } from "../ui/Modal";
import { Button, Field, Notice, Textarea } from "../ui/controls";
import { AccessFields, DurationSelect, ScopePicker, emptyScope } from "./agentForm";

export function AgentEdit({ id, onClose }: { id: string; onClose: () => void }) {
  const t = useT();
  const agent = useStore((s) => s.agents.find((a) => a.id === id));
  const [scope, setScope] = useState(agent?.scope ?? { ids: [], groups: [], tags: [] });
  const [access, setAccess] = useState({ operations: agent?.operations ?? [], read_only: agent?.read_only ?? true });
  const [error, setError] = useState("");
  const ready = !emptyScope(scope) && access.operations.length > 0;
  const submit = async () => {
    if (!ready) return;
    try {
      await api("agents.update", { id, scope, ...access });
      await refreshAgents();
      onClose();
    } catch (e) {
      setError(errorText(e));
    }
  };
  return (
    <Modal
      title={t("agent.edit_title", { name: agent?.name ?? "" })}
      onClose={onClose}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary" disabled={!ready}>
            {t("apply")}
          </Button>
        </>
      }
    >
      <div className="space-y-5">
        <AccessFields operations={access.operations} readOnly={access.read_only} onChange={(patch) => setAccess({ ...access, ...patch })} />
        <ScopePicker scope={scope} onChange={setScope} />
        {error && <Notice tone="danger">{error}</Notice>}
      </div>
    </Modal>
  );
}

export function AgentExtend({ id, onClose }: { id: string; onClose: () => void }) {
  const t = useT();
  const agent = useStore((s) => s.agents.find((a) => a.id === id));
  const [minutes, setMinutes] = useState(60);
  const [error, setError] = useState("");
  const submit = async () => {
    try {
      await api("agents.extend", { id, minutes });
      await refreshAgents();
      onClose();
    } catch (e) {
      setError(errorText(e));
    }
  };
  return (
    <Modal
      title={t("agent.extend_title", { name: agent?.name ?? "" })}
      width="sm"
      onClose={onClose}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary">
            {t("agent.extend")}
          </Button>
        </>
      }
    >
      <Field label={t("agent.duration")} error={error}>
        <DurationSelect value={minutes} onValue={setMinutes} />
      </Field>
    </Modal>
  );
}

export function Whitelist({ onClose }: { onClose: () => void }) {
  const t = useT();
  const [text, setText] = useState("");
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    api<string[]>("agents.whitelist").then(
      (rules) => {
        setText(rules.join("\n"));
        setLoaded(true);
      },
      (e: unknown) => setError(errorText(e)),
    );
  }, []);
  const submit = async () => {
    try {
      const rules = text.split("\n").map((r) => r.trim()).filter(Boolean);
      await api("agents.set_whitelist", { rules });
      toast(t("whitelist.saved"), { tone: "ok" });
      onClose();
    } catch (e) {
      setError(errorText(e));
    }
  };
  return (
    <Modal
      title={t("whitelist.title")}
      onClose={onClose}
      onSubmit={() => loaded && void submit()}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary" disabled={!loaded}>
            {t("apply")}
          </Button>
        </>
      }
    >
      <Field label={t("whitelist.rules")} hint={t("whitelist.hint")} error={error}>
        <Textarea mono disabled={!loaded} value={text} onChange={(e) => setText(e.target.value)} className="min-h-72" />
      </Field>
    </Modal>
  );
}
