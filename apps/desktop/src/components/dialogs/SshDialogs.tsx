import { useEffect, useState } from "react";
import { attempt, errorText } from "../../lib/actions";
import { api } from "../../lib/api";
import { useT } from "../../lib/i18n";
import { toast, useStore } from "../../lib/store";
import { Modal } from "../ui/Modal";
import { PasswordInput } from "../ui/PasswordInput";
import { Button, Code, Field, Notice, Select, cx } from "../ui/controls";
import { useHostTrust } from "./useHostTrust";

export function CopyIdDialog({ server, onClose }: { server: string; onClose: () => void }) {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const entry = entries.find((e) => e.id === server);
  const keys = entries.filter((e) => e.kind === "ssh_key" && !e.trashed);
  const [key, setKey] = useState(entry?.attrs.key ?? keys[0]?.id ?? "");
  const [password, setPassword] = useState("");
  const [output, setOutput] = useState<string | null>(null);
  const trust = useHostTrust(server);
  const submit = () =>
    trust.run(async () => {
      const result = await api<{ output: string }>("ssh.copy_id", { id: server, key, ...(password && { password }) });
      setPassword("");
      setOutput(result.output);
    });
  const done = output !== null;
  return (
    <Modal
      title={t("copy_id.title", { title: entry?.title ?? "" })}
      onClose={onClose}
      onSubmit={() => (done ? onClose() : void submit())}
      footer={
        <>
          {!done && <Button onClick={onClose}>{t("cancel")}</Button>}
          <Button type="submit" variant="primary" disabled={!done && (!key || trust.busy || trust.asking)}>
            {done ? t("done") : t(trust.busy ? "working" : "copy_id.submit")}
          </Button>
        </>
      }
    >
      {done ? (
        <>
          <Notice tone="ok">{t("copy_id.done")}</Notice>
          {output && <Code className="mt-3 max-h-60">{output}</Code>}
        </>
      ) : (
        <div className="space-y-4">
          <p className="text-muted">{t("copy_id.text")}</p>
          <Field label={t("field.key")}>
            <Select value={key} onValue={setKey} options={keys.map((k) => ({ value: k.id, label: k.title }))} />
          </Field>
          <Field label={t("copy_id.password")} hint={t("copy_id.password_hint")}>
            <PasswordInput value={password} onValue={setPassword} />
          </Field>
          {trust.error && <Notice tone="danger">{trust.error}</Notice>}
          {trust.prompt}
        </div>
      )}
    </Modal>
  );
}

interface ConfigPreview {
  path: string;
  diff: string;
  text: string;
}

export function SshConfigDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const [preview, setPreview] = useState<ConfigPreview | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api<ConfigPreview>("ssh.config_preview").then(setPreview, (e: unknown) => setError(errorText(e)));
  }, []);
  const apply = () =>
    attempt(async () => {
      const { backup } = await api<{ backup: string }>("ssh.config_apply", { text: preview?.text ?? "" });
      toast(t("ssh_config.applied", { path: backup }), { tone: "ok" });
      onClose();
    });
  return (
    <Modal
      title={t("ssh_config.title")}
      width="lg"
      onClose={onClose}
      onSubmit={() => void apply()}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary" disabled={!preview?.diff}>
            {t("ssh_config.apply")}
          </Button>
        </>
      }
    >
      {error && <Notice tone="danger">{error}</Notice>}
      {preview && (
        <>
          <p className="mb-3 text-muted">{t("ssh_config.text", { path: preview.path })}</p>
          {preview.diff ? (
            <div tabIndex={0} className="selectable max-h-96 overflow-auto rounded-md border border-line bg-panel py-2 font-mono text-sm">
              {preview.diff.split("\n").map((line, i) => (
                <div
                  key={i}
                  className={cx("whitespace-pre px-3", line.startsWith("+") && "bg-dev-soft text-dev", line.startsWith("-") && "bg-prod-soft text-prod")}
                >
                  {line || " "}
                </div>
              ))}
            </div>
          ) : (
            <Notice>{t("ssh_config.same")}</Notice>
          )}
        </>
      )}
    </Modal>
  );
}
