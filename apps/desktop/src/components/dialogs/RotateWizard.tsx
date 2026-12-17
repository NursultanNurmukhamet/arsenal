import { CircleCheck, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { refreshEntries } from "../../lib/actions";
import { api } from "../../lib/api";
import { envOf } from "../../lib/browse";
import { useT } from "../../lib/i18n";
import { useStore } from "../../lib/store";
import { Modal, Steps } from "../ui/Modal";
import { Button, Code, Field, Notice, Select } from "../ui/controls";
import { useHostTrust } from "./useHostTrust";

interface Started {
  new_key: string;
  verified: boolean;
  output: string;
}

export function RotateWizard({ server, keyId, onClose }: { server?: string; keyId?: string; onClose: () => void }) {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const servers = entries.filter((e) => e.kind === "server" && !e.trashed && e.attrs.key && (!keyId || e.attrs.key === keyId));
  const [target, setTarget] = useState(server ?? servers[0]?.id ?? "");
  const [algorithm, setAlgorithm] = useState<"ed25519" | "rsa4096">("ed25519");
  const [fresh, setStarted] = useState<Started | null>(null);
  const [finished, setFinished] = useState<string | null>(null);
  const trust = useHostTrust(target);
  const entry = entries.find((e) => e.id === target);
  // Замена, начатая раньше и не завершённая, продолжается со второго шага.
  const pending = entry?.attrs.previous_key && entry.attrs.key;
  const started = fresh ?? (pending ? { new_key: pending, verified: true, output: "" } : null);
  // Имя старого ключа запоминается: после rotate.start сервер уже ссылается на новый.
  const [savedOld, setOldKey] = useState("");
  const oldKey = savedOld || (entries.find((e) => e.id === entry?.attrs.previous_key)?.title ?? "");

  const start = () =>
    trust.run(async () => {
      setOldKey(entries.find((e) => e.id === entry?.attrs.key)?.title ?? "");
      setStarted(await api<Started>("rotate.start", { server: target, algorithm }));
      await refreshEntries();
    });
  const finish = () =>
    trust.run(async () => {
      const { output } = await api<{ output: string }>("rotate.finish", { server: target, new_key: started?.new_key });
      setFinished(output);
      await refreshEntries();
    });

  const step = finished !== null ? 2 : started ? 1 : 0;
  const blocked = trust.busy || trust.asking;
  return (
    <Modal
      title={t("rotate.title")}
      onClose={onClose}
      footer={
        step === 0 ? (
          <>
            <Button onClick={onClose}>{t("cancel")}</Button>
            <Button variant="primary" disabled={!target || blocked} onClick={() => void start()}>
              {t(trust.busy ? "working" : "rotate.start")}
            </Button>
          </>
        ) : step === 1 && started?.verified ? (
          <>
            <Button onClick={onClose}>{t("rotate.keep_old")}</Button>
            <Button variant="danger" disabled={blocked} onClick={() => void finish()}>
              {t(trust.busy ? "working" : "rotate.remove_old")}
            </Button>
          </>
        ) : (
          <Button variant="primary" onClick={onClose}>
            {t("done")}
          </Button>
        )
      }
    >
      <Steps steps={[t("rotate.step1"), t("rotate.step2"), t("rotate.step3")]} current={step} />
      {step === 0 &&
        (servers.length === 0 && !server ? (
          <Notice>{t("rotate.no_servers")}</Notice>
        ) : (
          <div className="space-y-4">
            <p className="text-muted">{t("rotate.text")}</p>
            <Field label={t("kind.server")}>
              <Select value={target} disabled={blocked} onValue={setTarget} options={servers.map((e) => ({ value: e.id, label: e.title }))} />
            </Field>
            <Field label={t("field.algorithm")}>
              <Select
                value={algorithm}
                disabled={blocked}
                onValue={setAlgorithm}
                options={[
                  { value: "ed25519", label: t("alg.ed25519") },
                  { value: "rsa4096", label: "RSA 4096" },
                ]}
              />
            </Field>
            {entry && envOf(entry) === "prod" && <Notice tone="danger">{t("rotate.prod")}</Notice>}
          </div>
        ))}
      {step === 1 && started && (
        <>
          <Notice tone={started.verified ? "ok" : "danger"}>
            {started.verified ? (
              <CircleCheck className="mr-1.5 inline size-4 text-dev" aria-hidden />
            ) : (
              <TriangleAlert className="mr-1.5 inline size-4 text-prod" aria-hidden />
            )}
            {t(started.verified ? "rotate.verified" : "rotate.failed")}
          </Notice>
          {started.output && <Code className="mt-3 max-h-52">{started.output}</Code>}
          {started.verified && <p className="mt-3 text-muted">{t("rotate.remove_text", { key: oldKey })}</p>}
        </>
      )}
      {step === 2 && (
        <>
          <Notice tone="ok">{t("rotate.done", { key: oldKey })}</Notice>
          {finished && <Code className="mt-3 max-h-52">{finished}</Code>}
        </>
      )}
      {trust.error && (
        <Notice tone="danger" className="mt-4">
          {trust.error}
        </Notice>
      )}
      {trust.prompt}
    </Modal>
  );
}
