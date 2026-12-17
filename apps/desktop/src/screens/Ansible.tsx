import { Copy, RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, Code, IconButton, Notice } from "../components/ui/controls";
import { copyValue, errorText } from "../lib/actions";
import { api } from "../lib/api";
import { useT } from "../lib/i18n";
import { useStore } from "../lib/store";
import { Page } from "./Page";

interface Preview {
  yaml: string;
  command: string;
}

function Snippet({ title, text, code }: { title: string; text: string; code: string }) {
  const t = useT();
  return (
    <section>
      <h2 className="font-semibold">{title}</h2>
      <p className="mb-2 mt-0.5 text-sm text-muted">{text}</p>
      <div className="flex items-start gap-1">
        <Code className="min-w-0 flex-1">{code}</Code>
        <IconButton icon={Copy} label={t("copy")} onClick={() => void copyValue(code)} />
      </div>
    </section>
  );
}

export function Ansible() {
  const t = useT();
  const entries = useStore((s) => s.entries);
  const windows = useStore((s) => s.status?.platform === "windows");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [error, setError] = useState("");
  const [round, setRound] = useState(0);
  useEffect(() => {
    let live = true;
    api<Preview>("ansible.preview").then(
      (p) => {
        if (!live) return;
        setPreview(p);
        setError("");
      },
      (e: unknown) => live && setError(errorText(e)),
    );
    return () => {
      live = false;
    };
  }, [entries, round]);
  return (
    <Page
      title="Ansible"
      text={t("ansible.text")}
      actions={
        <>
          <IconButton icon={RefreshCw} label={t("refresh")} onClick={() => setRound(round + 1)} />
          <Button variant="primary" icon={Copy} disabled={!preview} onClick={() => void copyValue(preview?.command ?? "")}>
            {t("ansible.copy_command")}
          </Button>
        </>
      }
    >
      {error && <Notice tone="danger">{error}</Notice>}
      {preview && (
        <div className="space-y-7">
          <Snippet title={t("ansible.command")} text={t("ansible.command_text")} code={preview.command} />
          <section>
            <h2 className="mb-2 font-semibold">{t("ansible.inventory")}</h2>
            <Code className="max-h-[28rem]">{preview.yaml}</Code>
          </section>
          <Snippet title={t("ansible.lookup")} text={t("ansible.lookup_text")} code={`db_password: "{{ lookup('arsenal', 'postgres-prod', field='password') }}"`} />
          <Snippet title="ansible-vault" text={t("ansible.vault_text")} code={"#!/bin/sh\nexec arsenal vault-password ansible-vault"} />
          {windows && <Notice>{t("ansible.wsl")}</Notice>}
        </div>
      )}
    </Page>
  );
}
