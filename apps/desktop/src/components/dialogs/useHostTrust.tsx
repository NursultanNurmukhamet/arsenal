import { ShieldQuestion } from "lucide-react";
import { useState } from "react";
import { errorText } from "../../lib/actions";
import { ApiError, api } from "../../lib/api";
import { useT } from "../../lib/i18n";
import type { HostTrust } from "../../lib/types";
import { Button, Code } from "../ui/controls";

/**
 * Операции, которые сами подключаются к серверу, отвечают `unknown_host`, пока ключ сервера не подтверждён.
 * Тогда показываются отпечатки, и после согласия пользователя операция повторяется.
 */
export function useHostTrust(server: string) {
  const t = useT();
  const [asking, setAsking] = useState<{ fingerprints: string[]; retry: () => Promise<void> } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setError("");
    setAsking(null);
    try {
      await work();
    } catch (e) {
      if (!(e instanceof ApiError) || e.code !== "unknown_host") setError(errorText(e));
      else {
        try {
          const { fingerprints } = await api<HostTrust>("ssh.trust_host", { id: server });
          setAsking({ fingerprints, retry: work });
        } catch (inner) {
          setError(errorText(inner));
        }
      }
    } finally {
      setBusy(false);
    }
  };

  const trust = ({ fingerprints, retry }: NonNullable<typeof asking>) =>
    run(async () => {
      await api<HostTrust>("ssh.trust_host", { id: server, confirm: true, fingerprints });
      await retry();
    });

  const prompt = asking && (
    <div role="alert" className="mt-4 rounded-md border border-stage/40 bg-stage-soft p-3">
      <p className="flex items-center gap-2 font-semibold">
        <ShieldQuestion className="size-4 shrink-0 text-stage" aria-hidden />
        {t("trust.title")}
      </p>
      <p className="mt-1 text-sm">{t("trust.text")}</p>
      <Code className="mt-2 whitespace-pre-wrap break-all">{asking.fingerprints.join("\n")}</Code>
      <div className="mt-3 flex justify-end gap-2">
        <Button size="sm" onClick={() => setAsking(null)}>
          {t("trust.no")}
        </Button>
        <Button size="sm" variant="primary" disabled={busy || !asking.fingerprints.length} onClick={() => void trust(asking)}>
          {t("trust.yes")}
        </Button>
      </div>
    </div>
  );
  return { run, prompt, busy, error, asking: asking !== null };
}
