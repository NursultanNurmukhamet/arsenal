import { Printer, TriangleAlert } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { errorText } from "../../lib/actions";
import { api } from "../../lib/api";
import { formatDate, useT } from "../../lib/i18n";
import type { RecoverySheet } from "../../lib/types";
import { Modal } from "../ui/Modal";
import { PasswordInput } from "../ui/PasswordInput";
import { Button, Field, Notice } from "../ui/controls";
import { KeyfilePicker } from "./VaultDialogs";

/** Страница только для печати: на экране её нет, а при печати скрыто всё остальное (styles.css). */
function PrintSheet({ sheet, onReady }: { sheet: RecoverySheet; onReady: () => void }) {
  const t = useT();
  return createPortal(
    <article className="print-sheet" aria-hidden>
      <h1>{t("recovery.sheet_title")}</h1>
      <p>{t("recovery.sheet_warning")}</p>
      <dl>
        <dt>{t("recovery.vault")}</dt>
        <dd>{sheet.name}</dd>
        <dt>{t("settings.vault_path")}</dt>
        <dd>{sheet.path}</dd>
        <dt>{t("recovery.created")}</dt>
        <dd>{formatDate(sheet.created, true)}</dd>
        <dt>{t("keyfile")}</dt>
        <dd>{t(sheet.keyfile ? "recovery.keyfile_yes" : "recovery.keyfile_no")}</dd>
      </dl>
      <img src={`data:image/svg+xml,${encodeURIComponent(sheet.qr_svg)}`} alt="" onLoad={onReady} />
      <p>{t("recovery.qr")}</p>
      <p className="print-line">{t("recovery.by_hand")}</p>
      <h2>{t("recovery.steps")}</h2>
      <ol>
        <li>{t("recovery.step_install")}</li>
        <li>{t("recovery.step_open")}</li>
        <li>{t("recovery.step_scan")}</li>
        {sheet.keyfile && <li>{t("recovery.step_keyfile")}</li>}
      </ol>
    </article>,
    document.body,
  );
}

/** QR содержит мастер-пароль: он живёт в состоянии этого окна и исчезает вместе с ним, в том числе при блокировке. */
export function RecoveryDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const [password, setPassword] = useState("");
  const [keyfile, setKeyfile] = useState("");
  const [sheet, setSheet] = useState<RecoverySheet | null>(null);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const printed = useRef(false);

  const print = () => window.print();
  useEffect(() => {
    if (!ready || printed.current) return;
    printed.current = true;
    print();
  }, [ready]);

  const submit = async () => {
    if (sheet) return ready ? print() : undefined;
    if (!password || busy) return;
    setBusy(true);
    setError("");
    try {
      setSheet(await api<RecoverySheet>("vault.recovery_sheet", { master_password: password, ...(keyfile && { master_keyfile: keyfile }) }));
      setPassword("");
    } catch (e) {
      setError(errorText(e));
    }
    setBusy(false);
  };

  return (
    <Modal
      title={t("recovery.title")}
      onClose={onClose}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button onClick={onClose}>{t(sheet ? "done" : "cancel")}</Button>
          <Button type="submit" variant="primary" icon={Printer} disabled={sheet ? !ready : !password || busy}>
            {t(busy ? "working" : sheet ? "recovery.again" : "recovery.print")}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Notice tone="danger">
          <TriangleAlert className="mr-1.5 inline size-4 text-prod" aria-hidden />
          {t("recovery.warning")}
        </Notice>
        {sheet ? (
          <p>{t("recovery.sent")}</p>
        ) : (
          <>
            <p className="text-muted">{t("recovery.text")}</p>
            <Field label={t("master_password")}>
              <PasswordInput value={password} onValue={setPassword} />
            </Field>
            <KeyfilePicker value={keyfile} onValue={setKeyfile} label={t("keyfile.if_used")} />
          </>
        )}
        {error && <Notice tone="danger">{error}</Notice>}
      </div>
      {sheet && <PrintSheet sheet={sheet} onReady={() => setReady(true)} />}
    </Modal>
  );
}
