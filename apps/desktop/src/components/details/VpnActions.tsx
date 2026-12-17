import { Download, FileUp, QrCode } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { attempt, refreshEntries } from "../../lib/actions";
import { api, native } from "../../lib/api";
import { useT } from "../../lib/i18n";
import { toast } from "../../lib/store";
import type { EntryView } from "../../lib/types";
import { Button, Notice } from "../ui/controls";
import { Modal } from "../ui/Modal";

export const VPN_FILES = ["conf", "ovpn"];

/** Действия с конфигом VPN: сохранить файл для клиента, показать QR для телефона, заменить файлом. */
export function VpnActions({ entry, editing }: { entry: EntryView; editing: boolean }) {
  const t = useT();
  const [qr, setQr] = useState(false);
  const closeQr = useCallback(() => setQr(false), []);
  const has = entry.secrets.includes("config");
  const wireguard = (entry.attrs.vpn_type ?? "").toLowerCase() === "wireguard";

  const save = () =>
    attempt(async () => {
      const { name } = await api<{ name: string }>("vpn.suggest_name", { id: entry.id });
      const path = await native().pickSave({ title: t("vpn.save"), defaultPath: name, extensions: VPN_FILES });
      if (!path) return;
      await api("vpn.export", { id: entry.id, path });
      toast(t("vpn.saved", { name }), { tone: "ok" });
    });

  const replace = () =>
    attempt(async () => {
      const path = await native().pickOpen({ title: t("vpn.file"), extensions: VPN_FILES });
      if (!path) return;
      await api("vpn.replace", { id: entry.id, path });
      await refreshEntries();
      toast(t("vpn.replaced"), { tone: "ok" });
    });

  return (
    <div className="mt-3 flex flex-wrap gap-2">
      {has && (
        <Button size="sm" icon={Download} onClick={() => void save()}>
          {t("vpn.save")}
        </Button>
      )}
      {has && wireguard && (
        <Button size="sm" icon={QrCode} onClick={() => setQr(true)}>
          {t("vpn.qr")}
        </Button>
      )}
      {(editing || !has) && (
        <Button size="sm" variant={has ? "ghost" : "default"} icon={FileUp} onClick={() => void replace()}>
          {t(has ? "vpn.replace" : "vpn.load")}
        </Button>
      )}
      {qr && <QrDialog entry={entry} onClose={closeQr} />}
    </div>
  );
}

/** QR со всем конфигом, включая закрытый ключ: показывается только по запросу и закрывается сам через минуту. */
function QrDialog({ entry, onClose }: { entry: EntryView; onClose: () => void }) {
  const t = useT();
  const [svg, setSvg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    api<{ svg: string }>("vpn.qr", { id: entry.id }).then(
      (r) => live && setSvg(r.svg),
      (e: unknown) => live && setError(e instanceof Error ? e.message : String(e)),
    );
    const timer = setTimeout(onClose, 60_000);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [entry.id, onClose]);
  return (
    <Modal title={t("vpn.qr_title", { name: entry.title })} width="sm" onClose={onClose} footer={<Button onClick={onClose}>{t("close")}</Button>}>
      {error ? (
        <Notice tone="danger">{error}</Notice>
      ) : (
        <div className="space-y-3">
          <div className="mx-auto w-fit rounded-lg bg-white p-3">
            {svg ? <img alt={t("vpn.qr")} src={`data:image/svg+xml;utf8,${encodeURIComponent(svg)}`} className="size-64" /> : <div className="size-64" />}
          </div>
          <Notice tone="warn">{t("vpn.qr_warning")}</Notice>
        </div>
      )}
    </Modal>
  );
}
