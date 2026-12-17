// Автообновление настольной сборки. Обновления подписаны отдельным ключом (pubkey в tauri.conf.json),
// качаются из релизов на GitHub. В демо-бэкенде и в вебе недоступно.
import { isTauri } from "@tauri-apps/api/core";
import type { Update } from "@tauri-apps/plugin-updater";
import { tr } from "./i18n";
import { dismissToast, get, set, toast } from "./store";

/** Проверка обновлений есть только в настоящей настольной сборке, не в демо-бэкенде. */
function enabled(): boolean {
  return isTauri() && !(__MOCK__ && import.meta.env.VITE_MOCK);
}

/** Найденное обновление держим здесь, чтобы установить его без повторной проверки. */
let pending: Update | null = null;

/** Проверить наличие обновления. `manual` — показывать результат, даже когда обновлений нет. */
export async function checkForUpdate(manual = false): Promise<void> {
  if (!enabled()) {
    if (manual) toast(tr("update.unsupported"));
    return;
  }
  try {
    const { check } = await import("@tauri-apps/plugin-updater");
    pending = await check();
    if (pending) {
      set({ update: { version: pending.version } });
      if (manual) toast(tr("update.available", { version: pending.version }), { tone: "ok" });
    } else {
      set({ update: null });
      if (manual) toast(tr("update.none"), { tone: "ok" });
    }
  } catch {
    // Проверка обновлений не должна мешать работе: при ручной проверке покажем ошибку, иначе молчим.
    if (manual) toast(tr("update.check_failed"), { tone: "error" });
  }
}

/** Скачать и установить обновление, затем перезапустить программу. */
export async function runUpdate(): Promise<void> {
  if (!enabled() || get().updating) return;
  if (!pending) {
    await checkForUpdate(true);
    if (!pending) return;
  }
  set({ updating: true });
  const progress = toast(tr("update.downloading"), { ttl: 120000 });
  try {
    const { relaunch } = await import("@tauri-apps/plugin-process");
    await pending.downloadAndInstall();
    await relaunch();
  } catch {
    set({ updating: false });
    dismissToast(progress);
    toast(tr("update.failed"), { tone: "error" });
  }
}
