import { setBackend } from "../src/lib/api";
import { refreshStatus, start } from "../src/lib/actions";
import { DEFAULT_SETTINGS, clearVaultData, set } from "../src/lib/store";
import type { EntryView } from "../src/lib/types";
import { MockBackend } from "../src/mock/backend";

/** Открытое демо-хранилище. `calls` хранит имена вызванных методов, без параметров. */
export async function openVault(options = "unlocked") {
  clearVaultData();
  set({ status: null, settings: DEFAULT_SETTINGS, toasts: [] });
  const backend = new MockBackend(new URLSearchParams(options));
  const calls: string[] = [];
  const original = backend.call.bind(backend);
  backend.call = (method, params) => {
    calls.push(method);
    return original(method, params);
  };
  setBackend(backend);
  await start();
  await refreshStatus();
  return { backend, calls };
}

export function entry(patch: Partial<EntryView> = {}): EntryView {
  return {
    id: "1", kind: "server", title: "web-1", username: "deploy", url: "", notes: "", tags: [], attrs: {}, secrets: [], files: [],
    favorite: false, icon: null, color: null, group: "g", trashed: false, expires: null, created: null, modified: null, last_used: null, uses: 0,
    ...patch,
  } as EntryView;
}
