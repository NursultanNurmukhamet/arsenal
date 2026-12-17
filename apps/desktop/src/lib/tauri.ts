import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open, save } from "@tauri-apps/plugin-dialog";
import { openUrl } from "@tauri-apps/plugin-opener";
import type { Backend, PickOptions } from "./api";
import type { BackendEvent } from "./types";

const filters = (o: PickOptions) => (o.extensions ? [{ name: o.extensions.join(", "), extensions: o.extensions }] : []);

export const tauriBackend: Backend = {
  call: (method, params) => invoke("api", { method, params }),
  listen: (fn) => void listen<BackendEvent>("arsenal", (e) => fn(e.payload)),
  pickOpen: (o) =>
    open({ title: o.title, directory: o.directory ?? false, multiple: false, defaultPath: o.defaultPath, filters: filters(o) }),
  pickSave: (o) => save({ title: o.title, defaultPath: o.defaultPath, filters: filters(o) }),
  onDrop: (hover, drop) =>
    void getCurrentWebview().onDragDropEvent(({ payload }) => {
      if (payload.type === "enter") hover(true);
      else if (payload.type === "leave") hover(false);
      else if (payload.type === "drop") {
        hover(false);
        drop(payload.paths);
      }
    }),
  openUrl: (url) => openUrl(url),
};
