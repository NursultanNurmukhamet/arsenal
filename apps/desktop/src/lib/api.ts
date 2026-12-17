import { isTauri } from "@tauri-apps/api/core";
import type { BackendEvent } from "./types";

export interface PickOptions {
  title?: string;
  directory?: boolean;
  defaultPath?: string;
  extensions?: string[];
}

/** Всё, что интерфейсу нужно от оболочки. Реализации: Tauri и демо-бэкенд. */
export interface Backend {
  call(method: string, params: Record<string, unknown>): Promise<unknown>;
  listen(fn: (e: BackendEvent) => void): void;
  pickOpen(o: PickOptions): Promise<string | null>;
  pickSave(o: PickOptions): Promise<string | null>;
  onDrop(hover: (over: boolean) => void, drop: (paths: string[]) => void): void;
  openUrl(url: string): Promise<void>;
}

export class ApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

let backend: Backend | null = null;

export async function initBackend(): Promise<boolean> {
  if (backend) return true;
  if (isTauri() && !(__MOCK__ && import.meta.env.VITE_MOCK)) {
    backend = (await import("./tauri")).tauriBackend;
  } else if (__MOCK__) {
    backend = (await import("../mock/backend")).createMockBackend(new URLSearchParams(location.search));
  }
  return backend !== null;
}

export function setBackend(b: Backend | null) {
  backend = b;
}

export function native(): Backend {
  if (!backend) throw new ApiError("unsupported", "backend is not available");
  return backend;
}

function toApiError(e: unknown): ApiError {
  if (e instanceof ApiError) return e;
  if (typeof e === "object" && e !== null && "code" in e && "message" in e)
    return new ApiError(String(e.code), String(e.message));
  return new ApiError("internal", typeof e === "string" ? e : "");
}

export async function api<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
  try {
    return (await native().call(method, params)) as T;
  } catch (e) {
    throw toApiError(e);
  }
}
