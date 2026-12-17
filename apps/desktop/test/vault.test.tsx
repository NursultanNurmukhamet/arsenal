import { act, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { lock, setSettings } from "../src/lib/actions";
import { get, openDialog, set } from "../src/lib/store";
import { useAuditText } from "../src/screens/auditText";
import { openVault } from "./util";

let vault: Awaited<ReturnType<typeof openVault>>;
const user = userEvent.setup();

beforeEach(async () => {
  vault = await openVault();
  window.print = vi.fn();
});

async function openSheet() {
  render(<App />);
  act(() => openDialog({ type: "recovery" }));
  await user.type(await screen.findByLabelText("Мастер-пароль"), "secret-master{Enter}");
  await waitFor(() => expect(document.querySelector(".print-sheet img")).toBeTruthy());
  const img = document.querySelector<HTMLImageElement>(".print-sheet img")!;
  act(() => void img.dispatchEvent(new Event("load")));
  return img;
}

it("лист восстановления печатается, QR не попадает в общее состояние", async () => {
  const img = await openSheet();
  expect(window.print).toHaveBeenCalledTimes(1);
  expect(img.src).toMatch(/^data:image\/svg\+xml,/);
  expect(JSON.stringify(get())).not.toMatch(/<svg|secret-master/);
});

it("QR исчезает при закрытии окна", async () => {
  await openSheet();
  await user.keyboard("{Escape}");
  await waitFor(() => expect(document.querySelector(".print-sheet")).toBeNull());
});

it("QR исчезает при блокировке", async () => {
  await openSheet();
  await act(() => lock());
  await waitFor(() => expect(document.querySelector(".print-sheet")).toBeNull());
});

it("после смены пароля настройки перечитываются и предлагают включить быструю разблокировку", async () => {
  await setSettings({ quick_unlock: true });
  render(<App />);
  act(() => openDialog({ type: "change_password" }));
  await user.type(await screen.findByLabelText("Текущий мастер-пароль"), "old");
  await user.type(screen.getByLabelText("Новый мастер-пароль"), "new password 42");
  await user.type(screen.getByLabelText("Повторите пароль"), "new password 42{Enter}");
  expect(await screen.findByText(/Быстрая разблокировка выключена/)).toBeTruthy();
  expect(get().settings.quick_unlock).toBe(false);
});

it("окно Argon2id показывает текущие параметры", async () => {
  render(<App />);
  act(() => openDialog({ type: "kdf" }));
  await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("Память, МиБ").value).toBe("128"));
});

it("сгенерированное значение копирует ядро", async () => {
  render(<App />);
  act(() => openDialog({ type: "generator" }));
  const copy = await within(await screen.findByRole("dialog")).findByRole<HTMLButtonElement>("button", { name: "Копировать" });
  await waitFor(() => expect(copy.disabled).toBe(false));
  await user.click(copy);
  await waitFor(() => expect(vault.calls).toContain("clipboard.copy"));
});

it("причина блокировки переведена", () => {
  const { result } = renderHook(() => useAuditText());
  const event = { seq: 1, time: "", actor: "owner", action: "lock", entry: null, entry_title: null, detail: "os_lock", outcome: "ok", approved: null };
  expect(result.current.detail(event)).toBe("блокировка системы");
  expect(result.current.detail({ ...event, action: "exec", detail: "idle" })).toBe("idle");
});

it("незаконченная правка сохраняется при блокировке и без события blur", async () => {
  render(<App />);
  const id = get().entries.find((e) => e.title === "web-1")!.id;
  act(() => set({ selected: id, editing: true }));
  const host = await screen.findByLabelText<HTMLInputElement>("Хост или IP");
  fireEvent.change(host, { target: { value: "10.9.9.12" } });
  const at = vault.calls.length;
  await act(() => lock());
  const after = vault.calls.slice(at);
  expect(after.indexOf("entries.update")).toBeGreaterThanOrEqual(0);
  expect(after.indexOf("entries.update")).toBeLessThan(after.indexOf("vault.lock"));
  expect(after.filter((c) => c === "entries.update")).toHaveLength(1);
});
