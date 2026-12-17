import { act, render, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { SecretRow } from "../src/components/details/fields";
import { lock } from "../src/lib/actions";
import { api } from "../src/lib/api";
import { useReveal } from "../src/lib/secret";
import { get, set } from "../src/lib/store";
import { openVault } from "./util";

let vault: Awaited<ReturnType<typeof openVault>>;
let id: string;
let value: string;

beforeEach(async () => {
  vault = await openVault();
  id = get().entries.find((e) => e.kind === "password" && e.secrets.includes("Password"))?.id ?? "";
  value = (await api<{ value: string }>("entries.secret", { id, field: "Password" })).value;
  vault.calls.length = 0;
});

const everywhere = () => JSON.stringify(get()) + JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }) + location.href;
const subject = () => get().entries.find((e) => e.id === id)!;

describe("показ секрета", () => {
  it("значение не попадает ни в общее состояние, ни в хранилища браузера", async () => {
    const log = vi.spyOn(console, "log");
    render(<SecretRow entry={subject()} field="Password" label="Пароль" />);
    expect(document.body.textContent).not.toContain(value);
    await userEvent.click(screen.getByRole("button", { name: "Показать" }));
    expect(await screen.findByText(value)).toBeTruthy();
    expect(everywhere()).not.toContain(value);
    expect(log).not.toHaveBeenCalled();
  });

  it("стирается через reveal_seconds", async () => {
    set((s) => ({ settings: { ...s.settings, reveal_seconds: 1 } }));
    const { result } = renderHook(() => useReveal(id, "Password"));
    await act(() => result.current.show());
    expect(result.current.value).toBe(value);
    await waitFor(() => expect(result.current.value).toBeNull(), { timeout: 2000 });
  });

  it("стирается при смене записи", async () => {
    const { result, rerender } = renderHook((p: { id: string }) => useReveal(p.id, "Password"), { initialProps: { id } });
    await act(() => result.current.show());
    rerender({ id: "other" });
    expect(result.current.value).toBeNull();
    rerender({ id });
    expect(result.current.value).toBeNull();
  });

  it("стирается при размонтировании", async () => {
    const view = render(<SecretRow entry={subject()} field="Password" label="Пароль" />);
    await userEvent.click(screen.getByRole("button", { name: "Показать" }));
    await screen.findByText(value);
    view.unmount();
    expect(document.documentElement.outerHTML).not.toContain(value);
    render(<SecretRow entry={subject()} field="Password" label="Пароль" />);
    expect(document.body.textContent).not.toContain(value);
  });

  it("стирается при блокировке вместе со всеми данными хранилища", async () => {
    set({ view: { section: "all" }, selected: id });
    render(<App />);
    const details = await screen.findByRole("complementary", { name: subject().title });
    await userEvent.click([...details.querySelectorAll("button")].find((b) => b.getAttribute("aria-label") === "Показать")!);
    await screen.findByText(value);
    await act(() => lock());
    await waitFor(() => expect(document.documentElement.outerHTML).not.toContain(value));
    expect(get().entries).toEqual([]);
    expect(get().status?.state).toBe("locked");
  });

  it("копирование идёт через ядро, а не через буфер браузера", async () => {
    render(<SecretRow entry={subject()} field="Password" label="Пароль" />);
    await userEvent.click(screen.getByRole("button", { name: "Копировать: Пароль" }));
    await waitFor(() => expect(vault.calls).toContain("entries.copy"));
    expect(vault.calls).not.toContain("entries.secret");
  });
});

it("в коде нет опасных вызовов", () => {
  const files = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((f) => (f.isDirectory() ? files(join(dir, f.name)) : [join(dir, f.name)]));
  for (const file of files("src").filter((f) => /\.tsx?$/.test(f))) {
    const code = readFileSync(file, "utf8");
    for (const banned of ["dangerouslySetInnerHTML", "innerHTML", "navigator.clipboard", "sessionStorage", "console.log", "console.error", "console.warn", "eval(", "fetch("])
      expect(code.includes(banned), `${file}: ${banned}`).toBe(false);
    if (code.includes("localStorage")) expect(file.replaceAll("\\", "/")).toBe("src/lib/store.ts");
  }
});
