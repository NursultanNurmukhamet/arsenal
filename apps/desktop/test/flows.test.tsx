import {
  act,
  render,
  renderHook,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { App } from "../src/App";
import { removeLater, trash } from "../src/lib/actions";
import { comboOf } from "../src/lib/hotkeys";
import { get, openDialog, set } from "../src/lib/store";
import { useAuditText } from "../src/screens/auditText";
import { openVault } from "./util";

let vault: Awaited<ReturnType<typeof openVault>>;
const user = userEvent.setup();
const named = (title: string) => get().entries.find((e) => e.title === title)!;

beforeEach(async () => {
  vault = await openVault();
});

describe("основные сценарии", () => {
  it("разблокировка: неверный пароль, затем верный", async () => {
    vault = await openVault("");
    render(<App />);
    // На старте — список учёток: выбираем нужную, затем вводим пароль.
    await user.click(await screen.findByText("Рабочая"));
    const field = await screen.findByLabelText("Мастер-пароль");
    await user.type(field, "wrong{Enter}");
    expect(
      await screen.findByText(/Неверный пароль или ключевой файл/),
    ).toBeTruthy();
    await user.clear(screen.getByLabelText("Мастер-пароль"));
    await user.type(screen.getByLabelText("Мастер-пароль"), "right{Enter}");
    expect(
      await screen.findByRole("heading", { name: "Библиотека" }),
    ).toBeTruthy();
  });

  it("сетка: стрелки двигают фокус, Enter подключает", async () => {
    render(<App />);
    const cells = (await screen.findAllByRole("gridcell")).filter((c) =>
      c.hasAttribute("data-entry"),
    );
    act(() => cells[0]!.focus());
    await user.keyboard("{ArrowRight}");
    await waitFor(() => expect(document.activeElement).toBe(cells[1]));
    vault.calls.length = 0;
    await user.keyboard("{Enter}");
    await waitFor(() => expect(vault.calls).toContain("ssh.connect"));
  });

  it("палитра открывается по Ctrl+K и в русской раскладке", async () => {
    render(<App />);
    expect(
      comboOf({
        code: "KeyK",
        key: "л",
        ctrlKey: true,
        metaKey: false,
        altKey: false,
        shiftKey: false,
      }),
    ).toBe("Ctrl+K");
    await user.keyboard("{Control>}k{/Control}");
    const input = await screen.findByPlaceholderText("Имя записи или команда");
    await user.type(input, "web-1");
    vault.calls.length = 0;
    await user.keyboard("{Enter}");
    await waitFor(() => expect(vault.calls).toContain("ssh.connect"));
    expect(get().palette).toBe(false);
  });

  it("корзина отменяется кнопкой в уведомлении", async () => {
    render(<App />);
    const { id } = named("web-1");
    await act(() => trash([id]));
    expect(named("web-1").trashed).toBe(true);
    await user.click(await screen.findByRole("button", { name: "Отменить" }));
    await waitFor(() => expect(named("web-1").trashed).toBe(false));
  });

  it("отложенное удаление не выполняется после отмены", async () => {
    let done = 0;
    removeLater("x:y", "Удалено", async () => void done++);
    expect(get().hidden).toEqual(["x:y"]);
    get().toasts.at(-1)?.action?.run();
    expect(get().hidden).toEqual([]);
    expect(done).toBe(0);
  });

  it("замена ключа показывает отпечатки и продолжает после согласия", async () => {
    render(<App />);
    act(() => openDialog({ type: "rotate", server: named("dev-1").id }));
    const dialog = await screen.findByRole("dialog");
    await user.click(
      within(dialog).getByRole("button", { name: "Создать и проверить" }),
    );
    const agree = await within(dialog).findByRole(
      "button",
      { name: "Совпадает, продолжить" },
      { timeout: 3000 },
    );
    expect(dialog.textContent).toContain("SHA256:");
    vault.calls.length = 0;
    await user.click(agree);
    await waitFor(() =>
      expect(vault.calls).toEqual(
        expect.arrayContaining(["ssh.trust_host", "rotate.start"]),
      ),
    );
    expect(
      await within(dialog).findByText(
        /Вход с новым ключом работает/,
        {},
        { timeout: 3000 },
      ),
    ).toBeTruthy();
  });
});

describe("запросы агентов", () => {
  const raise = async (patch: object = {}) => {
    vault.backend.raiseApprovals();
    await waitFor(() => expect(get().approvals.length).toBeGreaterThan(0));
    const [first] = get().approvals;
    act(() => set({ approvals: [{ ...first!, ...patch }] }));
    return screen.findByRole("alertdialog");
  };

  it("опасную команду нельзя разрешить на сессию, кнопка согласия не в фокусе", async () => {
    render(<App />);
    const dialog = await raise({ dangerous: true, allow_session: true });
    expect(
      within(dialog).queryByRole("button", { name: "Разрешить на сессию" }),
    ).toBeNull();
    const once = within(dialog).getByRole<HTMLButtonElement>("button", {
      name: "Разрешить один раз",
    });
    expect(once.disabled).toBe(true);
    expect(document.activeElement).not.toBe(once);
    await waitFor(() => expect(once.disabled).toBe(false), { timeout: 2000 });
  });

  it("предупреждает о невидимых символах", async () => {
    render(<App />);
    const dialog = await raise({ detail: "ls \u202ecod.exe" });
    expect(dialog.textContent).toContain("невидимые символы");
  });

  it("запрос от ssh-agent описан отдельно", async () => {
    render(<App />);
    const dialog = await raise({
      operation: "key_use",
      agent_name: "ssh-agent",
      entry_title: "deploy",
    });
    expect(dialog.textContent).toContain(
      "Программа на этом компьютере хочет использовать ключ deploy",
    );
  });

  it("Esc откладывает, но ничего не решает", async () => {
    render(<App />);
    await raise();
    vault.calls.length = 0;
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(vault.calls).not.toContain("agents.decide");
  });
});

describe("соответствие ядру", () => {
  it("импорт отправляет сопоставление «столбец: поле» целиком", async () => {
    render(<App />);
    const sent: unknown[] = [];
    const call = vault.backend.call;
    vault.backend.call = (method, params) => {
      if (method === "import.preview") sent.push(params.mapping);
      return call(method, params);
    };
    act(() =>
      openDialog({ type: "import", path: "C:\\x\\list.csv", source: "csv" }),
    );
    const column = await screen.findByLabelText<HTMLButtonElement>("Address");
    expect(column.dataset.value).toBe("secret.Address");
    await user.click(column);
    const list = screen.getByRole("listbox");
    expect(
      within(list).getByRole("option", { selected: true }).textContent,
    ).toBe(column.textContent);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(screen.getByRole("dialog")).toBeTruthy();
    await user.click(column);
    await user.click(
      within(screen.getByRole("listbox")).getByRole("option", {
        name: "Хост или IP",
      }),
    );
    expect(column.dataset.value).toBe("host");
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[0]).toBeUndefined();
    expect(sent[1]).toEqual({
      Name: "title",
      Login: "username",
      Secret: "secret.Secret",
      Address: "host",
      Comment: "notes",
    });
  });

  it("агент с именем owner не выдаёт себя в журнале за владельца", () => {
    const { result } = renderHook(() => useAuditText());
    const event = {
      seq: 1,
      time: "",
      actor: "owner",
      action: "exec",
      entry: null,
      entry_title: null,
      detail: "",
      outcome: "exit 2",
      approved: null,
    };
    expect(result.current.actor(event)).toBe("Вы");
    expect(result.current.actor({ ...event, agent: "gone" })).toBe("owner");
    expect(result.current.outcome(event)).toBe("Код 2");
    expect(result.current.action({ ...event, action: "export" })).toBe(
      "Экспорт",
    );
  });
});
