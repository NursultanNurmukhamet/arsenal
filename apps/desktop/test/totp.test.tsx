import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { TotpSection, groupCode } from "../src/components/details/TotpRow";
import { api } from "../src/lib/api";
import { get } from "../src/lib/store";
import { totpCode } from "../src/mock/tools";
import { openVault } from "./util";

const SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
let vault: Awaited<ReturnType<typeof openVault>>;

beforeEach(async () => {
  vault = await openVault();
});

const withOtp = () => get().entries.find((e) => e.secrets.includes("otp"))!;
const withoutOtp = () => get().entries.find((e) => e.kind === "password" && !e.secrets.includes("otp"))!;

describe("коды 2FA", () => {
  it("расчёт совпадает с RFC 6238", async () => {
    expect((await totpCode(SECRET, 59_000)).code).toBe("287082");
    expect((await totpCode(`otpauth://totp/x?secret=${SECRET}&digits=8`, 1111111109_000)).code).toBe("07081804");
    expect(groupCode("287082")).toBe("287 082");
    expect(groupCode("07081804")).toBe("0708 1804");
  });

  it("карточка показывает код и не просит секрет", async () => {
    render(<TotpSection entry={withOtp()} editing={false} />);
    await waitFor(() => expect(document.body.textContent).toMatch(/\d{3} \d{3}/));
    expect(vault.calls).toContain("totp.code");
    expect(vault.calls).not.toContain("entries.secret");
  });

  it("секрет проверяется до сохранения", async () => {
    const user = userEvent.setup();
    const entry = withoutOtp();
    render(<TotpSection entry={entry} editing />);
    await user.click(screen.getByRole("button", { name: "Добавить код 2FA" }));
    const field = screen.getByLabelText("Секрет 2FA");
    await user.type(field, "abc");
    expect(await screen.findByText(/base32|короткий/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Сохранить" }) as HTMLButtonElement).disabled).toBe(true);

    await user.clear(field);
    await user.type(field, `otpauth://totp/Acme:me?secret=${SECRET}`);
    await waitFor(() => expect(document.body.textContent).toContain("Acme · me"));
    await user.click(screen.getByRole("button", { name: "Сохранить" }));
    await waitFor(async () => expect((await api<{ value: string }>("entries.secret", { id: entry.id, field: "otp" })).value).toContain(SECRET));
  });
});
