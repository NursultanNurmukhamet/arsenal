// Окно расширения. Само к Arsenal за паролями не ходит: просит скрипт страницы, чтобы адрес сайта
// подставил браузер, а не окно.

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const ask = (message) =>
  new Promise((resolve) => chrome.runtime.sendMessage(message, (a) => resolve(chrome.runtime.lastError ? { error: { code: "no_extension" } } : a)));

const tell = (tabId, message) =>
  new Promise((resolve) =>
    chrome.tabs.sendMessage(tabId, message, { frameId: 0 }, (a) => resolve(chrome.runtime.lastError ? { error: { code: "no_page" } } : a)),
  );

function message(title, text = "", extra = "") {
  $("list").replaceChildren();
  const box = $("message");
  box.hidden = false;
  box.innerHTML = `<b>${esc(title)}</b>${esc(text)}${extra}`;
}

function setState(text, tone = "") {
  const el = $("state");
  el.textContent = text;
  el.className = `state ${tone}`;
}

async function main() {
  $("open").addEventListener("click", () => ask({ type: "show" }).then(() => window.close()));

  const status = await ask({ type: "status" });
  if (status?.error) {
    setState("нет связи", "warn");
    if (status.error.code === "not_running") return message("Arsenal не запущен", "Запустите приложение Arsenal.");
    return message(
      "Нет связи с Arsenal",
      "Один раз выполните в терминале и перезапустите браузер:",
      `<br><code>arsenal browser install</code>`,
    );
  }
  const state = status.ok?.state;
  if (state !== "unlocked") {
    setState(state === "locked" ? "заблокировано" : "нет хранилища", "warn");
    return message(
      state === "locked" ? "Хранилище заблокировано" : "Хранилища нет",
      state === "locked" ? "Откройте Arsenal и введите мастер-пароль." : "Создайте хранилище в Arsenal.",
    );
  }
  setState("открыто", "ok");

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let host = "";
  try {
    host = new URL(tab?.url ?? "").hostname;
  } catch {}
  if (!tab?.id || !/^https?:/i.test(tab.url ?? "")) return message("Эта страница не сайт", "Arsenal заполняет вход только на страницах http и https.");
  $("site").textContent = host;

  const logins = await tell(tab.id, { type: "popup_logins" });
  if (logins?.error || !Array.isArray(logins)) {
    return message("Страница ещё не готова", "Обновите страницу и откройте окно снова.");
  }
  if (!logins.length) return message("Записей для этого сайта нет", "После входа Arsenal предложит сохранить пароль.");

  $("message").hidden = true;
  $("list").replaceChildren(
    ...logins.map((e) => {
      const row = document.createElement("div");
      row.className = "item";
      row.setAttribute("role", "listitem");
      row.innerHTML = `<span class="ico">${esc((e.title || "?").slice(0, 1).toUpperCase())}</span>
        <span class="txt"><span class="title">${esc(e.title)}</span><span class="sub">${esc(e.username || "без логина")}</span></span>`;
      if (e.totp) {
        const code = document.createElement("button");
        code.className = "btn ghost";
        code.textContent = "2FA";
        code.title = "Скопировать код 2FA";
        code.addEventListener("click", async () => {
          const r = await tell(tab.id, { type: "popup_copy_totp", id: e.id });
          code.textContent = r?.ok ? "Скопирован" : "Ошибка";
          setTimeout(() => (code.textContent = "2FA"), 1500);
        });
        row.append(code);
      }
      if (e.password) {
        const fill = document.createElement("button");
        fill.className = "btn";
        fill.textContent = "Войти";
        fill.addEventListener("click", async () => {
          const r = await tell(tab.id, { type: "popup_fill", id: e.id });
          if (r?.ok) window.close();
          else fill.textContent = "Нет поля";
        });
        row.append(fill);
      }
      return row;
    }),
  );
}

main();
