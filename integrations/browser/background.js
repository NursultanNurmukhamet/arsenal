// Фон расширения: единственное место, которое говорит с Arsenal через посредника native messaging.
// Адрес страницы берётся из sender.url, который задаёт браузер, а не из сообщения: страница не может
// выдать себя за другой сайт. Совпадение адреса с записью ещё раз проверяет само приложение.

const HOST = "com.arsenal.browser";
const TIMEOUT_MS = 15_000;
/** Предложение сохранить пароль живёт минуту: этого хватает на переход после входа. */
const PENDING_MS = 60_000;

let port = null;
let seq = 0;
const waiting = new Map();
/** tabId → { url, username, password, status, title, at }. Только в памяти фона. */
const pending = new Map();

function connect() {
  port = chrome.runtime.connectNative(HOST);
  port.onMessage.addListener((message) => {
    const job = waiting.get(message.id);
    if (!job) return;
    waiting.delete(message.id);
    clearTimeout(job.timer);
    if (message.error) job.reject(message.error);
    else job.resolve(message.ok);
  });
  port.onDisconnect.addListener(() => {
    const reason = chrome.runtime.lastError?.message ?? "";
    for (const job of waiting.values()) {
      clearTimeout(job.timer);
      job.reject({ code: "no_host", message: reason });
    }
    waiting.clear();
    port = null;
  });
}

function ask(method, params = {}) {
  if (!port) connect();
  const id = ++seq;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      if (waiting.delete(id)) reject({ code: "timeout", message: "Arsenal не ответил" });
    }, TIMEOUT_MS);
    waiting.set(id, { resolve, reject, timer });
    try {
      port.postMessage({ id, method, params });
    } catch (e) {
      waiting.delete(id);
      clearTimeout(timer);
      reject({ code: "no_host", message: String(e) });
    }
  });
}

const isWeb = (url) => typeof url === "string" && /^https?:\/\//i.test(url);
const failure = (e) => ({ error: { code: e?.code ?? "error", message: e?.message ?? String(e) } });

async function handle(message, sender) {
  const url = sender.url;
  const tab = sender.tab?.id;
  switch (message.type) {
    case "status":
      return { ok: await ask("browser.status") };
    case "logins":
      if (!isWeb(url)) return { ok: [] };
      return { ok: await ask("browser.logins", { url }) };
    case "fill":
      if (!isWeb(url)) return failure({ code: "denied", message: "не веб-страница" });
      return { ok: await ask("browser.fill", { id: message.id, url }) };
    case "copy_totp":
      if (!isWeb(url)) return failure({ code: "denied", message: "не веб-страница" });
      return { ok: await ask("browser.copy_totp", { id: message.id, url }) };
    case "show":
      return { ok: await ask("browser.show") };
    case "offer_save": {
      // Страница сообщила о входе: узнаём у Arsenal, новый ли это пароль, ничего не записывая.
      if (!isWeb(url) || tab === undefined || !message.password) return { ok: null };
      const check = await ask("browser.save", { url, username: message.username ?? "", password: message.password, dry_run: true });
      if (check.status === "same") return { ok: null };
      const offer = { url, username: message.username ?? "", password: message.password, status: check.status, title: check.title, at: Date.now() };
      pending.set(tab, offer);
      return { ok: { status: offer.status, title: offer.title, username: offer.username } };
    }
    case "pending": {
      const offer = tab === undefined ? null : pending.get(tab);
      if (!offer || Date.now() - offer.at > PENDING_MS) {
        if (tab !== undefined) pending.delete(tab);
        return { ok: null };
      }
      return { ok: { status: offer.status, title: offer.title, username: offer.username } };
    }
    case "decide": {
      const offer = tab === undefined ? null : pending.get(tab);
      if (tab !== undefined) pending.delete(tab);
      if (!offer || !message.save || Date.now() - offer.at > PENDING_MS) return { ok: null };
      return { ok: await ask("browser.save", { url: offer.url, username: offer.username, password: offer.password }) };
    }
    default:
      return failure({ code: "invalid", message: "неизвестное сообщение" });
  }
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  // Принимаем сообщения только от своих скриптов.
  if (sender.id !== chrome.runtime.id) return false;
  handle(message, sender).then(reply, (e) => reply(failure(e)));
  return true;
});

// Сочетание клавиш: открыть список входа в поле на текущей странице.
chrome.commands?.onCommand.addListener(async (command) => {
  if (command !== "fill") return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id !== undefined) chrome.tabs.sendMessage(tab.id, { type: "open_picker" }).catch(() => {});
});

chrome.tabs.onRemoved.addListener((tab) => pending.delete(tab));
