// Скрипт страницы: находит поля входа, показывает список записей Arsenal и предлагает сохранить новый
// пароль. Интерфейс в закрытом Shadow DOM, чтобы стили и скрипты сайта его не трогали. Пароли
// приходят только по клику пользователя и сразу уходят в поле, нигде не оседая.
//
// Скрипт сайта может создать любое событие сам (dispatchEvent). Поэтому всё, что ведёт к выдаче
// пароля или к запросу в Arsenal, принимает только события с isTrusted: их создал браузер в ответ
// на настоящее действие человека.

(() => {
  if (window.__arsenal) return;
  window.__arsenal = true;

  const send = (message) =>
    new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(message, (answer) => resolve(chrome.runtime.lastError ? { error: { code: "no_extension" } } : answer));
      } catch {
        resolve({ error: { code: "no_extension" } });
      }
    });

  // ---------- поиск полей ----------

  const visible = (el) => {
    if (!el.isConnected || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 20 || r.height < 10) return false;
    const s = getComputedStyle(el);
    return s.visibility !== "hidden" && s.display !== "none" && Number(s.opacity) > 0.05;
  };
  const isPassword = (el) => el instanceof HTMLInputElement && el.type === "password";
  const textTypes = new Set(["text", "email", "tel", ""]);
  const isLoginName = (el) => {
    if (!(el instanceof HTMLInputElement) || !textTypes.has(el.type)) return false;
    const hint = `${el.autocomplete} ${el.name} ${el.id} ${el.placeholder} ${el.getAttribute("aria-label") ?? ""}`.toLowerCase();
    if (/search|поиск|captcha|otp|code|код/.test(hint)) return false;
    return /user|login|email|mail|phone|логин|почт|имя|телефон|account|ident/.test(hint) || el.autocomplete === "username";
  };
  const isOtp = (el) => {
    if (!(el instanceof HTMLInputElement) || (!textTypes.has(el.type) && el.type !== "number")) return false;
    const hint = `${el.autocomplete} ${el.name} ${el.id} ${el.placeholder} ${el.getAttribute("aria-label") ?? ""}`.toLowerCase();
    return el.autocomplete === "one-time-code" || /otp|totp|2fa|mfa|one.?time|verification|authenticat|код подтвержд|одноразов/.test(hint);
  };

  const scope = (el) => el.form ?? el.closest("form, [role=form], [role=dialog], main, body") ?? document.body;
  const inputsIn = (root) => [...root.querySelectorAll("input")].filter(visible);

  /** Поле имени перед полем пароля в той же форме. */
  function usernameFor(password) {
    const all = inputsIn(scope(password));
    const at = all.indexOf(password);
    const before = all.slice(0, at < 0 ? all.length : at).reverse();
    return before.find(isLoginName) ?? before.find((el) => el instanceof HTMLInputElement && textTypes.has(el.type)) ?? null;
  }
  function passwordFor(username) {
    const all = inputsIn(scope(username));
    return all.slice(all.indexOf(username) + 1).find(isPassword) ?? null;
  }

  /** Записывает значение так, чтобы React, Vue и Angular увидели изменение. */
  function setValue(el, value) {
    el.focus();
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // ---------- интерфейс ----------

  const host = document.createElement("arsenal-ui");
  host.style.cssText = "all: initial; position: fixed; inset: 0 auto auto 0; z-index: 2147483647; width: 0; height: 0;";
  const root = host.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>
    :host { color-scheme: light dark; }
    * { box-sizing: border-box; font: 13px/1.35 system-ui, -apple-system, "Segoe UI", sans-serif; }
    .badge { position: fixed; width: 22px; height: 22px; border: 0; padding: 3px; border-radius: 6px; cursor: pointer;
      background: transparent; display: none; }
    .badge:hover, .badge:focus-visible { background: rgba(127,127,127,.18); outline: none; }
    .badge svg { width: 16px; height: 16px; display: block; border-radius: 4px; }
    .panel, .toast { position: fixed; min-width: 260px; max-width: 360px; background: #1f2226; color: #e7e9eb; border: 1px solid #2e3237;
      border-radius: 10px; box-shadow: 0 12px 32px rgba(0,0,0,.35); padding: 6px; display: none; }
    @media (prefers-color-scheme: light) {
      .panel, .toast { background: #fff; color: #1a1d20; border-color: #d3d7db; box-shadow: 0 12px 32px rgba(0,0,0,.14); }
      .row:hover, .row[aria-selected=true] { background: #eceef0 !important; }
      .muted { color: #464d54 !important; }
      .btn.ghost { color: #1a1d20 !important; }
      .btn.primary { background: #1d5f83 !important; color: #fff !important; }
      .row .ico, .tag { background: #dbe8f0 !important; color: #1d5f83 !important; }
    }
    .head { display: flex; align-items: center; gap: 6px; padding: 4px 6px 6px; font-weight: 600; font-size: 12px; }
    .head svg { width: 16px; height: 16px; border-radius: 4px; }
    .row { display: flex; align-items: center; gap: 10px; width: 100%; border: 0; background: transparent; color: inherit; text-align: left;
      padding: 7px 8px; border-radius: 7px; cursor: pointer; }
    .row:hover, .row[aria-selected=true] { background: #292d32; }
    .row .ico { flex: none; width: 26px; height: 26px; border-radius: 7px; background: #23313b; color: #8bbcd9; display: grid;
      place-items: center; font-weight: 700; font-size: 12px; }
    .row .txt { min-width: 0; flex: 1; }
    .row .title { display: block; font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .row .sub { display: block; font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .muted { color: #adb3ba; }
    .note { padding: 8px; }
    .tag { font-size: 11px; padding: 1px 6px; border-radius: 99px; background: #23313b; color: #8bbcd9; }
    .actions { display: flex; gap: 6px; justify-content: flex-end; padding: 6px 4px 2px; }
    .btn { border: 0; border-radius: 7px; padding: 6px 12px; cursor: pointer; font-weight: 500; }
    .btn.primary { background: #8bbcd9; color: #0f1a21; }
    .btn.primary:hover { background: #a3cbe3; }
    .btn.ghost { background: transparent; color: #e7e9eb; }
    .btn.ghost:hover { background: rgba(127,127,127,.18); }
    .toast { right: 16px; top: 16px; padding: 10px; width: 320px; }
    .toast .head { padding: 0 2px 4px; font-size: 13px; }
  </style>
  <button class="badge" part="badge" title="Arsenal" aria-label="Arsenal: выбрать вход"></button>
  <div class="panel" role="listbox" aria-label="Arsenal"></div>
  <div class="toast" role="dialog" aria-label="Arsenal"></div>`;

  const LOGO = `<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#1f2226"/><path d="M16 6 25 26h-4.2l-1.9-4.6h-5.8L11.2 26H7Z" fill="#8bbcd9"/><path d="M16 13.2 17.7 17.8h-3.4Z" fill="#1f2226"/></svg>`;
  const badge = root.querySelector(".badge");
  const panel = root.querySelector(".panel");
  const toast = root.querySelector(".toast");
  badge.innerHTML = LOGO;

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  const attach = () => {
    if (!host.isConnected) (document.body ?? document.documentElement).appendChild(host);
  };

  let field = null; // поле, у которого стоит значок
  let logins = null; // кэш на эту страницу: [] или список
  let selected = -1;

  async function loadLogins(force = false) {
    if (logins && !force) return logins;
    const answer = await send({ type: "logins" });
    if (answer?.error) {
      logins = null;
      return { error: answer.error };
    }
    logins = answer?.ok ?? [];
    return logins;
  }

  function placeBadge() {
    if (!field || !visible(field)) {
      badge.style.display = "none";
      return;
    }
    const r = field.getBoundingClientRect();
    badge.style.display = "block";
    badge.style.left = `${Math.round(r.right - 26)}px`;
    badge.style.top = `${Math.round(r.top + (r.height - 22) / 2)}px`;
  }

  function placePanel(anchor) {
    const r = anchor.getBoundingClientRect();
    panel.style.display = "block";
    const h = panel.offsetHeight;
    const below = innerHeight - r.bottom > h + 8 || r.top < h + 8;
    panel.style.left = `${Math.max(8, Math.min(r.left, innerWidth - panel.offsetWidth - 8))}px`;
    panel.style.top = `${below ? r.bottom + 4 : r.top - h - 4}px`;
  }

  function closePanel() {
    panel.style.display = "none";
    selected = -1;
  }

  const ERRORS = {
    locked: "Хранилище Arsenal заблокировано. Откройте Arsenal и введите мастер-пароль.",
    no_vault: "В Arsenal ещё нет хранилища.",
    not_running: "Arsenal не запущен. Запустите приложение.",
    no_host: "Нет связи с Arsenal. Выполните «arsenal browser install» и перезапустите браузер.",
    timeout: "Arsenal не ответил.",
  };

  async function openPanel(anchor) {
    attach();
    panel.innerHTML = `<div class="head">${LOGO}Arsenal</div><div class="note muted">Загрузка…</div>`;
    placePanel(anchor);
    const list = await loadLogins(true);
    if (list.error) {
      const text = ERRORS[list.error.code] ?? list.error.message ?? "Ошибка";
      const open = list.error.code === "locked" ? `<div class="actions"><button class="btn primary" data-show>Открыть Arsenal</button></div>` : "";
      panel.innerHTML = `<div class="head">${LOGO}Arsenal</div><div class="note muted">${esc(text)}</div>${open}`;
      panel.querySelector("[data-show]")?.addEventListener("click", (ev) => {
        if (!ev.isTrusted) return;
        send({ type: "show" });
        closePanel();
      });
    } else if (!list.length) {
      panel.innerHTML = `<div class="head">${LOGO}Arsenal</div><div class="note muted">Для ${esc(location.hostname)} записей нет. После входа Arsenal предложит сохранить пароль.</div>`;
    } else {
      panel.innerHTML =
        `<div class="head">${LOGO}Arsenal</div>` +
        list
          .map(
            (e, i) => `<button class="row" role="option" data-i="${i}" aria-selected="false">
              <span class="ico">${esc((e.title || "?").slice(0, 1).toUpperCase())}</span>
              <span class="txt"><span class="title">${esc(e.title)}</span><span class="sub muted">${esc(e.username || "без логина")}</span></span>
              ${e.totp ? `<span class="tag" title="Есть код 2FA">2FA</span>` : ""}
            </button>`,
          )
          .join("");
      panel.querySelectorAll(".row").forEach((row) => {
        row.addEventListener("mousedown", (ev) => ev.preventDefault()); // не забирать фокус у поля
        row.addEventListener("click", (ev) => {
          if (ev.isTrusted) fill(list[Number(row.dataset.i)]);
        });
      });
    }
    placePanel(anchor);
  }

  function highlight(delta) {
    const rows = [...panel.querySelectorAll(".row")];
    if (!rows.length) return;
    selected = (selected + delta + rows.length) % rows.length;
    rows.forEach((r, i) => r.setAttribute("aria-selected", String(i === selected)));
    rows[selected].scrollIntoView({ block: "nearest" });
  }

  async function fill(entry) {
    const target = field;
    closePanel();
    if (!target) return;
    const answer = await send({ type: "fill", id: entry.id });
    if (answer?.error) return showToast("Не удалось заполнить", ERRORS[answer.error.code] ?? answer.error.message);
    const { username, password, totp } = answer.ok;
    if (isOtp(target)) {
      if (totp) setValue(target, totp);
      return;
    }
    const pass = isPassword(target) ? target : passwordFor(target);
    const user = isPassword(target) ? usernameFor(target) : target;
    if (user && username) setValue(user, username);
    if (pass && password) setValue(pass, password);
    (pass ?? user)?.focus();
    // Двухшаговый вход (сначала логин, потом пароль): запомним выбор до появления поля пароля.
    // Выбор сделан настоящим действием человека и живёт недолго.
    if (!pass && password) chosen = { entry, until: Date.now() + CHOSEN_MS };
  }

  const CHOSEN_MS = 120_000;
  let chosen = null;

  // ---------- предложение сохранить ----------

  function showToast(title, text, buttons = []) {
    attach();
    toast.innerHTML = `<div class="head">${LOGO}${esc(title)}</div><div class="muted">${esc(text)}</div>` + (buttons.length ? `<div class="actions"></div>` : "");
    const box = toast.querySelector(".actions");
    for (const b of buttons) {
      const el = document.createElement("button");
      el.className = `btn ${b.primary ? "primary" : "ghost"}`;
      el.textContent = b.label;
      el.addEventListener("click", (ev) => {
        if (!ev.isTrusted) return;
        toast.style.display = "none";
        b.run?.();
      });
      box.appendChild(el);
    }
    toast.style.display = "block";
    clearTimeout(showToast.timer);
    showToast.timer = setTimeout(() => (toast.style.display = "none"), buttons.length ? 45_000 : 5_000);
  }

  function offerSave(offer) {
    const what = offer.status === "updated" ? "Обновить пароль в Arsenal?" : "Сохранить пароль в Arsenal?";
    const detail = `${offer.title}${offer.username ? ` · ${offer.username}` : ""}`;
    showToast(what, detail, [
      { label: "Не сейчас", run: () => send({ type: "decide", save: false }) },
      {
        label: offer.status === "updated" ? "Обновить" : "Сохранить",
        primary: true,
        run: async () => {
          const r = await send({ type: "decide", save: true });
          if (r?.error) showToast("Не сохранено", ERRORS[r.error.code] ?? r.error.message);
          else if (r?.ok) showToast("Сохранено в Arsenal", detail);
        },
      },
    ]);
  }

  let lastSubmit = "";
  async function captured(pass) {
    const password = pass?.value;
    if (!password || password.length < 4) return;
    const user = usernameFor(pass);
    const username = user?.value?.trim() ?? "";
    const key = `${username}\u0000${password}`;
    if (key === lastSubmit) return;
    lastSubmit = key;
    // Форма регистрации или смены пароля: два поля пароля. Берём последнее (новый пароль).
    const offer = await send({ type: "offer_save", username, password });
    if (offer?.ok) offerSave(offer.ok);
  }

  function passwordsNear(el) {
    return inputsIn(scope(el)).filter((i) => isPassword(i) && i.value);
  }

  document.addEventListener(
    "submit",
    (ev) => {
      const list = passwordsNear(ev.target instanceof Element ? ev.target.querySelector("input") ?? ev.target : document.body);
      if (list.length) captured(list.at(-1));
    },
    true,
  );
  // Сайты без настоящей формы: Enter в поле пароля или клик по кнопке рядом.
  document.addEventListener(
    "keydown",
    (ev) => {
      if (ev.isTrusted && ev.key === "Enter" && isPassword(ev.target)) captured(passwordsNear(ev.target).at(-1) ?? ev.target);
    },
    true,
  );
  document.addEventListener(
    "click",
    (ev) => {
      const button = ev.target instanceof Element ? ev.target.closest("button, input[type=submit], [role=button]") : null;
      if (!ev.isTrusted || !button || host.contains(ev.target)) return;
      const list = passwordsNear(button);
      if (list.length) captured(list.at(-1));
    },
    true,
  );

  // ---------- фокус, клавиши, позиция ----------

  const usable = (el) => isPassword(el) || isLoginName(el) || isOtp(el);

  document.addEventListener(
    "focusin",
    async (ev) => {
      const el = ev.composedPath()[0];
      if (!(el instanceof HTMLInputElement) || !usable(el)) return;
      field = el;
      attach();
      placeBadge();
      if (isPassword(el) && chosen) {
        const { entry, until } = chosen;
        chosen = null;
        if (Date.now() < until) fill(entry);
      }
    },
    true,
  );

  document.addEventListener(
    "focusout",
    () =>
      setTimeout(() => {
        if (document.activeElement !== field) closePanel();
      }, 150),
    true,
  );

  document.addEventListener(
    "keydown",
    (ev) => {
      // Сайт не должен открыть список и «нажать» Enter за человека.
      if (!ev.isTrusted || ev.target !== field) return;
      const open = panel.style.display === "block";
      if (ev.key === "ArrowDown" && ev.altKey) {
        ev.preventDefault();
        openPanel(field);
      } else if (open && (ev.key === "ArrowDown" || ev.key === "ArrowUp")) {
        ev.preventDefault();
        highlight(ev.key === "ArrowDown" ? 1 : -1);
      } else if (open && ev.key === "Enter" && selected >= 0 && Array.isArray(logins)) {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        fill(logins[selected]);
      } else if (open && ev.key === "Escape") {
        ev.preventDefault();
        closePanel();
      }
    },
    true,
  );

  badge.addEventListener("mousedown", (ev) => ev.preventDefault());
  badge.addEventListener("click", (ev) => {
    if (!ev.isTrusted || !field) return;
    if (panel.style.display === "block") closePanel();
    else openPanel(field);
  });

  const reposition = () => {
    placeBadge();
    if (panel.style.display === "block" && field) placePanel(field);
  };
  addEventListener("scroll", reposition, true);
  addEventListener("resize", reposition);
  document.addEventListener(
    "pointerdown",
    (ev) => {
      if (!ev.composedPath().includes(host) && ev.target !== field) closePanel();
    },
    true,
  );

  // Окно расширения просит действовать от имени этой страницы: адрес для Arsenal подставит браузер.
  chrome.runtime.onMessage.addListener((message, sender, reply) => {
    if (sender.id !== chrome.runtime.id || window !== window.top) return false;
    if (message?.type === "popup_logins") {
      loadLogins(true).then(reply);
      return true;
    }
    if (message?.type === "popup_fill") {
      const entry = Array.isArray(logins) ? logins.find((e) => e.id === message.id) : null;
      field = document.activeElement instanceof HTMLInputElement && usable(document.activeElement) ? document.activeElement : inputsIn(document).find(isPassword) ?? inputsIn(document).find(isLoginName) ?? null;
      if (entry && field) fill(entry).then(() => reply({ ok: true }));
      else reply({ error: { code: "no_field", message: "На странице нет поля входа" } });
      return true;
    }
    if (message?.type === "popup_copy_totp") {
      send({ type: "copy_totp", id: message.id }).then(reply);
      return true;
    }
    return false;
  });

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type !== "open_picker" || (window !== window.top && !document.hasFocus())) return;
    const target = document.activeElement instanceof HTMLInputElement && usable(document.activeElement) ? document.activeElement : inputsIn(document).find(isPassword) ?? inputsIn(document).find(isLoginName);
    if (!target) return;
    field = target;
    target.focus();
    attach();
    placeBadge();
    openPanel(target);
  });

  // После перехода на новую страницу предложение сохранить ещё ждёт в фоне: покажем его здесь.
  if (window === window.top) {
    send({ type: "pending" }).then((answer) => {
      if (answer?.ok) offerSave(answer.ok);
    });
  }
  // Сайт мог показать форму входа позже (SPA): значок появится при фокусе, отдельный наблюдатель не нужен.
})();
