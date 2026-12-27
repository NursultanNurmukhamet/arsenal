# Внутренний API Arsenal

Один диспетчер `App::call(caller, method, params) -> Result<Value, ApiError>` обслуживает все входы:

| Вход | Транспорт | Caller |
|---|---|---|
| Интерфейс | команда Tauri `api(method, params)` | `Ui`, все методы |
| CLI и Ansible | named pipe / Unix-сокет, endpoint `service` | `Cli`, методы с пометкой CLI |
| Агенты ИИ | MCP по HTTP на 127.0.0.1 | отдельный набор инструментов, см. ниже |

Ошибка: `{ "code": string, "message": string }`. Коды: `unknown_host` (ключ сервера ещё не подтверждён, см. `ssh.trust_host`), `locked` (хранилище заблокировано), `no_vault`,
`wrong_key`, `throttled` (слишком много попыток), `not_found`, `invalid`, `denied`, `changed_on_disk`, `in_use`,
`unsupported`, `io`, `internal`. Текст сообщения готов к показу и не содержит секретов.

Даты: RFC 3339 UTC. Идентификаторы: UUID. Все имена полей в snake_case.

## Типы

```ts
type Kind = 'server' | 'ssh_key' | 'password' | 'token' | 'env' | 'note' | 'certificate'

interface EntryView {           // никогда не содержит значений секретов
  id: string; kind: Kind; title: string; username: string; url: string; notes: string
  tags: string[]; group: string; favorite: boolean; color: string | null; expires: string | null
  attrs: Record<string, string>; secrets: string[]; attachments: string[]
  created: string | null; modified: string | null; history: number; trashed: boolean
  last_used: string | null; uses: number      // для «Недавних» и сортировки по частоте
}

interface EntryPatch {          // отсутствующее поле = не менять; '' в attrs/secrets = удалить
  title?: string; username?: string; url?: string; notes?: string; tags?: string[]
  favorite?: boolean; color?: string; expires?: string | null
  attrs?: Record<string, string>; secrets?: Record<string, string>
}

interface Group { id: string; parent: string | null; name: string }   // корень: parent = null
```

Известные `attrs`:

- server: `host`, `port`, `os`, `env` (`prod` | `stage` | `dev` | другое), `provider`, `key` (id записи ssh_key),
  `jump` (id сервера), `ansible_groups` (через запятую), `command`, `ai` (уровень подтверждения: `auto` | `session` | `always`,
  по умолчанию `always`)
- ssh_key: `algorithm`, `public_key`, `fingerprint`
- token: `service`

Имена секретов: `Password` (у ssh_key это парольная фраза), `private_key`, `value` (token), `Notes` (note),
`env.ИМЯ` (переменные окружения), остальные произвольные.

## Сессия

| Метод | Параметры | Результат |
|---|---|---|
| `status` (CLI) | | `Status` |
| `vault.create` | `{path, password, keyfile?}` | `Status` |
| `vault.unlock` | `{path, password, keyfile?}` | `Status` |
| `vault.quick_unlock` | `{path}` | `Status` |
| `vault.lock` (CLI) | | `Status` |
| `vault.forget` | `{path}` убрать из списка недавних, файл не трогается | `Status` |
| `vault.change_password` | `{old, old_keyfile?, password, keyfile?}` выключает быструю разблокировку | |
| `vault.change_kdf` | `{memory_mib, iterations, parallelism}` | |
| `vault.kdf_benchmark` | `{memory_mib, iterations, parallelism}`: время разблокировки с такими параметрами на этом компьютере; работает и без открытого хранилища | `{ms}` |
| `vault.generate_keyfile` | `{path}`: новый ключевой файл XML 2.0 (как у KeePassXC); существующий файл не перезаписывается | |
| `vault.info` | | `{cipher, kdf: {memory_mib, iterations, parallelism} \| null}` |
| `vault.recovery_sheet` | `{master_password, master_keyfile?}` | `{name, path, keyfile, created, qr_svg}`: QR содержит мастер-пароль, на диск ничего не пишется |
| `clipboard.copy` | `{value}` для значений, которых нет в записях; буфер очищается сам | `{clears_in}` |
| `activity` | сбрасывает таймер бездействия | |

```ts
interface Status {
  state: 'no_vault' | 'locked' | 'unlocked'
  vault: string | null            // путь
  name: string | null
  recent: { path: string; name: string; quick_unlock: boolean }[]
  locks_at: string | null
  loaded_keys: { entry: string; comment: string; expires: string }[]
  active_agents: number
  quick_unlock_available: boolean
  quick_unlock_reason: string | null   // почему недоступна
  platform: 'windows' | 'macos' | 'linux'
  version: string
}
```

## Записи

| Метод | Параметры | Результат |
|---|---|---|
| `entries.list` (CLI) | | `EntryView[]`, включая корзину (`trashed`) |
| `entries.get` (CLI) | `{id}` или `{name}` | `EntryView` |
| `entries.create` | `{kind, group?, patch}` | `EntryView` |
| `entries.update` | `{id, patch}` | `EntryView` |
| `entries.secret` (CLI) | `{id` или `name, field}` | `{value}` |
| `entries.copy` | `{id, field}` ядро само кладёт в буфер и чистит через 15 с | `{clears_in}` |
| `entries.history` | `{id}` | `{index, modified, changed: string[]}[]`, 0 = самая свежая |
| `entries.compare` | `{id, index}`: чем версия отличается от текущей записи. У секретов только факт изменения, без значений | `{field, secret, file?, before?, after?, added, removed}[]` |
| `entries.restore_version` | `{id, index}`: текущее состояние уходит в историю как версия 0, поэтому повторный вызов с `index: 0` отменяет возврат | `EntryView` |
| `entries.trash` / `entries.restore` / `entries.delete` | `{id}` | |
| `entries.move` | `{id, group}` | |
| `entries.attach` / `entries.detach` | `{id, path}` / `{id, name}` | `EntryView` |
| `entries.save_attachment` | `{id, name, path}` | |
| `totp.code` | `{id}`: секрет 2FA из защищённого поля `otp` (ссылка `otpauth://totp/…` или base32, как в KeePassXC). Секрет не покидает ядро; опрос раз в секунду не продлевает сессию и не пишется в журнал | `{code, remaining, period, digits}` |
| `totp.preview` | `{value}`: проверка секрета до сохранения | `{code, remaining, period, digits, issuer, label, algorithm}` |
| `vpn.import` | `{path, group?, patch?}`: запись типа `vpn` из файла WireGuard (.conf) или OpenVPN (.ovpn) до 256 КБ. Конфиг уходит в защищённое поле `config`, тип и сервер в `attrs.vpn_type` и `attrs.server` | `EntryView` |
| `vpn.replace` | `{id, path}`: новый конфиг из файла, прежний остаётся в истории версий | `EntryView` |
| `vpn.export` | `{id, path}`: конфиг в файл для клиента; пишется в журнал | |
| `vpn.qr` | `{id}`: QR-код конфига для приложения WireGuard на телефоне; пишется в журнал как чтение секрета | `{svg}` |
| `vpn.suggest_name` | `{id}` | `{name}`: имя файла по названию и типу |
| `groups.list` | | `Group[]` |
| `groups.create` / `groups.rename` / `groups.delete` | `{parent?, name}` / `{id, name}` / `{id}` (только пустую) | `Group[]` |
| `groups.move` | `{id, parent}`: перенос группы (проекта) со всем содержимым; `parent: null` значит верхний уровень. Внутрь себя нельзя | `Group[]` |

## Генерация и ключи

| Метод | Параметры | Результат |
|---|---|---|
| `generate.password` | `{length, lower, upper, digits, symbols, exclude_ambiguous}` | `{value, bits}` |
| `generate.passphrase` | `{words, separator}` | `{value, bits}` |
| `generate.token` | `{bytes}` | `{value, bits}` |
| `password.strength` | `{password}` | `{score: 0..4, bits}` |
| `keys.generate` | `{title, algorithm: 'ed25519' \| 'rsa4096', comment, passphrase?, group?}` | `EntryView` |
| `keys.import` | `{title, text, passphrase?, group?}` | `EntryView` |
| `keys.inspect` | `{id}` | `{algorithm, bits, fingerprint, public_key, comment, encrypted, weakness}` |

## SSH

| Метод | Параметры | Результат |
|---|---|---|
| `ssh.load_key` (CLI) | `{id, minutes?}` id ключа или сервера | `Status` |
| `ssh.unload_key` | `{id}` | `Status` |
| `ssh.command` (CLI) | `{id}` или `{name}` | `{command, program, args, agent}` |
| `ssh.connect` | `{id}` грузит ключ и открывает терминал | |
| `ssh.check` | `{ids}` TCP-проверка порта | `{id, online, ms}[]` |
| `ssh.config_preview` | | `{path, diff, text}` |
| `ssh.config_apply` | `{text}` | `{backup}` |
| `ssh.copy_id` | `{id, key, password?}` | `{output}` |
| `ssh.trust_host` | `{id}` отпечатки сервера; `{id, confirm: true, fingerprints}` записывает их в known_hosts, если сервер прислал те же | `{fingerprints: string[], known: boolean}` |
| `rotate.start` | `{server, algorithm}` создать и раскатить новый ключ, проверить вход; при успехе сервер уже использует новый ключ | `{new_key, verified, output}` |
| `rotate.finish` | `{server, new_key}` удалить старый ключ с сервера | `{output}` |

## Импорт и экспорт

| Метод | Параметры | Результат |
|---|---|---|
| `import.preview` | `{source, path?, password?, mapping?}` | `ImportPreview` |
| `import.gitlab` | `{account: id записи с адресом и токеном GitLab, project: 'group/project' или номер, target?: 'project' \| 'group'}` | `ImportPreview`. Запрос к GitLab выполняет приложение, значения переменных остаются в предпросмотре; дальше обычный `import.apply`. Только из интерфейса. Журнал `gitlab_fetch` |
| `import.apply` | `{token, rows: {index, action: 'add' \| 'skip' \| 'merge' \| 'copy'}[]}` | `{added, merged, skipped, errors: string[], undo: string}` |
| `import.undo` | `{undo}` | `{removed, kept}`: `kept` — записи, изменённые после импорта, они остались как есть |
| `export.run` | `{format, path, scope: {all?: true, group?: string, ids?: string[]}, password?, master_password?, master_keyfile?}` `master_*` обязательны для всех форматов с секретами, в том числе зашифрованных | `{path, count}` |

`source`: `kdbx`, `keepass_xml`, `keepass_csv`, `bitwarden_json`, `bitwarden_csv`, `onepassword_1pux`, `onepassword_csv`,
`lastpass_csv`, `browser_csv`, `ssh_dir`, `known_hosts`, `ansible`, `putty`, `dotenv`, `gitlab` (ответ API со списком переменных CI/CD), `csv`, `json`, `auto`.
`format`: `kdbx`, `arsenal_json` (зашифрованный), `csv`, `bitwarden_json`, `ssh_config`, `ansible`, `dotenv`, `ppk`.

```ts
interface ImportPreview {
  token: string; source: string; columns: string[] | null   // columns только у csv/json для сопоставления
  rows: { index: number; kind: Kind; title: string; username: string; host: string; secrets: string[]
          duplicate_of: string | null; error: string | null }[]
  plaintext_source: boolean     // исходный файл содержит открытые секреты
}
```

## Ansible

| Метод | Параметры | Результат |
|---|---|---|
| `ansible.inventory` (CLI) | `{group?}` | JSON инвентаря (`_meta.hostvars`, группы) |
| `ansible.preview` | | `{yaml, command}` |

## Агенты ИИ

| Метод | Параметры | Результат |
|---|---|---|
| `agents.list` | | `AgentView[]` |
| `agents.create` | `{name, description, minutes, scope, operations, read_only, per_minute, max_output, timeout_secs}` | `{agent: AgentView, token, config}` токен показывается один раз |
| `agents.revoke` / `agents.extend` | `{id}` / `{id, minutes}` | `AgentView` |
| `agents.update` | `{id, scope?, operations?, read_only?}` | `AgentView` |
| `agents.emergency_stop` (CLI) | | `Status` |
| `agents.approvals` | | `Approval[]` |
| `agents.decide` | `{id, decision: 'once' \| 'session' \| 'deny'}` | |
| `agents.whitelist` / `agents.set_whitelist` | / `{rules: string[]}` | `string[]` |

```ts
interface AgentView {
  id: string; name: string; description: string; state: 'active' | 'waiting' | 'suspended' | 'expired' | 'revoked'
  created: string; expires: string; requests: number; read_only: boolean
  scope: { ids: string[]; groups: string[]; tags: string[] }
  operations: ('list' | 'exec' | 'auth' | 'sign' | 'secret')[]
  per_minute: number; max_output: number; timeout_secs: number
}
// Разрешения записи для агентов (атрибуты, сроки в RFC 3339):
//   ai_auth_until, ai_auth: 'bearer' | 'basic' | 'header', ai_auth_header, ai_auth_field
//   ai_totp_until
//   ai_secret_until, ai_secret_fields: 'pin,token' (без атрибута не выдаётся ни одно поле)
//   ai_sign_until, ai_sign_namespace
interface Approval {
  id: string; agent: string | null; agent_name: string; entry: string | null; entry_title: string; env: string
  operation: string; detail: string; dangerous: boolean; allow_session: boolean; created: string; expires: string
}
```

## Здоровье, журнал, синхронизация, настройки

| Метод | Параметры | Результат |
|---|---|---|
| `health.report` | | `{score: 0..100, issues: HealthIssue[]}` |
| `health.check_breaches` | сеть, только по явному вызову | `{checked, breached: string[]}` |
| `audit.list` | `{limit, before?, agent?}` | `AuditEvent[]` от новых к старым |
| `audit.export` | `{path, format: 'csv' \| 'json'}` | `{count}` |
| `audit.verify` | | `{ok, count}` |
| `sync.conflicts` | | `{path, modified}[]` |
| `sync.preview` | `{path}` | `{entry, title, change: 'added' \| 'updated' \| 'removed' \| 'conflict', fields: string[]}[]` |
| `sync.merge` | `{path}` | `{changed}` |
| `backup.list` / `backup.run` / `backup.verify` | / `{folder?}` / `{path, password?}` | список / `{path}` / `{entries}` |
| `settings.get` / `settings.set` | / частичный объект | `Settings` |
| `terminals.list` | | `{id, name}[]` |

```ts
interface HealthIssue { level: 'critical' | 'warning' | 'advice'; code: string; entry: string; title: string
                        message: string; fix: 'new_key' | 'new_password' | 'edit' | null }
interface AuditEvent { seq: number; time: string; actor: string; action: string; entry: string | null
                       entry_title: string | null; detail: string; outcome: string; approved: boolean | null
                       agent: string | null }
interface Settings {
  language: 'ru' | 'en'; theme: 'dark' | 'light' | 'system'; zoom: number; animations: boolean
  lock_minutes: number; lock_on_minimize: boolean; lock_on_os_lock: boolean
  lock_on_network_loss: boolean
  clipboard_seconds: number; reveal_seconds: number; key_minutes: number; terminal: string
  backup_folder: string | null; backup_hours: number; backup_keep: number
  mcp_enabled: boolean; mcp_port: number; autostart: boolean; start_hidden: boolean
  block_screenshots: boolean; quick_unlock: boolean; confirm_key_use: boolean
  hotkeys: Record<string, string>; card_size: 's' | 'm' | 'l'; view: 'grid' | 'list' | 'compact'
}
```

## События интерфейса

Tauri-событие `arsenal` с полезной нагрузкой `{type}`: `status` (перечитать `status`), `entries`, `approvals`, `agents`,
`audit`, `quick_search`, `navigate` (`{to}`).

## Канал CLI

Кадры: длина `u32` big-endian + JSON. Запрос `{"method": "...", "params": {...}}`, ответ `{"ok": ...}` или
`{"error": {code, message}}`. Несколько запросов в одном соединении выполняются по очереди.

### Команды `arsenal`

```
arsenal status [--json]
arsenal list [--kind server] [--json]
arsenal get <имя|id> [--field Password] [--json]      без --field печатает карточку без секретов
arsenal connect <имя|id>                               ssh в текущем терминале
arsenal agent-add <имя|id> [--minutes 60]
arsenal agent-env                                      печатает SSH_AUTH_SOCK
arsenal agent-bridge [--socket <путь>]                 Unix-сокет -> агент (Linux, WSL)
arsenal agent-relay                                    stdin/stdout <-> агент (вызывается мостом через arsenal.exe)
arsenal inventory [--list | --host <имя>] [--group g]  динамический инвентарь Ansible
arsenal vault-password <имя|id>                        пароль ansible-vault в stdout
arsenal export --format f --out путь
arsenal lock | emergency-stop
arsenal browser install [--extension-id <id>]          разрешить расширению браузера связь с приложением
arsenal browser uninstall
arsenal --quick-search
```

Коды выхода: 0 успех, 2 неверные аргументы, 3 Arsenal не запущен, 4 хранилище заблокировано, 5 не найдено,
6 отказано, 1 прочие ошибки. Секрет печатается в stdout без перевода строки, если stdout не терминал.

## Расширение браузера

Отдельный канал `browser` (рядом с каналом CLI, те же кадры), к нему подключается посредник
`arsenal-browser-host`, которого запускает браузер. Запросы с этого канала выполняются от имени `browser`,
и разрешены только методы ниже: остальные отвечают `denied`. `url` здесь адрес страницы, который фон
расширения берёт у браузера. Совпадение с адресом записи проверяет ядро: тот же хост (`www.` не различается),
поддомены только для записи вида `*.example.com`, `https` записи и записи без схемы не отдаются `http` странице
(кроме IP-адресов и `localhost` без схемы), порт совпадает, IP только точно.

| Метод | Параметры | Ответ |
|---|---|---|
| `browser.status` | | `{state}`: `unlocked`, `locked` или `no_vault` |
| `browser.logins` | `{url}` | `[{id, title, username, password: bool, totp: bool}]`, без секретов; записи с паролем или кодом 2FA, у которых совпадает основной адрес или один из дополнительных (поле `urls`: через запятую, пробел или с новой строки; поля `KP2A_URL*` из KeePassXC) |
| `browser.fill` | `{id, url}` | `{username, password?, totp?}`; `denied`, если адрес записи не совпадает со страницей. Журнал `browser_fill` |
| `browser.copy_totp` | `{id, url}` | код 2FA в буфер обмена, очищается как пароль; `{clears_in, remaining}`. Журнал `browser_totp` |
| `browser.save` | `{url, username, password, title?, dry_run?}` | `{id, status}`: `same` (ничего не изменилось), `updated` (новый пароль, старый в истории), `created` (новая запись с адресом без пути и параметров). С `dry_run` только `status` и `title`, без записи. Журнал `browser_save` |
| `browser.show` | | показать окно Arsenal |

Посредник: сообщения браузера `длина u32 (порядок байт системы) + JSON` `{id, method, params}`, ответ
`{id, ok}` или `{id, error}`. Код `not_running`: Arsenal не запущен. Пропускает только `browser.*`.
