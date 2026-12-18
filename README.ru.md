# Arsenal

[English](README.md) · **Русский**

Локальное приложение для хранения секретов и SSH-ключей. Данные лежат в одном файле `.kdbx`, который открывает и KeePassXC. Облака и телеметрии нет.

## Скачать

Последняя версия — **0.1.2**. Нажмите на файл для своей системы, скачивание начнётся сразу:

| Система | Файл |
|---|---|
| **Windows 10/11** | [Arsenal_0.1.2_x64-setup.exe](https://github.com/NursultanNurmukhamet/arsenal/releases/download/v0.1.2/Arsenal_0.1.2_x64-setup.exe) |
| Debian, Ubuntu | [Arsenal_0.1.2_amd64.deb](https://github.com/NursultanNurmukhamet/arsenal/releases/download/v0.1.2/Arsenal_0.1.2_amd64.deb) |
| Fedora, RHEL | [Arsenal-0.1.2-1.x86_64.rpm](https://github.com/NursultanNurmukhamet/arsenal/releases/download/v0.1.2/Arsenal-0.1.2-1.x86_64.rpm) |
| Другой Linux | [Arsenal_0.1.2_amd64.AppImage](https://github.com/NursultanNurmukhamet/arsenal/releases/download/v0.1.2/Arsenal_0.1.2_amd64.AppImage) |
| macOS (Apple Silicon и Intel) | [Arsenal_0.1.2_universal.dmg](https://github.com/NursultanNurmukhamet/arsenal/releases/download/v0.1.2/Arsenal_0.1.2_universal.dmg) |

Все версии — на [странице релизов](https://github.com/NursultanNurmukhamet/arsenal/releases/latest). На Windows при первом запуске возможно окно SmartScreen: «Подробнее» → «Выполнить в любом случае». Дальше приложение обновляется само.

## Возможности

- Библиотека серверов, ключей, паролей и токенов, подключение по SSH одной кнопкой.
- Собственный ssh-agent: ключи только в памяти, на ограниченное время.
- Ansible берёт инвентарь и секреты из Arsenal, файлов с ключами нет.
- Агенты ИИ выполняют команды на серверах через MCP с подтверждением владельца и не видят ключей.
- Импорт из KeePass, Bitwarden, 1Password, LastPass, браузеров, `~/.ssh`, PuTTY и Ansible.

## Документы

| Документ | О чём |
|---|---|
| [Руководство](docs/guide.md) | работа с приложением, восстановление доступа |
| [Агенты ИИ](docs/ai-agents.md) | подключение, права, белый список |
| [Ansible](integrations/ansible/README.md) | плагины, инвентарь, WSL |
| [Безопасность](docs/security.md) | модель угроз, что защищено и что нет |
| [Состояние](docs/status.md) | что готово, что не проверено, ограничения по системам |
| [Внутренний API](docs/api.md) | методы ядра, команды `arsenal`, коды выхода |
| [ТЗ 1.2](docs/ТЗ_Arsenal_v1.2.md) | требования |

## Устройство

| Папка | Содержимое |
|---|---|
| `crates/arsenal-core` | хранилище KDBX, ssh-agent, ключи, канал между процессами |
| `crates/arsenal-io` | импорт и экспорт |
| `crates/arsenal-app` | сессия, журнал, SSH, MCP, правила агентов |
| `crates/arsenal-platform` | буфер обмена, терминалы, быстрая разблокировка, блокировка экрана |
| `crates/arsenal-cli` | команда `arsenal` |
| `apps/desktop` | интерфейс (React) и окно (Tauri 2) |
| `integrations/ansible` | коллекция `arsenal.vault` и скрипты |

## Разработка

Нужен Docker: сборка и тесты идут в Linux-контейнере.

```powershell
docker build -t arsenal-dev -f dev/Dockerfile dev
```

| Команда (в Git Bash) | Что делает |
|---|---|
| `dev/test.sh --workspace` | все тесты Rust, включая сценарии с настоящим sshd |
| `dev/run.sh dev/secret-service-test.sh` | быстрая разблокировка и D-Bus |
| `dev/package-linux.sh` | установщики `.deb`, `.rpm`, `.AppImage` в папку `dist` |
| `dev/package-windows.sh` | установщик `.exe` в папку `dist` (сборка MinGW) |
| `dev/package-test.sh` | установка пакетов в чистые Debian, Ubuntu и Fedora |
| `pnpm --dir apps/desktop dev` | интерфейс в браузере с демонстрационными данными |
| `pnpm --dir apps/desktop test` | тесты интерфейса |

Без Docker на Windows и macOS установщик собирает `dev/package.sh`. Универсальный `.dmg` для Apple Silicon и Intel собирает `dev/package-macos.sh`, на GitHub его запускает `macos.yml`. Установщики для всех систем и релиз собирает `release.yml` по метке `v*`. Нужны Rust, Node 24, pnpm 10 и средства сборки C++.

Демонстрационное хранилище: `cargo run -p arsenal-app --example demo -- ПАПКА`, затем запуск приложения с `ARSENAL_DATA_DIR=ПАПКА`.

## Лицензия

Arsenal распространяется под [GNU GPL v3](LICENSE) или любой более поздней версией. Программу можно свободно использовать, изучать, менять и распространять; изменённые версии тоже должны оставаться открытыми под GPL.
