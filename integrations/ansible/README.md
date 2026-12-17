# Arsenal для Ansible

Ansible берёт пароли, серверы и SSH-ключи прямо из приложения Arsenal на этом же компьютере. Секреты не записываются в файлы.

| Что | Зачем |
|---|---|
| `lookup('arsenal.vault.arsenal', ...)` | пароли, токены и другие поля записей в плейбуках |
| `arsenal.yml` с `plugin: arsenal.vault.arsenal` | серверы из Arsenal как инвентарь |
| `scripts/arsenal-inventory` | то же самое программой для `-i` |
| `scripts/arsenal-vault-password` | пароль `ansible-vault` |
| `scripts/arsenal-agent-bridge` | SSH-ключи из Windows внутри WSL |

Дополнение ничего не хранит и не открывает сетевых портов. На каждый запрос оно запускает программу `arsenal`, а та
обращается к открытому приложению.

Нужны ansible-core 2.15 или новее и Python 3.9 или новее на компьютере, где запускается Ansible. На серверах
ничего ставить не нужно.

## Установка

Из каталога проекта Arsenal:

```sh
ansible-galaxy collection install ./integrations/ansible
```

Скрипты лежат в `integrations/ansible/scripts`. Если нужен короткий путь, сделайте ссылку (`ln -s`), а не копию:
скриптам нужен соседний файл `plugins/plugin_utils/arsenal_cli.py`.

### Linux и macOS

1. Откройте Arsenal и разблокируйте хранилище.
2. Проверьте связь: `arsenal status`.
3. Если команда `arsenal` не находится, укажите путь: `export ARSENAL_BIN=/полный/путь/arsenal`.
4. Для SSH-ключей выполните `export SSH_AUTH_SOCK=...` со значением, которое печатает `arsenal agent-env`.

### Windows и WSL

Ansible работает внутри WSL, а Arsenal остаётся в Windows.

1. Откройте Arsenal в Windows и разблокируйте хранилище.
2. В WSL укажите путь к программе и добавьте эту строку в `~/.bashrc`:

   ```sh
   export ARSENAL_BIN="/mnt/c/путь/к/Arsenal/arsenal.exe"
   ```

   Если `arsenal.exe` уже есть в PATH, этот шаг не нужен.
3. Проверьте связь: `"$ARSENAL_BIN" status`.
4. Для SSH-ключей запустите мост. Эту строку тоже удобно держать в `~/.bashrc`: второй раз мост не запустится,
   а подключится к уже работающему.

   ```sh
   eval "$(/путь/к/integrations/ansible/scripts/arsenal-agent-bridge)"
   ssh-add -l
   ```

Остановить мост: `arsenal-agent-bridge -k`. Работать в текущем окне: `-D`. Другой путь сокета: `--socket ПУТЬ`.
Ключи остаются в Windows: через мост идут только запросы на подпись.

### Без коллекции

Скопируйте в каталог проекта по два файла:

```
lookup_plugins/arsenal.py          из plugins/lookup/arsenal.py
lookup_plugins/arsenal_cli.py      из plugins/plugin_utils/arsenal_cli.py
inventory_plugins/arsenal.py       из plugins/inventory/arsenal.py
inventory_plugins/arsenal_cli.py   из plugins/plugin_utils/arsenal_cli.py
```

Для инвентаря добавьте в `ansible.cfg`:

```ini
[defaults]
inventory_plugins = ./inventory_plugins
```

После этого работает короткое имя: `lookup('arsenal', ...)` и `plugin: arsenal`.

## Секреты в плейбуках

```yaml
- name: Настройки приложения
  ansible.builtin.template:
    src: app.conf.j2
    dest: /etc/app.conf
    mode: "0600"
  vars:
    db_user: "{{ lookup('arsenal.vault.arsenal', 'База prod', field='username') }}"
    db_password: "{{ lookup('arsenal.vault.arsenal', 'База prod', field='password') }}"
  no_log: true
```

Всегда ставьте `no_log: true` на задачи с секретами. Плагин их не печатает, но сам Ansible может показать
значения в выводе, в сравнении файлов (`--diff`) и с ключом `-vvv`.

Запись задаётся названием или идентификатором. Если поле не указано, берётся пароль.

| `field` | Что вернётся |
|---|---|
| `password` | пароль; у SSH-ключа это парольная фраза (можно `passphrase`) |
| `value` или `token` | значение токена |
| `private_key` | приватный ключ (лучше пользоваться агентом, см. ниже) |
| `env ИМЯ` или `env.ИМЯ` | переменная окружения из записи |
| `username`, `url`, `notes`, `title`, `tags`, `group`, `expires` | открытые поля карточки |
| `host`, `port`, `os`, `service` и другие | свойства сервера, ключа или токена; порт по умолчанию 22 |
| любое другое | своё поле с таким именем |

Несколько записей сразу:

```yaml
tokens: "{{ query('arsenal.vault.arsenal', 'GitHub', 'GitLab', field='value') }}"
```

Пустое или отсутствующее поле карточки считается ошибкой. Запасное значение можно задать так:
`{{ lookup('arsenal.vault.arsenal', 'web1', field='url', errors='ignore') | default('нет', true) }}`.

## Инвентарь

Файл `arsenal.yml` (или с окончанием `.arsenal.yml`):

```yaml
plugin: arsenal.vault.arsenal
group: Прод                       # необязательно: только эта группа Arsenal
keyed_groups:                     # необязательно: свои группы по значениям
  - key: ansible_port | default(22) | string
    prefix: port
groups:
  web: inventory_hostname.startswith('web')
compose:
  ansible_python_interpreter: "'/usr/bin/python3'"
```

```sh
ansible-inventory -i arsenal.yml --graph
ansible-playbook -i arsenal.yml site.yml
```

Или без файла настроек. Группу можно задать переменной `ARSENAL_GROUP`:

```sh
ansible-playbook -i integrations/ansible/scripts/arsenal-inventory site.yml
```

Чтобы Ansible смог войти на серверы, загрузите ключ в агент Arsenal: `arsenal agent-add web1` (в WSL `arsenal.exe`)
или кнопкой в приложении.

## Пароль ansible-vault

Один пароль на проект:

```sh
export ARSENAL_VAULT_ENTRY='Ansible Vault'
ansible-playbook --vault-password-file integrations/ansible/scripts/arsenal-vault-password site.yml
```

Несколько паролей. Слово перед `@` и есть название записи в Arsenal:

```sh
ansible-playbook --vault-id prod-vault@integrations/ansible/scripts/arsenal-vault-password-client site.yml
```

## Настройки

| Переменная | `ansible.cfg`, раздел `[arsenal]` | Что задаёт |
|---|---|---|
| `ARSENAL_BIN` | `executable` | путь к программе `arsenal` или `arsenal.exe` |
| `ARSENAL_TIMEOUT` | `timeout` | сколько секунд ждать ответа, по умолчанию 60 |
| `ARSENAL_GROUP` | | группа для скрипта `arsenal-inventory` |
| `ARSENAL_VAULT_ENTRY` | | запись с паролем для `arsenal-vault-password` |

Скрипты читают только переменные. Если путь не указан, программа ищется в PATH: сначала `arsenal`, затем внутри WSL
`arsenal.exe`. Мост в WSL, наоборот, сначала ищет `arsenal.exe`.

## Если не работает

| Что видно | Что сделать |
|---|---|
| «Программа Arsenal не найдена» | указать полный путь в `ARSENAL_BIN`. В WSL диск `C:` находится в `/mnt/c` |
| «Arsenal не запущен» | открыть приложение. В WSL проверить, что вызывается `arsenal.exe`, а не версия для Linux |
| «Хранилище заблокировано» | разблокировать его в приложении и повторить |
| «Не найдено» | проверить название записи или группы: важны регистр и пробелы |
| «Arsenal отказал в доступе» | посмотреть причину в журнале приложения |
| «Нельзя запускать программы Windows» | в `/etc/wsl.conf` в разделе `[interop]` поставить `enabled=true`, затем в Windows выполнить `wsl --shutdown` |
| «Система не разрешила запустить» | проверить права на файл. На рабочем компьютере обратиться к администратору |
| «Не ответил за 60 с» | проверить, не ждёт ли приложение подтверждения; при необходимости увеличить `ARSENAL_TIMEOUT` |
| `ssh-add -l` пишет про ошибку связи с агентом | причина записана рядом с сокетом, в файле `bridge.sock.log` |
| «Каталог небезопасен» | каталог сокета принадлежит другому пользователю или открыт для других. Исправить права или указать `--socket` |
| Ansible в WSL не видит `ansible.cfg` или пытается запустить `arsenal.yml` | проект лежит на диске Windows, где все файлы доступны всем и считаются программами. Перенести его в домашний каталог WSL |

Ansible показывает ошибки скрипта пароля байтами, поэтому там будет короткая строка на английском, а полный
текст появится в терминале.

## Ограничения

- Arsenal должен быть открыт и разблокирован на том же компьютере. Для серверов сборки без рабочего стола это
  дополнение не подходит.
- Каждый `lookup` обращается к приложению заново, а `vars` вычисляются при каждом использовании. Если значение нужно
  много раз, сохраните его один раз через `set_fact` с `no_log: true`. Не включайте `cacheable`: это запишет его на диск.
- Значения из записей не выполняются как шаблоны Ansible. Серверы и группы, в названиях которых есть `{{`, `{%` или `{#`,
  пропускаются с предупреждением.
- Lookup возвращает только текст. Вложенные файлы недоступны.
- Для записей, чьё название начинается с `-`, сначала запрашивается список записей (без секретов). Если таких записей
  несколько, нужен идентификатор.
- Запасная связь через сетевой порт, когда WSL не может запускать программы Windows, не сделана.
- Работа внутри настоящего WSL ещё не проверена: тесты идут в Linux с подставной программой вместо `arsenal.exe`.

## Тесты

Нужны Linux, ansible-core, pytest и OpenSSH:

```sh
cd integrations/ansible && python3 -m pytest
```
