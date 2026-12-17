# -*- coding: utf-8 -*-
"""Вызов программы `arsenal` из плагинов и скриптов Ansible.

Только стандартная библиотека: этим файлом пользуются и плагины, и скрипты из каталога scripts,
которые запускаются без Ansible. Значения секретов нигде не печатаются и не попадают в тексты ошибок.
"""

import errno
import glob
import json
import os
import re
import shutil
import stat
import subprocess

DEFAULT_TIMEOUT = 60

EXIT_OTHER = 1
EXIT_USAGE = 2
EXIT_NOT_RUNNING = 3
EXIT_LOCKED = 4
EXIT_NOT_FOUND = 5
EXIT_DENIED = 6

# Короткие имена секретных полей. Всё остальное ищется в карточке записи.
SECRET_ALIASES = {
    'password': 'Password',
    'passphrase': 'Password',
    'private_key': 'private_key',
    'value': 'value',
    'token': 'value',
}
# Открытые поля карточки (EntryView), которые можно запросить по имени.
VIEW_FIELDS = ('id', 'kind', 'title', 'username', 'url', 'notes', 'tags', 'group', 'color',
               'expires', 'created', 'modified')
VIEW_ALIASES = {
    'user': 'username',
    'login': 'username',
    'hostname': 'host',
}

_TEMPLATE_MARKS = ('{{', '{%', '{#')


class ArsenalError(Exception):
    """Ошибка с текстом, готовым к показу. exit_code совпадает с кодами программы arsenal."""

    def __init__(self, message, exit_code=EXIT_OTHER):
        super().__init__(message)
        self.exit_code = exit_code


# --- Поиск и запуск программы ---

def is_wsl():
    if os.environ.get('WSL_DISTRO_NAME') or os.environ.get('WSL_INTEROP'):
        return True
    # Контейнеры на том же ядре тоже видят слово microsoft, но запускать программы Windows не могут.
    if os.path.exists('/.dockerenv') or os.path.exists('/run/.containerenv'):
        return False
    try:
        with open('/proc/sys/kernel/osrelease') as stream:
            return 'microsoft' in stream.read().lower()
    except OSError:
        return False


def find_executable(explicit=None, windows_first=False):
    """Порядок: явный путь или ARSENAL_BIN, `arsenal` в PATH, в WSL ещё `arsenal.exe` в PATH.

    windows_first: в WSL сначала `arsenal.exe`. Нужно мосту: он имеет смысл только с программой Windows.
    """
    wanted = explicit or os.environ.get('ARSENAL_BIN')
    if wanted:
        wanted = os.path.expanduser(str(wanted))
        found = shutil.which(wanted)
        if found:
            return found
        hint = ''
        if re.match(r'^[A-Za-z]:[\\/]', wanted):
            hint = ' Внутри WSL путь пишется так: /mnt/c/Папка/arsenal.exe.'
        elif os.path.exists(wanted):
            hint = ' Файл есть, но его нельзя запустить: проверьте права.'
        raise ArsenalError(
            'Программа Arsenal не найдена по указанному пути: %s. Проверьте переменную ARSENAL_BIN '
            'или параметр executable.%s' % (wanted, hint))
    names = ['arsenal', 'arsenal.exe'] if is_wsl() else ['arsenal']
    for name in reversed(names) if windows_first else names:
        found = shutil.which(name)
        if found:
            return found
    if is_wsl():
        raise ArsenalError(
            'Программа Arsenal не найдена. Установите Arsenal в Windows и укажите путь к arsenal.exe '
            'в переменной ARSENAL_BIN, например: export ARSENAL_BIN="/mnt/c/Папка Arsenal/arsenal.exe"')
    raise ArsenalError(
        'Программа Arsenal не найдена. Установите Arsenal или укажите полный путь к программе arsenal '
        'в переменной ARSENAL_BIN.')


def _is_windows_program(executable):
    return executable.lower().endswith('.exe')


def child_env(executable, interop_dir='/run/WSL'):
    """Окружение для запуска. В WSL чинит WSL_INTEROP.

    Переменная указывает на сокет того окна терминала, где всё началось. Когда окно закрыто
    (мост в фоне, tmux, cron), программы Windows перестают запускаться, хотя другие сокеты живы.
    """
    env = dict(os.environ)
    if not (_is_windows_program(executable) and is_wsl()):
        return env

    def alive(path):
        match = re.match(r'^(\d+)_interop$', os.path.basename(path))
        try:
            is_socket = stat.S_ISSOCK(os.stat(path).st_mode)
        except OSError:
            return False
        return is_socket and (not match or os.path.exists('/proc/' + match.group(1)))

    current = env.get('WSL_INTEROP')
    if current and alive(current):
        return env
    for path in sorted(glob.glob(os.path.join(interop_dir, '*_interop'))):
        if alive(path):
            env['WSL_INTEROP'] = path
            break
    return env


# --- Понятные сообщения ---

INTEROP_OFF = (
    'Из WSL сейчас нельзя запускать программы Windows, поэтому связаться с Arsenal не получилось. '
    'Включите эту возможность: в файле /etc/wsl.conf в разделе [interop] должно быть enabled=true. '
    'Затем выполните в Windows команду wsl --shutdown и откройте WSL заново.')


def explain_start_failure(error, executable):
    """Программа найдена, но система не смогла её запустить."""
    if error.errno == errno.ENOEXEC:
        if _is_windows_program(executable) and is_wsl():
            return ArsenalError(INTEROP_OFF)
        return ArsenalError('Файл %s не подходит для этой системы. Проверьте ARSENAL_BIN.' % executable)
    if error.errno in (errno.EACCES, errno.EPERM):
        return ArsenalError(
            'Система не разрешила запустить %s. Проверьте права на файл. На рабочем компьютере запуск '
            'могла запретить защита Windows: обратитесь к администратору.' % executable)
    return ArsenalError('Не удалось запустить %s: %s.' % (executable, os.strerror(error.errno or 0)))


def explain_exit(code, executable, subject='', stderr=b''):
    """Ошибка по коду выхода. subject - что запрашивали, например 'запись «web1»'."""
    windows_program = _is_windows_program(executable)
    if code == EXIT_NOT_RUNNING:
        message = 'Arsenal не запущен. Откройте приложение Arsenal%s и разблокируйте хранилище.' % (
            ' в Windows' if is_wsl() else '')
        if is_wsl() and not windows_program:
            message += (' Сейчас вызывается версия для Linux (%s). Если приложение работает в Windows, '
                        'укажите в ARSENAL_BIN путь к arsenal.exe.' % executable)
        return ArsenalError(message, code)
    if code == EXIT_LOCKED:
        return ArsenalError('Хранилище Arsenal заблокировано. Разблокируйте его в приложении и повторите.', code)
    if code == EXIT_NOT_FOUND:
        return ArsenalError('В Arsenal не найдено: %s. Проверьте название.' % (subject or 'запрошенная запись'), code)
    if code == EXIT_DENIED:
        return ArsenalError('Arsenal отказал в доступе%s.' % (': ' + subject if subject else ''), code)
    text = stderr.decode('utf-8', 'replace')
    if windows_program and is_wsl() and re.search(r'WSL.*ERROR|UtilConnect|UtilBindVsock', text):
        return ArsenalError(INTEROP_OFF)
    detail = ' '.join(''.join(c if c.isprintable() else ' ' for c in text).split())[:300]
    if code == EXIT_USAGE:
        message = 'Программа arsenal не поняла запрос. Возможно, версии Arsenal и этого дополнения не совпадают.'
    else:
        message = 'Программа arsenal завершилась с ошибкой (код %s).' % code
    if detail:
        message += ' Ответ программы: ' + detail
    return ArsenalError(message, code if code > 0 else EXIT_OTHER)


# --- Команды ---

def _option(name, value):
    """Значение, похожее на параметр, передаётся слитно, чтобы его не приняли за параметр."""
    return ['%s=%s' % (name, value)] if value.startswith('-') else [name, value]


def join_argument(argv, name):
    """`--name -x` -> `--name=-x`: иначе argparse примет значение за параметр. Ansible передаёт их раздельно."""
    if name in argv[:-1]:
        at = argv.index(name)
        return argv[:at] + ['%s=%s' % (name, argv[at + 1])] + argv[at + 2:]
    return argv


class Arsenal:
    """Ничего не запоминает между вызовами: каждый запрос идёт в приложение и попадает в его журнал."""

    def __init__(self, executable=None, timeout=None):
        self.executable = find_executable(executable)
        try:
            self.timeout = float(timeout or DEFAULT_TIMEOUT)
        except ValueError:
            raise ArsenalError('Время ожидания должно быть числом секунд.', EXIT_USAGE) from None

    def run(self, args, subject=''):
        if any('\0' in arg for arg in args):
            raise ArsenalError('Название или поле содержит недопустимый символ.', EXIT_USAGE)
        # Список аргументов без оболочки; байты, чтобы кириллица не зависела от языка системы.
        argv = [a.encode('utf-8', 'surrogateescape') for a in [self.executable] + list(args)]
        try:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, env=child_env(self.executable))
        except OSError as error:
            raise explain_start_failure(error, self.executable) from None
        try:
            out, err = process.communicate(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            raise ArsenalError('Arsenal не ответил за %g с. Проверьте, не ждёт ли приложение подтверждения.'
                               % self.timeout) from None
        finally:
            if process.poll() is None:
                process.kill()
                process.stdout.close()
                process.stderr.close()
                process.wait()
        if process.returncode != 0:
            # stdout не показываем никогда: там мог быть секрет. На всякий случай убираем его и из stderr.
            if out.strip():
                err = err.replace(out.strip(), b'***')
            raise explain_exit(process.returncode, self.executable, subject, err)
        return out

    def _json(self, args, subject, expected):
        try:
            data = json.loads(self.run(args, subject).decode('utf-8'))
        except ValueError:
            data = None
        if not isinstance(data, expected):
            raise ArsenalError('Программа arsenal вернула непонятный ответ. Возможно, версии Arsenal и этого '
                               'дополнения не совпадают.')
        return data

    def resolve(self, name):
        """Имя, которое можно без опаски поставить в командную строку.

        Название вида `--json` программа приняла бы за параметр, поэтому для таких записей
        сначала узнаём идентификатор.
        """
        if not name or not name.strip():
            raise ArsenalError('Не указано название записи Arsenal.', EXIT_USAGE)
        if not name.startswith('-'):
            return name
        subject = 'запись «%s»' % name
        entries = self._json(['list', '--json'], subject, list)
        ids = [e['id'] for e in entries if e.get('title') == name and not e.get('trashed')]
        if not ids:
            raise explain_exit(EXIT_NOT_FOUND, self.executable, subject)
        if len(ids) > 1:
            raise ArsenalError('В Arsenal несколько записей с названием «%s». Укажите идентификатор записи.' % name)
        return ids[0]

    def entry(self, name):
        """Карточка записи без секретов."""
        return self._json(['get', self.resolve(name), '--json'], 'запись «%s»' % name, dict)

    def _secret(self, ref, name, field):
        out = self.run(['get', ref] + _option('--field', field),
                       'запись «%s» или её поле «%s»' % (name, field))
        try:
            return out.decode('utf-8')
        except UnicodeDecodeError:
            raise ArsenalError('Поле «%s» записи «%s» содержит не текст.' % (field, name)) from None

    def field(self, name, field='password'):
        """Значение поля по короткому имени: секрет или открытое поле карточки."""
        field = (field or '').strip()
        if not field:
            raise ArsenalError('Не указано поле записи Arsenal.', EXIT_USAGE)
        env = re.match(r'^env(?:\.|\s+)(\S+)$', field, re.I)
        secret = 'env.' + env.group(1) if env else SECRET_ALIASES.get(field.lower())
        if secret:
            return self._secret(self.resolve(name), name, secret)

        view = self.entry(name)
        secrets = view.get('secrets') or []
        attrs = view.get('attrs') or {}
        if field in secrets:
            return self._secret(view['id'], name, field)
        key = VIEW_ALIASES.get(field.lower(), field)
        if key.lower() in VIEW_FIELDS:
            value = view.get(key.lower())
        else:
            value = attrs.get(key) or attrs.get(key.lower())
            if not value and key.lower() == 'port' and view.get('kind') == 'server':
                value = '22'
        if value:
            return ','.join(value) if isinstance(value, list) else str(value)
        for candidate in secrets:
            if candidate.lower() in (field.lower(), 'env.' + field.lower()):
                return self._secret(view['id'], name, candidate)
        filled = [f for f in VIEW_FIELDS if view.get(f)] + sorted(k for k in attrs if attrs[k]) + list(secrets)
        raise ArsenalError('В записи «%s» нет поля «%s» или оно пустое. Заполнены поля: %s.' % (
            name, field, ', '.join(filled)), EXIT_NOT_FOUND)

    def inventory(self, group=None):
        args = ['inventory', '--list'] + (_option('--group', group) if group else [])
        return self._json(args, 'группа «%s»' % group if group else 'серверы', dict)

    def host_vars(self, host):
        return self._json(['inventory'] + _option('--host', host), 'сервер «%s»' % host, dict)

    def vault_password(self, name):
        password = self.run(['vault-password', self.resolve(name)], 'запись «%s»' % name)
        if not password.strip(b'\r\n'):
            raise ArsenalError('В записи «%s» пустой пароль.' % name)
        return password


# --- Инвентарь: данные из записей не должны исполняться как шаблоны ---

def has_template(value):
    return any(mark in value for mark in _TEMPLATE_MARKS)


def guard(value, wrap, keep=str):
    """Помечает строки с разметкой шаблонов, чтобы Ansible взял их как есть, а не выполнил.

    keep применяется к остальным, безобидным строкам.
    """
    if isinstance(value, dict):
        return {k: guard(v, wrap, keep) for k, v in value.items()}
    if isinstance(value, list):
        return [guard(v, wrap, keep) for v in value]
    if isinstance(value, str):
        return wrap(value) if has_template(value) else keep(value)
    return value


def guard_inventory(data, wrap, keep=str):
    """Возвращает (инвентарь, пропущенные имена). Имена с разметкой шаблонов пометить нельзя: пропускаем."""
    skipped = set()

    def names(items):
        skipped.update(i for i in items if has_template(i))
        return [i for i in items if not has_template(i)]

    result = {}
    for group in names([g for g in data if g != '_meta']):
        content = data[group] or {}
        if isinstance(content, list):
            content = {'hosts': content}
        result[group] = {
            'hosts': names(content.get('hosts') or []),
            'children': names(content.get('children') or []),
            'vars': guard(content.get('vars') or {}, wrap, keep),
        }
    hostvars = (data.get('_meta') or {}).get('hostvars') or {}
    result['_meta'] = {'hostvars': {h: guard(hostvars[h] or {}, wrap, keep) for h in names(hostvars)}}
    return result, sorted(skipped)
