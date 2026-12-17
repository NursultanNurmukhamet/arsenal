"""Общий код: поиск программы, поля, сообщения."""
import errno
import os
import socket
import subprocess
import sys

import arsenal_cli
import pytest
from arsenal_cli import Arsenal, ArsenalError
from conftest import NASTY, ROOT, SECRETS

MESSAGES = {3: 'не запущен', 4: 'заблокировано', 5: 'не найдено', 6: 'отказал', 2: 'не поняла запрос', 1: 'код 1'}


@pytest.mark.parametrize('name, field, expected', [
    ('База prod', 'password', SECRETS['db']),
    ('База prod', 'Password', SECRETS['db']),
    ('00000000-0000-4000-8000-000000000001', 'password', SECRETS['db']),
    ('База prod', 'username', 'admin'),
    ('База prod', 'login', 'admin'),
    ('База prod', 'url', 'https://db.example/?a=1&b=2'),
    ('База prod', 'tags', 'db,prod'),
    ('База prod', '-odd', 'S3cret-odd'),
    ('x; touch pwned "\'$(id)', 'password', NASTY),
    ('--json', 'password', SECRETS['dash']),
    ('--json', 'username', 'dash'),
    ('API', 'value', SECRETS['token']),
    ('API', 'token', SECRETS['token']),
    ('API', 'service', 'github'),
    ('Проект', 'env API_KEY', SECRETS['env']),
    ('Проект', 'env.API_KEY', SECRETS['env']),
    ('Проект', 'API_KEY', SECRETS['env']),
    ('Проект', 'env.EMPTY', ''),
    ('web1', 'host', '10.0.0.1'),
    ('web1', 'port', '2222'),
    ('web2', 'port', '22'),
])
def test_fields(fake, name, field, expected):
    assert Arsenal().field(name, field) == expected
    assert not any(call['stdin_tty'] for call in fake.calls())


@pytest.mark.parametrize('name, field, text', [
    ('нет такой', 'password', 'нет такой'),
    ('-нет такой', 'password', 'не найдено'),
    ('-dup', 'password', 'несколько записей'),
    ('', 'password', 'Не указано название'),
    ('API', '', 'Не указано поле'),
    ('API', 'password', 'поле «Password»'),
    ('API', 'username', 'нет поля «username»'),
    ('База prod', 'host', 'Заполнены поля: id, kind, title, username, url, tags, Password, -odd'),
    ('a\0b', 'password', 'недопустимый символ'),
])
def test_field_errors(fake, name, field, text):
    with pytest.raises(ArsenalError) as caught:
        Arsenal().field(name, field)
    assert text in str(caught.value)
    assert 'S3cret' not in str(caught.value)


@pytest.mark.parametrize('code', sorted(MESSAGES))
def test_exit_codes_never_show_output(fake, code):
    # Худший случай: программа напечатала секрет и упала, повторив его в stderr.
    fake.save(exit=code, stdout='S3cret-leak', stderr='сбой S3cret-leak')
    with pytest.raises(ArsenalError) as caught:
        Arsenal().field('API', 'value')
    assert MESSAGES[code] in str(caught.value)
    assert 'S3cret' not in str(caught.value)
    assert caught.value.exit_code == code


def test_timeout_kills_child(fake):
    fake.save(sleep=60)
    with pytest.raises(ArsenalError, match='не ответил за 1 с'):
        Arsenal(timeout=1).field('API', 'value')
    with pytest.raises(ProcessLookupError):
        os.kill(fake.calls()[0]['pid'], 0)


def test_garbage_json(fake):
    (fake.bin / 'arsenal').write_text('#!/bin/sh\necho S3cret not json\n')
    with pytest.raises(ArsenalError, match='непонятный ответ') as caught:
        Arsenal().entry('API')
    assert 'S3cret' not in str(caught.value)


@pytest.mark.parametrize('utf8', ['0', '1'])
def test_works_in_c_locale(fake, utf8):
    code = ('import sys; sys.path.insert(0, %r); import arsenal_cli;'
            'sys.stdout.buffer.write(arsenal_cli.Arsenal("/proc/self/cwd/fake").field("\\u0411\\u0430\\u0437\\u0430 prod").encode())'
            % str(ROOT / 'plugins/plugin_utils'))
    os.symlink(str(fake.bin / 'arsenal'), str(fake.project / 'fake'))
    result = fake.run(sys.executable, '-X', 'utf8=' + utf8, '-c', code,
                      env={'LC_ALL': 'POSIX', 'PYTHONCOERCECLOCALE': '0'})
    assert result.out == SECRETS['db']


def test_lookup_order(fake, monkeypatch):
    plain, windows, other = fake.bin / 'arsenal', fake.install('arsenal.exe'), fake.install('other')
    monkeypatch.setattr(arsenal_cli, 'is_wsl', lambda: False)
    assert arsenal_cli.find_executable() == str(plain)
    monkeypatch.setenv('ARSENAL_BIN', 'other')
    assert arsenal_cli.find_executable() == str(other)
    assert arsenal_cli.find_executable(str(windows)) == str(windows)
    monkeypatch.delenv('ARSENAL_BIN')
    monkeypatch.setattr(arsenal_cli, 'is_wsl', lambda: True)
    assert arsenal_cli.find_executable() == str(plain)
    assert arsenal_cli.find_executable(windows_first=True) == str(windows)
    plain.unlink()
    assert arsenal_cli.find_executable() == str(windows)
    monkeypatch.setattr(arsenal_cli, 'is_wsl', lambda: False)
    with pytest.raises(ArsenalError, match='не найдена'):
        arsenal_cli.find_executable()


def test_bad_path_hints(fake, monkeypatch):
    with pytest.raises(ArsenalError, match='/mnt/c/'):
        arsenal_cli.find_executable('C:\\Program Files\\Arsenal\\arsenal.exe')
    monkeypatch.setattr(arsenal_cli, 'is_wsl', lambda: True)
    (fake.bin / 'arsenal').unlink()
    with pytest.raises(ArsenalError, match='arsenal.exe'):
        arsenal_cli.find_executable()


def test_wsl_interop_disabled(fake, monkeypatch):
    """Без interop ядро не умеет запускать .exe и отвечает ENOEXEC, как здесь."""
    monkeypatch.setenv('WSL_DISTRO_NAME', 'Ubuntu')
    (fake.bin / 'arsenal').unlink()
    windows = fake.install('arsenal.exe')
    windows.write_bytes(b'MZ\x90\x00' + b'\0' * 100)
    with pytest.raises(ArsenalError, match='wsl.conf'):
        Arsenal().field('API')
    # Interop включён, но его сокет мёртв: сообщение самого WSL.
    windows.write_text('#!/bin/sh\necho "<3>WSL (12) ERROR: UtilConnectUnix:538: connect failed 2" >&2\nexit 1\n')
    with pytest.raises(ArsenalError, match='wsl.conf'):
        Arsenal().field('API')


def test_wsl_hint_when_linux_program_is_called(fake, monkeypatch):
    monkeypatch.setenv('WSL_DISTRO_NAME', 'Ubuntu')
    fake.save(exit=3)
    with pytest.raises(ArsenalError, match='в Windows.*версия для Linux.*ARSENAL_BIN'):
        Arsenal().field('API')


def test_start_refused_by_system():
    error = arsenal_cli.explain_start_failure(OSError(errno.EACCES, ''), '/x/arsenal.exe')
    assert 'не разрешила' in str(error)


def test_stale_interop_socket_is_replaced(tmp_path, monkeypatch):
    monkeypatch.setenv('WSL_DISTRO_NAME', 'Ubuntu')
    dead = subprocess.Popen(['true'])
    dead.wait()
    sockets = []
    for pid in (os.getpid(), dead.pid):
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(str(tmp_path / ('%d_interop' % pid)))
        sockets.append(sock)
    good, stale = (str(tmp_path / ('%d_interop' % pid)) for pid in (os.getpid(), dead.pid))
    monkeypatch.setenv('WSL_INTEROP', stale)
    assert arsenal_cli.child_env('/x/arsenal.exe', str(tmp_path))['WSL_INTEROP'] == good
    assert arsenal_cli.child_env('/x/arsenal', str(tmp_path))['WSL_INTEROP'] == stale
    monkeypatch.setenv('WSL_INTEROP', good)
    assert arsenal_cli.child_env('/x/arsenal.exe', '/nonexistent')['WSL_INTEROP'] == good
    for sock in sockets:
        sock.close()
