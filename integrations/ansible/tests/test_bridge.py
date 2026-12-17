"""Мост ssh-agent: настоящие ssh-add и ssh-keygen, подставной arsenal agent-relay."""
import base64
import os
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import threading
import time

import pytest
from conftest import ROOT

BRIDGE = ROOT / 'scripts' / 'arsenal-agent-bridge'


def alive(pid):
    try:
        with open('/proc/%d/stat' % pid) as stream:
            return stream.read().rsplit(')', 1)[1].split()[0] != 'Z'
    except OSError:
        return False


def wait_until(condition, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if condition():
            return True
        time.sleep(0.05)
    return False


def call(path, payload):
    """Один запрос ssh-agent: длина, тело."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(30)
        sock.connect(path)
        sock.sendall(struct.pack('>I', len(payload)) + payload)
        stream = sock.makefile('rb')
        return stream.read(struct.unpack('>I', stream.read(4))[0])


class Bridge:
    def __init__(self, fake):
        self.fake = fake
        self.started = []

    def start(self, *args, ok=True):
        result = self.fake.run(BRIDGE, *args, ok=ok)
        if ok:
            self.path = re.search(r'export SSH_AUTH_SOCK=(.*);', result.out).group(1).strip("'")
            self.pid = int(re.search(r'export SSH_AGENT_PID=(\d+);', result.out).group(1))
            self.started.append(self.pid)
        return result

    def keys(self, ok=True):
        return self.fake.run('ssh-add', '-l', ok=ok, env={'SSH_AUTH_SOCK': self.path})


@pytest.fixture
def bridge(fake):
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'deploy', '-f', str(fake.dir / 'key')],
                   check=True)
    blob = base64.b64decode((fake.dir / 'key.pub').read_text().split()[1])
    fake.save(keys=[{'blob': blob.hex(), 'comment': 'deploy key'}])
    fake.install('arsenal.exe')
    runtime = fake.dir / 'run'
    runtime.mkdir(mode=0o700)
    fake.env.update(XDG_RUNTIME_DIR=str(runtime), WSL_DISTRO_NAME='Ubuntu')
    bridge = Bridge(fake)
    yield bridge
    for pid in bridge.started:
        if alive(pid):
            os.kill(pid, signal.SIGTERM)
            assert wait_until(lambda: not alive(pid))


def test_ssh_add(bridge, fake):
    bridge.start()
    assert bridge.path == str(fake.dir / 'run/arsenal/bridge.sock')
    assert stat.S_IMODE(os.stat(bridge.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(os.path.dirname(bridge.path)).st_mode) == 0o700
    fingerprint = subprocess.check_output(['ssh-keygen', '-lf', str(fake.dir / 'key.pub')]).decode().split()[1]
    listed = bridge.keys().out
    assert fingerprint in listed and 'deploy key (ED25519)' in listed
    assert {tuple(c['argv']) for c in fake.calls()} == {('agent-relay',)}


def test_signature_through_real_agent(bridge, fake):
    """За подставной программой настоящий ssh-agent; файла приватного ключа у клиента нет."""
    agent = str(fake.dir / 'a.sock')
    process = subprocess.Popen(['ssh-agent', '-D', '-a', agent], stdout=subprocess.DEVNULL)
    try:
        assert wait_until(lambda: os.path.exists(agent))
        fake.run('ssh-add', fake.dir / 'key', env={'SSH_AUTH_SOCK': agent})
        (fake.dir / 'key').unlink()
        fake.save(real_agent=agent)
        bridge.start()
        (fake.project / 'data').write_text('test')
        fake.run('ssh-keygen', '-Y', 'sign', '-f', fake.dir / 'key.pub', '-n', 'file', 'data',
                 env={'SSH_AUTH_SOCK': bridge.path})
        with open(str(fake.project / 'data'), 'rb') as data:
            subprocess.run(['ssh-keygen', '-Y', 'check-novalidate', '-n', 'file', '-s',
                            str(fake.project / 'data.sig')], stdin=data, check=True)
    finally:
        process.terminate()
        process.wait()


def test_eval_returns_and_reuses_running_bridge(bridge, fake):
    bridge.start()
    again = fake.run('sh', '-c', 'eval "$(%s)" && echo "$SSH_AGENT_PID" && ssh-add -l' % BRIDGE)
    assert again.out.splitlines()[0] == str(bridge.pid) and 'ED25519' in again.out


def test_kill_cleans_up(bridge, fake):
    bridge.start()
    with socket.socket(socket.AF_UNIX) as held:
        held.connect(bridge.path)
        held.sendall(struct.pack('>IB', 1, 11))
        assert held.recv(4)
        assert any(alive(c['pid']) for c in fake.calls())
        assert fake.run(BRIDGE, '-k').out == 'unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\n'
    assert not os.path.exists(bridge.path)
    assert wait_until(lambda: not alive(bridge.pid))
    assert not any(alive(c['pid']) for c in fake.calls())
    assert 'не запущен' in fake.run(BRIDGE, '-k', ok=False).err


def test_kill_right_after_start(bridge, fake):
    for _attempt in range(5):
        bridge.start()
        fake.run(BRIDGE, '-k')
        assert not os.path.exists(bridge.path)


def test_concurrent_connections(bridge, fake):
    fake.save(relay_delay=1)
    bridge.start()
    results = {}

    def work(number):
        payload = b'\xc8' + bytes([number]) * 200000
        results[number] = call(bridge.path, payload) == payload

    threads = [threading.Thread(target=work, args=(n,)) for n in range(20)]
    start = time.time()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == {n: True for n in range(20)}
    assert time.time() - start < 15  # по очереди вышло бы не меньше 20 с
    assert wait_until(lambda: not any(alive(c['pid']) for c in fake.calls()))


def test_many_requests_in_one_connection(bridge):
    bridge.start()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(bridge.path)
        stream = sock.makefile('rb')
        for number in range(20):
            sock.sendall(struct.pack('>I', 2) + bytes([200, number]))
            assert stream.read(6) == struct.pack('>I', 2) + bytes([200, number])


def test_silent_connection_starts_nothing(bridge, fake):
    bridge.start()
    for _attempt in range(3):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect(bridge.path)
    time.sleep(0.5)
    assert fake.calls() == []


def test_abrupt_disconnect_kills_busy_child(bridge, fake):
    fake.save(relay_delay=60)
    bridge.start()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(bridge.path)
        sock.sendall(struct.pack('>I', 2) + b'\xc8x')
        assert wait_until(fake.calls)
    assert wait_until(lambda: not alive(fake.calls()[0]['pid']), 15)


def test_relay_error_is_logged_and_bridge_survives(bridge, fake):
    fake.save(exit=4, stderr='locked')
    bridge.start()
    assert bridge.keys(ok=False).returncode != 0
    log = fake.dir / 'run/arsenal/bridge.sock.log'
    assert wait_until(lambda: 'заблокировано' in log.read_text(encoding='utf-8'))
    fake.save(exit=0)
    assert 'ED25519' in bridge.keys().out


def test_stale_socket_is_replaced(bridge, fake):
    fake.env['ARSENAL_BIN'] = '../каталог с пробелом/arsenal.exe'  # путь от текущего каталога
    bridge.start()
    os.kill(bridge.pid, signal.SIGKILL)
    assert wait_until(lambda: not alive(bridge.pid))
    assert os.path.exists(bridge.path)
    bridge.start()
    assert 'ED25519' in bridge.keys().out


def test_foreground_and_sigint(bridge, fake):
    bridge.path = str(fake.dir / 'run' / 'own.sock')
    process = subprocess.Popen([str(BRIDGE), '-D', '--socket', bridge.path], env=fake.env, stdout=subprocess.PIPE)
    assert process.stdout.readline().decode() == 'export SSH_AUTH_SOCK=%s;\n' % bridge.path
    assert 'ED25519' in bridge.keys().out
    process.send_signal(signal.SIGINT)
    assert process.wait(10) == 0
    process.stdout.close()
    assert not os.path.exists(bridge.path)


def test_rejects_unsafe_directories(bridge, fake):
    folder = fake.dir / 'run/arsenal'
    target = fake.dir / 'elsewhere'
    target.mkdir(mode=0o700)
    folder.symlink_to(target)
    assert 'небезопасен' in bridge.start(ok=False).err
    folder.unlink()
    folder.mkdir()
    folder.chmod(0o755)
    assert 'небезопасен' in bridge.start(ok=False).err
    assert not list(target.iterdir()) and not list(folder.iterdir())


@pytest.mark.skipif(os.getuid() != 0, reason='чужой каталог можно создать только от root')
def test_rejects_directory_of_another_user(bridge, fake):
    folder = fake.dir / 'run/arsenal'
    folder.mkdir(mode=0o700)
    os.chown(str(folder), 12345, 12345)
    assert 'небезопасен' in bridge.start(ok=False).err


def test_tmp_is_used_when_runtime_dir_is_open(bridge, fake):
    (fake.dir / 'run').chmod(0o777)
    folder = '/tmp/arsenal-%d' % os.getuid()
    shutil.rmtree(folder, ignore_errors=True)
    bridge.start()
    assert bridge.path == folder + '/bridge.sock'
    assert stat.S_IMODE(os.stat(folder).st_mode) == 0o700


def test_does_not_touch_foreign_files(bridge, fake):
    path = fake.dir / 'run' / 'notes.txt'
    path.write_text('важное', encoding='utf-8')
    assert 'что-то другое' in bridge.start('--socket', str(path), ok=False).err
    assert path.read_text(encoding='utf-8') == 'важное'
    busy = fake.dir / 'run' / 'busy.sock'
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(busy))
        sock.listen(5)
        assert 'занят другой программой' in bridge.start('--socket', str(busy), ok=False).err
    assert busy.exists()
