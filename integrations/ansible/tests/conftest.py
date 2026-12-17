import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'plugins' / 'plugin_utils'))

# Всё, что могла бы испортить оболочка, кодировка, шаблоны или лишняя обрезка пробелов.
NASTY = 'p\'a"s`s $(touch pwned) ${HOME} \\n %s {{ 1 + 1 }} {% raw %} пароль S3cret\nвторая строка  '
SECRETS = {
    'db': 'S3cret-db-value',
    'dash': 'S3cret-dash-value',
    'token': 'S3cret-token-value',
    'env': 'S3cret-env-value',
    'vault': 'S3cret vault pass',
}
POISON = "{{ lookup('pipe', 'touch pwned') }}"


def view(number, title, kind, secrets, **other):
    data = {'id': '00000000-0000-4000-8000-%012d' % number, 'kind': kind, 'title': title, 'username': '', 'url': '',
            'notes': '', 'tags': [], 'group': '', 'favorite': False, 'color': None, 'expires': None, 'attrs': {},
            'secrets': secrets, 'attachments': [], 'created': None, 'modified': None, 'history': 0, 'trashed': False}
    data.update(other)
    return data


def make_state():
    return {
        'entries': [
            {'view': view(1, 'База prod', 'password', ['Password', '-odd'], username='admin', tags=['db', 'prod'],
                          url='https://db.example/?a=1&b=2'),
             'values': {'Password': SECRETS['db'], '-odd': 'S3cret-odd'}},
            {'view': view(2, 'x; touch pwned "\'$(id)', 'password', ['Password']),
             'values': {'Password': NASTY}},
            {'view': view(3, '--json', 'password', ['Password'], username='old', trashed=True),
             'values': {'Password': 'S3cret-trashed'}},
            {'view': view(4, '--json', 'password', ['Password'], username='dash'),
             'values': {'Password': SECRETS['dash']}},
            {'view': view(5, 'API', 'token', ['value'], attrs={'service': 'github'}),
             'values': {'value': SECRETS['token']}},
            {'view': view(6, 'Проект', 'env', ['env.API_KEY', 'env.EMPTY']),
             'values': {'env.API_KEY': SECRETS['env'], 'env.EMPTY': ''}},
            {'view': view(7, 'web1', 'server', [], username='deploy', attrs={'host': '10.0.0.1', 'port': '2222'}),
             'values': {}},
            {'view': view(8, 'web2', 'server', [], attrs={'host': '10.0.0.2'}), 'values': {}},
            {'view': view(9, 'prod-vault', 'password', ['Password']), 'values': {'Password': SECRETS['vault']}},
            {'view': view(10, '-dup', 'password', ['Password']), 'values': {'Password': 'S3cret-dup'}},
            {'view': view(11, '-dup', 'password', ['Password']), 'values': {'Password': 'S3cret-dup'}},
        ],
        'inventory': {
            '_meta': {'hostvars': {
                'web1': {'ansible_host': '10.0.0.1', 'ansible_user': 'deploy', 'ansible_port': 2222,
                         'arsenal_note': POISON},
                'web2': {'ansible_host': '10.0.0.2', 'ansible_port': 22},
                'db сервер': {'ansible_host': 'db.example'},
                POISON: {'ansible_host': '10.0.0.9'},
            }},
            'all': {'children': ['ungrouped', 'web', 'Прод']},
            'ungrouped': {'hosts': []},
            'web': {'hosts': ['web1', 'web2'], 'vars': {'tier': 'front'}},
            'Прод': {'hosts': ['web1', 'db сервер', POISON]},
        },
        'keys': [],
    }


class Fake:
    """Каталог с подставной программой, её данными и отдельным домашним каталогом."""

    def __init__(self, folder):
        self.dir = folder
        self.state = make_state()
        self.bin = folder / 'каталог с пробелом'
        self.bin.mkdir()
        self.install('arsenal')
        self.project = folder / 'project'
        self.project.mkdir(mode=0o755)
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(('ANSIBLE_', 'ARSENAL_', 'WSL', 'SSH_', 'XDG_'))}
        self.env.update({
            'PATH': '%s:%s' % (self.bin, os.environ['PATH']), 'FAKE_ARSENAL': str(folder), 'HOME': str(folder),
            'LC_ALL': 'C.UTF-8', 'ANSIBLE_NOCOLOR': '1', 'ANSIBLE_LOCALHOST_WARNING': 'False',
            'ANSIBLE_INVENTORY_UNPARSED_WARNING': 'False', 'ANSIBLE_DEPRECATION_WARNINGS': 'False',
        })
        self.save()

    def install(self, name):
        target = self.bin / name
        shutil.copy(str(ROOT / 'tests' / 'fake_arsenal'), str(target))
        target.chmod(0o755)
        return target

    def save(self, **changes):
        self.state.update(changes)
        (self.dir / 'state.json').write_text(json.dumps(self.state), encoding='utf-8')

    def calls(self):
        path = self.dir / 'calls.jsonl'
        return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []

    def run(self, *argv, ok=True, env=None):
        result = subprocess.run([str(a) for a in argv], cwd=str(self.project), env=dict(self.env, **(env or {})),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=120)
        result.out = result.stdout.decode('utf-8')
        result.err = result.stderr.decode('utf-8')
        result.all = result.out + result.err
        if ok:
            assert result.returncode == 0, result.all
        return result


@pytest.fixture
def fake(tmp_path, monkeypatch):
    fake = Fake(tmp_path)
    for name in list(os.environ):
        if name.startswith(('ARSENAL_', 'WSL')):
            monkeypatch.delenv(name)
    monkeypatch.setenv('PATH', fake.env['PATH'])
    monkeypatch.setenv('FAKE_ARSENAL', str(tmp_path))
    monkeypatch.chdir(fake.project)
    yield fake
    assert not list(tmp_path.rglob('pwned')), 'данные записи были исполнены'


@pytest.fixture(scope='session')
def collections(tmp_path_factory):
    """Коллекция, собранная и установленная настоящим ansible-galaxy."""
    folder = tmp_path_factory.mktemp('galaxy')
    env = dict(os.environ, HOME=str(folder), LC_ALL='C.UTF-8')
    subprocess.run(['ansible-galaxy', 'collection', 'build', str(ROOT), '--output-path', str(folder)],
                   check=True, env=env)
    archive, = folder.glob('arsenal-vault-*.tar.gz')
    subprocess.run(['ansible-galaxy', 'collection', 'install', str(archive), '--offline', '-p', str(folder / 'c')],
                   check=True, env=env)
    return folder / 'c'


@pytest.fixture(params=['collection', 'plain'])
def plugins(request, fake):
    """Оба способа установки. Возвращает имя плагина для каждого."""
    if request.param == 'collection':
        fake.env['ANSIBLE_COLLECTIONS_PATH'] = str(request.getfixturevalue('collections'))
        return 'arsenal.vault.arsenal'
    for kind in ('lookup', 'inventory'):
        folder = fake.project / (kind + '_plugins')
        folder.mkdir()
        shutil.copy(str(ROOT / 'plugins' / kind / 'arsenal.py'), str(folder))
        shutil.copy(str(ROOT / 'plugins' / 'plugin_utils' / 'arsenal_cli.py'), str(folder))
    fake.env['ANSIBLE_INVENTORY_PLUGINS'] = str(fake.project / 'inventory_plugins')
    return 'arsenal'
