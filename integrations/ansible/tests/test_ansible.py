"""Настоящие ansible-playbook, ansible-inventory, ansible-vault и ansible-doc."""
import json
import os
import shutil

import pytest
from conftest import NASTY, POISON, ROOT, SECRETS

SCRIPTS = ROOT / 'scripts'


def playbook(fake, tasks, *args, ok=True, **kwargs):
    play = {'hosts': 'localhost', 'connection': 'local', 'gather_facts': False, 'tasks': tasks}
    (fake.project / 'site.yml').write_text(json.dumps([play], ensure_ascii=False), encoding='utf-8')
    return fake.run('ansible-playbook', 'site.yml', *args, ok=ok, **kwargs)


def lookup(plugin, *names, function='lookup', **options):
    args = [repr(plugin)] + [json.dumps(n, ensure_ascii=False) for n in names]
    args += ['%s=%s' % (k, json.dumps(v, ensure_ascii=False)) for k, v in options.items()]
    return '{{ %s(%s) }}' % (function, ', '.join(args))


def fetch(fake, value, **variables):
    """Значение доходит до машины через copy; в выводе Ansible его быть не должно."""
    target = fake.dir / 'out'
    result = playbook(fake, [{'copy': {'content': "{{ {'v': value} | to_json }}", 'dest': str(target)},
                              'vars': dict(variables, value=value), 'no_log': True}], '-vvv')
    assert 'S3cret' not in result.all
    return json.loads(target.read_text(encoding='utf-8'))['v']


@pytest.mark.parametrize('names, options, expected', [
    (['База prod'], {}, SECRETS['db']),
    (['База prod'], {'field': 'username'}, 'admin'),
    (['--json'], {'field': 'password'}, SECRETS['dash']),
    (['Проект'], {'field': 'env API_KEY'}, SECRETS['env']),
    (['База prod', '--json'], {'function': 'query'}, [SECRETS['db'], SECRETS['dash']]),
])
def test_lookup(fake, plugins, names, options, expected):
    assert fetch(fake, lookup(plugins, *names, **options)) == expected


def test_lookup_special_characters(fake, plugins):
    # Имя через переменную: внутри {{ }} Ansible по-своему трактует обратную косую черту.
    value = "{{ lookup('%s', entry) }}" % plugins
    assert fetch(fake, value, entry='x; touch pwned "\'$(id)') == NASTY


def test_lookup_itself_prints_nothing(fake, plugins):
    condition = "lookup('%s', 'API', field='value') | length == %d" % (plugins, len(SECRETS['token']))
    result = playbook(fake, [{'assert': {'that': condition, 'quiet': True}}], '-vvvv')
    assert 'S3cret' not in result.all


@pytest.mark.parametrize('code, text', [(1, 'код 1'), (3, 'не запущен'), (4, 'заблокировано'), (5, 'не найдено'),
                                        (6, 'отказал')])
def test_lookup_errors(fake, plugins, code, text):
    fake.save(exit=code, stdout='S3cret-leak', stderr='сбой S3cret-leak')
    result = playbook(fake, [{'debug': {'msg': lookup(plugins, 'База prod')}}], '-vvvv', ok=False)
    assert result.returncode != 0
    assert text in result.all
    assert 'S3cret' not in result.all


def test_lookup_missing_program(fake, plugins):
    result = playbook(fake, [{'debug': {'msg': lookup(plugins, 'API')}}], ok=False,
                      env={'ARSENAL_BIN': '/nonexistent/arsenal'})
    assert result.returncode != 0 and 'не найдена по указанному пути: /nonexistent/arsenal' in result.all


def test_lookup_unknown_option(fake, plugins):
    result = playbook(fake, [{'debug': {'msg': lookup(plugins, 'API', feild='value')}}], ok=False)
    assert result.returncode != 0 and 'не знает параметр: feild' in result.all


def test_lookup_fallback_from_readme(fake, plugins):
    value = "{{ lookup('%s', 'web1', field='url', errors='ignore') | default('нет', true) }}" % plugins
    assert fetch(fake, value) == 'нет'


def test_lookup_executable_from_ansible_cfg(fake, plugins):
    target = fake.install('arsenal.exe')
    (fake.bin / 'arsenal').unlink()
    (fake.project / 'ansible.cfg').write_text('[arsenal]\nexecutable = %s\n' % target, encoding='utf-8')
    assert fetch(fake, lookup(plugins, 'API', field='value')) == SECRETS['token']


def test_plain_plugin_without_shared_file(fake):
    folder = fake.project / 'lookup_plugins'
    folder.mkdir()
    shutil.copy(str(ROOT / 'plugins/lookup/arsenal.py'), str(folder))
    result = playbook(fake, [{'debug': {'msg': lookup('arsenal', 'API')}}], ok=False)
    assert result.returncode != 0 and 'arsenal_cli.py' in result.all


# --- Инвентарь ---

def inventory(fake, source, **kwargs):
    result = fake.run('ansible-inventory', '-i', source, '--list', **kwargs)
    assert 'Failed to parse' not in result.err, result.err
    return json.loads(result.out), result


def plain(value):
    """ansible-inventory печатает недоверенные строки и результаты compose как {"__ansible_unsafe": "..."}."""
    return value['__ansible_unsafe'] if isinstance(value, dict) else value


def check_inventory(data):
    hostvars = data['_meta']['hostvars']
    assert sorted(hostvars) == ['db сервер', 'web1', 'web2']
    assert hostvars['web1']['ansible_host'] == '10.0.0.1'
    assert hostvars['web1']['ansible_port'] == 2222
    assert hostvars['web1']['tier'] == 'front'
    assert hostvars['db сервер']['ansible_host'] == 'db.example'
    assert plain(hostvars['web1']['arsenal_note']) == POISON
    assert sorted(data['web']['hosts']) == ['web1', 'web2']
    assert sorted(data['Прод']['hosts']) == ['db сервер', 'web1']


def test_inventory_plugin(fake, plugins):
    (fake.project / 'arsenal.yml').write_text('plugin: %s\n' % plugins)
    data, result = inventory(fake, 'arsenal.yml')
    check_inventory(data)
    assert 'пропущено имя' in result.err


def test_inventory_constructed(fake, plugins):
    (fake.project / 'prod.arsenal.yml').write_text('''
plugin: %s
group: Прод
strict: true
keyed_groups:
  - {key: "ansible_port | default(22) | string", prefix: port}
groups:
  fronts: inventory_hostname.startswith('web')
compose:
  endpoint: ansible_host ~ ':' ~ (ansible_port | default(22))
''' % plugins, encoding='utf-8')
    data, _result = inventory(fake, 'prod.arsenal.yml')
    assert data['port_2222']['hosts'] == ['web1'] and data['port_22']['hosts'] == ['db сервер']
    assert data['fronts']['hosts'] == ['web1']
    assert plain(data['_meta']['hostvars']['web1']['endpoint']) == '10.0.0.1:2222'
    assert 'web2' not in data['_meta']['hostvars']
    assert fake.calls()[-1]['argv'] == ['inventory', '--list', '--group', 'Прод']


def test_inventory_group_like_option(fake, plugins):
    fake.state['inventory']['--list'] = {'hosts': ['web2']}
    fake.save()
    (fake.project / 'arsenal.yml').write_text("plugin: %s\ngroup: '--list'\n" % plugins)
    data, _result = inventory(fake, 'arsenal.yml')
    assert list(data['_meta']['hostvars']) == ['web2']


@pytest.mark.parametrize('code, text', [(3, 'не запущен'), (4, 'заблокировано'), (5, 'группа «Нет»'), (6, 'отказал')])
def test_inventory_errors(fake, plugins, code, text):
    (fake.project / 'arsenal.yml').write_text('plugin: %s\ngroup: Нет\n' % plugins, encoding='utf-8')
    fake.save(exit=code, stdout='S3cret-leak', stderr='S3cret-leak')
    result = fake.run('ansible-inventory', '-i', 'arsenal.yml', '--list', '-vvvv', ok=False,
                      env={'ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED': 'True'})
    assert result.returncode != 0
    assert text in result.all and 'S3cret' not in result.all


def test_inventory_is_not_cached(fake, plugins):
    (fake.project / 'arsenal.yml').write_text('plugin: %s\n' % plugins)
    env = {'ANSIBLE_INVENTORY_CACHE': 'True', 'ANSIBLE_INVENTORY_CACHE_PLUGIN': 'ansible.builtin.jsonfile',
           'ANSIBLE_INVENTORY_CACHE_CONNECTION': str(fake.dir / 'cache')}
    inventory(fake, 'arsenal.yml', env=env)
    inventory(fake, 'arsenal.yml', env=env)
    assert len(fake.calls()) == 2
    assert not (fake.dir / 'cache').exists()


@pytest.mark.parametrize('kind', ['plugin', 'script'])
def test_entry_data_is_not_executed_as_template(fake, collections, kind):
    """Чужой текст в записи (например, из импорта) не должен выполниться на этой машине."""
    source = SCRIPTS / 'arsenal-inventory'
    if kind == 'plugin':
        source = fake.project / 'arsenal.yml'
        source.write_text('plugin: arsenal.vault.arsenal\n')
        fake.env['ANSIBLE_COLLECTIONS_PATH'] = str(collections)
    (fake.project / 'site.yml').write_text(
        '- hosts: web1\n  connection: local\n  gather_facts: false\n  tasks:\n'
        '    - debug: {var: arsenal_note}\n    - debug: {msg: "{{ arsenal_note }} {{ ansible_port }}"}\n')
    result = fake.run('ansible-playbook', '-i', source, 'site.yml')
    assert 'ok=2' in result.out and 'touch pwned' in result.out


# --- Скрипты ---

def test_inventory_script(fake):
    script = SCRIPTS / 'arsenal-inventory'
    data, _result = inventory(fake, script)
    check_inventory(data)
    assert json.loads(fake.run(script, '--host', 'web2').out) == {'ansible_host': '10.0.0.2', 'ansible_port': 22}
    grouped = json.loads(fake.run(script, '--list', env={'ARSENAL_GROUP': 'web'}).out)
    assert sorted(grouped) == ['_meta', 'web'] and grouped['web']['hosts'] == ['web1', 'web2']


def test_script_works_through_symlink(fake):
    (fake.project / 'inv').symlink_to(SCRIPTS / 'arsenal-inventory')
    data, _result = inventory(fake, './inv')
    check_inventory(data)


@pytest.mark.parametrize('code, text', [(3, 'не запущен'), (4, 'заблокировано')])
def test_inventory_script_errors(fake, code, text):
    fake.save(exit=code, stdout='S3cret-leak', stderr='S3cret-leak')
    result = fake.run(SCRIPTS / 'arsenal-inventory', '--list', ok=False)
    assert result.returncode == code and text in result.err
    assert 'S3cret' not in result.all and 'Traceback' not in result.all


def test_vault_password_file(fake):
    script = SCRIPTS / 'arsenal-vault-password'
    env = {'ARSENAL_VAULT_ENTRY': 'prod-vault'}
    encrypted = fake.run('ansible-vault', 'encrypt_string', '--vault-password-file', script, 'открытый текст',
                         env=env).out
    (fake.project / 'vars.yml').write_text('data: ' + encrypted, encoding='utf-8')
    tasks = [{'assert': {'that': "data == 'открытый текст'"}}]
    playbook(fake, tasks, '-e', '@vars.yml', '--vault-password-file', script, env=env)
    # Тот же пароль из обычного файла тоже подходит, то есть скрипт отдал именно его.
    (fake.project / 'pass').write_text(SECRETS['vault'])
    playbook(fake, tasks, '-e', '@vars.yml', '--vault-password-file', 'pass')


def test_vault_id_client(fake):
    client = 'prod-vault@%s' % (SCRIPTS / 'arsenal-vault-password-client')
    secret = fake.project / 'file.yml'
    secret.write_text('a: 1\n')
    env = {'ARSENAL_VAULT_ENTRY': 'API'}  # не должна перебить явное имя
    fake.run('ansible-vault', 'encrypt', '--vault-id', client, 'file.yml', env=env)
    assert secret.read_text().startswith('$ANSIBLE_VAULT;1.2;AES256;prod-vault')
    assert fake.run('ansible-vault', 'view', '--vault-id', client, 'file.yml', env=env).out.strip() == 'a: 1'
    assert fake.calls()[-1]['argv'] == ['vault-password', 'prod-vault']


def test_vault_password_names_and_errors(fake):
    client = SCRIPTS / 'arsenal-vault-password-client'
    assert fake.run(client, '--vault-id', '--json').out == SECRETS['dash'] + '\n'
    missing = fake.run(client, '--vault-id', 'нет', ok=False)
    assert missing.returncode == 2 and 'не найдено' in missing.err and 'entry not found' in missing.err
    unset = fake.run(client, '--vault-id', 'default', ok=False)
    assert unset.returncode == 1 and 'ARSENAL_VAULT_ENTRY' in unset.err
    fake.save(exit=4, stdout='S3cret-leak', stderr='S3cret-leak')
    (fake.project / 'file.yml').write_text('a: 1\n')
    result = fake.run('ansible-vault', 'encrypt', '--vault-id', 'x@%s' % client, 'file.yml', ok=False)
    assert result.returncode != 0
    assert 'Arsenal vault is locked' in result.err and 'S3cret' not in result.all


def test_documentation(fake, collections):
    fake.env['ANSIBLE_COLLECTIONS_PATH'] = str(collections)
    for kind in ('lookup', 'inventory'):
        result = fake.run('ansible-doc', '-t', kind, 'arsenal.vault.arsenal', '--json')
        assert 'executable' in json.loads(result.out)['arsenal.vault.arsenal']['doc']['options']


def test_installed_collection_contents(collections):
    root = collections / 'ansible_collections/arsenal/vault'
    assert not (root / 'tests').exists()
    for script in SCRIPTS.glob('arsenal-*'):
        installed = root / 'scripts' / script.name
        assert os.access(str(installed), os.X_OK)
        assert installed.read_bytes().startswith(b'#!/usr/bin/env python3\n')
