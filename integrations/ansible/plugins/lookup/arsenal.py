# -*- coding: utf-8 -*-

DOCUMENTATION = r'''
name: arsenal
short_description: Пароли, токены и другие поля записей из Arsenal
description:
  - Получает значение поля записи из приложения Arsenal на этом же компьютере.
  - Секреты не сохраняются в файлах. Приложение должно быть запущено, а хранилище разблокировано.
  - В WSL плагин сам вызывает C(arsenal.exe) из Windows.
options:
  _terms:
    description: Названия записей или их идентификаторы.
    required: true
  field:
    description:
      - Какое поле вернуть.
      - "Секреты: C(password), C(passphrase), C(private_key), C(value) или C(token), C(env ИМЯ) или C(env.ИМЯ),
        а также точное имя любого своего поля."
      - "Открытые поля: C(username), C(url), C(host), C(port), C(notes), C(title), C(tags) и другие поля карточки."
    type: str
    default: password
  executable:
    description:
      - Путь к программе arsenal.
      - Если не указан, ищется C(arsenal) в PATH, а внутри WSL ещё и C(arsenal.exe).
    type: str
    env:
      - name: ARSENAL_BIN
    ini:
      - section: arsenal
        key: executable
  timeout:
    description: Сколько секунд ждать ответа приложения.
    type: float
    default: 60
    env:
      - name: ARSENAL_TIMEOUT
    ini:
      - section: arsenal
        key: timeout
notes:
  - Добавляйте C(no_log) к задачам, которые используют секреты, иначе их может напечатать сам Ansible.
'''

EXAMPLES = r'''
- name: Пароль базы в файле настроек
  ansible.builtin.template:
    src: app.conf.j2
    dest: /etc/app.conf
    mode: "0600"
  vars:
    db_password: "{{ lookup('arsenal.vault.arsenal', 'База prod', field='password') }}"
  no_log: true

- name: Переменная окружения из записи
  ansible.builtin.set_fact:
    api_url: "{{ lookup('arsenal.vault.arsenal', 'Проект', field='env API_URL') }}"
  no_log: true

- name: Несколько записей сразу
  ansible.builtin.set_fact:
    tokens: "{{ query('arsenal.vault.arsenal', 'GitHub', 'GitLab', field='value') }}"
  no_log: true
'''

RETURN = r'''
_raw:
  description: Значения полей в том же порядке, что и записи.
  type: list
  elements: str
'''

import importlib.util
import os

from ansible.errors import AnsibleError, AnsibleLookupError
from ansible.plugins.lookup import LookupBase


def _load_client():
    """Общий код лежит в plugin_utils коллекции, а у обычных плагинов может лежать рядом с плагином."""
    if not __name__.startswith('ansible_collections.'):
        here = os.path.dirname(os.path.realpath(__file__))
        for folder in (here, os.path.join(here, '..', 'plugin_utils')):
            path = os.path.join(folder, 'arsenal_cli.py')
            if os.path.isfile(path):
                spec = importlib.util.spec_from_file_location('_arsenal_cli_plain', path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                return module
    try:
        from ansible_collections.arsenal.vault.plugins.plugin_utils import arsenal_cli as module
    except ImportError:
        raise AnsibleError('Рядом с плагином arsenal нет файла arsenal_cli.py. Скопируйте его из каталога '
                           'plugins/plugin_utils или установите коллекцию arsenal.vault.') from None
    return module


arsenal_cli = _load_client()


class LookupModule(LookupBase):

    def run(self, terms, variables=None, **kwargs):
        unknown = sorted(set(kwargs) - {'field', 'executable', 'timeout'})
        if unknown:
            raise AnsibleLookupError('Плагин arsenal не знает параметр: %s. Есть field, executable и timeout.'
                                     % ', '.join(unknown))
        self.set_options(var_options=variables, direct=kwargs)
        names = []
        for term in terms:
            if isinstance(term, bool) or not isinstance(term, (str, int)):
                raise AnsibleLookupError('Название записи Arsenal должно быть строкой.')
            names.append(str(term))
        try:
            client = arsenal_cli.Arsenal(self.get_option('executable'), self.get_option('timeout'))
            return [client.field(name, self.get_option('field')) for name in names]
        except arsenal_cli.ArsenalError as error:
            raise AnsibleLookupError(str(error)) from None
