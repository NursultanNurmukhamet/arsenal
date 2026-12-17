# -*- coding: utf-8 -*-

DOCUMENTATION = r'''
name: arsenal
short_description: Серверы из Arsenal как инвентарь Ansible
description:
  - Строит хосты и группы из записей-серверов приложения Arsenal на этом же компьютере.
  - Файл настроек называется C(arsenal.yml) или заканчивается на C(.arsenal.yml) (подходит и расширение C(.yaml)).
  - Ничего не кэширует. При каждом запуске данные берутся из приложения.
extends_documentation_fragment:
  - constructed
options:
  plugin:
    description: Имя плагина.
    required: true
    choices: ['arsenal', 'arsenal.vault.arsenal']
  group:
    description: Взять серверы только из этой группы Arsenal.
    type: str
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
'''

EXAMPLES = r'''
# arsenal.yml: все серверы
plugin: arsenal.vault.arsenal

---
# prod.arsenal.yml: только группа «Прод», свои группы и переменные
plugin: arsenal.vault.arsenal
group: Прод
keyed_groups:
  - key: ansible_port | default(22) | string
    prefix: port
groups:
  web: inventory_hostname.startswith('web')
compose:
  ansible_python_interpreter: "'/usr/bin/python3'"
'''

import importlib.util
import os

from ansible.errors import AnsibleError, AnsibleParserError
from ansible.plugins.inventory import BaseInventoryPlugin, Constructable
from ansible.utils.unsafe_proxy import wrap_var

try:
    from ansible.template import trust_as_template
except ImportError:  # до ansible-core 2.19 пометки «доверенная строка» не было
    trust_as_template = str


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


class InventoryModule(BaseInventoryPlugin, Constructable):

    NAME = 'arsenal.vault.arsenal'

    def verify_file(self, path):
        name = os.path.basename(path)
        ours = name in ('arsenal.yml', 'arsenal.yaml') or name.endswith(('.arsenal.yml', '.arsenal.yaml'))
        return ours and super().verify_file(path)

    def parse(self, inventory, loader, path, cache=True):
        super().parse(inventory, loader, path, cache)
        self._read_config_data(path)
        try:
            client = arsenal_cli.Arsenal(self.get_option('executable'), self.get_option('timeout'))
            data = client.inventory(self.get_option('group'))
        except arsenal_cli.ArsenalError as error:
            raise AnsibleParserError(str(error)) from None
        data, skipped = arsenal_cli.guard_inventory(data, wrap_var, trust_as_template)
        for name in skipped:
            self.display.warning('Arsenal: пропущено имя с разметкой шаблонов: %r' % name)
        self._populate(data)

    def _populate(self, data):
        hostvars = data.pop('_meta')['hostvars']
        hosts = set(hostvars)
        for group, content in data.items():
            group = self.inventory.add_group(group)
            for host in content['hosts']:
                self.inventory.add_host(host, group)
                hosts.add(host)
            for name, value in content['vars'].items():
                self.inventory.set_variable(group, name, value)
            for child in content['children']:
                child = self.inventory.add_group(child)
                if child != group:
                    self.inventory.add_child(group, child)
        for host, values in hostvars.items():
            self.inventory.add_host(host)
            for name, value in values.items():
                self.inventory.set_variable(host, name, value)

        strict = self.get_option('strict')
        for host in sorted(hosts):
            self._set_composite_vars(self.get_option('compose'), self._host_vars(host), host, strict=strict)
            self._add_host_to_composed_groups(self.get_option('groups'), self._host_vars(host), host, strict=strict)
            self._add_host_to_keyed_groups(self.get_option('keyed_groups'), self._host_vars(host), host, strict=strict)

    def _host_vars(self, host):
        host = self.inventory.get_host(host)
        return {**host.get_vars(), 'inventory_hostname': host.name}
