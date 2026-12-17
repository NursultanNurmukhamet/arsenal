Менеджер секретов и SSH-ключей. Все файлы собраны GitHub Actions из исходного кода этого репозитория, контрольные суммы в `SHA256SUMS`.

**Что нового в 0.1.1**
- Экран выбора учётки при запуске: название и организация для каждого хранилища.
- Переключатель темы прямо в боковой панели.
- Автообновление: программа сама предложит поставить новую версию. Работает начиная с этой версии — на 0.1.1 нужно обновиться вручную.

| Система | Файл |
|---|---|
| Windows 10/11 | `Arsenal_*_x64-setup.exe` |
| Debian, Ubuntu | `Arsenal_*_amd64.deb` |
| Fedora, RHEL | `Arsenal-*.x86_64.rpm` |
| Другие Linux | `Arsenal_*_amd64.AppImage` |
| macOS 12+ (Apple Silicon и Intel) | `Arsenal_*_universal.dmg` |

**Пока без цифровой подписи.** Windows может показать «Неизвестный издатель», а отдельные антивирусы — эвристическое предупреждение. На macOS при первом запуске: Системные настройки → Конфиденциальность и безопасность → «Всё равно открыть». Версия для macOS тестовая.

---

Secrets and SSH key manager. All files are built by GitHub Actions from this repository; checksums are in `SHA256SUMS`. Builds are not code-signed yet.
