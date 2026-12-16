# FlClashX Router · FCX4

**Версия `0.1.0-fcx4` · Linux AMD64 и ARM64 · Mihomo v1.19.35 · GPL-3.0-only**

FlClashX Router управляет профилями и отдельным процессом Mihomo через веб-панель. Проект написан на Go, интерфейс встроен в исполняемый файл. Это самостоятельная серверная реализация с частичной совместимостью с FlClashX. [Разбор исходников и границы совместимости](docs/UPSTREAM_ANALYSIS.md).

[Сборка](#build) · [Запуск](#run) · [MikroTik](#mikrotik) · [Сервисы](#services) · [GitHub Release](#release) · [Лицензии](docs/LICENSES.md)

## Какой образ выбрать

| Задача | Команда | Файлы в `dist/` |
|---|---|---|
| Прозрачный IPv4-шлюз для MikroTik или Linux | `make gateway` | `flclashx-router-gateway-arm64.tar`, `flclashx-router-gateway-amd64.tar` |
| HTTP/SOCKS5-прокси и DNS на Linux | `make release` | `flclashx-router-linux-arm64.tar`, `flclashx-router-linux-amd64.tar`, исходники |
| Оба варианта, исходники, SBOM и проверка хешей | `make fcx4` | Все перечисленные файлы и две ведомости SHA-256 |

**Для MikroTik ARM64 с TPROXY нужен `flclashx-router-gateway-arm64.tar`.** Архив исходников GitHub не является контейнером. Перед выбором архитектуры проверьте `/system/resource/print`. ARM32 и MIPS в эту сборку не входят.

## Возможности

- Профили из YAML и HTTPS-подписок, обновление по расписанию, локальные правила и проверка конфигурации перед применением.
- FASTEST для одного профиля или общего пула. Можно закрепить узел вручную и вернуться к автовыбору.
- В режиме Gateway доступны перехват TCP/UDP через TPROXY и Sniffer для HTTP, TLS и QUIC. Исходное назначение сохраняется.
- Вкладка «Сервисы» показывает проверку задержки, маршруты и объём данных открытых соединений.
- DNS-over-HTTPS по умолчанию. [Настройки DNS](docs/DNS.md).
- [API диагностики](docs/API.md) с отзывным ключом на 30 минут. Обычный ключ скрывает имена узлов. Расширенный разрешает читать имена и цепочки соединений.

<a id="build"></a>
## Сборка из исходников

Поддерживаемая среда сборки — Linux с Bash, Go **1.26.4**, GNU Make, Python **3.11+**, Git, curl, gzip, GNU tar и sha256sum. Для образов нужны запущенный Docker Engine и плагин Buildx. Сборка приложения не требует Node.js. Go-зависимости включены в `vendor/`.

В корне распакованного архива или клонированного репозитория проверьте инструменты.

```bash
go version
make --version
python3 --version
docker version
docker buildx version
```

### 1. Собрать и проверить приложение

```bash
make build
make lint
make test
```

Результат — `dist/flclashx-router` для архитектуры текущего компьютера. Для работы нужен отдельный бинарный файл Mihomo. Без `MIHOMO_BIN` интеграционные тесты ядра пропускаются. Для полного локального прогона на Linux AMD64 или ARM64 выполните следующий блок.

```bash
set -eu
sh scripts/build.sh
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "Для этой архитектуры нет готового ядра"; exit 1 ;;
esac
gzip -dc ".cache/$arch.gz" > .cache/mihomo
chmod 700 .cache/mihomo
MIHOMO_BIN="$PWD/.cache/mihomo" make test
```

### 2. Собрать контейнеры

Для полной сборки выполните одну команду. Если нужен только шлюз, можно сразу использовать `make gateway`.

```bash
make fcx4
```

Сборка сначала получает официальные бинарные файлы ядра [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) и сверяет их с [зафиксированными SHA-256](scripts/core.sha256). Для Gateway дополнительно нужны пакеты Alpine 3.23. Загрузки сохраняются в `.cache/`. Потребуется доступ к GitHub Releases, Docker Hub и зеркалу Alpine. Сценарий не публикует образы.

Кросс-сборка компилирует Go с целевой архитектурой. Она не доказывает запуск на ARM64. Для независимой проверки готовых файлов после полной сборки выполните

```bash
(cd dist && sha256sum -c SHA256SUMS && sha256sum -c SHA256SUMS.gateway)
```

`tests/archives.py` проверяет архитектуру и содержимое TAR, а `scripts/sbom.py` создаёт перечни компонентов CycloneDX. Для проверки ведомости нужны все файлы, перечисленные в ней. При изменении хеша зависимости проверьте версию и происхождение пакета. Не отключайте проверку. Если сеть прервалась, повторите сборку.

### 3. Дополнительные тесты

На Linux AMD64 после сборки можно запустить интеграционные тесты в локальном Docker.

```bash
python3 tests/docker.py
sh tests/offline.sh
python3 tests/gateway.py
```

Тест Gateway создаёт изолированную сеть Docker, требует NET_ADMIN внутри тестовых контейнеров, поддержку TPROXY, nftables и curl с HTTP/3. Для тестов интерфейса нужны Node.js, Playwright и Chromium. Пример команд есть в [CI](.github/workflows/ci.yml). Проверка QEMU для обычного ARM64-образа доступна через `python3 tests/qemu.py` при установленном qemu-aarch64.

<a id="run"></a>
## Первый запуск на Linux

Пример для обычного образа AMD64 после `make release`. Порты опубликованы только на loopback.

```bash
docker load -i dist/flclashx-router-linux-amd64.tar
docker run -d --name fcx --restart unless-stopped --cap-drop ALL \
  -v fcx-data:/data -p 127.0.0.1:8080:8080 \
  -p 127.0.0.1:7890:7890 -p 127.0.0.1:7890:7890/udp \
  -p 127.0.0.1:1053:1053 -p 127.0.0.1:1053:1053/udp \
  flclashx-router:0.1.0-fcx4-amd64
umask 077
docker cp fcx:/data/setup-token ./setup-token
chmod 600 ./setup-token
```

Откройте [локальную панель](http://127.0.0.1:8080), вставьте содержимое файла `setup-token` и задайте пароль длиной от 12 до 72 байт. Удалите локальную копию токена после входа. Для первой проверки загрузите [тестовый профиль DIRECT](configs/direct.yaml). Он использует прямое подключение. Для FASTEST добавьте профиль с самостоятельными узлами в `proxies`.

Вариант с Compose собирает обычный образ. Сначала выполните `sh scripts/build.sh`, затем `docker compose up -d --build`. Параметры доступны в [.env.example](.env.example). Для локальных изменений создайте `.env` и не добавляйте его в Git.

<a id="mikrotik"></a>
## MikroTik RouterOS и TPROXY

Потребуются пакет Container, разрешённый запуск контейнеров, отдельный VETH, постоянное хранилище и предварительно настроенная маршрутизация. На хосте должны поддерживаться nftables, TPROXY и policy routing. Gateway использует UID 0 и NET_ADMIN. Не запускайте его в сетевом пространстве хоста.

1. Загрузите TAR для своей архитектуры в хранилище роутера. Укажите свободный каталог для корневой файловой системы контейнера.
2. Создайте отдельное постоянное монтирование в `/data`. В нём хранятся профили, учётные данные и настройки. Для обновления сначала остановите прежний контейнер и сохраните резервную копию данных.
3. Подключите VETH. Укажите его имя внутри контейнера в `MIHOMO_TPROXY_INTERFACE`. Не используйте один VETH для двух работающих экземпляров.
4. Ограничьте доступ к панели и DNS доверенной сетью через Firewall. Если порт панели изменён на 9090, перенесите внутренний контроллер на свободный loopback-порт, например `127.0.0.1:19090`.
5. После запуска получите одноразовый токен из смонтированного каталога. Войдите в панель, загрузите профиль, проверьте режим `rule` и счётчики TCP/UDP с тестового клиента.

Пример переменных Gateway для существующего интерфейса `veth-mh`

```dotenv
APP_HTTP_ADDR=0.0.0.0:9090
MIHOMO_CONTROLLER_ADDR=127.0.0.1:19090
MIHOMO_NETWORK_MODE=tproxy
MIHOMO_TPROXY_INTERFACE=veth-mh
MIHOMO_TPROXY_PORT=15123
MIHOMO_ALLOW_LAN=false
MIHOMO_MIXED_PORT=0
```

Порт 15123 обслуживает внутренний перехват. Не публикуйте его. Настройки VLAN, NAT, Firewall, DNS и PBR зависят от вашей сети. Приложение не изменяет RouterOS. [Подробности Gateway](docs/TRANSPARENT_GATEWAY.md) · [Документация MikroTik](https://manual.mikrotik.com/docs/containers/).

<a id="services"></a>
## Сервисы и диагностика

В публичном каталоге девять сервисов. Поддерживается локальная генерация каталога из доверенного экспорта DNS Static и IP Firewall Address List. Имя списка по умолчанию — `mh-targets`. Команды экспорта не выполняются. Обновление каталога требует пересборки. Не добавляйте экспорт роутера в Git.

```bash
python3 scripts/services.py /path/to/filtered.rsc > catalog.go.new && mv catalog.go.new catalog.go
gofmt -w catalog.go
make gateway
```

Проверка задержки выполняет HTTPS HEAD до одного домена. Даже при полученном ответе отдельные функции сайта могут быть недоступны. После закрытия соединения его маршрут исчезает из активной статистики. Последний тест виден в раскрывающейся строке до остановки ядра.

Для диагностики создайте временный токен в панели и запустите клиент. Он запросит ключ без отображения в терминале.

```bash
python3 scripts/diagnose.py https://router.example
```

Замените адрес на адрес своей панели. Для HTTP в доверенной локальной сети нужен параметр `--trusted-http`. При HTTP токен передаётся открытым текстом. Не публикуйте ключи, содержимое `/data`, ссылки подписок и резервные копии.

<a id="release"></a>
