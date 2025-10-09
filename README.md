# ADF (Attack-Defense Farm) - CTF Attack-Defense Automation

Инструмент для автоматизации attack-defense CTF задач. Запускает эксплоиты параллельно против списка целей и автоматически отправляет найденные флаги.

## Установка

### Через go install (рекомендуется)

```bash
go install github.com/JJlokidoki/ADF@latest
```

Бинарь будет установлен в `$GOPATH/bin/ADF` (обычно `~/go/bin/ADF`)

### Из исходников

```bash
git clone https://github.com/JJlokidoki/ADF.git
cd ADF
go build -o farm
sudo mv farm /usr/local/bin/
cp ./config.toml.example ~/.farm/config.toml
```

## Конфигурация

При первом запуске автоматически создается каталог `~/.farm/` и дефолтный файл `config.toml`.

Отредактируйте `~/.farm/config.toml` под свои настройки:

```bash
nano ~/.farm/config.toml
```

### Параметры конфигурации

#### [submitter] - настройки checksystem
- `host`, `port`, `path` - адрес checksystem
- `method` - HTTP метод (обычно PUT или POST)
- `token_header`, `token` - заголовок и токен для аутентификации
- `batch_size` - количество флагов в одном запросе (по умолчанию 50)
- `batch_timeout` - таймаут накопления батча (по умолчанию 5s)
- `round_time` - длительность раунда в секундах

#### [statuses] - определение статусов флага (массивы строк)
Каждый параметр - это **массив строк** для проверки ответа checksystem (без учета регистра):

```toml
[statuses]
queued = ["timeout", "queued", "pending"]
accepted = ["Flag accepted!", "accepted", "correct"]
rejected = ["Flag is your own", "invalid", "denied", "too old", "expired"]
```

При получении ответа от сервера, проверяется наличие **любой** из этих строк в сообщении.

**Пример ответа сервера:**
```json
[
  {"flag":"ABC123=","msg":"Flag accepted! Earned 12.5 points!"},
  {"flag":"DEF456=","msg":"[DEF456=] Flag is your own"}
]
```

#### [runner] - настройки выполнения
- `script_timeout` - таймаут на выполнение скрипта (например "30s")
- `max_concurrent_per_script` - максимум параллельных запусков
- `flag_regex` - регулярное выражение для извлечения флагов из stdout (например `[A-Z0-9]{31}=`)

#### [targets] - целевые хосты

**Вариант 1: Автоматическая генерация (приоритет 1)**
```toml
[targets]
teams_count = 15
ip_range_template = "10.10.*.1"
```
- `teams_count` - количество команд
- `ip_range_template` - шаблон IP, где `*` заменяется на номер команды (1..teams_count)

Пример: при `teams_count = 3` и `ip_range_template = "10.10.*.1"` генерируются:
- `10.10.1.1`
- `10.10.2.1`
- `10.10.3.1`

**Вариант 2: Прямое указание IP (приоритет 2)**
```toml
[targets]
ip_ranges = ["10.10.1.1", "10.10.2.1", "10.10.3.1"]
```
- `ip_ranges` - массив IP-адресов (только отдельные IP, диапазоны не поддерживаются)

**Вариант 3: Домены (приоритет 3)**
```toml
[targets]
domain_ranges = ["team1.example.com:8080", "vulnbox2.ctf.ru"]
```
- `domain_ranges` - список доменов/хостов с портами

**⚠️ Приоритеты:** если указаны несколько вариантов, используется вариант с наивысшим приоритетом

## Использование

### Тестирование эксплоита

```bash
farm test ./exploit.py
```

Запускает скрипт **один раз** для каждой цели из конфига.

**Показывает:**
- ✅ Результаты выполнения в реальном времени
- 🔍 Найденные флаги по regex
- ⚠️ Строки без флагов (для отладки)
- 🌐 **Отправку каждого флага в checksystem с результатом**
- 📊 **Полный output каждого скрипта**
- 📈 Итоговую статистику

**Пример вывода:**
```
[1/15] Testing 10.10.10.1... ✅ OK (2 flags, ⚠️ 1 lines without flags)
  ✅ ABC123FLAG= [ACCEPTED]
     Flag accepted! Earned 12.5 points!
  ❌ DEF456FLAG= [REJECTED]
     Flag is your own
  Output:
    Connecting to 10.10.10.1...
    Found vulnerability!
    ABC123FLAG=
    DEF456FLAG=

=== Test Summary ===
Total targets: 15
Success: 15
Errors: 0

Flags:
  Total found: 30
  ✅ Accepted: 18
  ❌ Rejected: 10
  ⚠️ Errors: 2
```

### Запуск эксплоита

```bash
farm run ./exploit.py
# или
farm run ./exploit.sh
```

Запускает скрипт в бесконечном цикле с раундами.

**Поддерживаемые типы скриптов:**
- `.py` - Python скрипты (запускаются через `python3`)
- `.sh` - Shell скрипты (запускаются через `bash`)
- Другие исполняемые файлы (запускаются напрямую)

**Цветной вывод результатов:**
```
✅ ABC123FLAG= [ACCEPTED]
   Flag accepted! Earned 12.5 points!
❌ DEF456FLAG= [REJECTED]
   Flag is your own
⏳ XYZ789FLAG= [QUEUED]
   Queued for validation
```

Скрипт должен:
- Принимать целевой хост как **первый аргумент** (`$1` для bash, `sys.argv[1]` для Python)
- Выводить флаги в **stdout** (по одному на строку или вместе с другим текстом)

### Генерация шума (noise)

```bash
farm shit ./noise_script.py
```

Запускает скрипт-шумогенератор в бесконечном цикле.

**Особенности:**
- ✅ Использует те же параметры из конфига: `timeout`, `max_concurrent`, `round_time`, `targets`
- 🔇 Минимальное логирование: только начало/окончание раунда и stderr при ошибках
- ⚡ Не извлекает флаги, не пишет в БД, не отправляет на checksystem
- 🎯 Идеально для скриптов, которые генерируют трафик без получения флагов

**Что логируется:**
- Старт скрипта с количеством целей
- Начало каждого раунда
- Окончание раунда с длительностью
- Stderr при ошибках выполнения

**Пример вывода:**
```
INFO noise script started script=./noise.py targets=10
INFO starting round round=1 targets=10
INFO round completed round=1 duration=2s
INFO starting round round=2 targets=10
ERROR script error target=10.10.5.1 stderr="Connection refused"
INFO round completed round=2 duration=3s
```

### Просмотр логов

```bash
farm logs ./exploit.py
```

Показывает последние 20 запусков скрипта:
- 🕒 Время запуска и завершения (GMT+3)
- 📊 Статус выполнения (COMPLETED, TIMEOUT, CRASHED)
- ⚠️ Количество строк без флагов
- 📝 Полный вывод stdout/stderr

### Статистика

#### Список всех скриптов
```bash
farm stats
```

Показывает все запущенные скрипты с временем последнего запуска и валидного флага (GMT+3).

#### Детальная статистика по скрипту
```bash
farm stats ./exploit.py
```

Показывает:
- 📊 Общую статистику флагов (всего, принято, отклонено, в очереди, дубликаты)
- 🕒 Время первого запуска и последнего валидного флага (GMT+3)
- 📈 Статистику по каждому IP/домену

**Пример вывода:**
```
=== Overall Statistics ===
First run: 14:52:49
Total flags: 150
  ✅ Accepted: 80
  ⏳ Queued: 10
  ❌ Rejected: 50
  📝 New: 5
  🔄 Duplicate: 120
Last valid flag: 15:30:15 (5m ago)

=== Per-IP Statistics ===
IP Address              Total Flags  Valid Flags
----------              -----------  -----------
10.10.10.1             25           15
10.10.10.2             30           20
```

## Особенности

- 🎯 **Автоматическая генерация IP** из шаблона с `*` (удобно для attack-defense с множеством команд)
- ✅ **Regex для извлечения флагов** из stdout скрипта
- 🔍 **Подсветка строк без флагов** в логах и при тестировании
- 🔄 **Раундовая система** с автоматическим ожиданием между циклами
- 📦 **Батчинг флагов** для оптимальной отправки в checksystem
- 🔄 **Retry при 429** - автоматические повторы при rate limit (каждые 2 секунды)
- 🎨 **Цветной вывод** статусов флагов (зеленый=accepted, красный=rejected, желтый=queued)
- 💬 **Сообщения от сервера** отображаются под каждым флагом
- 🚫 **Автоматическая дедупликация** - дубликаты не отправляются повторно, только инкрементируется счетчик
- 🗄️ **WAL режим SQLite** для неблокирующих операций
- ⚡ **Параллельное выполнение** с семафором для контроля нагрузки
- 🛑 **Graceful shutdown** по Ctrl+C
- 🕒 **GMT+3 таймзона** для всех временных меток
- ✔️ **Проверка существования файла** перед запуском скрипта
- 🔇 **Режим "noise"** (`farm shit`) для генерации трафика без извлечения флагов и логирования
- 🚨 **Отображение ошибок скриптов** с exit code и полным выводом stderr/stdout

## Формат эксплоита

### Python пример
```python
#!/usr/bin/env python3
import sys
import requests

target = sys.argv[1]  # Первый аргумент - IP или домен
response = requests.get(f"http://{target}/api/flags")

# Флаги просто выводим в stdout
for flag in response.json()['flags']:
    print(flag, flush=True)
```

### Bash пример
```bash
#!/bin/bash
TARGET=$1  # Первый аргумент - IP или домен

# Флаги выводим в stdout
curl -s "http://$TARGET/api/flags" | jq -r '.flags[]'
```

## База данных

Все данные хранятся в `~/.farm/farm.db` (SQLite с WAL mode):
- **flags** - найденные флаги с статусами и счетчиком дубликатов
- **script_runs** - история запусков с выводом и статистикой

## License

MIT
