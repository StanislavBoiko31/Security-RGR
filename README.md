# РГР «Аудит захищеності програмного застосунку» (варіант 2, DVWA)

Розрахунково-графічна робота з дисципліни «Безпека програмного забезпечення».
Здобувач: Бойко С. С., група ІП-31. Викладач: ст. викл. Соколовський В. В.

> ⚠️ Каталог `app/` містить **навмисно вразливий** застосунок DVWA. Його
> дозволено запускати **лише** в ізольованому стенді Docker Compose з цього
> репозиторію (порт лише на `127.0.0.1`, внутрішня мережа без виходу в інтернет).
> Заборонено публікувати порти в мережу та застосовувати техніки до сторонніх
> систем (ст. 361–363-1 КК України).

## Склад репозиторію

| Каталог / файл | Вміст |
|----------------|-------|
| `app/` | застосунок-ціль DVWA (upstream-коміт 5c41a21) |
| `docker-compose.yml`, `docker/` | ізольований стенд: nginx-шлюз + DVWA + MariaDB |
| `env/reset_db.py` | ініціалізація БД стенда через setup.php |
| `.github/workflows/` | конвеєр безпеки CI (SAST, секрети, SCA/SBOM, образи, тести) |
| `threat_model/` | модель загроз: `threats.py`, DFD, дерево атак, матриця ризику |
| `tools/` | аудит: Semgrep-правила, SCA, тріаж, збір доказів |
| `tests/` | регресійні тести (`test_regression.py`) і клієнт DVWA |
| `evidence/` | докази експлуатації (запит + фрагмент відповіді + знімки) «до» і «після» |
| `reports/` | результати сканувань `before/`, `after/`, `trivy/`, вивід pytest |

> Готовий звіт (`.pdf` / `.docx`) у репозиторії не зберігається — за правилами
> курсу він подається окремо, а репозиторій містить середовище розгортання,
> тести та виправлення.

## Ізоляція стенда

Вразливий застосунок (`dvwa`) і СУБД (`db`) під’єднано **лише** до внутрішньої
мережі `backend` з прапорцем `internal: true` — без маршруту до зовнішньої мережі
й без публікації портів на хост. Назовні працює окремий зворотний проксі
(`gateway`, nginx), який віддає DVWA виключно на `127.0.0.1:8080`. Отже, сам
вразливий код виходу в інтернет не має.

## Стани та подання

- **`before`** (коміт `b4e4e95`) — оригінальний DVWA (5c41a21) разом зі стендом,
  інструментами й тестами. Вразливості відтворюються, регресійні тести **червоні**
  (7 failed, 1 passed).
- **`rgr-submission`** — виправлення шести вразливостей, повторні сканування,
  звіти Trivy, quality gate у конвеєрі. Тести **зелені** (8 passed). Повний хеш
  цього коміту наведено у вступі звіту, посилання в Classroom веде саме на нього.

Різницю «до / після» збережено як артефакти обох станів: `evidence/*` (без суфікса
— «до», `*_after` — «після»), `reports/before/` і `reports/after/`.

### Конвеєр і критерій проходження

`.github/workflows/security.yml` запускається на гілках і блокує складання, якщо:

1. у файлах профілю (модулі SQLi, SQLi Blind, Command Injection, XSS R/S/DOM) є
   знахідка Semgrep рівня **ERROR**, якої немає в базовій лінії протріажованих FP
   (`tools/gate.py`, `tools/semgrep/gate_baseline.json`);
2. хоч один регресійний тест на поточному коді червоний (job `tests`);
3. тести **не** ловлять вразливий стан: job `tests-before` збирає стенд із коду
   тегу `before` і вимагає рівно **7 failed / 1 passed**.

Прогони, що колись стартували на самому тегі `before`, очікувано червоні: там
навмисно вразливий код. Версії інструментів у конвеєрі зафіксовано (Semgrep 1.86.0,
semgrep-rules `bcee624`, gitleaks 8.30.1, Syft v1.58.0, Trivy v0.77.0).

### Сканування образів (Trivy)

```bash
docker compose build && docker compose pull
bash tools/run_trivy.sh        # Trivy 0.77.0 з образу aquasec/trivy
```

Повні JSON-звіти — у `reports/trivy/*.json`, зведення HIGH/CRITICAL і перелік
найсерйозніших CVE — у `reports/trivy/summary.md`.

## Відтворення

Стан **«до»** (вразливий):

```bash
git checkout before
docker compose up -d --build            # http://127.0.0.1:8080  (admin/password)
python env/reset_db.py
TOOLS_DIR=~/tools bash tools/run_scans.sh before
cd tests && PYTHONPATH=. python -m pytest test_regression.py -v   # червоні
cd .. && python tools/capture_evidence.py
docker compose down -v
```

Стан **«після»** (виправлений):

```bash
git checkout rgr-submission
docker compose up -d --build
python env/reset_db.py
TOOLS_DIR=~/tools bash tools/run_scans.sh after
cd tests && PYTHONPATH=. python -m pytest test_regression.py -v   # зелені
cd .. && python tools/capture_after_all.py
docker compose down -v
```

Той самий аналіз автоматично виконує конвеєр `.github/workflows/security.yml`
(див. «Конвеєр і критерій проходження» вище).

Потрібно: Docker з Compose v2; для локального запуску інструментів — Python 3.11+,
пакети `requests`, `pytest`, `playwright` (+ `chromium`).

### Закріплення базових образів за дайджестом

Після першого `docker compose pull`/`up` бажано закріпити образи за незмінним
дайджестом (щоб зняти зауваження SCA про рухомі теги):

```bash
docker image inspect php:8.3-apache --format '{{index .RepoDigests 0}}'
docker image inspect mariadb:11.4   --format '{{index .RepoDigests 0}}'
docker image inspect nginx:1.27-alpine --format '{{index .RepoDigests 0}}'
```

Отримані значення (`образ@sha256:...`) підставити у `docker/Dockerfile` (рядок
`FROM`) та `docker-compose.yml` (поле `image`).
