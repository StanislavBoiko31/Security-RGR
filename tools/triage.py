"""Тріаж знахідок Semgrep (етап 2 РГР). Рішення ухвалено вручну за переглядом коду;
тут вони лише закодовані, щоб тріаж був відтворюваним для повторних прогонів.

Вердикти: TP – істинна знахідка; FP – хибнопозитивна; TP* – істинна, поза межами аудиту
(інший профіль або рівень DVWA), занесена до плану усунення; FN фіксуються в звіті окремо.
Виклик: python3 tools/triage.py reports/<стан>/semgrep.json [before|after] > .../triage.csv

Аргумент стану (before за замовчуванням) робить тріаж незалежним від конкретних
номерів рядків: у стані «після» будь-яке залишкове спрацювання правил, що стосуються
усунених дефектів, у шести виправлених файлах класифікується як FP (дефект усунено).
"""
import csv, json, sys

STATE = sys.argv[2] if len(sys.argv) > 2 else "before"

# Шість виправлених файлів профілю та правила, пов'язані з усуненими дефектами.
FIXED_FILES = ("sqli/source/low.php", "sqli_blind/source/low.php", "exec/source/low.php",
               "xss_r/source/low.php", "dvwaPage.inc.php", "xss_d/index.php")
FIX_RULES = ("rgr-php-sqli-mysqli-taint", "rgr-php-cmdi-taint", "rgr-php-xss-html-concat",
             "rgr-js-dom-xss-document-write-location", "tainted-sql-string", "exec-use")

SCOPE_LOW = ("sqli/source/low.php", "sqli_blind/source/low.php", "exec/source/low.php",
             "xss_r/source/low.php", "xss_s/source/low.php", "xss_d/index.php")

# (суфікс шляху, рядок або None, правило або None) -> (вердикт, CWE, обґрунтування)
MANUAL = [
 ("javascript/index.php", None, "md5-loose-equality", "TP*", "CWE-697", "нестроге == для токена – можливе жонглювання типами"),
 ("brute/source/low.php", None, "rgr-php-sqli-mysqli-taint", "TP*", "CWE-89", "логін вклеєно в SQL без екранування – модуль Brute Force"),
 ("brute/source/low.php", None, "tainted-sql-string", "TP*", "CWE-89", "те саме"),
 ("ai/", None, None, "ВИКЛ", "–", "модуль AI Assistant вимкнено в конфігурації стенда; не тріажувався"),
 ("upload/source/impossible.php", None, None, "FP", "–", "unlink тимчасового файла, створеного сервером"),
 ("sqli/source/low.php", 10, None, "TP", "CWE-89", "id вклеєно в SQL у лапках без параметризації; підтверджено (В1)"),
 ("sqli/source/low.php", 11, None, "TP", "CWE-89", "стік того самого запиту; підтверджено (В1)"),
 ("sqli/source/low.php", 31, None, "TP", "CWE-89", "гілка SQLITE з тим самим дефектом; неактивна в конфігурації, виправляється разом"),
 ("sqli/source/low.php", 34, None, "TP", "CWE-89", "стік гілки SQLITE; див. рядок 31"),
 ("sqli/source/low.php", 20, None, "TP", "CWE-79", "id відображається у <pre> без кодування – додатковий відображений XSS"),
 ("sqli/source/low.php", 47, None, "TP", "CWE-79", "те саме для гілки SQLITE"),
 ("sqli_blind/source/low.php", None, None, "TP", "CWE-89", "id вклеєно в SQL; булевий оракул 200/404; підтверджено (В2)"),
 ("exec/source/low.php", 10, None, "TP", "CWE-78", "гілка Windows: ip конкатенується в команду оболонки"),
 ("exec/source/low.php", 14, None, "TP", "CWE-78", "ip конкатенується в команду shell_exec; підтверджено (В3)"),
 ("exec/source/low.php", 18, None, "TP", "CWE-79", "вивід команди без кодування; наслідок CWE-78, виправляється разом"),
 ("xss_r/source/low.php", 8, None, "TP", "CWE-79", "name виводиться без кодування; підтверджено (В4)"),
 ("dvwaPage.inc.php", 626, None, "TP", "CWE-79", "поля гостьової книги виводяться без кодування на рівнях, крім impossible; підтверджено (В5)"),
 ("xss_d/index.php", 53, None, "TP", "CWE-79", "document.write зі значенням з location.href; підтверджено (В6)"),
 ("xss_s/source/low.php", 17, None, "FP", "–", "обидва поля пропущено через mysqli_real_escape_string і вставлено в лапки; ін'єкцію SQL не відтворено"),
 ("xss_s/source/medium.php", 19, None, "FP", "–", "аналогічно low.php: екранування в контексті рядкового літерала"),
 ("xss_s/source/high.php", 19, None, "FP", "–", "аналогічно low.php"),
 ("dvwaPage.inc.php", 651, None, "TP*", "CWE-330", "CSRF-токен md5(uniqid()) – передбачуване джерело; поза профілем"),
 ("login.php", 27, None, "TP*", "CWE-916", "MD5 без солі для паролів (загроза T-09)"),
 ("login.php", 47, None, "FP", "–", "логін і пароль екрановано mysqli_real_escape_string у лапках"),
 ("login.php", 48, None, "FP", "–", "md5-loose-equality: порівняння == кількості рядків, а не хешів"),
 ("phpinfo.php", 8, None, "TP*", "CWE-200", "сторінка розкриває конфігурацію середовища (загроза T-14)"),
 ("instructions.php", 26, None, "FP", "–", "ім'я файла береться з переліку $docs за перевіреним ключем"),
 ("view_source.php", None, None, "TP", "CWE-22", "id/security формують шлях до файла без нормалізації; дефект реальний, не експлуатувався (поза профілем)"),
 ("view_source_all.php", None, None, "TP*", "CWE-22", "обхід каталогів обмежено суфіксом /source/<рівень>.php; вплив низький"),
 ("view_help.php", None, None, "TP*", "CWE-22", "id/locale у шляху до eval-файла; експлуатація потребує запису файла – не підтверджено"),
 ("exec/source/impossible.php", None, None, "FP", "–", "ip розбито на 4 октети з перевіркою is_numeric – оболонка не отримує метасимволів"),
 ("exec/source/medium.php", None, None, "TP*", "CWE-78", "перелік заборонених символів неповний (оминається через | ) – рівень medium поза межами"),
 ("exec/source/high.php", None, None, "TP*", "CWE-78", "перелік заборонених рядків неповний ('|' без пробілу) – рівень high поза межами"),
 ("sqli/source/medium.php", None, None, "TP*", "CWE-89", "real_escape_string у числовому контексті без лапок не захищає – рівень medium"),
 ("sqli/source/high.php", 20, None, "TP*", "CWE-79", "id із сесії виводиться без кодування – рівень high"),
 ("sqli_blind/source/medium.php", None, None, "TP*", "CWE-89", "числовий контекст без лапок – рівень medium"),
 ("sqli_blind/source/high.php", None, None, "TP*", "CWE-89", "id із cookie вклеєно в SQL – рівень high"),
 ("xss_r/source/medium.php", None, None, "TP*", "CWE-79", "фільтр str_replace('<script>') оминається зміною регістру"),
 ("xss_r/source/high.php", None, None, "TP*", "CWE-79", "регулярний вираз лише для <script>; оминається <img onerror>"),
 ("", None, "weak-crypto", "TP*", "CWE-916", "MD5 для паролів або токенів – слабка функція (загроза T-09); поза профілем"),
 ("", None, "md5-loose-equality", "FP", "–", "== порівнює кількість рядків або рядки, що не є хешами користувача"),
 ("", None, "rgr-php-sqli-mysqli-taint", "FP", "–", "значення екрановано mysqli_real_escape_string у лапках або є хешем MD5"),
]
GROUP = {  # інші модулі DVWA: навмисні вправи інших профілів; перевірено вибірково
 "brute": "модуль Brute Force (профіль автентифікації)", "bac": "модуль Broken Access Control",
 "captcha": "модуль Insecure CAPTCHA", "csrf": "модуль CSRF", "api": "модуль API",
 "ai": "модуль AI Assistant (вимкнено в конфігурації стенда)", "javascript": "модуль JavaScript",
 "cryptography": "модуль Cryptography", "csp": "модуль CSP Bypass", "fi": "модуль File Inclusion",
 "upload": "модуль File Upload", "weak_id": "модуль Weak Session IDs"}

def verdict(r):
    p, ln, rule = r["path"], r["start"]["line"], r["check_id"].split(".")[-1]
    # Стан «після»: у виправлених файлах залишкові спрацювання правил, що стосуються
    # усунених дефектів, – хибнопозитивні (виправлення застосовано, див. розділ 4).
    if STATE == "after" and any(p.endswith(s) for s in FIXED_FILES) and rule in FIX_RULES:
        return "FP", "–", ("стан ПІСЛЯ: дефект усунено (параметризація / валідація IP + "
                           "escapeshellarg / контекстне кодування виводу); залишкове "
                           "спрацювання правила синтаксичне")
    for suf, l, rl, v, cwe, why in MANUAL:
        if (p.endswith(suf) or (suf.endswith("/") and "/" + suf in p)) and (l is None or l == ln) and (rl is None or rl == rule):
            return v, cwe, why
    if "/vulnerabilities/" in p:
        mod = p.split("/vulnerabilities/")[1].split("/")[0]
        if mod in GROUP:
            if "impossible" in p:
                return "FP", "–", GROUP[mod] + ", рівень impossible: захист реалізовано, знахідка синтаксична"
            return "TP*", "–", GROUP[mod] + ": навмисна вправа поза профілем аудиту"
    return "?", "–", "не тріажовано"

if __name__ == "__main__":
    res = json.load(open(sys.argv[1]))["results"]
    w = csv.writer(sys.stdout)
    w.writerow(["file", "line", "rule", "severity", "verdict", "cwe", "rationale"])
    for r in sorted(res, key=lambda r: (r["path"], r["start"]["line"], r["check_id"])):
        v, cwe, why = verdict(r)
        w.writerow([r["path"].replace("app/", ""), r["start"]["line"], r["check_id"].split(".")[-1],
                    r["extra"]["severity"], v, cwe, why])
