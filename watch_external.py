#!/usr/bin/env python3
"""Внешний сторож: проверка сервера, сертификатов и доменов СНАРУЖИ (GitHub Actions).

Зачем: Uptime Kuma и Sentinel живут на том же сервере — если сервер умер, они молчат.
Этот скрипт запускается на машинах GitHub по расписанию и не зависит от сервера:
- host: сервер отвечает по HTTPS (любой ответ < 500, или точный код), сертификат действителен и не истекает;
- domain: срок регистрации домена по RDAP (публично, без ключей).
Проблема → код выхода 1 → GitHub пишет владельцу на почту (второй канал помимо Telegram).
Если заданы TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID (секреты репозитория) — дублирует в Telegram.
Итог — таблица в $GITHUB_STEP_SUMMARY. Только стандартная библиотека.
Использование: watch_external.py [--conf watch.conf] [--only domains|hosts]
"""

import argparse
import datetime as dt
import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

DOMAIN_WARN_DAYS = 30
CERT_WARN_DAYS = 14
TIMEOUT = 20
UA = "Fitxperts-watch/1.0"


def parse_conf(text):
    domains, hosts = [], []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if parts[0] == "domain" and len(parts) == 2:
            domains.append(parts[1].lower())
        elif parts[0] == "host" and 2 <= len(parts) <= 4:
            path = parts[2] if len(parts) >= 3 else "/"
            code = int(parts[3]) if len(parts) == 4 else None
            hosts.append((parts[1].lower(), path, code))
        else:
            raise ValueError(f"непонятная строка: {raw!r}")
    return domains, hosts


def days_left(when, now):
    return (when - now).total_seconds() / 86400


# ---------------- домены (RDAP) ----------------

def rdap_expiry(data):
    """Дата окончания регистрации из ответа RDAP (событие expiration)."""
    for ev in data.get("events", []):
        if ev.get("eventAction") == "expiration" and ev.get("eventDate"):
            return dt.datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
    return None


def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/rdap+json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read().decode("utf-8"))


def rdap_url(domain, bootstrap):
    tld = domain.rsplit(".", 1)[-1]
    for tlds, urls in bootstrap.get("services", []):
        if tld in tlds and urls:
            base = urls[0] if urls[0].endswith("/") else urls[0] + "/"
            return base + "domain/" + domain
    return "https://rdap.org/domain/" + domain


def check_domain(domain, now, fetch=fetch_json, bootstrap=None):
    try:
        data = fetch(rdap_url(domain, bootstrap or {}))
    except (urllib.error.URLError, OSError, ValueError) as e:
        return ("warn", f"RDAP недоступен: {e}")
    exp = rdap_expiry(data)
    if not exp:
        return ("warn", "в ответе RDAP нет даты окончания")
    left = days_left(exp, now)
    msg = f"до {exp.date().isoformat()} ({int(left)} дн.)"
    if left < 0:
        return ("fail", "ИСТЁК " + msg)
    if left < DOMAIN_WARN_DAYS:
        return ("fail", "скоро истекает " + msg)
    return ("ok", msg)


# ---------------- хосты (HTTPS + сертификат) ----------------

def cert_expiry(host):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            cert = s.getpeercert()
    return dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http_code(url):
    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def check_host(host, path, want, now, get_cert=cert_expiry, get_code=http_code):
    try:
        exp = get_cert(host)
    except ssl.SSLCertVerificationError as e:
        return ("fail", f"сертификат недействителен: {getattr(e, "verify_message", None) or e}")
    except (OSError, ssl.SSLError) as e:
        return ("fail", f"не отвечает: {e}")
    try:
        code = get_code(f"https://{host}{path}")
    except (urllib.error.URLError, OSError) as e:
        return ("fail", f"HTTPS не отвечает: {e}")
    left = days_left(exp, now)
    cert = f"сертификат {int(left)} дн."
    if want is not None and code != want:
        return ("fail", f"HTTP {code}, ждали {want}; {cert}")
    if want is None and code >= 500:
        return ("fail", f"HTTP {code} (ошибка сервера); {cert}")
    if left < CERT_WARN_DAYS:
        return ("fail", f"HTTP {code}; сертификат истекает через {int(left)} дн.")
    return ("ok", f"HTTP {code}; {cert}")


# ---------------- итог ----------------

# Запасной штаб на ПК (homepc/pc-standby.py) пишет владельцу отсюда: токена бота на ПК нет, наружу идёт одно слово
NOTES = {
    "on": "🟡 Штаб на сервере встал. Дела агентам теперь раздаёт домашний ПК, очередь не стоит.\n"
          "ПК и интернет не выключай. Не открываются и сайты — проверь, оплачен ли Contabo: my.contabo.com.",
    "off": "✅ Сервер снова на связи, ПК вернул ему работу. Делать ничего не нужно.",
    "drill": "✅ Учение прошло: если сервер замолчит, дела агентам начнёт раздавать домашний ПК. Делать ничего не нужно.",
}
ICON = {"ok": "✅", "warn": "⚠️", "fail": "❌"}


def report(rows):
    lines = ["| | что | итог |", "|---|---|---|"]
    lines += [f"| {ICON[s]} | `{name}` | {msg} |" for name, s, msg in rows]
    return "\n".join(lines)


def telegram(text):
    token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat:
        return False
    body = urllib.parse.urlencode({"chat_id": chat, "text": text[:3900], "disable_web_page_preview": "true"}).encode()
    try:
        urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", body, timeout=TIMEOUT).read()
        return True
    except (urllib.error.URLError, OSError):
        return False


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--conf", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "watch.conf"))
    ap.add_argument("--only", choices=["domains", "hosts"])
    ap.add_argument("--note", choices=["", "check", *NOTES], default="", help="вместо проверки — готовая фраза владельцу")
    a = ap.parse_args(argv)
    if a.note in NOTES:
        return 0 if telegram(NOTES[a.note]) else 1
    with open(a.conf, encoding="utf-8") as f:
        domains, hosts = parse_conf(f.read())
    now = dt.datetime.now(dt.timezone.utc)
    rows = []
    if a.only != "hosts" and domains:
        try:
            boot = fetch_json("https://data.iana.org/rdap/dns.json")
        except (urllib.error.URLError, OSError, ValueError):
            boot = {}
        rows += [(d, *check_domain(d, now, bootstrap=boot)) for d in domains]
    if a.only != "domains":
        rows += [(h + (p if p != "/" else ""), *check_host(h, p, c, now)) for h, p, c in hosts]
    table = report(rows)
    print(table)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("## Внешний сторож\n\n" + table + "\n")
    bad = [(n, m) for n, s, m in rows if s == "fail"]
    if bad:
        telegram("🚨 Внешний сторож (GitHub):\n" + "\n".join(f"❌ {n}: {m}" for n, m in bad))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
