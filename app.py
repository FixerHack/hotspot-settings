"""Hotspot Settings: captive portal + адмінка для Android-хотспоту (Termux + root)."""
import functools
import logging
import os
import secrets
import signal
import sys
import time

from flask import (
    Flask, abort, flash, jsonify, redirect, render_template, request, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

import db
import net
from controller import Controller, client_status, is_online, quota_exceeded

PORT = int(os.environ.get("HS_PORT", "8080"))

logging.basicConfig(
    level=logging.DEBUG if os.environ.get("HS_DEBUG") == "1" else logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logging.getLogger("werkzeug").setLevel(logging.WARNING)
log = logging.getLogger("hotspot")

db.init()
app = Flask(__name__)
app.secret_key = db.get("secret_key")
ctl = Controller(PORT)

LOCAL_ADDRS = {"127.0.0.1", "::1", "localhost"}


# ---------- форматування ----------

@app.template_filter("bytes")
def fmt_bytes(n):
    n = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            return f"{n:.0f} {unit}" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024


@app.template_filter("mbit")
def fmt_mbit(kbit):
    """kbit -> значення для поля вводу в Мбіт/с ('' = без ліміту)."""
    if not kbit:
        return ""
    v = kbit / 1000
    return f"{v:g}"


@app.template_filter("ago")
def fmt_ago(ts):
    if not ts:
        return "—"
    s = int(time.time() - ts)
    if s < 60:
        return "щойно"
    if s < 3600:
        return f"{s // 60} хв тому"
    if s < 86400:
        return f"{s // 3600} год тому"
    return f"{s // 86400} д тому"


def parse_mbit(value):
    try:
        v = float((value or "0").replace(",", "."))
    except ValueError:
        return 0
    return max(0, int(v * 1000))


def parse_int(value):
    try:
        return max(0, int(float((value or "0").replace(",", "."))))
    except ValueError:
        return 0


def client_view(c):
    used = c["used_up"] + c["used_down"]
    quota = c["quota_mb"] * 1024 * 1024
    return {
        **c,
        "status": client_status(c),
        "online": is_online(c),
        "used": used,
        "quota_pct": min(100, int(used * 100 / quota)) if quota else None,
    }


@app.context_processor
def inject_globals():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return {"csrf_token": session["csrf"], "dry_run": net.DRY_RUN, "title": db.get("portal_title")}


# ---------- captive portal ----------

_attempts = {}


def too_many_attempts(ip):
    now = time.time()
    recent = [t for t in _attempts.get(ip, []) if now - t < 60]
    _attempts[ip] = recent
    return len(recent) >= 5


@app.route("/", methods=["GET"])
def index():
    return portal_redirect()


@app.route("/portal", methods=["GET", "POST"])
def portal():
    ip = request.remote_addr
    c = db.client_by_ip(ip)
    if not c:
        ctl.refresh()
        c = db.client_by_ip(ip)
    error = None

    if request.method == "POST":
        if too_many_attempts(ip):
            error = "Забагато спроб. Зачекайте хвилину."
        elif secrets.compare_digest(
            request.form.get("password", "").encode(), (db.get("portal_password") or "").encode()
        ):
            c = ctl.authorize(ip)
            if c is None:
                error = "Не вдалося визначити ваш пристрій. Перепідключіться до Wi-Fi."
            else:
                log.info("Клієнт %s (%s) пройшов портал", c["mac"], ip)
                return redirect(url_for("portal"))
        else:
            _attempts.setdefault(ip, []).append(time.time())
            error = "Невірний пароль"

    return render_template("portal.html", c=client_view(c) if c else None,
                           status=client_status(c), error=error)


@app.route("/<path:_any>")
def catch_all(_any):
    # Перевірки підключення (generate_204, hotspot-detect.html тощо) теж сюди.
    return portal_redirect()


def portal_redirect():
    host = request.host.split(":")[0]
    if host in LOCAL_ADDRS or host == ctl.ip or not ctl.ip:
        return redirect(url_for("portal"))
    return redirect(f"http://{ctl.ip}:{PORT}/portal")


# ---------- адмінка ----------

def admin_allowed():
    return request.remote_addr in LOCAL_ADDRS or db.get("admin_remote") == "1"


@app.before_request
def guard_admin():
    if not request.path.startswith("/admin"):
        return None
    if not admin_allowed():
        abort(403)
    if request.method == "POST" and request.form.get("csrf") != session.get("csrf"):
        abort(400)
    return None


def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if not db.get("admin_hash"):
            return redirect(url_for("admin_setup"))
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return view(*args, **kwargs)
    return wrapper


@app.route("/admin/setup", methods=["GET", "POST"])
def admin_setup():
    if db.get("admin_hash"):
        return redirect(url_for("admin_login"))
    error = None
    if request.method == "POST":
        p1, p2 = request.form.get("password", ""), request.form.get("password2", "")
        if len(p1) < 6:
            error = "Пароль має бути щонайменше 6 символів"
        elif p1 != p2:
            error = "Паролі не збігаються"
        else:
            db.set("admin_hash", generate_password_hash(p1))
            session["admin"] = True
            return redirect(url_for("admin"))
    return render_template("admin_setup.html", error=error)


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if not db.get("admin_hash"):
        return redirect(url_for("admin_setup"))
    error = None
    if request.method == "POST":
        ip = request.remote_addr
        if too_many_attempts("admin:" + ip):
            error = "Забагато спроб. Зачекайте хвилину."
        elif check_password_hash(db.get("admin_hash"), request.form.get("password", "")):
            session["admin"] = True
            return redirect(url_for("admin"))
        else:
            _attempts.setdefault("admin:" + ip, []).append(time.time())
            error = "Невірний пароль"
    return render_template("admin_login.html", error=error)


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    session.pop("admin", None)
    return redirect(url_for("admin_login"))


@app.route("/admin")
@login_required
def admin():
    clients = [client_view(c) for c in db.all_clients()]
    return render_template(
        "admin.html",
        clients=clients,
        s=db.settings(),
        ctl=ctl,
        online=sum(1 for c in clients if c["online"]),
        sdk=net.android_sdk(),
    )


@app.route("/admin/api/status")
@login_required
def admin_api_status():
    clients = [client_view(c) for c in db.all_clients()]
    return jsonify({
        "hotspot_on": ctl.hotspot_on,
        "iface": ctl.iface,
        "ip": ctl.ip,
        "error": ctl.last_error,
        "online": sum(1 for c in clients if c["online"]),
        "clients": [
            {
                "mac": c["mac"], "ip": c["ip"], "status": c["status"], "online": c["online"],
                "used": fmt_bytes(c["used"]), "up": fmt_bytes(c["used_up"]),
                "down": fmt_bytes(c["used_down"]), "quota_pct": c["quota_pct"],
            }
            for c in clients
        ],
    })


@app.route("/admin/client/<mac>", methods=["POST"])
@login_required
def client_action(mac):
    c = db.client(mac)
    if not c:
        abort(404)
    action = request.form.get("action")
    if action == "save":
        db.update_client(
            mac,
            speed_down_kbit=parse_mbit(request.form.get("speed_down")),
            speed_up_kbit=parse_mbit(request.form.get("speed_up")),
            quota_mb=parse_int(request.form.get("quota_mb")),
            note=request.form.get("note", "").strip()[:60],
        )
        flash("Ліміти збережено")
    elif action == "authorize":
        db.update_client(mac, authorized=1)
    elif action == "deauth":
        db.update_client(mac, authorized=0)
    elif action == "block":
        db.update_client(mac, blocked=1)
    elif action == "unblock":
        db.update_client(mac, blocked=0)
    elif action == "reset":
        db.update_client(mac, used_up=0, used_down=0)
        flash("Лічильник трафіку скинуто")
    elif action == "delete":
        db.delete_client(mac)
        flash("Клієнта видалено")
    else:
        abort(400)
    ctl.refresh(force=True)
    return redirect(url_for("admin") + "#clients")


@app.route("/admin/settings/portal", methods=["POST"])
@login_required
def settings_portal():
    password = request.form.get("portal_password", "").strip()
    if len(password) < 4:
        flash("Пароль сайту має бути щонайменше 4 символи", "error")
        return redirect(url_for("admin") + "#portal")
    db.set("portal_password", password)
    db.set("portal_title", request.form.get("portal_title", "").strip()[:40] or "Wi-Fi Hotspot")
    if request.form.get("kick_all"):
        db.deauth_all()
        ctl.refresh(force=True)
        flash("Пароль змінено, усіх клієнтів відключено")
    else:
        flash("Налаштування сайту збережено")
    return redirect(url_for("admin") + "#portal")


@app.route("/admin/settings/defaults", methods=["POST"])
@login_required
def settings_defaults():
    db.set("default_speed_down_kbit", parse_mbit(request.form.get("speed_down")))
    db.set("default_speed_up_kbit", parse_mbit(request.form.get("speed_up")))
    db.set("default_quota_mb", parse_int(request.form.get("quota_mb")))
    flash("Ліміти для нових клієнтів збережено")
    return redirect(url_for("admin") + "#defaults")


@app.route("/admin/settings/hotspot", methods=["POST"])
@login_required
def settings_hotspot():
    ssid = request.form.get("ssid", "").strip()
    security = request.form.get("wifi_security", "wpa2")
    password = request.form.get("wifi_password", "")
    band = request.form.get("wifi_band", "any")
    action = request.form.get("action", "save")

    if action == "stop":
        ok, out = net.softap_stop()
        flash("Хотспот вимкнено" if ok else f"Не вдалося вимкнути: {out}", None if ok else "error")
        ctl.refresh()
        return redirect(url_for("admin") + "#hotspot")

    if not 1 <= len(ssid.encode()) <= 32:
        flash("Назва мережі: від 1 до 32 байт", "error")
    elif security not in net.SECURITIES or band not in net.BANDS:
        flash("Некоректні параметри", "error")
    elif security != "open" and not 8 <= len(password) <= 63:
        flash("Wi-Fi пароль: від 8 до 63 символів", "error")
    else:
        db.set("ssid", ssid)
        db.set("wifi_security", security)
        db.set("wifi_password", password)
        db.set("wifi_band", band)
        if action == "apply":
            ok, out = net.softap_start(ssid, security, password, band)
            if ok:
                flash("Хотспот перезапущено з новими параметрами")
            else:
                flash(f"Не вдалося запустити хотспот: {out or 'невідома помилка'}", "error")
            time.sleep(2)
            ctl.refresh(force=True)
        else:
            flash("Параметри Wi-Fi збережено")
    return redirect(url_for("admin") + "#hotspot")


@app.route("/admin/settings/system", methods=["POST"])
@login_required
def settings_system():
    iface = request.form.get("iface", "").strip()
    if iface and not net.IFACE_RE.match(iface):
        flash("Некоректна назва інтерфейсу", "error")
        return redirect(url_for("admin") + "#system")
    db.set("iface", iface)
    db.set("admin_remote", "1" if request.form.get("admin_remote") else "0")

    new_pass = request.form.get("new_admin_password", "")
    if new_pass:
        if len(new_pass) < 6:
            flash("Пароль адмінки має бути щонайменше 6 символів", "error")
            return redirect(url_for("admin") + "#system")
        db.set("admin_hash", generate_password_hash(new_pass))
    flash("Системні налаштування збережено")
    ctl.refresh(force=True)
    return redirect(url_for("admin") + "#system")


# ---------- запуск ----------

def main():
    if not net.DRY_RUN and not net.has_root():
        print("Потрібен root: команда `su` недоступна або доступ не надано.", file=sys.stderr)
        sys.exit(1)

    def on_term(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, on_term)
    ctl.start()
    log.info("Hotspot Settings запущено на порту %d%s", PORT, " (DRY RUN)" if net.DRY_RUN else "")
    log.info("Адмінка: http://127.0.0.1:%d/admin", PORT)
    try:
        app.run(host="0.0.0.0", port=PORT, threaded=True)
    except KeyboardInterrupt:
        pass
    finally:
        log.info("Зупинка: прибираю правила фаєрвола")
        ctl.stop()


if __name__ == "__main__":
    main()
