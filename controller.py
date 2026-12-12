"""Фоновий контролер: стежить за хотспотом, рахує трафік, застосовує правила."""
import logging
import threading
import time

import db
import net

log = logging.getLogger("hotspot.ctl")

INTERVAL = 5  # секунд між перевірками
ONLINE_WINDOW = 30  # клієнт вважається онлайн, якщо його бачили за останні N секунд


def quota_exceeded(c):
    return c["quota_mb"] > 0 and (c["used_up"] + c["used_down"]) >= c["quota_mb"] * 1024 * 1024


def client_status(c):
    """unknown | blocked | quota | active | pending"""
    if not c:
        return "unknown"
    if c["blocked"]:
        return "blocked"
    if c["authorized"] and quota_exceeded(c):
        return "quota"
    if c["authorized"]:
        return "active"
    return "pending"


def is_online(c):
    return bool(c and c["ip"] and c["last_seen"] and time.time() - c["last_seen"] < ONLINE_WINDOW)


class Controller:
    def __init__(self, port):
        self.port = port
        self.lock = threading.RLock()
        self.iface = None
        self.ip = None
        self.applied_key = None
        self.last_error = ""
        self._stop = threading.Event()
        self._thread = None

    # ----- життєвий цикл -----

    def start(self):
        self._thread = threading.Thread(target=self._loop, name="hotspot-worker", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        with self.lock:
            if self.iface:
                self._collect_usage()
                net.teardown(self.iface)
                self.iface = self.ip = None

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.tick()
                self.last_error = ""
            except Exception as e:  # фоновий цикл не повинен падати
                log.exception("Помилка в циклі контролера")
                self.last_error = str(e)
            self._stop.wait(INTERVAL)

    # ----- основна логіка -----

    @property
    def hotspot_on(self):
        return self.iface is not None

    def tick(self, force=False):
        with self.lock:
            iface, ip = net.detect_iface(db.get("iface", ""))
            if not iface:
                if self.iface:
                    log.info("Хотспот вимкнено (%s зник)", self.iface)
                self.iface = self.ip = None
                self.applied_key = None
                return

            if iface != self.iface or ip != self.ip or not net.is_setup(iface):
                if self.iface and self.iface != iface:
                    net.teardown(self.iface)
                net.setup(iface)
                self.iface, self.ip = iface, ip
                self.applied_key = None

            names = net.dhcp_hostnames()
            for cip, mac in net.neighbors(iface):
                db.client_seen(mac, cip, names.get(mac, ""))

            self._collect_usage()
            self._apply(force)

    def _collect_usage(self):
        for cip, (up, down) in net.read_counters().items():
            db.add_usage(cip, up, down)

    def _apply(self, force=False):
        active = [c for c in db.all_clients() if client_status(c) == "active" and c["ip"]]
        key = tuple(sorted(
            (c["ip"], c["mac"], c["speed_down_kbit"], c["speed_up_kbit"]) for c in active
        ))
        if not force and key == self.applied_key:
            return
        # Перебудова скидає лічильники, тож спершу забираємо накопичене.
        self._collect_usage()
        net.apply_rules(self.ip, self.port, [(c["ip"], c["mac"]) for c in active])
        net.apply_shaping(
            self.iface, [(c["ip"], c["speed_down_kbit"], c["speed_up_kbit"]) for c in active]
        )
        self.applied_key = key
        log.info("Правила оновлено: %d клієнт(ів) з доступом", len(active))

    # ----- дії -----

    def refresh(self, force=False):
        """Синхронно оновити стан (після змін в адмінці)."""
        try:
            self.tick(force=force)
        except Exception as e:
            log.exception("Помилка оновлення")
            self.last_error = str(e)

    def authorize(self, ip):
        """Клієнт ввів правильний пароль на порталі. Повертає запис клієнта або None."""
        with self.lock:
            self.refresh()
            c = db.client_by_ip(ip)
            if not c:
                return None
            db.update_client(c["mac"], authorized=1)
            self.refresh()
            return db.client(c["mac"])
