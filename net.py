"""Керування мережею Android через root: iptables, tc, ip neigh, cmd wifi.

Схема фаєрвола:
  FORWARD   -i <iface> -> HS_IN    (від клієнта: рахуємо upload, неавторизованих відкидаємо)
  FORWARD   -o <iface> -> HS_OUT   (до клієнта: рахуємо download)
  nat PREROUTING -i <iface> -> HS_NAT (HTTP неавторизованих перенаправляємо на портал)
  ip6tables FORWARD -i <iface> DROP   (щоб IPv6 не обходив портал)

Режим HS_DRY_RUN=1 нічого не виконує, лише пише команди в лог (для тестів на ПК).
"""
import logging
import os
import re
import shlex
import subprocess

log = logging.getLogger("hotspot.net")

DRY_RUN = os.environ.get("HS_DRY_RUN") == "1"

# Типові назви інтерфейсу хотспоту на різних прошивках.
IFACE_CANDIDATES = ("ap0", "swlan0", "wlan1", "softap0", "wlan2", "ap_br_wlan2", "wlan0_ap")

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,15}$")

LEASE_FILES = (
    "/data/misc/dhcp/dnsmasq.leases",
    "/data/vendor/dhcp/dnsmasq.leases",
    "/data/misc/dhcp/dhcpd.leases",
)

IPT = "iptables -w"
IPT6 = "ip6tables -w"


def q(value):
    return shlex.quote(str(value))


def root(cmd, timeout=30):
    """Виконати shell-команду як root. Повертає (код, stdout)."""
    if DRY_RUN:
        for line in cmd.splitlines():
            log.debug("[dry-run] %s", line)
        return 0, ""
    try:
        r = subprocess.run(["su", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        log.error("Не вдалося виконати як root: %s", e)
        return 1, ""
    if r.stderr.strip():
        log.debug("stderr: %s", r.stderr.strip())
    return r.returncode, r.stdout


def has_root():
    if DRY_RUN:
        return True
    code, out = root("id -u", timeout=15)
    return code == 0 and out.strip() == "0"


def android_sdk():
    if DRY_RUN:
        return 34
    _, out = root("getprop ro.build.version.sdk")
    try:
        return int(out.strip())
    except ValueError:
        return 0


# ---------- інтерфейс і клієнти ----------

def detect_iface(preferred=""):
    """Знайти інтерфейс хотспоту та його IPv4. Повертає (iface, ip) або (None, None)."""
    if DRY_RUN:
        return (preferred or "ap0"), "192.168.43.1"
    _, out = root("ip -o -4 addr show")
    found = {}
    for line in out.splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet\s+([\d.]+)/\d+", line)
        if m:
            found.setdefault(m.group(1).split("@")[0], m.group(2))
    if preferred:
        return (preferred, found[preferred]) if preferred in found else (None, None)
    for name in IFACE_CANDIDATES:
        if name in found:
            return name, found[name]
    return None, None


def neighbors(iface):
    """Пристрої в мережі хотспоту: список (ip, mac)."""
    if DRY_RUN:
        return [
            ("127.0.0.1", "02:00:00:00:00:01"),  # щоб портал можна було перевірити з ПК
            ("192.168.43.23", "a4:5e:60:12:34:56"),
            ("192.168.43.87", "f0:18:98:ab:cd:ef"),
        ]
    _, out = root(f"ip neigh show dev {q(iface)}")
    result = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3 or "lladdr" not in parts:
            continue
        if parts[-1] in ("FAILED", "INCOMPLETE"):
            continue
        ip, mac = parts[0], parts[parts.index("lladdr") + 1].lower()
        if IP_RE.match(ip) and MAC_RE.match(mac):
            result.append((ip, mac))
    return result


def dhcp_hostnames():
    """MAC -> ім'я пристрою з DHCP leases (є не на всіх прошивках)."""
    if DRY_RUN:
        return {"a4:5e:60:12:34:56": "Galaxy-A54", "f0:18:98:ab:cd:ef": "MacBook-Air"}
    files = " ".join(LEASE_FILES)
    _, out = root(f"cat {files} 2>/dev/null")
    names = {}
    for line in out.splitlines():
        parts = line.split()
        # формат dnsmasq: <expiry> <mac> <ip> <hostname> <client-id>
        if len(parts) >= 4 and MAC_RE.match(parts[1].lower()) and parts[3] != "*":
            names[parts[1].lower()] = parts[3]
    return names


# ---------- фаєрвол ----------

def _check_iface(iface):
    if not IFACE_RE.match(iface or ""):
        raise ValueError(f"Некоректна назва інтерфейсу: {iface!r}")


def is_setup(iface):
    if DRY_RUN:
        return True
    code, _ = root(f"{IPT} -C FORWARD -i {iface} -j HS_IN 2>/dev/null")
    return code == 0


def _unhook_lines(iface):
    lines = []
    for _ in range(3):  # на випадок дублікатів
        lines += [
            f"{IPT} -D FORWARD -i {iface} -j HS_IN 2>/dev/null",
            f"{IPT} -D FORWARD -o {iface} -j HS_OUT 2>/dev/null",
            f"{IPT} -t nat -D PREROUTING -i {iface} -j HS_NAT 2>/dev/null",
            f"{IPT6} -D FORWARD -i {iface} -j DROP 2>/dev/null",
        ]
    return lines


def setup(iface):
    """Створити ланцюжки та підключити їх на початок FORWARD/PREROUTING."""
    _check_iface(iface)
    lines = [
        f"{IPT} -N HS_IN 2>/dev/null",
        f"{IPT} -N HS_OUT 2>/dev/null",
        f"{IPT} -t nat -N HS_NAT 2>/dev/null",
        *_unhook_lines(iface),
        # Поки правил клієнтів ще нема, закриваємо все (крім DNS).
        f"{IPT} -F HS_IN", f"{IPT} -F HS_OUT", f"{IPT} -t nat -F HS_NAT",
        f"{IPT} -A HS_IN -j DROP", f"{IPT} -A HS_OUT -j DROP",
        f"{IPT} -I FORWARD 1 -i {iface} -j HS_IN",
        f"{IPT} -I FORWARD 1 -o {iface} -j HS_OUT",
        f"{IPT} -t nat -I PREROUTING 1 -i {iface} -j HS_NAT",
        f"{IPT6} -I FORWARD 1 -i {iface} -j DROP",
        # Апаратний offload пускає трафік повз iptables/tc - вимикаємо.
        "settings put global tether_offload_disabled 1",
    ]
    root("\n".join(lines))
    log.info("Фаєрвол налаштовано на %s", iface)


def teardown(iface):
    """Прибрати все, що ми додали (хотспот стане без обмежень)."""
    if not iface:
        return
    _check_iface(iface)
    lines = [
        *_unhook_lines(iface),
        f"{IPT} -F HS_IN 2>/dev/null", f"{IPT} -X HS_IN 2>/dev/null",
        f"{IPT} -F HS_OUT 2>/dev/null", f"{IPT} -X HS_OUT 2>/dev/null",
        f"{IPT} -t nat -F HS_NAT 2>/dev/null", f"{IPT} -t nat -X HS_NAT 2>/dev/null",
        f"tc qdisc del dev {iface} root 2>/dev/null",
        f"tc qdisc del dev {iface} ingress 2>/dev/null",
    ]
    root("\n".join(lines))
    log.info("Правила з %s прибрано", iface)


def apply_rules(gateway_ip, port, active):
    """Перебудувати ланцюжки. active - список (ip, mac) клієнтів з доступом."""
    lines = [f"{IPT} -F HS_IN", f"{IPT} -F HS_OUT", f"{IPT} -t nat -F HS_NAT"]
    for ip, mac in active:
        if not (IP_RE.match(ip or "") and MAC_RE.match(mac or "")):
            continue
        lines += [
            f"{IPT} -A HS_IN -s {ip} -m mac --mac-source {mac} -j RETURN",
            f"{IPT} -A HS_OUT -d {ip} -j RETURN",
            f"{IPT} -t nat -A HS_NAT -s {ip} -j RETURN",
        ]
    lines += [
        # DNS дозволено всім, щоб пристрої могли знайти портал.
        f"{IPT} -A HS_IN -p udp --dport 53 -j RETURN",
        f"{IPT} -A HS_IN -p tcp --dport 53 -j RETURN",
        f"{IPT} -A HS_OUT -p udp --sport 53 -j RETURN",
        f"{IPT} -A HS_OUT -p tcp --sport 53 -j RETURN",
        f"{IPT} -A HS_IN -j DROP",
        f"{IPT} -A HS_OUT -j DROP",
        f"{IPT} -t nat -A HS_NAT -p tcp --dport 80 -j DNAT --to-destination {gateway_ip}:{int(port)}",
    ]
    root("\n".join(lines))


def read_counters():
    """Прочитати й обнулити лічильники. Повертає {ip: (upload_bytes, download_bytes)}."""
    if DRY_RUN:
        return {}
    _, out = root(
        f"{IPT} -L HS_IN -Z -v -n -x 2>/dev/null; echo '#SPLIT#'; "
        f"{IPT} -L HS_OUT -Z -v -n -x 2>/dev/null"
    )
    part_in, _, part_out = out.partition("#SPLIT#")
    usage = {}

    def parse(text, which):
        # pkts bytes target prot [opt] in out source destination ...
        # (колонка opt є не в усіх версіях iptables, тож шукаємо адреси за виглядом)
        for line in text.splitlines():
            f = line.split()
            if len(f) < 8 or f[2] != "RETURN" or not f[1].isdigit():
                continue
            addrs = [t for t in f[3:] if re.match(r"^\d+\.\d+\.\d+\.\d+(/\d+)?$", t)]
            if len(addrs) >= 2 and IP_RE.match(addrs[which]):
                yield addrs[which], int(f[1])

    for ip, b in parse(part_in, 0):
        up, down = usage.get(ip, (0, 0))
        usage[ip] = (up + b, down)
    for ip, b in parse(part_out, 1):
        up, down = usage.get(ip, (0, 0))
        usage[ip] = (up, down + b)
    return usage


# ---------- обмеження швидкості (tc) ----------

def apply_shaping(iface, limits):
    """limits - список (ip, down_kbit, up_kbit); 0 = без ліміту.

    Download обмежуємо HTB на виході інтерфейсу, upload - policing на ingress.
    """
    _check_iface(iface)
    lines = [
        f"tc qdisc del dev {iface} root 2>/dev/null",
        f"tc qdisc del dev {iface} ingress 2>/dev/null",
    ]
    downs = [(ip, d) for ip, d, _ in limits if d > 0 and IP_RE.match(ip or "")]
    ups = [(ip, u) for ip, _, u in limits if u > 0 and IP_RE.match(ip or "")]

    if downs:
        # Некласифікований трафік у HTB іде напряму, без обмежень.
        lines.append(f"tc qdisc add dev {iface} root handle 1: htb")
        for i, (ip, kbit) in enumerate(downs):
            cid = f"1:{i + 0x10:x}"
            lines += [
                f"tc class add dev {iface} parent 1: classid {cid} htb rate {kbit}kbit ceil {kbit}kbit",
                f"tc filter add dev {iface} parent 1: protocol ip prio 1 u32 match ip dst {ip}/32 flowid {cid}",
            ]
    if ups:
        lines.append(f"tc qdisc add dev {iface} handle ffff: ingress")
        for ip, kbit in ups:
            burst = max(16, kbit // 80)  # ~100 мс трафіку, мінімум 16 КБ
            lines.append(
                f"tc filter add dev {iface} parent ffff: protocol ip prio 1 u32 "
                f"match ip src {ip}/32 police rate {kbit}kbit burst {burst}k drop flowid :1"
            )
    root("\n".join(lines))


# ---------- точка доступу ----------

SECURITIES = ("open", "wpa2", "wpa3", "wpa3_transition")
BANDS = ("any", "2", "5")


def softap_start(ssid, security, password, band="any"):
    """Перезапустити точку доступу з новими параметрами (Android 11+)."""
    if security not in SECURITIES:
        raise ValueError("Невідомий тип захисту")
    parts = ["cmd wifi start-softap", q(ssid), security]
    if security != "open":
        parts.append(q(password))
    if band in ("2", "5"):
        parts += ["-b", band]
    code, out = root(" ".join(parts) + " 2>&1")
    return code == 0, out.strip()


def softap_stop():
    code, out = root("cmd wifi stop-softap 2>&1")
    return code == 0, out.strip()
