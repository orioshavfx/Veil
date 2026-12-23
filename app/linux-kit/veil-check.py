#!/usr/bin/env python3
"""Проверка Veil на Linux: ищет баги и отвечает, готова ли версия к релизу.

    sudo python3 veil-check.py ПАКЕТЫ [--live] [--repo ПАПКА] [--soak МИНУТЫ]
    sudo python3 veil-check.py --rescue

ПАКЕТЫ         linux-packages.zip из CI, папка с .deb и .AppImage или один такой файл.
               Без них проверяется установленный Veil.
--live         пошаговая проверка установленного Veil на этой машине (10-15 минут, нужен твой сервер)
--repo ПАПКА   клон репозитория: версия, CHANGELOG, CI, тесты
--no-cargo     с --repo: не гонять cargo test и clippy
--soak МИНУТЫ  сколько держать туннель под нагрузкой (по умолчанию 5)
--rescue       вернуть интернет, если kill switch остался включён

Тесты с трафиком идут в отдельных сетевых пространствах: сеть этого компьютера они не трогают.
Сеть меняет только --live, и только твоими руками в самом Veil.
Рядом должны лежать killswitch-netns-test.py и tunnel-netns-test.py.
Отчёт: veil-check-report.txt в текущей папке. Публичные IP и адреса серверов в нём скрыты.
Код выхода: 0 готово, 1 есть проблемы, 2 проверено не всё.
"""

import argparse
import datetime
import hashlib
import io
import ipaddress
import json
import os
import platform
import pwd
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = "orioshavfx/Veil"
SOCK = "/run/dev.veil.helper.sock"
HELPER = "/usr/local/libexec/veil-helper"
UNIT, BOOT_UNIT = "dev.veil.helper.service", "dev.veil.killswitch-boot.service"
CACHE = "/var/lib/veil-helper/killswitch.json"
TUN = "veil0"
SO_BINDTODEVICE = 25
ROOT = os.geteuid() == 0
USER = pwd.getpwuid(int(os.environ.get("SUDO_UID") or os.environ.get("PKEXEC_UID") or os.getuid()))
DATA = os.path.join(USER.pw_dir, ".local/share/veil")

MARK = {"ok": "  ok   ", "fail": "  FAIL ", "warn": "  !    ", "skip": "  --   ", "info": "       "}
report, results, stage, done, secrets, glibc_needed = [], [], "", set(), set(), []


# ---- вывод ---------------------------------------------------------------------------------------------------


def redact(text):
    for s in sorted(secrets, key=len, reverse=True):
        text = text.replace(s, "<сервер>")

    def hide(m):
        try:
            return "<ip>" if ipaddress.ip_address(m.group(0)).is_global else m.group(0)
        except ValueError:
            return m.group(0)

    text = re.sub(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])", hide, text)
    text = re.sub(r"(?<![\w:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:])", hide, text)
    return text.replace(USER.pw_dir, "~") if len(USER.pw_dir) > 1 else text


def say(text=""):
    text = redact(text)
    print(text, flush=True)
    report.append(text)


def begin(name):
    global stage
    stage = name
    say(f"\n== {name}")


def add(level, what, detail=""):
    if level != "info":
        results.append((level, stage, redact(what + (f" ({detail})" if detail and level != "ok" else ""))))
    say(MARK[level] + what + (f"  ({detail})" if detail and level != "ok" else ""))


def check(what, ok, detail="", bad="fail"):
    add("ok" if ok else bad, what, detail)
    return ok


# ---- запуск программ -----------------------------------------------------------------------------------------


def run(cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", **kw)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


def out(*cmd):
    return run(list(cmd)).stdout.strip()


def drop():
    """Дальше процесс работает с правами обычного пользователя."""
    if ROOT and USER.pw_uid:
        os.initgroups(USER.pw_name, USER.pw_gid)
        os.setgid(USER.pw_gid)
        os.setuid(USER.pw_uid)


def as_user(cmd, **kw):
    env = {**os.environ, "HOME": USER.pw_dir, "USER": USER.pw_name, "LOGNAME": USER.pw_name, **kw.pop("env", {})}
    env["PATH"] = f"{USER.pw_dir}/.cargo/bin:" + env.get("PATH", "/usr/bin:/bin")
    return run(cmd, preexec_fn=drop, env=env, **kw)


def in_user_child(func, timeout=30):
    """func() в дочернем процессе без прав root: так сеть видят обычные программы. None, если не вышло."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            signal.alarm(timeout)
            if ROOT:
                if USER.pw_uid:
                    drop()
                else:  # запущено прямо из-под root: берём nobody
                    os.setgroups([])
                    os.setgid(65534)
                    os.setuid(65534)
            os.write(w, json.dumps(func()).encode())
        except Exception:
            pass
        os._exit(0)
    os.close(w)
    with os.fdopen(r, "rb") as f:
        data = f.read()
    os.waitpid(pid, 0)
    return json.loads(data) if data else None


def ask(req, timeout=35):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    with s:
        s.connect(SOCK)
        s.sendall(json.dumps(req).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            part = s.recv(65536)
            if not part:
                break
            data += part
    return json.loads(data)


def status():
    try:
        return ask({"cmd": "status"}, 10)
    except (OSError, ValueError):
        return None


def nft(*args, stdin=None):
    path = next((p for p in ("/usr/sbin/nft", "/sbin/nft") if os.path.exists(p)), "nft")
    return run([path, *args], input=stdin)


def table():
    return nft("--stateless", "list", "table", "inet", "veil").stdout


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while part := f.read(1 << 20):
            h.update(part)
    return h.hexdigest()


def learn_secrets():
    """Адреса серверов и подписок из state.json: их в отчёте быть не должно."""
    try:
        with open(os.path.join(DATA, "state.json")) as f:
            state = json.load(f)
    except (OSError, ValueError):
        return
    for p in state.get("profiles", []):
        server = p.get("server", {})
        security, transport = server.get("security") or {}, server.get("transport") or {}
        for value in (server.get("address"), security.get("sni"), transport.get("host"), p.get("name")):
            if isinstance(value, str) and len(value) > 3:
                secrets.add(value)


# ---- машина ----------------------------------------------------------------------------------------------------


def machine():
    begin("Машина")
    try:
        name = platform.freedesktop_os_release().get("PRETTY_NAME", "?")
    except (OSError, AttributeError):
        name = "?"
    desktop = os.environ.get("XDG_CURRENT_DESKTOP") or "?"
    if desktop == "?" and ROOT:  # sudo прячет переменные рабочего стола
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                if os.stat(f"/proc/{pid}").st_uid != USER.pw_uid:
                    continue
                with open(f"/proc/{pid}/environ", "rb") as f:
                    m = re.search(rb"XDG_CURRENT_DESKTOP=([^\0]+)", f.read())
            except OSError:
                continue
            if m:
                desktop = m.group(1).decode(errors="replace")
                break
    glibc = platform.libc_ver()[1] or "?"
    add("info", f"{name}, ядро {platform.release()}, glibc {glibc}, рабочий стол {desktop}")
    link = os.path.realpath("/etc/resolv.conf")
    dns = "systemd-resolved" if "systemd/resolve" in link else "NetworkManager" if "NetworkManager" in link else "обычный файл"
    add("info", f"/etc/resolv.conf: {dns}")
    check("процессор x86_64", platform.machine() == "x86_64", platform.machine())
    check("nftables там, где его ищет Veil", any(map(os.path.exists, ("/usr/sbin/nft", "/sbin/nft"))), "нет /usr/sbin/nft: kill switch не заработает")
    check("есть ip (iproute2)", bool(shutil.which("ip")))
    check("есть /dev/net/tun", os.path.exists("/dev/net/tun"), "попробуй: sudo modprobe tun")
    check("есть pkexec (установка helper)", bool(shutil.which("pkexec")), "нужен polkit", "warn")
    others = [i for i in os.listdir("/sys/class/net") if re.match(r"(tun|wg|ppp|nordlynx|proton|zt)", i)]
    if others:
        add("warn", f"рядом другой VPN: {', '.join(others)}", "может мешать")
    if os.path.exists("/sys/class/net/tailscale0"):
        add("info", "рядом Tailscale: по IP он работает и с kill switch, имена *.ts.net при включённом VPN не открываются")


# ---- пакеты ---------------------------------------------------------------------------------------------------


def elf_info(path):
    """(x86_64?, самая новая версия glibc, которая нужна файлу)."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF":
        return False, (0, 0)
    versions = {tuple(map(int, m.split(b"."))) for m in re.findall(rb"GLIBC_(\d+\.\d+)", data)}
    return data[18:20] == b"\x3e\x00", max(versions, default=(0, 0))


def missing_libs(path, extra=""):
    r = as_user(["ldd", path], env={"LD_LIBRARY_PATH": extra} if extra else {})
    return sorted({line.split()[0] for line in r.stdout.splitlines() if "not found" in line and line.split()})


def look_at_binaries(kind, app, helper, libs="", native=True):
    """Дописывает в glibc_needed версии, которые нужны этим файлам."""
    have = tuple(int(x) for x in re.findall(r"\d+", platform.libc_ver()[1])[:2]) or (0, 0)
    for what, path in (("приложение", app), ("helper", helper)):
        if not check(f"{kind}: {what} на месте", bool(path) and os.path.isfile(path)):
            continue
        right, need = elf_info(path)
        check(f"{kind}: {what} собрано под x86_64", right)
        ver = ".".join(map(str, need))
        check(f"{kind}: {what} запустится на этой glibc", need <= have, f"нужна {ver}, здесь {platform.libc_ver()[1]}")
        glibc_needed.append(need)
        lost = missing_libs(path, libs)
        check(f"{kind}: {what} находит все библиотеки", not lost, ", ".join(lost[:6]), "fail" if native else "warn")


def desktop_file(kind, root):
    files = [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs if f.endswith(".desktop") and "applications" in d]
    if not check(f"{kind}: есть ярлык для меню", bool(files)):
        return
    with open(files[0], encoding="utf-8", errors="replace") as f:
        text = f.read()
    icon = re.search(r"^Icon=(.+)$", text, re.M)
    found = icon and any(f.startswith(icon.group(1) + ".") for _, _, fs in os.walk(root) for f in fs)
    check(f"{kind}: в ярлыке есть команда и значок", bool(re.search(r"^Exec=\S", text, re.M)) and bool(found), text[:200])


def read_deb(path, to):
    """Распаковывает .deb без dpkg (на Arch его нет). Возвращает (control, prerm)."""
    members = {}
    with open(path, "rb") as f:
        if f.read(8) != b"!<arch>\n":
            raise ValueError("это не .deb")
        while len(head := f.read(60)) == 60:
            size = int(head[48:58])
            members[head[:16].decode().strip().rstrip("/")] = f.read(size)
            f.read(size % 2)
    control = prerm = ""
    for name, data in members.items():
        if name.startswith("control.tar") and not name.endswith(".zst"):
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                for m in t.getmembers():
                    if m.isfile() and os.path.basename(m.name) in ("control", "prerm"):
                        text = t.extractfile(m).read().decode()
                        control, prerm = (text, prerm) if m.name.endswith("control") else (control, text)
        elif name.startswith("data.tar"):
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                if hasattr(tarfile, "data_filter"):
                    t.extractall(to, filter="data")
                else:
                    t.extractall(to)
    return control, prerm


def packages(source, work):
    """Проверяет пакеты. Возвращает (helper для тестов, версия)."""
    begin("Пакеты")
    if os.path.isfile(source) and source.endswith(".zip"):
        folder = os.path.join(work, "zip")
        with zipfile.ZipFile(source) as z:
            z.extractall(folder)
    elif os.path.isdir(source):
        folder = source
    else:
        folder = None
    files = [os.path.join(d, f) for d, _, fs in os.walk(folder) for f in fs] if folder else [source]
    debs = [f for f in files if f.endswith(".deb")]
    images = [f for f in files if f.endswith(".AppImage")]
    if folder:
        check("ровно один .deb и один .AppImage", len(debs) == 1 and len(images) == 1, f"{len(debs)} и {len(images)}")
        sums = next((f for f in files if os.path.basename(f) == "SHA256SUMS-linux"), None)
        if check("есть SHA256SUMS-linux", bool(sums)):
            with open(sums) as f:
                want = {os.path.basename(line.split()[1].lstrip("*")): line.split()[0] for line in f if line.strip()}
            for path in debs + images:
                name = os.path.basename(path)
                check(f"контрольная сумма {name}", want.get(name) == sha256(path))
    elif not check("это пакет Veil", bool(debs or images), source):
        return None, None

    helper, versions, hashes = None, {}, {}
    dpkg_system = bool(shutil.which("dpkg"))
    for path in debs[:1]:
        root = os.path.join(work, "deb")
        try:
            control, prerm = read_deb(path, root)
        except (ValueError, OSError, tarfile.TarError) as e:
            add("fail", ".deb распаковывается", str(e))
            continue
        fields = dict(line.split(": ", 1) for line in control.splitlines() if ": " in line and not line.startswith(" "))
        versions[".deb"] = fields.get("Version", "?")
        check(".deb: архитектура amd64", fields.get("Architecture") == "amd64", fields.get("Architecture", "?"))
        need = fields.get("Depends", "")
        lost = [d for d in ("nftables", "iproute2", "pkexec", "webkit2gtk") if d not in need]
        check(".deb: зависимости указаны", not lost, "нет " + ", ".join(lost))
        check(".deb: удаление пакета снимает kill switch и helper", "delete table inet veil" in prerm and "[ \"$1\" = remove ]" in prerm)
        app, own = f"{root}/usr/bin/veil-app", f"{root}/usr/bin/veil-helper"
        look_at_binaries(".deb", app, own, native=dpkg_system)
        desktop_file(".deb", root)
        if os.path.isfile(own):
            helper, hashes[".deb"] = own, sha256(own)
    for path in images[:1]:
        root = os.path.join(work, "appimage")
        os.mkdir(root)
        copy = os.path.join(root, "Veil.AppImage")
        shutil.copy(path, copy)
        os.chmod(copy, 0o755)
        if ROOT:
            os.chown(root, USER.pw_uid, USER.pw_gid)
        r = as_user([copy, "--appimage-extract"], cwd=root, timeout=300)
        inside = os.path.join(root, "squashfs-root")
        if not check("AppImage распаковывается", r.returncode == 0 and os.path.isdir(inside), r.stderr[-200:]):
            continue
        m = re.search(r"_(\d+\.\d+\.\d+[^_]*)_", os.path.basename(path))
        versions["AppImage"] = m.group(1) if m else "?"
        own = f"{inside}/usr/bin/veil-helper"
        look_at_binaries("AppImage", f"{inside}/usr/bin/veil-app", own, f"{inside}/usr/lib:{inside}/usr/lib/x86_64-linux-gnu")
        desktop_file("AppImage", inside)
        if os.path.isfile(own):
            helper, hashes["AppImage"] = helper or own, sha256(own)
    if len(versions) == 2:
        plain = {v.replace("~", "-") for v in versions.values()}
        check("версии пакетов совпадают", len(plain) == 1, str(versions))
    if len(hashes) == 2 and len(set(hashes.values())) == 2:
        add("info", "helper в .deb и AppImage отличаются: при смене пакета Veil переустановит helper")
    if max(glibc_needed, default=(0, 0)) > (2, 36):
        ver = ".".join(map(str, max(glibc_needed)))
        add("warn", f"пакетам нужна glibc {ver}", "Debian 12 (2.36) и Ubuntu 22.04 (2.35) не запустят")
    version = next(iter(versions.values()), None)
    if version:
        add("info", f"версия {version}")
    done.add("пакеты")
    return helper, version


# ---- тесты в отдельной сети -------------------------------------------------------------------------------------


def isolated(name, script, helper, *args):
    begin(name)
    path = os.path.join(HERE, script)
    if not os.path.isfile(path):
        return add("skip", f"рядом нет {script}")
    if not ROOT:
        return add("skip", "нужен sudo")
    if not helper:
        return add("skip", "нет veil-helper: дай скрипту пакеты")
    p = subprocess.Popen([sys.executable, "-u", path, helper, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    good = bad = 0
    head, log, tail = "", None, []
    for line in p.stdout:
        line = line.rstrip()
        tail = [*tail[-4:], line]
        if line.startswith("---- helper log"):
            log = []
        elif log is not None:
            log.append(line)
        elif line.startswith("  ok "):
            good += 1
        elif m := re.match(r"  (FAIL|warn|skip) (.*)", line):
            bad += m.group(1) == "FAIL"
            add({"FAIL": "fail", "warn": "warn", "skip": "skip"}[m.group(1)], f"{head}: {m.group(2).strip()}")
        elif line.startswith("       "):
            add("info", line.strip())
        elif line and not line[0].isdigit() and not line.startswith("all checks"):
            head = line
            print(f"  ... {line}", flush=True)
    p.wait()
    if p.returncode and not bad:
        add("fail", "тест оборвался", " | ".join(tail))
    else:
        done.add(name)
        add("info", f"прошло {good}, не прошло {bad}")
    if log and (bad or p.returncode):
        report.append("---- лог helper")
        report.extend(redact(x) for x in log if "session removal" not in x)


# ---- установленный Veil --------------------------------------------------------------------------------------------


def processes(name):
    found = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/comm") as f:
                if f.read().strip() == name:
                    found.append(int(pid))
        except OSError:
            pass
    return found


def usage(pid):
    """(память в МиБ, секунды процессора)."""
    with open(f"/proc/{pid}/status") as f:
        rss = next((int(line.split()[1]) / 1024 for line in f if line.startswith("VmRSS")), 0)
    with open(f"/proc/{pid}/stat") as f:
        t = f.read().rsplit(")", 1)[1].split()
    return rss, (int(t[11]) + int(t[12])) / os.sysconf("SC_CLK_TCK")


def installed(shipped):
    begin("Установленный Veil")
    if not os.path.exists(HELPER) and not os.path.exists(f"/etc/systemd/system/{UNIT}"):
        return add("skip", "helper не установлен (ставится при первом подключении в режиме TUN)")
    check("служба helper работает", out("systemctl", "is-active", UNIT) == "active")
    check("служба включена при загрузке", out("systemctl", "is-enabled", UNIT) == "enabled")
    check("служба блокировки при загрузке включена", out("systemctl", "is-enabled", BOOT_UNIT) == "enabled")
    st = os.stat(HELPER)
    check("файл helper может менять только root", st.st_uid == 0 and st.st_mode & 0o022 == 0, oct(st.st_mode))
    if shipped:
        check("установлен helper из этой сборки", sha256(HELPER) == sha256(shipped), "подключись в новой версии: Veil предложит обновить helper", "warn")
    s = status()
    if check("helper отвечает", bool(s) and s.get("result") == "status", "сокет открыт только тому, кто ставил Veil, и root"):
        add("info", f"версия {s['version']}, туннель {'работает' if s['running'] else 'выключен'}, блокировка {s['block']}")
        if not s["running"]:
            with open("/etc/resolv.conf") as f:
                dns = f.read()
            left = [w for w, bad in (("адаптер veil0", os.path.exists(f"/sys/class/net/{TUN}")), ("DNS", "Managed by Veil" in dns),
                                     ("маршруты", TUN in out("ip", "route")), ("правила nft", s["block"] == "off" and bool(ROOT and table()))) if bad]
            check("туннель выключен: ничего не осталось", not left, "осталось: " + ", ".join(left))
    for pid in processes("veil-helper"):
        rss, _ = usage(pid)
        check("helper не раздулся", rss < 300, f"{rss:.0f} МиБ")
    restarts = out("systemctl", "show", UNIT, "-p", "NRestarts", "--value")
    check("helper не перезапускался сам", restarts in ("", "0"), f"{restarts} раз", "warn")
    log = out("journalctl", "-u", UNIT, "-b", "--no-pager", "-o", "cat")
    if log:
        check("в журнале нет паник", "panicked" not in log)
        errors = [x for x in log.splitlines() if " ERROR " in x and "session removal" not in x]
        check("в журнале нет ошибок", not errors, f"{len(errors)}, последняя: {errors[-1][-200:]}" if errors else "", "warn")
    elif not ROOT:
        add("skip", "журнал helper читается только через sudo")
    crashes = [x for x in out("coredumpctl", "list", "--no-pager", "--no-legend").splitlines() if "veil" in x.lower()]
    check("нет дампов падений", not crashes, f"{len(crashes)}: смотри coredumpctl list", "warn")
    state = os.path.join(DATA, "state.json")
    if os.path.exists(state):
        check("файл с серверами закрыт от других", os.stat(state).st_mode & 0o077 == 0, oct(os.stat(state).st_mode))
    entry = os.path.join(USER.pw_dir, ".config/autostart/dev.veil.app.desktop")
    if os.path.exists(entry):
        with open(entry) as f:
            m = re.search(r'^Exec="?([^"\n]+?)"?(?: --hidden)?$', f.read(), re.M)
        check("автозапуск указывает на существующий файл", bool(m) and os.path.exists(m.group(1)), m.group(1) if m else "нет Exec")


# ---- живая проверка ---------------------------------------------------------------------------------------------


def default_route():
    m = re.search(r"default via (\S+) dev (\S+)", out("ip", "-4", "route", "show", "default"))
    return m.groups() if m else (None, None)


def web(url):
    def go():
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=12) as r:
            return r.read(300).decode(errors="replace")

    return in_user_child(go)


def past_tunnel(device):
    """Уходит ли обычная программа в интернет мимо туннеля, прямо через сетевую карту."""

    def go():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, device.encode())
        s.settimeout(4)
        for ip in ("1.1.1.1", "8.8.8.8"):
            try:
                s.connect((ip, 443))
                return True
            except OSError:
                s.close()
                s = socket.socket()
                s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, device.encode())
                s.settimeout(4)
        return False

    return in_user_child(go)


def fake_names():
    """Имена должны получать адреса самого туннеля, иначе DNS-запросы идут мимо."""

    def go():
        return [socket.gethostbyname(n) for n in ("example.com", "wikipedia.org", "github.com")]

    got = in_user_child(go) or []
    return bool(got) and all(re.match(r"198\.1[89]\.", ip) for ip in got)


def ping(ip):
    return bool(ip) and run(["ping", "-c1", "-W2", ip]).returncode == 0


def wait_for(cond, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(1)
    return False


def step(text):
    say(f"\n  >> {text}")
    input("     Готово? Enter: ")


def question(text):
    answer = input(f"  ?? {text} [д/н, Enter = не проверял]: ").strip().lower()
    if answer[:1] in ("д", "y", "l"):  # "l": та же клавиша в английской раскладке
        add("ok", text)
    elif answer[:1] in ("н", "n"):
        add("fail", text, input("     Что было не так: ").strip())
    else:
        add("skip", text)


def settings():
    with open("/etc/resolv.conf") as f:
        dns = f.read()
    routes = [x for x in out("ip", "-4", "route").splitlines() if "linkdown" not in x]
    return {"маршруты": routes, "DNS": dns, "ссылка resolv.conf": os.path.realpath("/etc/resolv.conf")}


def connected():
    s = status()
    return bool(s and s["running"] and not s["standby"])


def live(minutes):
    begin("Живая проверка")
    if not ROOT or not sys.stdin.isatty():
        return add("skip", "нужны sudo и терминал")
    add("info", "свой внешний адрес скрипт узнаёт на api.ipify.org; в отчёт он не попадает")
    s = status()
    if s and (s["running"] or s["block"] != "off"):
        step("Отключись в Veil и выключи kill switch.")
    gw, dev = default_route()
    before, home, home6, lan = settings(), web("https://api.ipify.org"), web("https://api6.ipify.org"), ping(gw)
    if not check("без Veil интернет есть", bool(home and dev), "дальше проверять нечего"):
        return
    try:
        step("Открой Veil, выбери режим TUN, kill switch ВЫКЛЮЧЕН, подключись к серверу.")
        if not check("туннель поднялся", wait_for(connected, 20)):
            return
        now = web("https://api.ipify.org")
        check("сайты видят адрес сервера, а не твой", bool(now) and now != home, "адрес не изменился" if now else "сайт не открылся")
        now6 = web("https://api6.ipify.org")
        check("IPv6 не идёт мимо VPN", not home6 or now6 != home6)
        check("DNS идёт через туннель", fake_names())
        pages = {u: bool(web(u)) for u in ("https://www.wikipedia.org", "https://github.com", "https://www.cloudflare.com")}
        check("сайты открываются", all(pages.values()), ", ".join(u for u, ok in pages.items() if not ok))
        if lan:
            check("роутер отвечает", ping(gw))
        pid = next(iter(processes("veil-helper")), None)
        add("info", f"{minutes:g} мин слежу за памятью: пользуйся интернетом как обычно, включи видео")
        first, cpu, start, peak, misses = *usage(pid), time.time(), 0, 0
        while time.time() - start < minutes * 60:
            time.sleep(5)
            if not os.path.exists(f"/proc/{pid}"):
                break
            peak = max(peak, usage(pid)[0])
            misses += web("https://api.ipify.org") != now
        if check("helper не упал", os.path.exists(f"/proc/{pid}")):
            last, cpu2 = usage(pid)
            load = (cpu2 - cpu) / (time.time() - start) * 100
            check("память не растёт", last < first + 100, f"было {first:.0f} МиБ, стало {last:.0f}, пик {peak:.0f}")
            check("процессор не занят", load < 60, f"{load:.0f}% одного ядра", "warn")
            check("связь не прерывалась", misses == 0, f"{misses} сбоев")

        step("Включи kill switch (Veil переподключится сам).")
        check("блокировка включена", wait_for(lambda: connected() and status()["block"] == "session", 25), str(status() and status()["block"]))
        check("через туннель интернет есть", bool(web("https://api.ipify.org")))
        check("мимо туннеля интернета нет", past_tunnel(dev) is False)
        if lan:
            check("роутер отвечает", ping(gw))
        if input("  ?? Убить процесс Veil, как при падении? [Д/н]: ").strip().lower()[:1] not in ("н", "n"):
            for p in processes("veil-app"):
                os.kill(p, signal.SIGKILL)
            check("Veil упал: блокировка осталась", wait_for(lambda: (status() or {}).get("block") == "held", 15))
            check("интернета нет ни через туннель, ни мимо", not web("https://api.ipify.org") and past_tunnel(dev) is False)
            if lan:
                check("роутер отвечает", ping(gw))
            step("Запусти Veil снова и подключись.")
            check("интернет вернулся", wait_for(connected, 20) and bool(web("https://api.ipify.org")))

        step("Отключись и выключи kill switch.")
        check("блокировка снята", wait_for(lambda: (status() or {}).get("block") == "off" and not table(), 15))
        wait_for(lambda: settings() == before, 10)
        after = settings()
        wrong = [k for k in before if before[k] != after[k]]
        check("маршруты и DNS вернулись", not wrong, "отличаются: " + ", ".join(wrong))
        check("интернет обычный", web("https://api.ipify.org") == home)
        done.add("живая проверка")
    except (KeyboardInterrupt, EOFError):
        print()
        add("skip", "прервано")
        say(f"  Если пропал интернет: sudo python3 {sys.argv[0]} --rescue")
        return
    say("\n  Осталось то, что скрипт не видит. Отвечай по опыту:")
    asked = len(results)
    try:
        for text in (
            "После сна Veil переподключается сам, интернет есть",
            "После смены сети (Wi-Fi, точка доступа, кабель) интернет есть",
            "После перезагрузки с «Block after reboot» интернета нет, пока не запустишь Veil",
            "Окно, трей и меню трея работают и выглядят нормально",
            "Автозапуск при входе работает",
            "Подписка и ссылка на сервер добавляются",
            "Принтер, сетевые папки и трансляция находятся при включённом VPN",
            "Обновление внутри приложения ставится (или честно пишет, что новой версии нет)",
        ):
            question(text)
    except (KeyboardInterrupt, EOFError):
        print()
    answers = [r[0] for r in results[asked:]]
    if len(answers) == 8 and "skip" not in answers:
        done.add("ручные пункты")


# ---- репозиторий и CI -------------------------------------------------------------------------------------------------


def github(path):
    req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/{path}", headers={"Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def repository(path, cargo, package_version):
    begin("Репозиторий и CI")
    path = os.path.abspath(os.path.expanduser(path))

    def git(*a):
        return as_user(["git", "-C", path, *a]).stdout.strip()

    def text(name):
        with open(os.path.join(path, name), encoding="utf-8") as f:
            return f.read()

    try:
        version = json.loads(text("app/src-tauri/tauri.conf.json"))["version"]
        manifest, lock, changes = text("Cargo.toml"), text("Cargo.lock"), text("CHANGELOG.md")
    except (OSError, KeyError, ValueError) as e:
        return add("fail", "это клон Veil", str(e))
    head = git("rev-parse", "HEAD")
    add("info", f"версия {version}, ветка {git('rev-parse', '--abbrev-ref', 'HEAD')}, коммит {head[:7]}")
    m = re.search(r'^\[workspace\.package\][^\[]*?^version\s*=\s*"([^"]+)"', manifest, re.M | re.S)
    check("версия в Cargo.toml та же", bool(m) and m.group(1) == version, m.group(1) if m else "не нашёл")
    locked = set(re.findall(r'name = "veil-[\w-]+"\nversion = "([^"]+)"', lock))
    check("и в Cargo.lock", locked == {version}, ", ".join(sorted(locked)))
    if package_version:
        check("пакеты собраны из этой версии", package_version.replace("~", "-") == version, package_version)
    check("в CHANGELOG есть раздел этой версии", bool(re.search(rf"^##\s*\[?v?{re.escape(version)}\b", changes, re.M)))
    m = re.search(r"^## \[?Unreleased\]?[^\n]*\n(.*?)(?=^## |\Z)", changes, re.M | re.S)
    check("раздел Unreleased разобран", not (m and m.group(1).strip()), "изменения ещё не приписаны к версии")
    key = re.search(r'UPDATER_PUBKEY[^=]*=\s*"([^"]*)"', text("app/src-tauri/src/updater.rs"))
    check("ключ обновлений вшит", bool(key and key.group(1)))
    check("нет незакоммиченных файлов", not git("status", "--porcelain"), git("status", "--porcelain")[:200].replace("\n", "; "))
    as_user(["git", "-C", path, "fetch", "-q", "origin", "main"], timeout=60)
    behind = git("rev-list", "--count", "HEAD..origin/main")
    check("в ветке есть всё из main", behind == "0", f"отстаёт на {behind}")
    ahead = git("rev-list", "--count", "origin/main..HEAD")
    check("ветка влита в main", ahead == "0", f"{ahead} коммитов ещё не в main", "warn")
    for script, shell in (("install.sh", "sh"), ("app/build-linux.sh", "bash"), ("app/src-tauri/linux/prerm.sh", "sh")):
        check(f"{script} без синтаксических ошибок", run([shell, "-n", os.path.join(path, script)]).returncode == 0)
    r = as_user([sys.executable, os.path.join(path, "app/tools/make-latest-json.py"), "--self-test"])
    check("скрипт latest.json проходит самопроверку", r.returncode == 0, r.stderr[-200:])

    try:
        github(f"releases/tags/v{version}")
        add("fail", f"v{version} уже выпущена", "подними версию")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            add("ok", f"тег v{version} свободен")
        else:
            add("skip", "GitHub не ответил про релизы", str(e))
    except OSError as e:
        add("skip", "GitHub не ответил про релизы", str(e))
    try:
        github(f"commits/{head}")
        add("ok", "коммит запушен")
    except urllib.error.HTTPError as e:
        check("коммит запушен", e.code not in (404, 422))
    except OSError as e:
        add("skip", "GitHub не ответил про коммит", str(e))
    try:
        runs = github(f"commits/{head}/check-runs?per_page=100")["check_runs"]
        latest = {}
        for c in sorted(runs, key=lambda c: c.get("started_at") or ""):
            latest[c["name"]] = c
        check("CI запускался на этом коммите", bool(latest))
        for name, c in sorted(latest.items()):
            state = c["conclusion"] or c["status"]
            # "licenses" в ci.yml помечена как необязательная.
            bad = "warn" if name == "licenses" or c["status"] != "completed" else "fail"
            check(f"CI: {name}", state in ("success", "skipped", "neutral"), state, bad)
    except (OSError, KeyError, ValueError) as e:
        add("skip", "GitHub не ответил про CI", str(e))

    if not cargo:
        add("skip", "cargo test и clippy пропущены (--no-cargo)")
    elif as_user(["cargo", "--version"]).returncode:
        add("skip", "cargo не установлен: тесты и clippy не запускал")
    else:
        triple = next((x.split()[1] for x in as_user(["rustc", "-vV"]).stdout.splitlines() if x.startswith("host:")), "")
        side = os.path.join(path, "app/src-tauri/binaries", f"veil-helper-{triple}")
        print("  ... cargo test и clippy, это долго", flush=True)
        r = as_user(["cargo", "build", "-p", "veil-helper", "--locked"], cwd=path)
        if r.returncode == 0 and not os.path.exists(side):
            as_user(["sh", "-c", f'mkdir -p "$(dirname "$1")" && cp target/debug/veil-helper "$1"', "sh", side], cwd=path)
        r = as_user(["cargo", "test", "--workspace", "--locked"], cwd=path)
        passed = sum(map(int, re.findall(r"test result: \w+\. (\d+) passed", r.stdout)))
        failed = re.findall(r"^test (\S+) \.\.\. FAILED", r.stdout, re.M)
        check(f"cargo test: прошло {passed}", r.returncode == 0, ", ".join(failed[:5]) or r.stderr[-300:])
        r = as_user(["cargo", "clippy", "--workspace", "--locked", "--", "-D", "warnings"], cwd=path)
        check("clippy чистый", r.returncode == 0, "; ".join(re.findall(r"^error: (.+)$", r.stderr, re.M)[:3]))
    done.add("репозиторий и CI")


# ---- спасение и итог ------------------------------------------------------------------------------------------------------


def rescue():
    begin("Возвращаю интернет")
    if not ROOT:
        raise SystemExit("Нужен sudo")
    try:
        ask({"cmd": "persist", "armed": False})
        add("info", f"helper ответил: {ask({'cmd': 'stop'})['result']}")
    except (OSError, ValueError, KeyError):
        add("info", "helper не отвечает, снимаю правила сам")
    if table() or os.path.exists(f"/sys/class/net/{TUN}"):
        run(["systemctl", "stop", UNIT])
        if os.path.exists(CACHE):
            os.remove(CACHE)
        nft("-f", "-", stdin="table inet veil\ndelete table inet veil\n")
        run(["ip", "link", "del", TUN])
        run(["systemctl", "start", UNIT])  # при запуске helper возвращает DNS
        time.sleep(2)
    with open("/etc/resolv.conf") as f:
        dns = f.read()
    check("правил Veil не осталось", not table())
    check("DNS обычный", "Managed by Veil" not in dns, "перезапусти сеть: sudo systemctl restart NetworkManager")
    check("интернет есть", bool(web("https://api.ipify.org")), "похоже, дело не в Veil: проверь саму сеть")
    raise SystemExit(1 if any(r[0] == "fail" for r in results) else 0)


STAGES = {
    "пакеты": "дай скрипту linux-packages.zip",
    "Kill switch в отдельной сети": "запусти через sudo с пакетами",
    "Трафик в отдельной сети": "запусти через sudo с пакетами",
    "живая проверка": "добавь --live",
    "ручные пункты": "ответь на вопросы в конце --live",
    "репозиторий и CI": "добавь --repo с папкой клона",
}


def verdict():
    fails = [r for r in results if r[0] == "fail"]
    warns = [r for r in results if r[0] == "warn"]
    lost = {k: v for k, v in STAGES.items() if k not in done}
    say("\n" + "=" * 60)
    if fails:
        say(f"НЕ ГОТОВО К РЕЛИЗУ. Не выполнено ({len(fails)}):")
        for _, where, what in fails:
            say(f"  - [{where}] {what}")
    elif lost:
        say("ПРОБЛЕМ НЕ НАШЁЛ, НО ПРОВЕРЕНО НЕ ВСЁ")
    else:
        say("ГОТОВО К РЕЛИЗУ (для Linux)")
    if warns:
        say(f"\nОбрати внимание ({len(warns)}):")
        for _, where, what in warns:
            say(f"  - [{where}] {what}")
    if lost:
        say("\nНе проверено:")
        for name, how in lost.items():
            say(f"  - {name}: {how}")
    return 1 if fails else 2 if lost else 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, usage=argparse.SUPPRESS)
    p.add_argument("packages", nargs="?")
    p.add_argument("--live", action="store_true")
    p.add_argument("--repo")
    p.add_argument("--no-cargo", action="store_true")
    p.add_argument("--soak", type=float, default=5)
    p.add_argument("--rescue", action="store_true")
    a = p.parse_args()
    if sys.platform != "linux":
        raise SystemExit("Этот скрипт только для Linux")
    if a.packages and not os.path.exists(a.packages):
        raise SystemExit(f"Нет такого файла: {a.packages}")
    learn_secrets()
    if a.rescue:
        rescue()
    say(f"Проверка Veil для Linux, {datetime.datetime.now():%Y-%m-%d %H:%M}")
    if not ROOT:
        say("Запущено без sudo: главные тесты пропущу.")
    work = tempfile.mkdtemp(prefix="veil-check-")
    os.chmod(work, 0o755)
    code = 1
    try:
        machine()
        helper = version = None
        if a.packages:
            helper, version = packages(os.path.abspath(a.packages), work)
        own = helper or next((x for x in ("/usr/bin/veil-helper", HELPER) if os.path.isfile(x)), None)
        isolated("Kill switch в отдельной сети", "killswitch-netns-test.py", own)
        isolated("Трафик в отдельной сети", "tunnel-netns-test.py", own, "--soak", str(a.soak))
        installed(helper)
        if a.live:
            live(a.soak)
        if a.repo:
            repository(a.repo, not a.no_cargo, version)
        code = verdict()
    except KeyboardInterrupt:
        say("\nПрервано.")
    finally:
        shutil.rmtree(work, ignore_errors=True)
        path = os.path.abspath("veil-check-report.txt")
        try:
            if os.path.islink(path):
                os.remove(path)
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(report) + "\n")
            if ROOT:
                os.chown(path, USER.pw_uid, USER.pw_gid)
            print(f"\nОтчёт: {path}")
        except OSError as e:
            print(f"\nОтчёт не записан: {e}")
    sys.exit(code)


if __name__ == "__main__":
    main()
