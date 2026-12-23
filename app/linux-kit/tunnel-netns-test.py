#!/usr/bin/env python3
"""Runs the real veil-helper with real traffic: a small VPN server and a fake internet, all on this machine.

    cargo build --release -p veil-helper
    sudo python3 app/linux-kit/tunnel-netns-test.py target/release/veil-helper [--soak MINUTES]

The companion of killswitch-netns-test.py, which must be in the same folder: that one checks the block with the
tunnel on standby, this one sends data through the tunnel and looks for leaks, loops, lost settings and growing
memory. Everything happens in namespaces that vanish with the test; the machine's own network is not touched.
Needs root, iproute2, nftables and /dev/net/tun.
"""

import hashlib
import importlib.util
import json
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("ks", os.path.join(HERE, "killswitch-netns-test.py"))
ks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ks)
sh, check, wait, ask, status = ks.sh, ks.check, ks.wait, ks.ask, ks.status

SERVER, SITE, DIRECT, DNS = ks.SERVER, ks.SITE, ks.DIRECT, ks.DNS
ROUTER, CLIENT = ks.ROUTER, ks.CLIENT
TAILNET, PEER, EXIT_SITE = "100.101.1.1", "100.101.1.2", "203.0.113.77"  # Tailscale: this machine, another, a site behind it
STRAY = "100.101.9.9"  # the same range, but on the physical network
ROUTER2, CLIENT2 = "192.168.88.1", "192.168.88.2"  # another network, to move to
ROUTER6, CLIENT6, SITE6 = "2001:db8:77::1", "2001:db8:77::2", "2001:db8:51::20"
VPN_EXIT = "203.0.113.99"  # what a site sees when a connection came through the VPN server
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
TUN = "veil0"
MIB = 1 << 20
BLOCK = random.Random(1).randbytes(MIB)
# A kernel without IPv6 has nothing to leak: those checks are left out, and the test says so.
IPV6 = os.path.exists("/proc/net/if_inet6")


def warn(what, ok, detail=""):
    """A known limit or a small leftover: shown, but not a failure."""
    print(f"  {'ok  ' if ok else 'warn'} {what}{'' if ok or not detail else f'  ({detail})'}", flush=True)


# ---- the fake internet (its own network namespace) ------------------------------------------------------


def stream_sha(n):
    """The hash of the first `n` bytes that the sites send."""
    h = hashlib.sha256()
    while n > 0:
        h.update(BLOCK[: min(n, MIB)])
        n -= MIB
    return h.hexdigest()


def serve_site(c, peer):
    """One request line. WHO: the caller's address. GET n: n bytes. PUT n: takes n bytes, answers with their hash."""
    with c:
        f = c.makefile("rb")
        cmd = f.readline(64).split()
        if cmd[:1] == [b"WHO"]:
            c.sendall(peer[0].encode())
        elif cmd[:1] == [b"GET"]:
            n = int(cmd[1])
            while n > 0:
                c.sendall(BLOCK[: min(n, MIB)])
                n -= MIB
        elif cmd[:1] == [b"WAIT"]:
            time.sleep(8)
        elif cmd[:1] == [b"PUT"]:
            n, h = int(cmd[1]), hashlib.sha256()
            while n > 0:
                part = f.read(min(n, 65536))
                if not part:
                    return
                h.update(part)
                n -= len(part)
            c.sendall(h.hexdigest().encode())


def listen(ip, port, handler):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.create_server((ip, port), family=family, backlog=1024)

    def one(c, peer):
        try:
            handler(c, peer)
        except (OSError, ValueError, IndexError):
            pass

    def loop():
        while True:
            c, peer = s.accept()
            threading.Thread(target=one, args=(c, peer), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def dns_server(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 53))
    while True:
        q, peer = s.recvfrom(1500)
        question = q[12 : q.index(b"\0", 12) + 5]
        body = b""
        if question[-4:-2] == b"\0\1":
            known = SERVER if question.startswith(b"\x03vpn\x07example") else SITE
            body = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(known)
        s.sendto(q[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(body)), 0, 0) + question + body, peer)


def world():
    def echo(ip, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((ip, port))
        while True:
            data, peer = s.recvfrom(65535)
            s.sendto(data, peer)

    for ip in (SITE, DIRECT, ROUTER, *([SITE6] if IPV6 else [])):
        listen(ip, 443, serve_site)
    for ip in (DNS, "77.88.8.8", "8.8.8.8"):
        threading.Thread(target=dns_server, args=(ip,), daemon=True).start()
    threading.Thread(target=echo, args=(DIRECT, 9999), daemon=True).start()
    print("ready", flush=True)
    signal.pause()


def vpn_server():
    """VLESS over plain TCP, enough for the test. Names are all SITE; connections leave from VPN_EXIT."""

    def exactly(c, n):
        data = b""
        while len(data) < n:
            part = c.recv(n - len(data))
            if not part:
                raise OSError("closed")
            data += part
        return data

    def pump(a, b):
        try:
            while data := a.recv(262144):
                b.sendall(data)
        except OSError:
            pass
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def one(c, _peer):
        with c:
            exactly(c, 17)
            exactly(c, exactly(c, 1)[0] + 1)  # addons, command
            port, kind = struct.unpack("!HB", exactly(c, 3))
            if kind == 1:
                host = socket.inet_ntoa(exactly(c, 4))
            elif kind == 2:
                exactly(c, exactly(c, 1)[0])
                host = SITE
            else:
                host = socket.inet_ntop(socket.AF_INET6, exactly(c, 16))
            source = None if ":" in host else (VPN_EXIT, 0)
            with socket.create_connection((host, port), 5, source_address=source) as remote:
                remote.settimeout(None)
                c.sendall(b"\0\0")
                t = threading.Thread(target=pump, args=(c, remote), daemon=True)
                t.start()
                pump(remote, c)
                t.join()

    listen(SERVER, 443, one)
    print("ready", flush=True)
    signal.pause()


def spawn_in_world(role):
    p = subprocess.Popen(
        ["nsenter", "-t", str(world_ns), "-n", sys.executable, os.path.abspath(__file__), role],
        stdout=subprocess.PIPE, text=True,
    )
    p.stdout.readline()
    return p


# ---- programs on this machine ----------------------------------------------------------------------------


def as_user(func, uid=65534, timeout=60):
    """Runs func() in a child without root rights, like an ordinary program. None when it failed or hung."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            signal.alarm(timeout)
            if uid:
                os.setgroups([])
                os.setgid(uid)
                os.setuid(uid)
            os.write(w, json.dumps(func()).encode())
        except (OSError, ValueError):
            pass
        os._exit(0)
    os.close(w)
    with os.fdopen(r, "rb") as f:
        data = f.read()
    os.waitpid(pid, 0)
    return json.loads(data) if data else None


def connect(host, device=None, port=443, timeout=5):
    if device is None:
        return socket.create_connection((host, port), timeout)
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
    s.setsockopt(socket.SOL_SOCKET, ks.SO_BINDTODEVICE, device.encode())
    s.settimeout(timeout)
    s.connect((host, port))
    return s


def who(host, device=None, timeout=5):
    """The address the site sees, or None when it cannot be reached."""

    def run():
        with connect(host, device, timeout=timeout) as s:
            s.sendall(b"WHO\n")
            return s.recv(100).decode()

    return as_user(run) or None


def get(host, n):
    """Downloads n bytes: (whether every byte is right, seconds)."""

    def run():
        begin, h, left = time.time(), hashlib.sha256(), n
        with connect(host) as s:
            s.settimeout(30)
            s.sendall(b"GET %d\n" % n)
            while left > 0:
                part = s.recv(262144)
                if not part:
                    break
                h.update(part)
                left -= len(part)
        return [left == 0 and h.hexdigest() == stream_sha(n), time.time() - begin]

    return as_user(run, timeout=180) or [False, 0]


def put(host, n):
    def run():
        begin, left = time.time(), n
        with connect(host) as s:
            s.settimeout(60)
            s.sendall(b"PUT %d\n" % n)
            while left > 0:
                s.sendall(BLOCK[: min(left, MIB)])
                left -= MIB
            return [s.recv(100).decode() == stream_sha(n), time.time() - begin]

    return as_user(run, timeout=180) or [False, 0]


def many(host, count, n):
    """`count` downloads at once; how many were complete."""

    def run():
        good, want, lock, reasons = [0], stream_sha(n), threading.Lock(), {}

        def one():
            try:
                with connect(host, timeout=20) as s:
                    s.sendall(b"GET %d\n" % n)
                    h, left = hashlib.sha256(), n
                    while left > 0 and (part := s.recv(65536)):
                        h.update(part)
                        left -= len(part)
                error = "" if h.hexdigest() == want else f"{n - left} of {n} bytes"
            except OSError as e:
                error = f"{type(e).__name__} {e}"
            with lock:
                good[0] += not error
                if error:
                    reasons[error] = reasons.get(error, 0) + 1

        threads = [threading.Thread(target=one) for _ in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return [good[0], reasons]

    good, reasons = as_user(run, timeout=120) or [0, {}]
    for why, times in list(reasons.items())[:5]:
        print(f"       {times} x {why}")
    return good


def sees_the_end(host):
    """The site sends its answer and closes. Does the program see that? (HTTP with "Connection: close", say.)"""

    def run():
        with connect(host) as s:
            s.sendall(b"GET 100000\n")
            size = 0
            while part := s.recv(65536):
                size += len(part)
        return size == 100_000

    return as_user(run, timeout=15) is True


def abort(host, count):
    """Programs that drop their connections without a goodbye (closed tabs, killed programs)."""

    def run():
        for _ in range(count):
            s = connect(host)
            s.sendall(b"PUT 1000000\n")
            time.sleep(0.01)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
        return True

    return as_user(run)


def half_close(host):
    """The program sends its request and closes its side at once, then waits for the answer."""

    def run():
        with connect(host) as s:
            s.sendall(b"PUT 300000\n" + BLOCK[:300_000])
            s.shutdown(socket.SHUT_WR)
            s.settimeout(10)
            return s.recv(100).decode() == hashlib.sha256(BLOCK[:300_000]).hexdigest()

    return as_user(run, timeout=20) is True


def slow_upload(host, n):
    """Uploads to a site that does not read. How much the program could hand over."""

    def run():
        with connect(host) as s:
            s.sendall(b"WAIT\n")
            s.settimeout(3)
            sent = 0
            try:
                while sent < n:
                    sent += s.send(BLOCK)
            except TimeoutError:
                pass
        return sent

    return as_user(run) or 0


def asks(server_ip):
    """Whether a DNS server answers."""

    def run():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.sendto(b"\x12\x34\1\0\0\1\0\0\0\0\0\0\4site\4test\0\0\1\0\1", (server_ip, 53))
        return len(s.recv(512)) > 12

    return as_user(run) is True


def udp_echo(sizes):
    def run():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.connect((DIRECT, 9999))
        good = 0
        for n in sizes:
            s.send(BLOCK[:n])
            good += s.recv(65535) == BLOCK[:n]
        return good

    return as_user(run) or 0


def multicast(rounds):
    """What desktops send all the time: mDNS, LLMNR, SSDP and broadcasts, each from a new port, into the tunnel."""

    def run():
        index = socket.if_nametoindex(TUN)
        for _ in range(rounds):
            for ip, port in (("224.0.0.251", 5353), ("224.0.0.252", 5355), ("239.255.255.250", 1900)):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, struct.pack("4s4si", b"", b"", index))
                s.sendto(b"\0" * 40, (ip, port))
                s.close()
            for ip, port in (("ff02::fb", 5353), ("ff02::1:3", 5355)) if IPV6 else ():
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s.sendto(b"\0" * 40, (ip, port, 0, index))
                s.close()
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            for ip in ("255.255.255.255", "198.19.255.255"):
                s.sendto(b"\0" * 40, (ip, 1947))
            s.close()
        return True

    return as_user(run)


# ---- the helper ----------------------------------------------------------------------------------------------


class Usage:
    """What the helper process holds now."""

    def __init__(self):
        pid = ks.daemon.pid
        with open(f"/proc/{pid}/status") as f:
            fields = dict(line.split(":", 1) for line in f if ":" in line)
        self.rss = int(fields["VmRSS"].split()[0]) / 1024
        self.fds = len(os.listdir(f"/proc/{pid}/fd"))
        with open(f"/proc/{pid}/stat") as f:
            t = f.read().rsplit(")", 1)[1].split()
        self.cpu = (int(t[11]) + int(t[12])) / os.sysconf("SC_CLK_TCK")

    def __str__(self):
        return f"{self.rss:.0f} MiB, {self.fds} open files"


def device(counter):
    """A counter of the tunnel device; "tx" is what programs send into it."""
    with open(f"/sys/class/net/{TUN}/statistics/{counter}") as f:
        return int(f.read())


def server(host=ks.NAME):
    return {"address": host, "port": 443, "protocol": {"type": "vless", "uuid": UUID}}


def session(killswitch, expect_ok=True, standby=False):
    """Starts a session from a process that stands for the app. Returns (its pid, the answer)."""
    req = {
        "cmd": "start",
        "server": server(),
        "routing": {"rules": [{"action": "direct", "ip": ["geoip:private", DIRECT]}], "final": "proxy"},
        "geo_dir": ks.geo,
        "mixed_port": 23080,
        "routes": "all",
        "standby": standby,
        "killswitch": killswitch,
    }
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            os.write(w, json.dumps(ask(req)).encode())
        finally:
            os.close(w)
        while True:
            time.sleep(60)
    os.close(w)
    with os.fdopen(r, "rb") as f:
        answer = json.loads(f.read() or b"{}")
    if expect_ok and answer.get("result") != "ok":
        check(f"start (kill switch {'on' if killswitch else 'off'})", False, str(answer))
        raise SystemExit("no session: the rest cannot be tested")
    return pid, answer


def snapshot():
    """The settings a session changes."""
    link = os.readlink("/etc/resolv.conf") if os.path.islink("/etc/resolv.conf") else None
    with open("/etc/resolv.conf") as f:
        dns = f.read()
    return {"routes": sh("ip -4 route; ip -6 route", check=False), "dns": dns, "dns link": link, "device": os.path.exists(f"/sys/class/net/{TUN}")}


def same(what, before):
    after = snapshot()
    wrong = [f"{k}: {before[k]!r} -> {after[k]!r}" for k in before if before[k] != after[k]]
    check(what, not wrong, "; ".join(wrong))


def closed(what, before):
    deadline = time.time() + 20
    while Usage().fds > before.fds + 10 and time.time() < deadline:
        time.sleep(0.5)
    now = Usage()
    check(what, now.fds <= before.fds + 10, f"{before} before, {now} 20 s after")


def through_vpn():
    return who("site.test") == VPN_EXIT


# ---- the checks ------------------------------------------------------------------------------------------------


def traffic():
    print("Traffic")
    before = snapshot()
    check("without Veil a site sees this machine", who(SITE) == CLIENT and (not IPV6 or who(SITE6) == CLIENT6))
    app, _ = session(killswitch=False)
    seen = who("site.test"), who(SITE)
    check("a site by name is opened through the VPN", seen[0] == VPN_EXIT, f"the site saw {seen[0]}")
    check("a site by address too", seen[1] == VPN_EXIT, f"the site saw {seen[1]}")
    if IPV6:
        check("IPv6 does not go past the VPN", who(SITE6) != CLIENT6, "the site saw this machine's own IPv6 address")
    else:
        print("  skip IPv6: this kernel has none")
    check("a site with a 'direct' rule sees this machine", who(DIRECT) == CLIENT)
    check("the local network answers", who(ROUTER) == CLIENT)
    ok, seconds = get("site.test", 200 * MIB)
    check("a 200 MiB download is complete", ok)
    ok_up, seconds_up = put("site.test", 100 * MIB)
    check("a 100 MiB upload is complete", ok_up)
    if ok and ok_up:
        print(f"       down {200 / seconds:.0f} MiB/s, up {100 / seconds_up:.0f} MiB/s on this machine")
    check("UDP with a 'direct' rule", udp_echo([1, 100, 1200, 1400]) == 4)
    warn("UDP datagrams larger than a packet", udp_echo([4000]) == 1, "fragments are dropped")
    check("a program sees that a site closed the connection (through the VPN)", sees_the_end("site.test"))
    check("and with a 'direct' rule", sees_the_end(DIRECT))
    check("a program that closed its own side still gets the answer", half_close("site.test"))
    base, dropped = Usage(), device("tx_dropped")
    good = many("site.test", 300, 200_000)
    dropped = device("tx_dropped") - dropped
    check("300 downloads at once all finish", good == 300, f"{good} of 300; {dropped} packets were dropped before the helper read them")
    closed("the helper closes them afterwards", base)
    base = Usage()
    abort("site.test", 100)
    closed("connections that a program aborted are closed too", base)
    base = Usage()
    slow_upload("site.test", 300 * MIB)
    now = Usage()
    check("an upload to a slow site does not pile up in memory", now.rss < base.rss + 40, f"{base} before, {now} after")
    lossy()

    print("Multicast and broadcast")
    before_mc, packets, sent = Usage(), device("tx_packets"), 200 * (7 if IPV6 else 5)
    check("programs can send them", multicast(200) is True)
    time.sleep(6)
    now, extra = Usage(), device("tx_packets") - packets
    check("they do not go around in a loop", extra < sent * 3, f"{sent} sent, {extra} packets in the tunnel")
    check("and do not take memory", now.rss < before_mc.rss + 40, f"{before_mc} before, {now} after")
    cpu = Usage().cpu
    time.sleep(5)
    check("the helper is quiet when nothing happens", Usage().cpu - cpu < 0.5, f"{Usage().cpu - cpu:.1f} s of CPU in 5 s")
    check("the tunnel works after them", through_vpn())

    ask({"cmd": "stop"})
    ks.end(app)
    same("stop puts routes and DNS back", before)


def lossy():
    """The kernel drops packets when the tunnel's queue is full. Here it drops one in fifty, both ways."""
    rules = "table inet loss {{ chain {0} {{ type filter hook {0} priority 300; {1}ifname \"veil0\" numgen random mod 50 0 counter drop; }}; }}"
    for hook, side in (("input", "i"), ("postrouting", "o")):
        sh(f"nft '{rules.format(hook, side)}'")
    ok, _ = get("site.test", 20 * MIB)
    ok_up, _ = put("site.test", 20 * MIB)
    good = many("site.test", 100, 200_000)
    ends = sum(sees_the_end("site.test") for _ in range(20))
    lost = sum(map(int, re.findall(r"counter packets (\d+)", sh("nft list table inet loss"))))
    sh("nft delete table inet loss")
    check("packets were lost on purpose", lost > 100, str(lost))
    check("with lost packets: downloads and uploads are complete", ok and ok_up)
    check("with lost packets: 100 downloads at once all finish", good == 100, f"{good} of 100")
    check("with lost packets: programs see the end of a connection", ends == 20, f"{ends} of 20")


def block_with_traffic():
    global vpn
    print("Kill switch with traffic")
    app, _ = session(killswitch=True)
    check("a site is opened through the VPN", through_vpn())
    check("nothing gets past the tunnel", who(SITE, "eth0", 2) is None)
    if IPV6:
        check("nor over IPv6", who(SITE6, "eth0", 2) is None)
    check("standby answers", ask({"cmd": "standby", "on": True})["result"] == "ok")
    check("standby: the site is closed, also past the tunnel", who("site.test", timeout=2) is None and who(SITE, "eth0", 2) is None)
    check("standby: the local network answers", who(ROUTER) == CLIENT)
    ask({"cmd": "standby", "on": False})
    check("connected again: the site opens", through_vpn())

    vpn.kill()
    vpn.wait()
    seen = [who("site.test", timeout=2) for _ in range(3)]
    check("the VPN server goes down: sites are closed, not opened directly", seen == [None] * 3, str(seen))
    check("the helper still answers", status()["running"])
    vpn = spawn_in_world("--vpn")
    wait("the server is back: sites open without a reconnect", through_vpn, 20)
    r = ask({"cmd": "reconnect", "server": server()})
    check("a reconnect answers and the site opens", r["result"] == "reconnected" and through_vpn(), str(r))
    return app


def move(app):
    print("Another network (Wi-Fi changes)")
    # A network manager renews the lease: the same servers, but over our setting.
    with open("/etc/resolv.conf") as f:
        ours = f.read()
    with open("/etc/resolv.conf", "w") as f:
        f.write(f"nameserver {DNS}\n")

    def dns_is_ours():
        with open("/etc/resolv.conf") as f:
            return f.read() == ours

    wait("resolv.conf is written over: names go back into the tunnel", dns_is_ours, 10)
    sh("ip link set eth0 down")
    time.sleep(4)
    check("the network is gone: nothing leaks, the helper answers", who("site.test", timeout=2) is None and status()["running"])
    # What a network manager does on the new network.
    sh(f"ip link set eth1 up; ip addr add {CLIENT2}/24 dev eth1; ip route replace default via {ROUTER2}")
    with open("/etc/resolv.conf", "w") as f:
        f.write("nameserver 8.8.8.8\n")
    wait("the tunnel follows to the new network", through_vpn, 40)
    with open("/etc/resolv.conf") as f:
        dns = f.read()
    check("names are asked inside the tunnel again", "198.18.0.2" in dns, repr(dns))
    check("nothing gets past the tunnel there", who(SITE, "eth1", 2) is None)
    check("a 'direct' site opens over the new network", who(DIRECT) == CLIENT2)
    ask({"cmd": "stop"})
    ks.end(app)
    check("stop: the internet is back", who(SITE) == CLIENT2)
    with open("/etc/resolv.conf") as f:
        dns = f.read()
    check("stop leaves the new network's DNS server, not the old one's", "8.8.8.8" in dns, repr(dns))
    # Back to the first network.
    sh(f"ip addr flush dev eth1; ip link set eth1 down; ip link set eth0 up; ip route replace default via {ROUTER}")
    if IPV6:
        sh(f"ip -6 addr replace {CLIENT6}/64 dev eth0 nodad; ip -6 route replace default via {ROUTER6}")
    with open("/etc/resolv.conf", "w") as f:
        f.write(f"nameserver {DNS}\n")


def crash():
    print("The helper crashes")
    before = snapshot()
    app, _ = session(killswitch=False)
    ks.daemon.kill()
    ks.daemon.wait()
    ks.end(app)
    ks.daemon = ks.run_helper()
    same("a new helper puts routes and DNS back", before)
    check("the internet works", who(SITE) == CLIENT)

    print("The app crashes (no kill switch)")
    app, _ = session(killswitch=False)
    ks.end(app)
    wait("the tunnel ends", lambda: not status()["running"] and not os.path.exists(f"/sys/class/net/{TUN}"), 10)
    same("routes and DNS are back", before)

    print("resolv.conf as a link")
    target = "/run/resolv-target.conf"
    with open(target, "w") as f:
        f.write(f"nameserver {DNS}\n")
    os.remove("/etc/resolv.conf")
    os.symlink(target, "/etc/resolv.conf")
    before = snapshot()
    app, _ = session(killswitch=False)
    check("a site is opened through the VPN", through_vpn())
    ask({"cmd": "stop"})
    ks.end(app)
    same("the link is back, and its target was not changed", before)


def other_vpn():
    print("Another VPN is on")
    sh("ip tuntap add othervpn mode tun; ip addr add 10.200.0.1/24 dev othervpn; ip link set othervpn up")
    sh("ip route add 0.0.0.0/1 dev othervpn; ip route add 128.0.0.0/1 dev othervpn")
    before = snapshot()
    app, answer = session(killswitch=False, expect_ok=False)
    message = answer.get("message", "")
    check("the start is refused with a reason", answer.get("result") == "error" and "VPN" in message, str(answer))
    ks.end(app)
    same("and nothing was changed", before)
    sh("ip link del othervpn")


def tailscale():
    """Tailscale's device, played by a veth: a peer, its resolver and a site behind an exit node on the other end."""
    print("Tailscale")
    ks.link("tailscale0", "peer0", world_ns, f"{TAILNET}/10", f"{PEER}/10")
    sh(f"nsenter -t {world_ns} -n sh -c 'ip addr add {EXIT_SITE}/32 dev lo; ip addr add 100.100.100.100/32 dev lo; ip addr add {STRAY}/32 dev lo'")
    sh(f"ip route add {EXIT_SITE} dev tailscale0; ip route add {STRAY} via {ROUTER}")
    peers = spawn_in_world("--peer")
    check("without Veil the peer answers", who(PEER) == TAILNET)
    app, _ = session(killswitch=False)
    check("without the kill switch it does too", who(PEER) == TAILNET and through_vpn())
    ask({"cmd": "stop"})
    ks.end(app)
    app, _ = session(killswitch=True)
    check("kill switch: a program reaches the peer", who(PEER) == TAILNET)
    listener = socket.create_server((TAILNET, 2222))
    incoming = subprocess.run(
        ["nsenter", "-t", str(world_ns), "-n", "timeout", "3", "bash", "-c", f"</dev/tcp/{TAILNET}/2222"], capture_output=True
    )
    listener.close()
    check("kill switch: and the peer reaches this machine", incoming.returncode == 0, incoming.stderr.decode())
    check("kill switch: sites go through the VPN", through_vpn())
    check("kill switch: Tailscale's DNS stays closed", not asks("100.100.100.100"))
    check("kill switch: so do sites behind an exit node", who(EXIT_SITE, timeout=2) is None)
    check("kill switch: a Tailscale address on the physical network is blocked", who(STRAY, timeout=2) is None)
    ks.end(app)
    wait("the app dies: held", lambda: status()["block"] == "held", 10)
    check("held: the peer is closed", who(PEER, timeout=2) is None)
    ask({"cmd": "stop"})
    check("off: that address answers, so the check above meant something", who(STRAY) == CLIENT)
    check("off: the peer answers", who(PEER) == TAILNET)
    peers.kill()
    sh(f"ip link del tailscale0; ip route del {STRAY}", check=False)


def restarts():
    print("Many starts")
    before = snapshot()
    app, _ = session(killswitch=True)
    ask({"cmd": "stop"})
    ks.end(app)
    first, failed = Usage(), 0
    for i in range(15):
        app, answer = session(killswitch=bool(i % 2), expect_ok=False)
        failed += answer.get("result") != "ok" or not through_vpn()
        ask({"cmd": "stop"})
        ks.end(app)
    deadline = time.time() + 15
    while Usage().fds > first.fds + 5 and time.time() < deadline:
        time.sleep(0.5)
    now = Usage()
    check("15 starts and stops all work", failed == 0, f"{failed} failed")
    same("they leave nothing behind", before)
    check("no rules are left", ks.table() == "" and status()["block"] == "off")
    check("the helper does not grow", now.fds <= first.fds + 5 and now.rss < first.rss + 25, f"{first} -> {now}")


def requests():
    """The socket is open to every program, so nothing sent to it may hurt the helper."""
    print("Bad requests")

    def raw(data, uid=0):
        def run():
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(15)
            s.connect(ks.SOCK)
            s.sendall(data)
            return s.recv(65536).decode()

        return as_user(run, uid)

    line = json.dumps({"cmd": "status"}).encode() + b"\n"
    check("another user gets no answer", not raw(line, uid=65534))
    rng = random.Random(7)
    bad = [b"\n", b"{}\n", b"null\n", b'{"cmd":"nope"}\n', b"[" * 5000 + b"\n", b"\xff\xfe\n", line[:9] + b"\n"]
    bad += [rng.randbytes(rng.randrange(1, 400)).replace(b"\n", b"") + b"\n" for _ in range(200)]
    for data in bad:
        raw(data)
    raw(b'{"cmd":"' + b"a" * (3 * MIB))  # endless
    quiet = [socket.socket(socket.AF_UNIX) for _ in range(100)]
    for s in quiet:
        s.connect(ks.SOCK)
    check("the helper answers while 100 silent programs are connected", status()["block"] == "off")
    for s in quiet:
        s.close()
    check("the helper survives them all", ks.daemon.poll() is None and Usage().rss < 200, str(Usage()))


def soak(minutes):
    """Heavy browsing without a pause. Memory rises for the first minutes: each flow keeps its buffers for a while."""
    print(f"Endurance, {minutes:g} min")
    app, _ = session(killswitch=True)
    for _ in range(3):
        many("site.test", 50, 100_000)
    first, late, bad, rounds, end = Usage(), None, 0, 0, time.time() + minutes * 60
    while time.time() < end:
        if late is None and time.time() > end - 60:
            late = Usage()
        bad += many("site.test", 30, 100_000) != 30
        multicast(3)
        rounds += 1
        time.sleep(0.5)
    time.sleep(3)
    now = Usage()
    check("every round of downloads was complete", bad == 0, f"{bad} of {rounds} rounds were not")
    check("open files stay level", now.fds <= first.fds + 40, f"{first} -> {now}")
    check("the helper stays under 300 MiB", now.rss < 300, f"{first.rss:.0f} -> {now.rss:.0f} MiB")
    print(f"       {rounds} rounds, {first.rss:.0f} -> {now.rss:.0f} MiB, {now.rss - late.rss:+.0f} in the last minute")
    ask({"cmd": "stop"})
    ks.end(app)


# ---- namespaces ---------------------------------------------------------------------------------------------------


def main():
    global world_ns, vpn
    if sys.argv[1:2] == ["--world"]:
        return world()
    if sys.argv[1:2] == ["--vpn"]:
        return vpn_server()
    if sys.argv[1:2] == ["--peer"]:
        for ip in (PEER, EXIT_SITE, STRAY):
            listen(ip, 443, serve_site)
        threading.Thread(target=dns_server, args=("100.100.100.100",), daemon=True).start()
        print("ready", flush=True)
        return signal.pause()
    args = sys.argv[1:]
    minutes = float(args[args.index("--soak") + 1]) if "--soak" in args else 5
    if not args or args[0].startswith("-") or os.geteuid() != 0:
        raise SystemExit(__doc__)
    helper = os.path.abspath(args[0])
    if os.environ.get("VEIL_TEST_NS") != "1":
        os.environ["VEIL_TEST_NS"] = "1"
        ns = ["unshare", "--net", "--mount", "--pid", "--fork", "--mount-proc", "--kill-child"]
        os.execvp(ns[0], [*ns, sys.executable, os.path.abspath(__file__), helper, *args[1:]])
    # A copy of /etc and empty /run, /var/lib: private to this mount namespace.
    work = tempfile.mkdtemp(prefix="veil-netns-")
    sh(f"mount -t tmpfs tmpfs {work} && cp -a /etc {work}/etc && rm -f {work}/etc/resolv.conf")
    with open(f"{work}/etc/resolv.conf", "w") as f:
        f.write(f"nameserver {DNS}\n")
    # Names must come from resolv.conf here, whatever this machine uses.
    with open(f"{work}/etc/nsswitch.conf", "w") as f:
        f.write("passwd: files\ngroup: files\nhosts: files dns\n")
    sh(f"cp {helper} {work}/veil-helper && mount --bind {work}/etc /etc")
    ks.helper, ks.geo = f"{work}/veil-helper", f"{work}/geo"
    os.mkdir(ks.geo)
    sh("mount -t tmpfs tmpfs /run && mount -t tmpfs tmpfs /var/lib && mount -t sysfs sysfs /sys")
    sh("ip link set lo up")
    world_ns = ks.child_ns("sh", "-c", "echo; exec sleep 7200")
    ks.link("eth0", "wan", world_ns, f"{CLIENT}/24", f"{ROUTER}/24")
    ks.link("eth1", "wan1", world_ns, f"{CLIENT2}/24", f"{ROUTER2}/24")
    sh("ip addr flush dev eth1; ip link set eth1 down")
    for ip in (SERVER, VPN_EXIT, SITE, DIRECT, DNS, "77.88.8.8", "8.8.8.8"):
        sh(f"nsenter -t {world_ns} -n ip addr add {ip}/32 dev lo")
    if IPV6:
        inside = f"ip -6 addr add {ROUTER6}/64 dev wan nodad; ip -6 addr add {SITE6}/128 dev lo nodad"
        sh(f"nsenter -t {world_ns} -n sh -c '{inside}'")
        sh(f"ip -6 addr add {CLIENT6}/64 dev eth0 nodad; ip -6 route add default via {ROUTER6}")
    sh(f"ip route add default via {ROUTER}")
    spawn_in_world("--world")
    vpn = spawn_in_world("--vpn")
    ks.log = open(f"{work}/helper.log", "a+")
    ks.daemon = ks.run_helper()
    print(f"veil-helper {status()['version']}")
    try:
        traffic()
        move(block_with_traffic())
        crash()
        other_vpn()
        tailscale()
        restarts()
        requests()
        if minutes > 0:
            soak(minutes)
        ks.log.seek(0)
        text = ks.log.read()
        panics = [line for line in text.splitlines() if "panicked" in line]
        check("no panics in the helper's log", not panics, "; ".join(panics[:3]))
    finally:
        if ks.failures or sys.exc_info()[0]:
            ks.log.seek(0)
            print("---- helper log ----\n" + ks.log.read()[-6000:])
    print(f"{len(ks.failures)} failure(s)" if ks.failures else "all checks passed")
    sys.exit(1 if ks.failures else 0)


if __name__ == "__main__":
    main()
