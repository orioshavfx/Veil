#!/usr/bin/env python3
"""Runs the real veil-helper against a small fake internet and checks what its kill switch lets through.

    cargo build -p veil-helper
    sudo python3 app/linux-kit/killswitch-netns-test.py target/debug/veil-helper

Everything happens in new network, mount and process namespaces that vanish with the test: the machine's own
network, firewall, /etc and /run are not touched. Needs root, iproute2, nftables and /dev/net/tun. No VPN server
is involved: the tunnel stays on standby, so this checks the block, not the traffic inside the tunnel.
"""

import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

NAME = "vpn.example"
SERVER, SERVER2 = "203.0.113.10", "203.0.113.11"
SITE = "198.51.100.20"
DIRECT = "198.51.100.30"  # has a "direct" rule
DNS, GITHUB = "1.1.1.1", "140.82.112.3"
ROUTER, CLIENT = "192.168.77.1", "192.168.77.2"
GUEST = "10.99.0.2"
SOCK = "/run/dev.veil.helper.sock"
CACHE = "/var/lib/veil-helper/killswitch.json"
SO_BINDTODEVICE = 25
failures = []


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise SystemExit(f"{cmd}: {r.stderr.strip()}")
    return r.stdout


def check(what, ok, detail=""):
    print(f"  {'ok  ' if ok else 'FAIL'} {what}{'' if ok or not detail else f'  ({detail})'}", flush=True)
    if not ok:
        failures.append(what)


# ---- the fake internet (runs in its own network namespace) --------------------------------------------


def world():
    """Every address answers TCP on 80 and 443 with one line; the DNS servers know a few names."""
    answers = {"addr": SERVER}

    def tcp(ip, port):
        s = socket.create_server((ip, port))
        while True:
            c, _ = s.accept()
            try:
                c.sendall(f"hello from {ip}\n".encode())
            except OSError:
                pass
            c.close()

    def dns(ip):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((ip, 53))
        while True:
            q, peer = s.recvfrom(1500)
            labels, i = [], 12
            while q[i]:
                labels.append(q[i + 1 : i + 1 + q[i]].decode())
                i += q[i] + 1
            name, qtype = ".".join(labels), struct.unpack("!H", q[i + 1 : i + 3])[0]
            if name == "switch.test":  # the test moves the server to its second address
                answers["addr"] = SERVER2
            known = {NAME: answers["addr"]}.get(name, GITHUB if "github" in name else SITE)
            question, body = q[12 : i + 5], b""
            if qtype == 1:
                body = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(known)
            s.sendto(q[:2] + struct.pack("!HHHHH", 0x8180, 1, int(qtype == 1), 0, 0) + question + body, peer)

    for ip in (ROUTER, SERVER, SERVER2, SITE, DIRECT, GITHUB):
        for port in (80, 443):
            threading.Thread(target=tcp, args=(ip, port), daemon=True).start()
    for ip in (DNS, "77.88.8.8", "8.8.8.8", ROUTER):
        threading.Thread(target=dns, args=(ip,), daemon=True).start()
    print("ready", flush=True)
    signal.pause()


# ---- probes ----------------------------------------------------------------------------------------------


def probe(kind, ip, port, uid, device):
    """In a child, so that it can drop root: exit code 0 when the peer answered."""
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            if uid:
                os.setgroups([])
                os.setgid(uid)
                os.setuid(uid)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
            if device:
                s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, device.encode())
            s.settimeout(1.5)
            s.connect((ip, port))
            if kind == "dns":
                s.send(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01")
            if s.recv(100):
                code = 0
        except OSError:
            pass
        os._exit(code)
    return os.waitpid(pid, 0)[1] == 0


def tcp(ip, uid=65534, device="eth0", port=443):
    return probe("tcp", ip, port, uid, device)


def dns(ip, uid=65534, device="eth0"):
    return probe("dns", ip, 53, uid, device)


def name_address():
    """What the system's resolver answers, or None."""
    code = "import socket; print(socket.gethostbyname('site.test'))"
    return subprocess.run(["python3", "-c", code], capture_output=True, text=True).stdout.strip() or None


def guest(ip):
    """A machine behind this one (a container, say) asks for a site."""
    code = f"import socket; s=socket.create_connection(('{ip}',443),1.5); s.settimeout(1.5); exit(0 if s.recv(9) else 1)"
    return subprocess.run(["nsenter", "-t", str(guest_ns), "-n", "python3", "-c", code], capture_output=True).returncode == 0


def move_server():
    """The server's name gets its second address (see `world`)."""
    code = f"""import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(bytes(12)+b'\\x06switch\\x04test\\x00\\x00\\x01\\x00\\x01', ('{DNS}',53)); s.recv(99)"""
    subprocess.run(["nsenter", "-t", str(world_ns), "-n", "python3", "-c", code], check=True)


# ---- the helper -----------------------------------------------------------------------------------------------


def ask(req):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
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
    return ask({"cmd": "status"})


def wait(what, cond, seconds):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if cond():
                return check(what, True)
        except OSError:
            pass
        time.sleep(0.2)
    check(what, False, f"not within {seconds} s")


def server(host=NAME):
    return {
        "address": host,
        "port": 443,
        "protocol": {"type": "trojan", "password": "test"},
        "transport": {"type": "tcp"},
        "security": {"type": "tls", "sni": host, "alpn": [], "fingerprint": None, "insecure": False},
    }


def start(killswitch=True):
    """Starts a session on standby from a process of its own, which stands for the app. Returns that process."""
    req = {
        "cmd": "start",
        "server": server(),
        "routing": {"rules": [{"action": "direct", "ip": ["geoip:private", DIRECT]}], "final": "proxy"},
        "geo_dir": geo,
        "mixed_port": 23080,
        "routes": "all",
        "standby": True,
        "killswitch": killswitch,
    }
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.write(w, json.dumps(ask(req)).encode())
        os.close(w)
        while True:
            time.sleep(60)
    os.close(w)
    answer = json.loads(os.read(r, 65536) or b"{}")
    os.close(r)
    check(f"start (kill switch {'on' if killswitch else 'off'})", answer.get("result") == "ok", str(answer))
    return pid


def end(pid):
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)


def run_helper():
    p = subprocess.Popen([helper, "--uid", "0"], stderr=log, stdout=log)
    for _ in range(100):
        try:
            status()
            return p
        except OSError:
            time.sleep(0.05)
    raise SystemExit("the helper does not answer")


def table():
    return sh("nft --stateless list table inet veil 2>/dev/null", check=False)


def reboot():
    """What a restart leaves: no helper, no rules, the files. Then the boot unit's command."""
    global daemon
    daemon.kill()
    daemon.wait()
    sh("nft flush ruleset")
    boot = subprocess.run([helper, "--boot-block"], stderr=log)
    check("the boot unit's command succeeds", boot.returncode == 0)


def expect_blocked(phase):
    check(f"{phase}: a program cannot reach the internet past the tunnel", not tcp(SITE))
    check(f"{phase}: nor the internet through the default route", not tcp(SITE, device=None))
    check(f"{phase}: nor a public DNS server", not dns(DNS))
    check(f"{phase}: nor can a guest behind this machine", not guest(SITE))
    check(f"{phase}: the local network answers", tcp(ROUTER, port=80))
    check(f"{phase}: the VPN server answers", tcp(SERVER))


def test():
    global daemon, geo
    print("No kill switch")
    check("a program reaches the internet, DNS and the local network", tcp(SITE) and dns(DNS) and tcp(ROUTER, port=80))
    check("a guest reaches the internet", guest(SITE))
    before = (sh("ip route"), open("/etc/resolv.conf").read())
    app = start(killswitch=False)
    check("no rules are loaded", table() == "" and status()["block"] == "off")
    check("the tunnel carries a site with a 'direct' rule", tcp(DIRECT, device=None))
    check("names get the tunnel's own addresses", str(name_address()).startswith("198.18."), str(name_address()))
    ask({"cmd": "stop"})
    check("stop puts routes and DNS back", (sh("ip route"), open("/etc/resolv.conf").read()) == before)
    end(app)

    print("Session (standby)")
    app = start()
    s = status()
    check("the helper reports a session", s["block"] == "session" and s["running"] and s["standby"], str(s))
    check("the server's name was resolved by the helper", s["endpoints"] == [f"{SERVER}:443"], str(s["endpoints"]))
    expect_blocked("session")
    check("session: a site with a 'direct' rule opens through the tunnel, not past it",
          tcp(DIRECT, device=None) and not tcp(DIRECT))
    check("session: root's own traffic goes direct (documented)", tcp(SITE, uid=0))
    sh("nft delete table inet veil")
    wait("the watchdog restores deleted rules", lambda: "veil:session" in table() and not tcp(SITE), 8)
    sh("nft flush ruleset")
    wait("and rules flushed by another firewall", lambda: "veil:session" in table(), 8)

    print("Held")
    end(app)
    wait("the app dies: the tunnel ends, the block stays", lambda: status()["block"] == "held" and not status()["running"], 8)
    expect_blocked("held")
    check("held: the helper can still ask for names", dns(DNS, uid=0))
    check("held: root cannot reach anything else", not tcp(SITE, uid=0))
    check("held: GitHub is closed", not tcp(GITHUB, uid=0))
    check("direct updates on", ask({"cmd": "github_direct", "on": True})["result"] == "ok")
    check("held: GitHub is open to root only", tcp(GITHUB, uid=0) and not tcp(GITHUB))
    check("direct updates off", ask({"cmd": "github_direct", "on": False})["result"] == "ok")
    check("held: GitHub is closed again", not tcp(GITHUB, uid=0))
    daemon.kill()
    daemon.wait()
    check("the helper is killed: the block stays", not tcp(SITE))
    daemon = run_helper()
    check("a new helper keeps it as held", status()["block"] == "held")
    expect_blocked("held again")

    print("Release")
    app = start()
    check("release answers", ask({"cmd": "release"})["result"] == "ok")
    check("quit with 'keep the block': held, no tunnel", status()["block"] == "held" and not status()["running"])
    end(app)

    print("Block after reboot")
    app_file = os.path.join(geo, "Veil.AppImage")
    open(app_file, "w").close()
    r = ask({"cmd": "persist", "armed": True, "server": server(), "bundle": app_file})
    check("arming answers", r["result"] == "ok" and status()["persist_armed"], str(r))
    check("only addresses are saved", NAME not in open(CACHE).read() and os.stat(CACHE).st_mode & 0o777 == 0o600)
    reboot()
    check("boot rules are loaded before the helper runs", "veil:boot" in table())
    expect_blocked("boot")
    check("boot: not even root asks for names", not dns(DNS, uid=0))
    daemon = run_helper()
    check("the helper adopts the boot block", status()["block"] == "boot")
    move_server()
    app = start()
    s = status()
    check("a start from boot dials the saved address", s["block"] == "session" and s["endpoints_source"] == "saved", str(s))
    wait("and moves to the server's new address a little later", lambda: status()["endpoints"] == [f"{SERVER2}:443"], 20)
    check("the rules follow: the new address answers, the old one does not", tcp(SERVER2) and not tcp(SERVER))

    print("Off")
    check("stop answers", ask({"cmd": "stop"})["result"] == "ok")
    end(app)
    check("the internet is back", tcp(SITE) and dns(DNS) and guest(SITE) and table() == "" and status()["block"] == "off")

    print("Boot without the app, and with a broken cache")
    os.remove(app_file)
    reboot()
    check("the app was removed: nothing is blocked, the cache is gone", tcp(SITE) and not os.path.exists(CACHE))
    with open(CACHE, "w") as f:
        f.write("{")
    os.chmod(CACHE, 0o600)
    reboot()
    check("a broken cache blocks everything", not tcp(SITE) and not tcp(SERVER) and not dns(DNS, uid=0))
    check("but not the local network", tcp(ROUTER, port=80))
    daemon = run_helper()
    check("a disarmed cache lets a stop open the network", ask({"cmd": "persist", "armed": False})["result"] == "ok")
    ask({"cmd": "stop"})
    check("the internet is back again", tcp(SITE))
    daemon.terminate()
    check("the helper ends on request", daemon.wait(timeout=10) == 0)


# ---- namespaces ---------------------------------------------------------------------------------------------------


def child_ns(*args):
    p = subprocess.Popen(["unshare", "--net", *args], stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    return p.pid


def link(name, peer, ns, addr, peer_addr):
    sh(f"ip link add {name} type veth peer name {peer} netns {ns}")
    sh(f"ip addr add {addr} dev {name}; ip link set {name} up")
    sh(f"nsenter -t {ns} -n sh -c 'ip addr add {peer_addr} dev {peer}; ip link set {peer} up; ip link set lo up'")


def main():
    global helper, log, daemon, geo, guest_ns, world_ns
    if sys.argv[1:2] == ["--world"]:
        return world()
    if len(sys.argv) != 2 or os.geteuid() != 0:
        raise SystemExit(__doc__)
    helper = os.path.abspath(sys.argv[1])
    if os.environ.get("VEIL_TEST_NS") != "1":
        os.environ["VEIL_TEST_NS"] = "1"
        ns = ["unshare", "--net", "--mount", "--pid", "--fork", "--mount-proc", "--kill-child"]
        os.execvp(ns[0], [*ns, sys.executable, os.path.abspath(__file__), helper])
    # A copy of /etc and empty /run, /var/lib: private to this mount namespace.
    work = tempfile.mkdtemp(prefix="veil-netns-")
    sh(f"mount -t tmpfs tmpfs {work} && cp -a /etc {work}/etc && rm -f {work}/etc/resolv.conf")
    with open(f"{work}/etc/resolv.conf", "w") as f:
        f.write(f"nameserver {DNS}\n")
    sh(f"cp {helper} {work}/veil-helper && mount --bind {work}/etc /etc")
    helper = f"{work}/veil-helper"
    geo = f"{work}/geo"
    os.mkdir(geo)
    sh("mount -t tmpfs tmpfs /run && mount -t tmpfs tmpfs /var/lib && mount -t sysfs sysfs /sys")
    sh("ip link set lo up; sysctl -qw net.ipv4.ip_forward=1")
    world_ns = child_ns("sh", "-c", "echo; exec sleep 3600")
    link("eth0", "wan", world_ns, f"{CLIENT}/24", f"{ROUTER}/24")
    for ip in (SERVER, SERVER2, SITE, DIRECT, DNS, GITHUB, "77.88.8.8", "8.8.8.8"):
        sh(f"nsenter -t {world_ns} -n ip addr add {ip}/32 dev lo")
    sh(f"nsenter -t {world_ns} -n ip route add 10.99.0.0/24 via {CLIENT}")
    sh(f"ip route add default via {ROUTER}")
    guest_ns = child_ns("sh", "-c", "echo; exec sleep 3600")
    link("guest0", "lan0", guest_ns, "10.99.0.1/24", f"{GUEST}/24")
    sh(f"nsenter -t {guest_ns} -n ip route add default via 10.99.0.1")
    net = subprocess.Popen(
        ["nsenter", "-t", str(world_ns), "-n", sys.executable, os.path.abspath(__file__), "--world"],
        stdout=subprocess.PIPE, text=True,
    )
    net.stdout.readline()
    log = open(f"{work}/helper.log", "a+")
    daemon = run_helper()
    try:
        test()
    finally:
        if failures or sys.exc_info()[0]:
            log.seek(0)
            print("---- helper log ----\n" + log.read()[-6000:])
    print(f"{len(failures)} failure(s)" if failures else "all checks passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
