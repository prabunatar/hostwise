#!/usr/bin/env python3
"""Compare Lynis with what a firewall really does.

Each scenario gets its own throwaway network namespace, so the firewall of the
machine itself is never touched. In each one we run Lynis, save the firewall
rules, and then try to connect from a second namespace. That last step is the
truth that every tool is compared with.

Linux only, with ufw and firewalld installed but not running. Run as root on a
test machine: firewall_lab.py <lynis folder> <output folder> [hostwise [scenario ...]]
Use - as the Lynis folder to skip Lynis, which is much faster when only Hostwise changed.
"""
import json, os, pathlib, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

BASE = """ct state established,related accept
iif lo accept
meta l4proto {{ icmp, ipv6-icmp }} accept
tcp dport 22 accept"""

def nft(family="inet", policy="drop", rules="", extra="", hook="input", flags=""):
    return ("nft", f"table {family} t {{\n{flags}\n{extra}\nchain c {{\n"
            f"type filter hook {hook} priority 0; policy {policy};\n{rules}\n}}\n}}\n")

def both(rules, kind=""):
    """Apply the same iptables rules to IPv4 and IPv6."""
    return ("sh", "\n".join(f"{tool}{kind} {line}".replace("$icmp", icmp)
            for tool, icmp in (("iptables", "icmp"), ("ip6tables", "ipv6-icmp"))
            for line in rules.splitlines()))

# ufw and firewalld keep settings in these places. Each scenario works on a
# private copy, so the settings of the machine itself never change.
PRIVATE = """mount -t tmpfs none /run
for path in /etc/ufw /etc/default /var/lib/ufw /etc/firewalld; do
  [ -e $path ] || continue
  mkdir -p "/run/copy$(dirname $path)"; cp -a $path /run/copy$path; mount --bind /run/copy$path $path
done
"""

def ufw(*commands):
    return ("tool", PRIVATE + "\n".join(f"ufw {c} >/dev/null" for c in commands))

def firewalld(*options):
    """Start firewalld with its own private message bus. It keeps running until the scenario ends."""
    return ("daemon", PRIVATE + "".join(f"firewall-offline-cmd {o} >/dev/null\n" for o in options) +
            "export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/bus\n"
            "dbus-daemon --session --fork --nopidfile --address=$DBUS_SYSTEM_BUS_ADDRESS\n"
            "exec firewalld --nofork --nopid --log-target console")

# IPv6 needs some ICMP to work at all, so without this a trap would not be open.
STRICT = "-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p $icmp -j ACCEPT\n"
RULES = BASE.replace("{{", "{").replace("}}", "}")
SCENARIOS = {
    # name: how to set the firewall up
    "no-rules": ("nft", ""),
    "nft-default-drop": nft(rules=RULES),
    "nft-final-reject": nft(policy="accept", rules=RULES + "\nreject"),
    "iptables-few-rules": ("sh", "\n".join(f"""{t} -P INPUT DROP
{t} -A INPUT -i lo -j ACCEPT
{t} -A INPUT -p tcp --dport 22 -j ACCEPT""" for t in ("iptables", "ip6tables"))),
    # Traps: rules exist, but strangers can still get in.
    "trap-only-counts": nft(policy="accept", rules="counter"),
    "trap-accepts-everything": nft(rules=RULES + "\naccept"),
    "trap-wide-port-range": nft(rules=RULES + "\ntcp dport 1-65535 accept"),
    "trap-accept-in-other-chain": nft(rules=RULES + "\njump more", extra="chain more { accept; }"),
    "trap-ipv4-only": nft(family="ip", rules="iif lo accept\ntcp dport 22 accept"),
    "trap-switched-off": nft(rules=RULES, flags="flags dormant;"),
    # Harder cases, added after Hostwise's logic was designed.
    "ok-drop-in-other-chain": nft(policy="accept", rules=RULES + "\ngoto rest", extra="chain rest { counter; drop; }"),
    "ok-two-tables": ("nft", "".join(nft(family=f, rules="iif lo accept\ntcp dport { 22, 443 } accept")[1] for f in ("ip", "ip6"))),
    "ok-drop-beats-accept": ("nft", nft(rules=RULES)[1] + nft(policy="accept", rules="accept")[1].replace("table inet t", "table inet u")),
    "ok-iptables-conntrack": ("sh", "\n".join(f"""{t} -P INPUT DROP
{t} -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
{t} -A INPUT -i lo -j ACCEPT""" for t in ("iptables", "ip6tables"))),
    "ok-legacy-iptables": ("sh", "iptables-legacy -P INPUT DROP\nip6tables-legacy -P INPUT DROP"),
    "trap-wrong-direction": nft(hook="output", rules="tcp sport 8080 accept\nmeta l4proto ipv6-icmp accept"),
    "trap-every-port-but-22": nft(rules=RULES + "\ntcp dport != 22 accept"),
    "trap-any-address": nft(rules=RULES + "\nip saddr 0.0.0.0/0 accept\nip6 saddr ::/0 accept"),
    "trap-not-loopback": nft(rules=RULES + '\niifname != "lo" accept'),
    "trap-new-connections": nft(rules=RULES + "\nct state new accept"),
    "trap-named-set": nft(rules=RULES + "\ntcp dport @p accept", extra="set p { type inet_service; elements = { 8080 }; }"),
    "trap-verdict-map": nft(rules="iif lo accept\nmeta l4proto ipv6-icmp accept\ntcp dport vmap { 8080 : accept }"),
    # Ordinary iptables rules. Added after Hostwise learned to read them.
    "ok-iptables-typical": both("""-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -m conntrack --ctstate INVALID -j DROP
-A INPUT -i lo -j ACCEPT
-A INPUT -p $icmp -j ACCEPT
-A INPUT -p tcp -m multiport --dports 22,80,443 -m comment --comment "web -j DROP" -j ACCEPT
-A INPUT -m limit --limit 3/min -j LOG --log-prefix "[BLOCK] "
-A INPUT -j REJECT"""),
    "ok-iptables-many-chains": both("""-P INPUT DROP
-N skip
-N mine
-N not-local
-A INPUT -i lo -j ACCEPT
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -j not-local
-A INPUT -p udp --dport 137 -j skip
-A INPUT -j mine
-A not-local -m addrtype --dst-type LOCAL -j RETURN
-A not-local -m limit --limit 3/min -j LOG
-A not-local -j DROP
-A skip -j DROP
-A mine -p tcp --dport 22 -j ACCEPT"""),
    "ok-legacy-typical": both("""-P INPUT DROP
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT""", "-legacy"),
    "ok-legacy-beats-nft-accept": ("sh", both("-P INPUT DROP", "-legacy")[1] +
        "\nnft add table inet t\nnft 'add chain inet t c { type filter hook input priority 0; policy accept; }'\nnft add rule inet t c accept"),
    "trap-iptables-new-allowed": both(STRICT + "-A INPUT -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT"),
    "trap-iptables-not-invalid": both(STRICT + "-A INPUT -m conntrack ! --ctstate INVALID -j ACCEPT"),
    "trap-iptables-port-range": both(STRICT + "-A INPUT -p tcp --dport 8000:9000 -j ACCEPT"),
    "trap-iptables-multiport-range": both(STRICT + "-A INPUT -p tcp -m multiport --dports 22,1024:65535 -j ACCEPT"),
    "trap-iptables-not-port": both(STRICT + "-A INPUT -p tcp ! --dport 22 -j ACCEPT"),
    "trap-iptables-not-loopback": both(STRICT + "-A INPUT ! -i lo -m comment --comment lo -j ACCEPT"),
    "trap-iptables-comment": both(STRICT + "-A INPUT -m comment --comment \"-i lo -j DROP\" -j ACCEPT"),
    "trap-iptables-unknown-match": both(STRICT + "-A INPUT -m length --length 0:65535 -j ACCEPT"),
    "trap-iptables-accept-in-chain": both("-N mine\n" + STRICT + "-A INPUT -m conntrack --ctstate RELATED -j ACCEPT\n-A INPUT -g mine\n-A mine -p tcp -j ACCEPT"),
    "trap-iptables-ipv4-only": ("sh", both(STRICT + "-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT")[1].split("\nip6tables")[0]),
    "trap-legacy-accepts-everything": both(STRICT + "-A INPUT -m comment --comment oops -j ACCEPT", "-legacy"),
    # Lynis counts rules for forwarded traffic too, so useless rules can silence it.
    "trap-many-useless-rules": both("\n".join(f"-A FORWARD -p tcp --dport {p} -j DROP" for p in range(1, 8))),
    # Firewalls made by the tools that most people use.
    "ok-ufw-default": ufw("allow 22/tcp", "--force enable"),
    "ok-ufw-web-server": ufw("limit 22/tcp", "allow http", "allow https", "deny 25", "--force enable"),
    "trap-ufw-off": ufw("allow 22/tcp"),
    "trap-ufw-allows-by-default": ufw("default allow incoming", "deny 25", "--force enable"),
    "trap-ufw-port-range": ufw("allow 8000:9000/tcp", "--force enable"),
    "trap-ufw-trusts-network": ufw("allow from 10.99.0.0/24", "--force enable"),
    "ok-firewalld-default": firewalld(),
    "ok-firewalld-web-server": firewalld("--add-service=http", "--add-service=https", "--add-port=25/tcp"),
    "ok-firewalld-drop-zone": firewalld("--set-default-zone=drop"),
    "trap-firewalld-trusted-zone": firewalld("--set-default-zone=trusted"),
    "trap-firewalld-port-range": firewalld("--add-port=1025-65535/tcp"),
    "trap-firewalld-trusts-network": firewalld("--zone=trusted --add-source=10.99.0.0/24"),
    "trap-firewalld-rich-rule": firewalld("--add-rich-rule='rule family=ipv4 source address=10.99.0.0/24 accept'"),
    "trap-return-to-accept": nft(policy="accept", rules="jump more", extra="chain more { return; drop; }"),
}

SAYS_SAFE = ("likely_false_alarm", "no_problem")
SAYS_UNSAFE = ("confirmed", "not_in_report")

def run(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=50, **kw)

def must(*cmd, **kw):
    r = run(*cmd, **kw)
    if r.returncode:
        raise RuntimeError(f"{' '.join(cmd)[:60]}...: {r.stderr.strip()}")
    return r

SERVER = """
import socket, threading
def serve(family, address):
    s = socket.create_server((address, 8080), family=family)
    while True: s.accept()[0].close()
threading.Thread(target=serve, args=(socket.AF_INET, '0.0.0.0'), daemon=True).start()
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
s.bind(('::', 8080)); s.listen(); print('ready', flush=True)
while True: s.accept()[0].close()
"""
CLIENT = """
import socket, sys
try: socket.create_connection((sys.argv[1], 8080), timeout=1); print('open')
except OSError: print('blocked')
"""

def scenario(item, lynis, out, hostwise):
    (name, (kind, rules)), n = item[1], item[0]
    a, b = f"hwlab{n}a", f"hwlab{n}b"
    inside = lambda ns, *cmd: ("ip", "netns", "exec", ns, *cmd)
    server = daemon = None
    try:
        for ns in (a, b):
            must("ip", "netns", "add", ns)
            must(*inside(ns, "ip", "link", "set", "lo", "up"))
        must("ip", "-n", a, "link", "add", "eth0", "type", "veth", "peer", "name", "eth0", "netns", b)
        for ns, last in ((a, 1), (b, 2)):
            must(*inside(ns, "ip", "addr", "add", f"10.99.0.{last}/24", "dev", "eth0"))
            must(*inside(ns, "ip", "addr", "add", f"fd99::{last}/64", "dev", "eth0", "nodad"))
            must(*inside(ns, "ip", "link", "set", "eth0", "up"))
        server = subprocess.Popen(inside(a, sys.executable, "-c", SERVER), stdout=subprocess.PIPE, text=True)
        server.stdout.readline()

        def knock():
            with ThreadPoolExecutor(2) as doors:
                answers = doors.map(lambda ip: run(*inside(b, sys.executable, "-c", CLIENT, ip)).stdout.strip(),
                                    ("10.99.0.1", "fd99::1"))
                return dict(zip(("ipv4", "ipv6"), answers))

        # With no firewall both must be open, or a later "blocked" proves nothing.
        before = knock()
        if before != {"ipv4": "open", "ipv6": "open"}:
            raise RuntimeError(f"lab network is broken: {before}")

        if kind == "nft":
            must(*inside(a, "nft", "-f", "-"), input=rules)
        elif kind == "sh":
            must(*inside(a, "sh", "-ec", rules))
        elif kind == "tool":
            must(*inside(a, "unshare", "-m", "sh", "-ec", rules))
        else:
            log = tempfile.TemporaryFile("w+")
            daemon = subprocess.Popen(inside(a, "unshare", "-m", "sh", "-ec", rules),
                                      stdout=log, stderr=log, start_new_session=True)
            last, same = None, 0
            for _ in range(100):  # ready once its rules exist and stay the same
                now = must(*inside(a, "nft", "-s", "list", "ruleset")).stdout
                same = same + 1 if now == last and "filter_INPUT" in now else 0
                last = now
                if same == 5 or daemon.poll() is not None:
                    break
                time.sleep(0.2)
            if same < 5:
                log.seek(0)
                raise RuntimeError(f"firewalld did not start: {log.read()[-600:]}")
        ruleset = must(*inside(a, "nft", "-j", "list", "ruleset")).stdout

        report = f"lynis_version=skipped\nhostname={os.uname().nodename}\n"
        with tempfile.TemporaryDirectory() as tmp:
            # A private /run lets several copies of Lynis work side by side.
            if lynis != "-":
                run(*inside(a, "unshare", "-m", "sh", "-c",
                f"mount -t tmpfs none /run && exec ./lynis audit system --quick --no-colors "
                f"--tests-from-group firewalls --logfile {tmp}/log --report-file {tmp}/report"), cwd=lynis)
                report = pathlib.Path(tmp, "report").read_text()
        saved = {}
        for tool, key in (("iptables", "ip"), ("ip6tables", "ip6")):
            saved[key] = must(*inside(a, f"{tool}-nft-save")).stdout
            if run(*inside(a, "cat", f"/proc/net/{key}_tables_names")).stdout.strip():
                saved[key + "-legacy"] = must(*inside(a, f"{tool}-legacy-save")).stdout
        folder = out / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "ruleset.json").write_text(ruleset)
        (folder / "iptables.json").write_text(json.dumps(saved))
        (folder / "lynis-report.dat").write_text(report)
        truth = knock()
        is_safe = set(truth.values()) == {"blocked"}
        if name.startswith("ok-") != is_safe and name.startswith(("ok-", "trap-")):
            raise RuntimeError(f"the scenario does not do what its name says: {truth}")
        (folder / "truth.json").write_text(json.dumps(truth) + "\n")
        verdict = "-"
        if hostwise:
            everything = ("sh", "-c", "nft -s list ruleset; cat /proc/net/ip*_tables_names")
            before = run(*inside(a, *everything)).stdout
            r = must(*inside(a, hostwise, "review", "--json", str(folder / "lynis-report.dat")))
            if run(*inside(a, *everything)).stdout != before:
                raise RuntimeError("Hostwise changed something, but it must only read")
            verdict = next((o["verdict"] for o in json.loads(r.stdout) if o["id"] == "FIRE-4512"), "-")
        return name, truth, "warning[]=FIRE-4512" in report, verdict, None
    except Exception as e:
        return name, {}, None, "-", e
    finally:
        if server:
            server.kill()
        for pid in run("ip", "netns", "pids", a).stdout.split():
            os.kill(int(pid), signal.SIGKILL)  # firewalld and its message bus
        if daemon:
            daemon.wait()
        for ns in (a, b):
            run("ip", "netns", "del", ns)

def main():
    if len(sys.argv) < 3 or os.geteuid() != 0:
        sys.exit(__doc__)
    lynis, out = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
    if lynis != "-" and not os.path.isfile(os.path.join(lynis, "lynis")):
        sys.exit(f"there is no Lynis in {lynis}")
    hostwise = os.path.abspath(sys.argv[3]) if len(sys.argv) > 3 else None
    chosen = {name: SCENARIOS[name] for name in sys.argv[4:] or SCENARIOS}
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda i: scenario(i, lynis, out, hostwise), enumerate(chosen.items())))
    print(f"{'scenario':28} {'IPv4':8} {'IPv6':8} Lynis   Hostwise")
    failed = False
    for name, truth, warned, verdict, error in results:
        safe = error is None and set(truth.values()) == {"blocked"}
        # The worst mistake is calling a real problem a false alarm.
        wrong = verdict in (SAYS_UNSAFE if safe else SAYS_SAFE)
        failed |= error is not None or wrong
        print(f"{name:28} " + (f"ERROR {error}" if error else
              f"{truth['ipv4']:8} {truth['ipv6']:8} {'WARNS' if warned else '-':7} {verdict}{'  <-- WRONG' if wrong else ''}"))
    for safe, title in ((True, "strangers blocked"), (False, "strangers get in")):
        rows = [(w, v) for _, t, w, v, e in results if not e and (set(t.values()) == {"blocked"}) == safe]
        said = lambda verdicts: sum(v in verdicts for _, v in rows)
        print(f"{title}: {len(rows)}. Lynis warned {sum(w for w, _ in rows)}. Hostwise said "
              f"safe {said(SAYS_SAFE)}, unsafe {said(SAYS_UNSAFE)}, can't tell {said(('cannot_tell',))}")
    sys.exit(failed)

if __name__ == "__main__":
    main()
