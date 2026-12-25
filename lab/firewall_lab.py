#!/usr/bin/env python3
"""Compare Lynis with what a firewall really does.

Each scenario gets its own throwaway network namespace, so the firewall of the
machine itself is never touched. In each one we run Lynis, save the firewall
rules, and then try to connect from a second namespace. That last step is the
truth that every tool is compared with.

Linux only. Run as root on a test machine: firewall_lab.py <lynis folder> <output folder> [hostwise]
"""
import json, os, pathlib, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

BASE = """ct state established,related accept
iif lo accept
meta l4proto {{ icmp, ipv6-icmp }} accept
tcp dport 22 accept"""

def nft(family="inet", policy="drop", rules="", extra="", hook="input", flags=""):
    return ("nft", f"table {family} t {{\n{flags}\n{extra}\nchain c {{\n"
            f"type filter hook {hook} priority 0; policy {policy};\n{rules}\n}}\n}}\n")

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
    "trap-return-to-accept": nft(policy="accept", rules="jump more", extra="chain more { return; drop; }"),
}

def run(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=50, **kw)

def must(*cmd, **kw):
    r = run(*cmd, **kw)
    if r.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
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
try: socket.create_connection((sys.argv[1], 8080), timeout=2); print('open')
except OSError: print('blocked')
"""

def scenario(item, lynis, out, hostwise):
    (name, (kind, rules)), n = item[1], item[0]
    a, b = f"hwlab{n}a", f"hwlab{n}b"
    inside = lambda ns, *cmd: ("ip", "netns", "exec", ns, *cmd)
    server = None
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
            return {v: run(*inside(b, sys.executable, "-c", CLIENT, ip)).stdout.strip()
                    for v, ip in (("ipv4", "10.99.0.1"), ("ipv6", "fd99::1"))}

        # With no firewall both must be open, or a later "blocked" proves nothing.
        before = knock()
        if before != {"ipv4": "open", "ipv6": "open"}:
            raise RuntimeError(f"lab network is broken: {before}")

        if kind == "nft":
            must(*inside(a, "nft", "-f", "-"), input=rules)
        else:
            must(*inside(a, "sh", "-ec", rules))
        ruleset = must(*inside(a, "nft", "-j", "list", "ruleset")).stdout

        with tempfile.TemporaryDirectory() as tmp:
            # A private /run lets several copies of Lynis work side by side.
            run(*inside(a, "unshare", "-m", "sh", "-c",
                f"mount -t tmpfs none /run && exec ./lynis audit system --quick --no-colors "
                f"--tests 'FIRE-4502 FIRE-4512' --logfile {tmp}/log --report-file {tmp}/report"), cwd=lynis)
            report = pathlib.Path(tmp, "report").read_text()
        folder = out / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "ruleset.json").write_text(ruleset)
        (folder / "lynis-report.dat").write_text(report)
        truth = knock()
        (folder / "truth.json").write_text(json.dumps(truth) + "\n")
        verdict = "-"
        if hostwise:
            r = must(*inside(a, hostwise, "review", "--json", str(folder / "lynis-report.dat")))
            verdict = next((o["verdict"] for o in json.loads(r.stdout) if o["id"] == "FIRE-4512"), "-")
        return name, truth, "warning[]=FIRE-4512" in report, verdict, None
    except Exception as e:
        return name, {}, None, "-", e
    finally:
        if server:
            server.kill()
        for ns in (a, b):
            run("ip", "netns", "del", ns)

def main():
    if len(sys.argv) not in (3, 4) or os.geteuid() != 0:
        sys.exit(__doc__)
    lynis, out = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
    hostwise = os.path.abspath(sys.argv[3]) if len(sys.argv) == 4 else None
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda i: scenario(i, lynis, out, hostwise), enumerate(SCENARIOS.items())))
    print(f"{'scenario':28} {'IPv4':8} {'IPv6':8} Lynis   Hostwise")
    failed = False
    for name, truth, warned, verdict, error in results:
        safe = error is None and set(truth.values()) == {"blocked"}
        # The worst mistake is calling a real problem a false alarm.
        wrong = (verdict == "likely_false_alarm" and not safe) or (verdict == "confirmed" and safe)
        failed |= error is not None or wrong
        print(f"{name:28} " + (f"ERROR {error}" if error else
              f"{truth['ipv4']:8} {truth['ipv6']:8} {'WARNS' if warned else '-':7} {verdict}{'  <-- WRONG' if wrong else ''}"))
    sys.exit(failed)

if __name__ == "__main__":
    main()
