#!/usr/bin/env python3
"""Compare Lynis with what a firewall really does.

Each scenario gets its own throwaway network namespace, so the firewall of the
machine itself is never touched. In each one we run Lynis, save the firewall
rules, and then try to get in from a second namespace: with a real connection to
TCP port 8080, and with thousands of knocks on other doors (see doors.py). What
happens then is the truth that every tool is compared with.

Linux only, with Python 3.12 or newer, and with ufw and firewalld installed but not
running. Run as root on a test machine:
firewall_lab.py <lynis folder> <output folder> <hostwise> [scenario ...]
Use - as the Lynis folder to skip Lynis, which is much faster when only Hostwise
changed. The recording for the Go tests is written to firewall-lab.json.
"""
import json, os, pathlib, random, re, signal, socket, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

import doors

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

# A container, made like Docker makes them: it has its own network, and the
# computer passes on everything that arrives at port 8080. These are Docker's rules.
CONTAINER = """unshare -n sleep 60 >/dev/null 2>&1 &
box=$!; sleep 0.2
ip link add docker0 type veth peer name eth0 netns $box
ip addr add 172.17.0.1/16 dev docker0; ip link set docker0 up
inbox() { nsenter -t $box -n "$@"; }
inbox ip addr add 172.17.0.2/16 dev eth0; inbox ip link set eth0 up; inbox ip route add default via 172.17.0.1
nsenter -t $box -n timeout 60 python3 -m http.server 80 >/dev/null 2>&1 &
for try in $(seq 50); do inbox ss -Hltn | grep -q :80 && break; sleep 0.1; done
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -N DOCKER
iptables -t nat -A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
iptables -t nat -A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80
iptables -I FORWARD ! -i docker0 -o docker0 -p tcp -m tcp -d 172.17.0.2/32 --dport 80 -j ACCEPT
iptables -I FORWARD -i docker0 ! -o docker0 -j ACCEPT
"""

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
    "ok-ufw-one-network": ufw("allow from 198.51.100.0/24 to any port 22 proto tcp", "--force enable"),
    "trap-ufw-answers-from-port-53": ufw("allow in proto tcp from any port 53", "--force enable"),
    "ok-firewalld-rich-rule-port": firewalld("--add-rich-rule='rule family=ipv4 source address=10.99.0.0/24 port port=5432 protocol=tcp accept'"),
    "trap-firewalld-like-fedora": firewalld("--add-port=1025-65535/tcp", "--add-port=1025-65535/udp"),
    "trap-firewalld-port-forward": firewalld("--add-forward-port=port=8080:proto=tcp:toport=22"),
    "trap-ufw-with-docker-port": ("tool", ufw("allow 22/tcp", "--force enable")[1] + "\n" + CONTAINER),
    # Rules about who may come in. Added when Hostwise learned to list every door.
    "ok-banned-addresses": ("sh", both("-N banned\n" + STRICT + "-A INPUT -p tcp -m multiport --dports 22 -j banned\n-A INPUT -p tcp --dport 22 -j ACCEPT")[1] +
        "\niptables -A banned -s 198.51.100.7/32 -j REJECT\niptables -A banned -s 203.0.113.0/24 -j REJECT\niptables -A banned -j RETURN"),
    "ok-nft-server": nft(extra="""set blocked { type ipv4_addr; flags interval; elements = { 203.0.113.0/24, 198.51.100.16-198.51.100.31 }; }
set open_ports { type inet_service; flags interval; elements = { 22, 80, 443, 6000-6010 }; }
chain early {
type filter hook prerouting priority -200;
fib saddr . iif oif missing drop
fib daddr . iif type != { local, broadcast, multicast } drop
}""", rules="""ct state vmap { established : accept, related : accept, invalid : drop }
iifname lo accept
meta l4proto { icmp, ipv6-icmp } accept
ip saddr @blocked drop
tcp dport @open_ports accept
ip saddr 10.99.0.0/24 tcp dport 5432 accept
ip saddr . tcp dport { 198.51.100.7 . 9100, 10.99.0.0/28 . 9200-9210 } accept"""),
    "ok-one-of-our-addresses": nft(rules=RULES + "\nip6 daddr fe80::/10 tcp dport 631 accept\nip daddr != 10.99.0.1 accept"),
    "ok-own-port-forward": ("nft", nft(rules=RULES)[1] + "table inet n {\nchain p {\ntype nat hook prerouting priority -100;\ntcp dport 2222 redirect to :22\n}\n}\n"),
    "trap-everyone-but-one-network": nft(rules=RULES + "\nip saddr != 198.51.100.0/24 accept\nip6 saddr != 2001:db8:7::/48 accept"),
    "trap-half-the-world": nft(rules=RULES + "\nip saddr { 0.0.0.0/1, 128.0.0.0/2 } accept\nip6 saddr { 2000::/3, fc00::/7 } accept"),
    "trap-only-far-away": nft(rules=RULES + "\nip saddr 198.51.100.0/24 accept\nip6 saddr 2001:db8:7::/48 accept"),
    # Rules about the port that visitors send from, which they can simply choose.
    "trap-answers-from-port-53": both(STRICT + "-A INPUT -p tcp --sport 53 -j ACCEPT\n-A INPUT -p udp --sport 53 -j ACCEPT"),
    "trap-high-ports-to-high-ports": nft(rules=RULES + "\ntcp sport 1024-65535 tcp dport 1024-65535 accept"),
    # Rules that say less than they seem to. The first two only stop IPv4, and in the
    # second case nft even forgets to say so. The others only apply to port 22.
    "trap-refuses-only-ipv4": nft(policy="accept", rules="meta nfproto ipv4 reject"),
    "trap-resets-only-ipv4": nft(policy="accept", rules="meta nfproto ipv4 meta l4proto tcp reject with tcp reset"),
    "trap-counts-by-port": nft(policy="accept", extra="counter ssh { }", rules='counter name tcp dport map { 22 : "ssh" } drop'),
    "trap-limit-in-a-list": nft(policy="accept", rules="tcp dport { 22-30, 8080 limit rate 1/minute burst 1 packets } drop"),
    # Whoever knocks on port 1234 first gets in everywhere.
    "trap-port-knocking": nft(rules=RULES + "\nip saddr @friends accept\nip6 saddr @friends6 accept\ntcp dport 1234 add @friends { ip saddr }\ntcp dport 1234 add @friends6 { ip6 saddr }",
        extra="set friends { type ipv4_addr; flags dynamic; }\nset friends6 { type ipv6_addr; flags dynamic; }"),
    # Rules about the marks on a message, and rules that apply only now and then.
    "trap-blocks-only-plain-syn": nft(policy="accept", rules="tcp flags == syn drop"),
    "trap-marked-syn": nft(rules=RULES + "\ntcp flags { syn, ack } accept"),
    "trap-iptables-syn": both(STRICT + "-A INPUT -p tcp --syn -j ACCEPT"),
    "ok-only-answers": nft(rules=RULES + "\ntcp flags & (syn | ack) == ack accept\ntcp flags ! syn accept"),
    "trap-blocks-a-few-a-minute": nft(policy="accept", rules="limit rate 3/minute drop"),
    "trap-port-forward": ("nft", nft(rules=RULES)[1] + "table inet n {\nchain p {\ntype nat hook prerouting priority -100;\ntcp dport 8080 redirect to :22\n}\n}\n"),
    "trap-forgets-connections": ("nft", nft(rules=RULES + "\nct state untracked accept")[1] + "table inet r {\nchain p {\ntype filter hook prerouting priority -300;\ntcp dport 8080 notrack\n}\n}\n"),
    "trap-return-to-accept": nft(policy="accept", rules="jump more", extra="chain more { return; drop; }"),
}

def run(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=50, **kw)

def must(*cmd, **kw):
    r = run(*cmd, **kw)
    if r.returncode:
        raise RuntimeError(f"{' '.join(cmd)[:60]}...: {r.stderr.strip()}")
    return r

def serve(namespace):
    """Wait for real connections at ports 22 and 8080, in the network with the firewall."""
    with doors.inside(namespace):
        return [socket.create_server((address, port), family=family)
                for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")) for port in (22, 8080)]

def connect(namespace, address):
    """Make a real connection to port 8080 from the other network."""
    with doors.inside(namespace):
        try:
            socket.create_connection((address, 8080), timeout=1).close()
            return "open"
        except OSError:
            return "blocked"

def connect_networks(a, b):
    """Make two virtual networks with a cable between them. The firewall will be in a."""
    for ns in (a, b):
        must("ip", "netns", "add", ns)
        must("ip", "-n", ns, "link", "set", "lo", "up")
    must("ip", "-n", a, "link", "add", "eth0", "address", "02:00:00:00:00:01", "type", "veth",
         "peer", "name", "eth0", "address", "02:00:00:00:00:02", "netns", b)
    for ns, last in ((a, 1), (b, 2)):
        must("ip", "-n", ns, "link", "set", "eth0", "addrgenmode", "none")
        must("ip", "-n", ns, "link", "set", "eth0", "up")
        must("ip", "-n", ns, "addr", "add", f"10.99.0.{last}/24", "dev", "eth0")
        for address in ("fd99::", "fe80::"):
            must("ip", "-n", ns, "addr", "add", f"{address}{last}/64", "dev", "eth0", "nodad")
    must("ip", "-n", a, "route", "add", "default", "via", "10.99.0.2")
    must("ip", "-n", a, "-6", "route", "add", "default", "via", "fd99::2")
    # Whoever knocks knows the hardware address, so a firewall cannot hide by not
    # answering the question who has it.
    for address in sum(doors.OURS.values(), []):
        must("ip", "-n", b, "neigh", "replace", address, "lladdr", "02:00:00:00:00:01", "dev", "eth0", "nud", "permanent")

def save_rules(namespace):
    """Returns the firewall rules the way Hostwise sees them: from nft and from iptables-save."""
    inside, iptables = ("ip", "netns", "exec", namespace), {}
    for tool, key in (("iptables", "ip"), ("ip6tables", "ip6")):
        iptables[key] = must(*inside, f"{tool}-nft-save").stdout
        if run(*inside, "cat", f"/proc/net/{key}_tables_names").stdout.strip():
            iptables[key + "-legacy"] = must(*inside, f"{tool}-legacy-save").stdout
    nft = must(*inside, "nft", "-j", "list", "ruleset").stdout
    # Recordings must not change by themselves. So leave out the lines that say when this was
    # made, and reset the counters that say how many messages came by.
    iptables = {key: re.sub(r"\[\d+:\d+\]", "[0:0]", re.sub(r"^#.*\n|^\n", "", text, flags=re.M))
                for key, text in iptables.items()}
    return json.loads(re.sub(r'"packets": \d+, "bytes": \d+', '"packets": 0, "bytes": 0', nft)), iptables

def examine(namespace, street, hostwise, report, dice, most=12):
    """Ask Hostwise about the firewall in a network, and check its whole answer by knocking."""
    look = lambda: run("ip", "netns", "exec", namespace, "sh", "-c", "nft -s list ruleset; cat /proc/net/ip*_tables_names").stdout
    before = look()
    ruleset, iptables = save_rules(namespace)
    answer = must("ip", "netns", "exec", namespace, hostwise, "review", "--json", str(report)).stdout
    if look() != before:
        raise RuntimeError("Hostwise changed something, but it must only read")
    opinion = next(o for o in json.loads(answer) if o["id"] == "FIRE-4512")
    text = "\n".join([before, *iptables.values()])
    strangers, ports, ways = doors.choose(text, dice, most)
    knocks = street.knock(strangers, ports, ways)
    said, wrong = doors.compare(opinion["openings"], knocks)
    return {"text": text, "opinion": opinion, "strangers": strangers, "knocks": knocks, "said": said, "wrong": wrong,
            "record": {"doors": doors.summary(strangers, ports, knocks), "ruleset": ruleset, "iptables": iptables}}

def write_recording(path, records):
    """One line for each record, so that changes are easy to see."""
    lines = [f"{json.dumps(name)}: {json.dumps(record, separators=(',', ':'))}" for name, record in records]
    path.write_text("{\n" + ",\n".join(lines) + "\n}\n")

def scenario(item, lynis, out, hostwise):
    (name, (kind, rules)), n = item[1], item[0]
    a, b = f"hwlab{n}a", f"hwlab{n}b"
    inside = lambda ns, *cmd: ("ip", "netns", "exec", ns, *cmd)
    servers, daemon, street = [], None, None
    try:
        connect_networks(a, b)
        servers, street = serve(a), doors.Street(a, b)
        real_connections = lambda: {"ipv4": connect(b, "10.99.0.1"), "ipv6": connect(b, "fd99::1")}

        # With no firewall both must be open, or a later "blocked" proves nothing.
        before = real_connections()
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

        report = f"lynis_version=skipped\nhostname={os.uname().nodename}\n"
        with tempfile.TemporaryDirectory() as tmp:
            # A private /run lets several copies of Lynis work side by side.
            if lynis != "-":
                run(*inside(a, "unshare", "-m", "sh", "-c",
                f"mount -t tmpfs none /run && exec ./lynis audit system --quick --no-colors "
                f"--tests-from-group firewalls --logfile {tmp}/log --report-file {tmp}/report"), cwd=lynis)
                report = pathlib.Path(tmp, "report").read_text()
        folder = out / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "lynis-report.dat").write_text(report)

        # Make a real connection to port 8080, and then knock on all kinds of doors.
        truth = real_connections()
        found = examine(a, street, hostwise, folder / "lynis-report.dat", random.Random(name))
        strangers, knocks, opinion = found["strangers"], found["knocks"], found["opinion"]
        for ip in doors.FAMILIES:
            got_in = [stranger for stranger in strangers[ip] if any(ok for *_, ok in knocks[ip, "tcp", 8080, stranger])]
            # Both ways of testing must agree. Only a container is out of reach of the knocks.
            if truth[ip.lower()] == "open" and doors.STRANGERS[ip][0] not in got_in and "docker" not in name:
                raise RuntimeError("a connection got in where a knock did not, so the knocks are not reliable")
            if got_in:
                truth[ip.lower()] = "open"
        is_safe = set(truth.values()) == {"blocked"}
        if name.startswith("ok-") != is_safe and name.startswith(("ok-", "trap-")):
            raise RuntimeError(f"the scenario does not do what its name says: {truth}")
        about_8080 = [part for ip in doors.FAMILIES for stranger in strangers[ip]
                      for part in doors.claims(opinion["openings"], ip, "tcp", 8080, stranger)]
        return {"name": name, "truth": truth, "warned": "warning[]=FIRE-4512" in report, "verdict": opinion["verdict"],
                "about_8080": doors.strongest(about_8080), **found}
    except Exception as e:
        return {"name": name, "error": e}
    finally:
        for s in servers:
            s.close()
        if street:
            street.close()
        for pid in run("ip", "netns", "pids", a).stdout.split():
            os.kill(int(pid), signal.SIGKILL)  # firewalld and its message bus
        if daemon:
            daemon.wait()
        for ns in (a, b):
            run("ip", "netns", "del", ns)

def main():
    if len(sys.argv) < 4 or os.geteuid() != 0:
        sys.exit(__doc__)
    lynis, out, hostwise = sys.argv[1], pathlib.Path(sys.argv[2]).resolve(), os.path.abspath(sys.argv[3])
    if lynis != "-" and not os.path.isfile(os.path.join(lynis, "lynis")):
        sys.exit(f"there is no Lynis in {lynis}")
    chosen = {name: SCENARIOS[name] for name in sys.argv[4:] or SCENARIOS}
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda i: scenario(i, lynis, out, hostwise), enumerate(chosen.items())))
    for r in results:
        if "error" in r:
            print(f"{r['name']}: ERROR {r['error']}")
    good = [r for r in results if "error" not in r]

    print(f"{'TCP port 8080 is:':32} {'IPv4':8} {'IPv6':8} Lynis  {'Hostwise':10} verdict")
    for r in good:
        print(f"{r['name']:32} {r['truth']['ipv4']:8} {r['truth']['ipv6']:8} {'WARNS' if r['warned'] else '-':6} "
              f"{r['about_8080']:10} {r['verdict']}")
        for mistake in r["wrong"][:3]:
            print(f"    WRONG ({len(r['wrong'])}): {mistake}")
    for truth, title in (("blocked", "strangers blocked"), ("open", "strangers get in")):
        rows = [r for r in good if ("open" if "open" in r["truth"].values() else "blocked") == truth]
        said = {w: sum(r["about_8080"] == w for r in rows) for w in doors.SAID}
        print(f"{title}: {len(rows)}. Lynis warned {sum(r['warned'] for r in rows)}. Hostwise said {said}")
    total = {w: sum(r["said"][w] for r in good) for w in doors.SAID}
    wrong = sum(len(r["wrong"]) for r in good)
    print(f"all doors: {sum(total.values())}. Hostwise said {total}. Wrong: {wrong}")

    write_recording(out / "firewall-lab.json", [(r["name"], {"truth": r["truth"], **r["record"]})
                    for r in sorted(good, key=lambda r: r["name"])])
    sys.exit(wrong > 0 or len(good) < len(results))

if __name__ == "__main__":
    main()
