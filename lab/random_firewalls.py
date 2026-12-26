#!/usr/bin/env python3
"""Make random firewalls, load them into Linux, and compare Hostwise with what really happens.

People test what they think of. Dice also find the combinations that nobody thought
of. Each firewall mixes conditions and actions at random. Linux then decides about
thousands of knocks (see doors.py), and Hostwise must not get a single one wrong.
It also has to be sure of itself, unless we add a condition that it does not know.

Run as root on a test machine:
random_firewalls.py <output folder> <hostwise> <how many> [first number]
The same number always gives the same firewall. The recording of the first ones for
the Go tests is written to random-firewalls.json.
"""
import os, pathlib, random, re, sys
from concurrent.futures import ProcessPoolExecutor

import doors
from firewall_lab import connect_networks, examine, must, run, write_recording

PORTS = [22, 23, 53, 80, 81, 443, 8080]
NETWORKS = {4: ["10.99.0.2", "10.99.0.0/24", "10.0.0.0/8", "198.51.100.7", "198.51.100.0/24", "0.0.0.0/1", "128.0.0.0/1"],
            6: ["fd99::2", "fd99::/64", "fc00::/7", "2001:db8:7::7", "2001:db8:7::/48", "2000::/3", "fe80::/10"]}
UNKNOWN = {"nft": ['iifname "eth0"', 'iifname != "eth0"', "meta length > 0", "limit rate 1000000/second",
                   "tcp flags == syn", "tcp flags != syn", "tcp flags { syn, ack }", "tcp flags & (syn | psh) == syn",
                   "fib daddr . iif type local", "fib daddr . iif type != local", "meta mark set ip dscp", "meta mark set ip6 dscp",
                   "tcp dport { 22 limit rate 1000000/second, 80, 443 }", "meta nfproto ipv4 meta l4proto tcp reject with tcp reset",
                   "meta nfproto ipv6 tcp dport 22-443 reject with tcp reset", "counter name tcp dport map { 22 : \"a\", 80 : \"b\" }"],
           "iptables": ["-i eth0", "! -i eth0", "-m length --length 1:65535", "-m limit --limit 9000/sec",
                        "-p tcp -m tcp --tcp-flags ALL SYN", "-p tcp -m tcp ! --tcp-flags SYN,URG SYN"]}


class Dice(random.Random):
    def port(self):
        return self.choice(PORTS)

    def ports(self, dash="-"):
        """One port, or a range such as 23-80."""
        first, last = sorted(self.sample(PORTS, 2))
        return self.choice([str(first), f"{first}{dash}{last}"])

    def port_list(self, dash="-"):
        """Several ports and ranges that do not overlap."""
        picked, parts = sorted(self.sample(PORTS, self.randint(2, 5))), []
        while picked:
            first = picked.pop(0)
            parts.append(f"{first}{dash}{picked.pop(0)}" if picked and self.random() < 0.4 else str(first))
        return parts

    def networks(self, version):
        """Two networks that do not overlap."""
        near, far = NETWORKS[version][:3], NETWORKS[version][3:5]
        return [self.choice(near), self.choice(far)]


def nft_condition(d):
    p, n = d.choice(["tcp", "udp"]), d.choice([4, 6])
    ip, no = {4: "ip", 6: "ip6"}[n], d.choice(["", "", "!= "])
    ports, two = "{ " + ", ".join(d.port_list()) + " }", d.networks(n)
    return d.choice([
        f"{p} dport {no}{d.ports()}", f"{p} dport {no}{ports}", f"{p} dport {no}@ports",
        f"{p} dport {d.choice(['<', '<=', '>', '>='])} {d.port()}", f"meta l4proto {{ tcp, udp }} th dport {no}{ports}",
        f"{p} sport {no}{d.ports()}", f"{p} sport {ports}",
        f"{ip} saddr {no}{d.choice(NETWORKS[n])}", f"{ip} saddr {no}{{ {two[0]}, {two[1]} }}", f"{ip} saddr {no}@nets{n}",
        f"ip daddr {no}10.99.0.1", f"ip6 daddr {no}{d.choice(['fe80::/10', 'fd99::1', '2000::/3'])}",
        f"meta l4proto {no}{d.choice(['tcp', 'udp', 'icmp', '{ tcp, udp }'])}", f"ip protocol {no}{p}",
        f"meta nfproto {no}{d.choice(['ipv4', 'ipv6'])}",
        f"ct state {d.choice(['new', 'established,related', 'invalid', '{ new, invalid }', '!= established', '!= { new, invalid }'])}",
        f"tcp flags {d.choice(['syn', '! syn', 'syn / fin,syn,rst,ack', '!= syn / syn,ack', 'syn,ack', '! ack', '& (fin | syn) == fin', '& (fin | psh | urg) == fin'])}",
        f'iifname {no}"lo"', f"fib daddr type {no}{d.choice(['local', 'multicast', '{ local, broadcast }'])}",
        "fib saddr . iif oif missing", "fib saddr . iif oif exists",
        f"{ip} saddr . {p} dport {{ {two[0]} . {d.ports()}, {two[1]} . {d.ports()} }}",
        f"meta l4proto . th dport {{ tcp . {d.ports()}, udp . {d.ports()} }}",
    ])


def nft_firewall(d, unknown):
    chains = ["one", "two"][:d.randint(0, 2)]

    def rule(later, called=False):
        parts = [nft_condition(d) for _ in range(d.choice([0, 1, 1, 1, 2, 2]))]
        if unknown and d.random() < 0.3:
            parts.append(d.choice(UNKNOWN["nft"]))
        ends = ["accept"] * 4 + ["drop"] * 3 + ["continue", "counter"] + ["return"] * called
        ends += ["reject", d.choice(["meta nfproto ipv4 reject", "meta nfproto ipv6 reject", "reject with icmpx type no-route"])]
        ends += [f"{how} {chain}" for chain in later for how in ("jump", "goto")]
        if d.random() < 0.15:
            p, *ports = d.choice(["tcp", "udp"]), *d.port_list()
            choices = [f"{port} : {d.choice([e for e in ends if "reject" not in e and e != "counter"])}" for port in ports]
            return " ".join([*parts, f"{p} dport vmap {{ {', '.join(choices)} }}"])
        return " ".join([*parts, d.choice(ends)])

    def rules(later, called=False):
        return "\n".join(rule(later, called) for _ in range(d.randint(1, 5)))

    def base(name, kind, hook, priority):
        return (f"chain {name} {{\ntype {kind} hook {hook} priority {priority}; policy {d.choice(['accept', 'drop'])};\n"
                f"{rules(chains)}\n}}\n")

    text = "table inet t {\ncounter a { }\ncounter b { }\n" + "".join(f"set nets{n} {{ type ipv{n}_addr; flags interval; elements = {{ {', '.join(d.networks(n))} }}; }}\n" for n in (4, 6))
    text += f"set ports {{ type inet_service; flags interval; elements = {{ {', '.join(d.port_list())} }}; }}\n"
    text += "".join(f"chain {c} {{\n{rules(chains[i + 1:], True)}\n}}\n" for i, c in reversed(list(enumerate(chains))))
    text += base("first", "filter", "input", 0)
    if d.random() < 0.3:
        text += base("second", "filter", "input", d.choice([-5, 5]))
    if d.random() < 0.2:
        text += base("early", "filter", "prerouting", -10)
    if d.random() < 0.15:
        text += f"chain moved {{\ntype nat hook prerouting priority -100;\n{nft_condition(d)} tcp dport {d.port()} redirect to :{d.port()}\n}}\n"
    return text + "}\n"


def iptables_condition(d, n):
    p, no = d.choice(["tcp", "udp"]), d.choice(["", "", "! "])
    ours = {4: "10.99.0.1/32", 6: d.choice(["fe80::/10", "fd99::1/128"])}[n]
    network = d.choice(NETWORKS[n][:5] + ["fc00::/7" if n == 6 else "0.0.0.0/1"])
    return d.choice([
        f"-p {p} -m {p} {no}--dport {d.ports(':')}", f"-p {p} -m multiport {no}--dports {','.join(d.port_list(':'))}",
        f"-p {p} -m {p} {no}--sport {d.ports(':')}", f"{no}-p {p}", f"{no}-s {network}", f"{no}-d {ours}",
        f"-m conntrack {no}--ctstate {d.choice(['NEW', 'RELATED,ESTABLISHED', 'INVALID', 'NEW,INVALID'])}",
        f"-p tcp -m tcp {no}--tcp-flags {d.choice(['SYN,ACK SYN', 'FIN,SYN,RST,ACK SYN', 'ACK NONE', 'SYN,ACK ACK'])}",
        f"{no}-i lo", f"-m addrtype {no}--dst-type LOCAL", '-m comment --comment "-j DROP"', "-m iprange " + no +
        ("--src-range 10.99.0.2-10.200.0.0" if n == 4 else "--src-range fd99::2-fdff::"),
    ])


def iptables_firewall(d, unknown, n):
    chains = ["one", "two"][:d.randint(0, 2)]
    text = f"*filter\n:INPUT {d.choice(['ACCEPT', 'DROP'])} [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n"
    text += "".join(f":{c} - [0:0]\n" for c in chains)
    for i, chain in enumerate(["INPUT", *chains]):
        for _ in range(d.randint(1, 5)):
            parts = [iptables_condition(d, n)] if d.random() < 0.85 else []
            if unknown and d.random() < 0.3:
                parts.append(d.choice(UNKNOWN["iptables"]))
            ends = ["-j ACCEPT"] * 4 + ["-j DROP"] * 3 + ["-j REJECT", "-j MARK --set-mark 1", ""] + ["-j RETURN"] * (i > 0)
            ends += [f"-{how} {c}" for c in chains[i:] for how in "jg"]
            text += " ".join(["-A", chain, *parts, d.choice(ends)]) + "\n"
    return text + "COMMIT\n"


def apply(command, text):
    """Load rules. Some combinations make no sense, so leave out the lines that Linux refuses."""
    lines = text.splitlines()
    for _ in range(30):
        r = run(*command, input="\n".join(lines) + "\n")
        if r.returncode == 0:
            return
        del lines[int(re.search(r"(?::|line:? )(\d+)", r.stderr)[1]) - 1]
    raise RuntimeError(f"{command} keeps refusing this: {r.stderr}")


def load(namespace, number):
    """Set up random firewall number so and so. Returns its kind and whether it has unknown conditions."""
    d = Dice(number)
    kind, unknown = d.choice(["nft", "nft", "iptables", "legacy"]), d.random() < 0.3
    inside = ("ip", "netns", "exec", namespace)
    must(*inside, "nft", "flush", "ruleset")
    for tool in ("iptables", "ip6tables"):
        if run(*inside, "cat", f"/proc/net/{tool.replace('tables', '')}_tables_names").stdout.strip():
            must(*inside, f"{tool}-legacy-restore", input="*filter\n:INPUT ACCEPT\n:FORWARD ACCEPT\n:OUTPUT ACCEPT\nCOMMIT\n")
    if kind == "nft":
        apply((*inside, "nft", "-f", "-"), nft_firewall(d, unknown))
    else:
        how = "legacy" if kind == "legacy" else "nft"
        for tool, n in (("iptables", 4), ("ip6tables", 6)):
            apply((*inside, f"{tool}-{how}-restore"), iptables_firewall(d, unknown, n))
    return kind, unknown


def worker(job):
    w, numbers, out, hostwise = job
    a, b = f"hwdice{w}a", f"hwdice{w}b"
    results, street = [], None
    report = out / f"report-{w}.dat"
    report.write_text(f"lynis_version=skipped\nhostname={os.uname().nodename}\n")
    try:
        connect_networks(a, b)
        street = doors.Street(a, b)
        for number in numbers:
            kind, unknown = load(a, number)
            found = examine(a, street, hostwise, report, random.Random(number), most=6)
            results.append({"number": number, "kind": kind, "unknown": unknown, **found})
    finally:
        if street:
            street.close()
        for ns in (a, b):
            run("ip", "netns", "del", ns)
    return results


def main():
    if len(sys.argv) < 4 or os.geteuid() != 0:
        sys.exit(__doc__)
    out, hostwise, many = pathlib.Path(sys.argv[1]).resolve(), os.path.abspath(sys.argv[2]), int(sys.argv[3])
    first = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    out.mkdir(parents=True, exist_ok=True)
    workers = max(2, os.cpu_count())
    with ProcessPoolExecutor(workers) as pool:
        jobs = [(w, range(first + w, first + many, workers), out, hostwise) for w in range(workers)]
        results = sorted(sum(pool.map(worker, jobs), []), key=lambda r: r["number"])
    bad = [r for r in results if r["wrong"]]
    vague = [r for r in results if r["said"]["unclear"] and not r["unknown"]]
    for r in bad[:3] + vague[:3]:
        print(f"--- firewall {r['number']} ({r['kind']}): {r['wrong'][:3] or 'not sure, without a reason'}\n{r['text']}")
    print("wrong:", *(r["number"] for r in bad), "| not sure:", *(r["number"] for r in vague))
    for kind in ("nft", "iptables", "legacy"):
        rows = [r for r in results if r["kind"] == kind]
        said = {w: sum(r["said"][w] for r in rows) for w in doors.SAID}
        print(f"{kind}: {len(rows)} firewalls, {sum(said.values())} doors. Hostwise said {said}")
    print(f"firewalls with a wrong answer: {len(bad)}. Not sure without a reason: {len(vague)}")
    write_recording(out / "random-firewalls.json", [(f"{r['kind']}-{r['number']}", r["record"]) for r in results[:60]])
    sys.exit(bool(bad or vague))


if __name__ == "__main__":
    main()
