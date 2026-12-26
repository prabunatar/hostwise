"""Knock on thousands of doors, and compare what happens with what Hostwise said.

Every knock is one small message with a number in it. We build these messages byte
by byte, so they can claim to come from any address. On the other side of the
firewall we listen for everything that gets in, whether or not a program is waiting
at that door. If a number arrives, that knock got past the firewall.
"""
import contextlib, functools, ipaddress, os, random, re, select, socket, struct

FAMILIES = {"IPv4": socket.AF_INET, "IPv6": socket.AF_INET6}
PROTOCOLS = {"tcp": 6, "udp": 17}
# The computer with the firewall has these addresses...
OURS = {"IPv4": ["10.99.0.1"], "IPv6": ["fd99::1", "fe80::1"]}
# ...and these strangers always knock: neighbours first, and then someone far away.
STRANGERS = {"IPv4": ["10.99.0.2", "198.51.100.7"], "IPv6": ["fd99::2", "fe80::2", "2001:db8:7::7"]}
ORDINARY_PORT = 50000  # programs normally send from a high port like this one
# The marks on a TCP message that starts a connection: SYN, or SYN together with
# all the marks that Linux does not mind (PSH, URG, ECE and CWR).
NORMAL, UNUSUAL = 2, 2 | 8 | 32 | 64 | 128

IPV4 = r"\d+\.\d+\.\d+\.\d+(?:/\d+)?(?![.\d])"
IPV6 = r"(?<![\w:])[0-9a-f]*:[0-9a-f]*:[0-9a-f:]*(?:/\d+)?"


@contextlib.contextmanager
def inside(namespace):
    """Everything in this block happens in another virtual network."""
    with open("/proc/thread-self/ns/net") as home, open(f"/run/netns/{namespace}") as there:
        os.setns(there.fileno(), os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(home.fileno(), os.CLONE_NEWNET)


def can_send(ip, address):
    """Linux refuses messages that claim to come from the computer itself or from a group.
    And if we say 0.0.0.0, it fills in our real address."""
    ours = [*OURS[ip], "172.17.0.1"]  # Docker gives the computer that last one
    others = ["10.99.0.255", "255.255.255.255", "0.0.0.0"]
    return not (str(address) in ours + others or address.is_loopback or address.is_multicast)


def choose(rules, dice, most=12):
    """Pick doors and strangers where a mistake would show: right next to every
    number and address in the rules, plus some random doors."""
    rules = re.sub(r"^#.*|\[\d+:\d+\]", "", rules, flags=re.M)  # comments and counters
    strangers = {}
    for ip, pattern in (("IPv4", IPV4), ("IPv6", IPV6)):
        found = set()
        for text in re.findall(pattern, rules):
            with contextlib.suppress(ValueError):
                network = ipaddress.ip_network(text, strict=False)
                if network.version == int(ip[-1]):
                    found |= {int(edge) + step for edge in (network[0], network[-1]) for step in (-1, 0, 1)}
        make = ipaddress.IPv4Address if ip == "IPv4" else ipaddress.IPv6Address
        limit = 2 ** (32 if ip == "IPv4" else 128)
        usable = sorted(str(a) for a in (make(n) for n in found if 0 <= n < limit) if can_send(ip, a))
        extra = [a for a in usable if a not in STRANGERS[ip]]
        strangers[ip] = STRANGERS[ip] + dice.sample(extra, min(most, len(extra)))

    def numbers(text):
        text = re.sub(IPV6, " ", re.sub(IPV4, " ", text))
        near = {int(n) + step for n in re.findall(r"\d+", text) for step in (-1, 0, 1)}
        return {n for n in near if 1 <= n <= 65535}

    ports = numbers(rules) | {1, 22, 53, 80, 443, 8080, 65535} | {dice.randint(1, 65535) for _ in range(8)}
    from_ports = numbers("\n".join(line for line in rules.splitlines() if "sport" in line))
    ways = [(port, NORMAL) for port in (ORDINARY_PORT, *sorted(from_ports - {ORDINARY_PORT}))]
    if "flags" in rules:
        ways.append((ORDINARY_PORT, UNUSUAL))
    return strangers, sorted(ports), ways


def message(number, ip, protocol, source, from_port, marks, to, port):
    addresses = socket.inet_pton(FAMILIES[ip], source) + socket.inet_pton(FAMILIES[ip], to)
    if protocol == "tcp":
        body, at = struct.pack("!HHIIBBHHH", from_port, port, number, 0, 5 << 4, marks, 64240, 0, 0), 16
    else:
        body, at = struct.pack("!HHHHI", from_port, port, 12, 0, number), 6
    # The checksum lets the receiver see that nothing was damaged on the way.
    words = struct.unpack(f"!{(len(addresses) + len(body)) // 2}H", addresses + body)
    total = sum(words) + len(body) + PROTOCOLS[protocol]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    body = body[:at] + struct.pack("!H", ~total & 0xFFFF or 0xFFFF) + body[at + 2:]
    if ip == "IPv4":
        return struct.pack("!BBHHHBBH", 0x45, 0, 0, 0, 0, 64, PROTOCOLS[protocol], 0) + addresses + body
    return struct.pack("!IHBB", 6 << 28, len(body), PROTOCOLS[protocol], 64) + addresses + body


class Street:
    """Two connected virtual networks: visitors leave from one and knock in the other."""

    def __init__(self, firewalled, outside):
        self.listeners, self.senders = {}, {}
        with inside(firewalled):
            for ip, family in FAMILIES.items():
                for protocol, number in PROTOCOLS.items():
                    s = socket.socket(family, socket.SOCK_RAW | socket.SOCK_NONBLOCK, number)
                    s.setsockopt(socket.SOL_SOCKET, 33, 1 << 26)  # 33: a big buffer, so nothing gets lost
                    self.listeners[s] = ip, protocol
        with inside(outside):
            for ip, family in FAMILIES.items():
                self.senders[ip] = socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_RAW)
            self.link = socket.if_nametoindex("eth0")
        self.firewalled = firewalled

    def close(self):
        for s in [*self.listeners, *self.senders.values()]:
            s.close()

    def forget_connections(self):
        """Linux remembers connections for a while. Make it forget them, so every knock is new."""
        with inside(self.firewalled), socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:
            s.sendto(struct.pack("=IHHIIBBH", 20, 1 << 8 | 2, 1 | 4, 1, 0, 0, 0, 0), (0, 0))
            error = struct.unpack("=i", s.recv(100)[16:20])[0]
            if error:
                raise OSError(-error, "could not make Linux forget its connections")

    def listen(self, quiet=0.01):
        """Collect the numbers of all messages that got in, until it is quiet for a while."""
        numbers = set()
        while ready := select.select(self.listeners, [], [], quiet)[0]:
            for s in ready:
                ip, protocol = self.listeners[s]
                with contextlib.suppress(BlockingIOError):
                    while data := s.recv(200):
                        if ip == "IPv4":
                            data = data[(data[0] & 15) * 4:]
                        if protocol == "udp" and len(data) == 12:
                            numbers.add(struct.unpack("!I", data[8:12])[0])
                        elif protocol == "tcp" and data[13] in (NORMAL, UNUSUAL):
                            numbers.add(struct.unpack("!I", data[4:8])[0])
        return numbers

    def knock(self, strangers, ports, ways):
        """Returns {(ip, protocol, port, stranger): [(from_port, marks, to, got in), ...]}."""
        first = random.getrandbits(31)
        knocks = [(ip, protocol, port, stranger, from_port, marks, to)
                  for ip in FAMILIES for protocol in PROTOCOLS for stranger in strangers[ip] for port in ports
                  for to in OURS[ip] for from_port, marks in ways if protocol == "tcp" or marks == NORMAL]
        messages = {first + i: (ip, to, message(first + i, ip, protocol, stranger, from_port, marks, to, port))
                    for i, (ip, protocol, port, stranger, from_port, marks, to) in enumerate(knocks)}
        self.forget_connections()
        self.listen()  # throw away what is left of earlier knocks
        arrived = set()
        for _ in range(3):  # try again if nobody answered, in case a message got lost
            for number in messages.keys() - arrived:
                ip, to, data = messages[number]
                self.senders[ip].sendto(data, (to, 0) if ip == "IPv4" else (to, 0, 0, self.link))
            arrived |= self.listen()
        arrived |= self.listen(0.05)
        doors = {}
        for i, (ip, protocol, port, stranger, *how) in enumerate(knocks):
            doors.setdefault((ip, protocol, port, stranger), []).append((*how, first + i in arrived))
        return doors


# What Hostwise can say about a door, from worst to best for a stranger.
SAID = ["blocked", "forwarded", "unclear", "open"]


def has_port(names, port):
    return any(int(first) <= port <= int(last or first) for first, _, last in (n.partition("-") for n in names))


@functools.lru_cache(None)
def ends(name):
    """The first and last address of "10.0.0.5", "10.0.0.0/8" or "10.0.0.1-10.0.0.9", as numbers."""
    first, _, last = name.partition("-")
    if last:
        return int(ipaddress.ip_address(first)), int(ipaddress.ip_address(last))
    network = ipaddress.ip_network(name)
    return int(network[0]), int(network[-1])


def has_address(names, address):
    number, _ = ends(address)
    return any(first <= number <= last for first, last in map(ends, names))


def claims(openings, ip, protocol, port, stranger):
    """What does Hostwise say about this door? We read its answer like any other program
    would. Each part of the answer can be a way in, and no parts means that it is blocked."""
    return [o for o in openings if o["ip"] == ip and has_port(o[protocol], port)
            and has_address(o["from"], stranger) and not has_address(o.get("except", []), stranger)]


def strongest(parts):
    return max((o["status"] for o in parts), key=SAID.index, default="blocked")


def compare(openings, doors):
    """Checks every single knock against what Hostwise said about it. Returns how often it
    said what about a door, and every claim that is wrong."""
    said, wrong = dict.fromkeys(SAID, 0), []
    for (ip, protocol, port, stranger), attempts in doors.items():
        parts = claims(openings, ip, protocol, port, stranger)
        said[strongest(parts)] += 1
        for from_port, marks, to, got_in in attempts:
            about = [o for o in parts if has_address(o.get("to", OURS[ip]), to)
                     and has_port(o.get("from_ports", ["1-65535"]), from_port)]
            what = strongest(about)
            # A visitor who does something special can fail, unless that is the only way in.
            special = all("from_ports" in o for o in about if o["status"] == what)
            normal = marks == NORMAL and (from_port == ORDINARY_PORT or special)
            if (what == "blocked" and got_in) or (what == "open" and not got_in and normal):
                wrong.append(f"{protocol} {port} from {stranger}, sent from port {from_port} to {to}"
                             f"{'' if marks == NORMAL else ' with unusual marks'}: said {what}, but {got_in=}")
    return said, wrong


def summary(strangers, ports, doors):
    """A short record of what happened, for the Go tests to replay."""
    got_in = {}
    for (ip, protocol, port, stranger), attempts in doors.items():
        if any(ok for *_, ok in attempts):
            got_in.setdefault(f"{ip} {protocol} {stranger}", []).append(port)
    return {"ports": ports, "strangers": strangers, "got_in": got_in}
