# Second opinion: the idea and the evidence

## The problem

Lynis warning `FIRE-4512` says "iptables module(s) loaded, but no rules active". Lynis decides this by
counting the rules that the `iptables` command lists, and warns when there are five or fewer. Users have
[reported since 2022](https://github.com/CISOfy/lynis/issues/1262) that it also warns when another
firewall is doing the job.

Counting can also hide a real problem. Rules about forwarded traffic count too, so a few useless rules
push the number above five. Lynis then gives no warning, even if strangers can connect to the computer.

## What Hostwise does differently

It does not count rules. It imagines strangers who knock on the doors of this computer, and follows
each of them through the rules. A door is a **port**: a number that a program can listen on. There are
65,535 for each of two kinds of messages, TCP and UDP. Hostwise covers all of them, for every address
that a stranger can come from. [How it works](HOW-IT-WORKS.md#how-the-second-opinion-works) explains how
that is possible in a fraction of a second.

If a rule *might* apply, Hostwise keeps both possibilities. It only gives a firm answer when every
possibility ends the same way. Then it says which doors are open, and to whom:

```text
OPEN ON PURPOSE?  FIRE-4512
  Lynis said: iptables module(s) loaded, but no rules active
  Hostwise:   The firewall works, but check that these openings are meant to be there.
    - IPv4 and IPv6: anyone can connect to TCP 8000-9000
    - IPv4 and IPv6: everything else is blocked
```

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | Strangers can get in at most doors |
| `LIKELY FALSE ALARM` | Strangers are blocked, except at a few doors. Hostwise lists them |
| `OPEN ON PURPOSE?` | The firewall works, but more than 100 doors are open to everyone or to one network, or a port forward leads around the rules. Only you know whether that is right |
| `CAN'T TELL` | Not sure, so treat the warning as real |
| `PROBLEM NOT IN REPORT` | Lynis gave no warning, but strangers can get in at most doors |
| `NO PROBLEM FOUND` | Lynis gave no warning, and strangers are blocked, except at the doors it lists |

With `--json`, other programs can read the same list under `openings`.

## Openings that are easy to miss

- **"Let in everything sent from port 53."** This is meant for answers from the internet's address book,
  DNS. But visitors choose the port they send from, so anyone can get in everywhere this way.
- **Containers.** When Docker opens a port, visitors go there before the normal rules are even read. ufw
  may say that the port is closed, and it is still open.
- **Rules for IPv4 only.** Most computers also have an IPv6 address, which needs rules of its own.
- **"Refuse with an IPv4 message."** A rule that ends in `reject with icmp port-unreachable` refuses
  only IPv4 visitors, even if nothing else in the rule says so.

## The test

What a firewall really does is easy to find out: knock on its doors. So we compared every answer with a
real Linux firewall, on Ubuntu 24.04 with Linux 6.8 and nft 1.0.9, on 26 December 2026.

### Compared with Lynis

`lab/firewall_lab.py` builds 79 small virtual networks, each with a different firewall. In 19 of them
the rules are made by ufw or firewalld, the tools many people use. It runs the real Lynis in each one,
and then tries to connect to one door from outside. That attempt is the truth. It also checks that
Hostwise did not change anything.

Results with Lynis 3.1.8 and all of its firewall tests:

| Truth | Networks | Lynis warned | Hostwise right | Can't tell | Wrong |
|---|---|---|---|---|---|
| Strangers blocked | 24 | 18 | 24 | 0 | 0 |
| Strangers get in | 55 | 49 | 46 | 9 | 0 |

The same results for ufw 0.36.2 and firewalld 2.1.1 only:

| Truth | Networks | Lynis warned | Hostwise right | Can't tell | Wrong |
|---|---|---|---|---|---|
| Strangers blocked | 7 | 4 | 7 | 0 | 0 |
| Strangers get in | 12 | 7 | 12 | 0 | 0 |

"Right" includes three port forwards, two of them in the second table. Hostwise names that door, and asks
you to check by hand where it leads.

An earlier version of Hostwise could only say "can't tell" about 19 of the first 35 firewalls that let
strangers in. For those same 35, that is now 2.

The old `ip_tables` kernel module was loaded, as it already was when our test machine started. That
matters, because Lynis skips `FIRE-4512` when it finds no sign of iptables, so "Lynis warned" can differ
on other computers. With the module, Lynis gave a false alarm for all four protected firewalld
firewalls, including the standard setup. We ran the standard setup again without it: Lynis skipped the
check and gave no false alarm. The other scenarios were not repeated that way.

Lynis gave no warning when ufw was set to allow all incoming connections. In some of the open scenarios
the opening is deliberate, such as trusting one network, so a missing warning is not always a mistake.

### Every answer, not just one door

Hostwise says something about every door, so we also knock on thousands of others (`lab/doors.py`). The
strangers come from many addresses, and also try unusual things, such as sending from port 53. We pick
the doors and addresses right next to every number in the rules, because that is where mistakes hide.

| Firewalls | Made by | Doors tried | Wrong answers |
|---|---|---|---|
| The 79 above | hand | 41,782 | 0 |
| 140 small ones, to try one kind of rule at a time | hand, `lab/nft_rules.py` | 28,262 | 0 |
| 1,500 random ones | dice, `lab/random_firewalls.py` | 1,178,382 | 0 |

A wrong answer is a door called blocked where any knock got in, or a door called open where the simplest
way in did not work. Hostwise can also list a second, more unusual way through the same door, such as
sending from port 53. That one may fail for a stranger who does not need it, and we do not count that as
wrong. Here, the same door counts once for each stranger who knocks on it.

The dice earned their place. While we wrote this version they found mistakes that nobody had thought of,
such as the "IPv4 message" above. All of those are fixed.

### Nonsense

What if a future version of nft writes something that Hostwise has never seen? The Go tests replace
words in the recorded rules by nonsense, in thousands of ways. Hostwise may become less sure, but it must
never call a door blocked that was not blocked before.

`go test` replays all recorded firewalls on every system, with and without a warning from Lynis. So you
do not need Linux, or a lab, to work on Hostwise.

### The clearest problem that Lynis missed

That is `trap-many-useless-rules`. We saw the same on a real Ubuntu machine with Docker, whose own rules
seem to push the count up: Lynis showed "OK" for the rules and "ACTIVE" for the firewall, although
nothing blocked incoming connections. To be fair to Lynis, its screen output does list
the default action of the chain (`ACCEPT`), and every report includes a general reminder to check it.

## Two ways of writing the same rule

Linux firewalls can be set up with `nft` or with `iptables`. Hostwise reads the rules with `nft`, which
hides the details of some rules made with `iptables`. For those it asks `iptables-save`, which prints them
in full. It only combines the two when both list the same number of rules in a chain.

## Limits

- One Lynis test is covered. All other warnings are listed as "not reviewed".
- Some rules still give an unclear answer: those about a network card by its name, those that apply only
  some of the time (such as three visitors a minute), lists that change by themselves, and anything that
  Hostwise does not know. It then says which doors that is about.
- The nft program does not always print everything. For a rule that ends in `reject with tcp reset` it can
  leave out that the rule is about IPv4 only. Hostwise knows this case and says that it is not sure.
- An open door only leads somewhere if a program is listening there. Hostwise does not look at that yet.
- It does not look at messages that are sent to a whole group of computers at once.
- We wrote the scenarios ourselves. ufw and firewalld were tested on one version of Ubuntu.
  Fedora, where firewalld is standard, has not been tested.
- It sees only this computer's firewall, not one in a router or at a cloud provider.
- It needs `sudo`, because Linux shows firewall rules only to an administrator. It still changes nothing.
- It must run on the same computer that made the report, and it looks at the rules as they are now.
