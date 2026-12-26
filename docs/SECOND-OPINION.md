# Second opinion: the idea and the evidence

## The problem

Lynis warning `FIRE-4512` says "iptables module(s) loaded, but no rules active". Lynis decides this by
counting the rules that the `iptables` command lists, and warns when there are five or fewer. Users have
[reported since 2022](https://github.com/CISOfy/lynis/issues/1262) that it also warns when another
firewall is doing the job.

Counting can also hide a real problem. Rules about forwarded traffic count too, so a few useless rules
push the number above five. Lynis then gives no warning, even if strangers can connect to the computer.

## What Hostwise does differently

It imagines a stranger on the network who connects to this computer on a port nobody opened on purpose,
and follows them through the firewall rules. If a rule *might* apply, it keeps both possibilities. It only gives a firm
answer when every possibility ends the same way.

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | Strangers can get in |
| `LIKELY FALSE ALARM` | Strangers are blocked |
| `CAN'T TELL` | Not sure, so treat the warning as real |
| `PROBLEM NOT IN REPORT` | Lynis gave no warning, but strangers can get in |
| `NO PROBLEM FOUND` | Lynis gave no warning, and strangers are blocked |

## The test

`lab/firewall_lab.py` builds 52 small virtual networks, each with a different firewall. In 13 of
them the rules are made by ufw or firewalld, the tools many people use. It runs the real
Lynis in each one, then tries to connect from outside. That connection attempt is the truth. It also
checks that Hostwise did not change anything.

Results with Lynis 3.1.8 and all of its firewall tests, on Ubuntu 24.04 (26 December 2026). The old
`ip_tables` kernel module was loaded, as it already was when our test machine started. That matters,
because Lynis skips `FIRE-4512` when it finds no sign of iptables, so "Lynis warned" can differ on other
computers:

| Truth | Scenarios | Lynis warned | Hostwise correct | Can't tell | Wrong |
|---|---|---|---|---|---|
| Strangers blocked | 17 | 13 | 17 | 0 | 0 |
| Strangers get in | 35 | 31 | 16 | 19 | 0 |

The same results for ufw 0.36.2 and firewalld 2.1.1 only:

| Truth | Scenarios | Lynis warned | Hostwise correct | Can't tell | Wrong |
|---|---|---|---|---|---|
| Strangers blocked | 5 | 3 | 5 | 0 | 0 |
| Strangers get in | 8 | 5 | 3 | 5 | 0 |

With `ip_tables` loaded, Lynis gave a false alarm for all three protected firewalld firewalls, including
the standard setup. We ran the standard setup again without the module: Lynis skipped the check and gave
no false alarm. The other scenarios were not repeated that way.

Lynis gave no warning when ufw was set to allow all incoming connections. In some of the open scenarios
the opening is deliberate, such as trusting one network, so a missing warning is not always a mistake.

The recorded rules are replayed by `go test` on every system, with and without a warning from Lynis.

**The clearest problem Lynis missed** is `trap-many-useless-rules`. We saw the same on a real Ubuntu machine with
Docker, whose own rules seem to push the count up: Lynis showed "OK" for the rules and "ACTIVE" for the
firewall, although nothing blocked incoming connections. To be fair to Lynis, its screen output does list
the default action of the chain (`ACCEPT`), and every report includes a general reminder to check it.

## Two ways of writing the same rule

Linux firewalls can be set up with `nft` or with `iptables`. Hostwise reads the rules with `nft`, which
hides the details of some rules made with `iptables`. For those it asks `iptables-save`, which prints them
in full. It only combines the two when both list the same number of rules in a chain.

## Limits

- One Lynis test is covered. All other warnings are listed as "not reviewed".
- We wrote the scenarios ourselves. ufw and firewalld were tested on one version of Ubuntu.
  Fedora, where firewalld is standard, has not been tested.
- If anything on the computer redirects connections (a port forward, as Docker uses), firewalld firewalls
  can get `CAN'T TELL`.
- Openings that depend on a range of ports, an address or a named list give `CAN'T TELL`.
- It sees only this computer's firewall, not one in a router or at a cloud provider.
- It needs `sudo`, because Linux shows firewall rules only to an administrator. It still changes nothing.
- It must run on the same computer that made the report, and it looks at the rules as they are now.
