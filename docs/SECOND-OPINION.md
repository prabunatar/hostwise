# Second opinion: the idea and the evidence

## The problem

Lynis warning `FIRE-4512` says "iptables module(s) loaded, but no rules active". Lynis decides this by
counting the rules that the `iptables` command lists, and warns when there are five or fewer. Users have
[reported since 2022](https://github.com/CISOfy/lynis/issues/1262) that it also warns when another
firewall is doing the job.

## What Hostwise does differently

It imagines a stranger on the network who tries a port nobody opened on purpose, and follows them
through the firewall rules. If a rule *might* apply, it keeps both possibilities. It only gives a firm
answer when every possibility ends the same way.

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | Strangers can get in |
| `LIKELY FALSE ALARM` | Strangers are blocked |
| `CAN'T TELL` | Not sure, so treat the warning as real |

## The test

`lab/firewall_lab.py` builds 39 small virtual networks, each with a different firewall. It runs the real
Lynis in each one, then tries to connect from outside. That connection attempt is the truth. It also
checks that Hostwise did not change anything.

Results with Lynis 3.1.8 on Ubuntu 24.04 (25 December 2026):

| Truth | Scenarios | Lynis warned | Hostwise correct | Can't tell | Wrong |
|---|---|---|---|---|---|
| Strangers blocked | 12 | 10 | 12 | 0 | 0 |
| Strangers get in | 27 | 26 | 13 | 14 | 0 |

The recorded rules are replayed by `go test` on every system.

**Lynis can also miss a real problem.** In `trap-many-useless-rules`, seven rules about forwarded traffic
push the count above five. Lynis then stays silent, although strangers can connect. `review` only looks
at warnings that are in the report, so it does not catch this yet.

## Two ways of writing the same rule

Linux firewalls can be set up with `nft` or with `iptables`. Hostwise reads the rules with `nft`, which
hides the details of some rules made with `iptables`. For those it asks `iptables-save`, which prints them
in full. It only combines the two when both list the same number of rules in a chain.

## Limits

- One warning is covered. All others are listed as "not reviewed".
- We wrote the scenarios ourselves. Firewalls made by ufw, firewalld and Docker have not been tested.
- Openings that depend on a range of ports, an address or a named list give `CAN'T TELL`.
- It sees only this computer's firewall, not one in a router or at a cloud provider.
- It needs `sudo`, because Linux shows firewall rules only to an administrator. It still changes nothing.
- It must run on the same computer that made the report, and it looks at the rules as they are now.
