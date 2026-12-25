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

`lab/firewall_lab.py` builds 23 small virtual networks, each with a different firewall. It runs the real
Lynis in each one, then tries to connect from outside. That connection attempt is the truth.
Ten scenarios were chosen before the logic was written, and 13 harder ones afterwards.

Results with Lynis 3.1.8 on Ubuntu 24.04 (25 December 2026). Lynis gave the same warning in all 23:

| Truth | Scenarios | Correct verdict | Can't tell | Wrong |
|---|---|---|---|---|
| Strangers blocked | 8 | 6 | 2 | 0 |
| Strangers get in | 15 | 8 | 7 | 0 |

The recorded rules are replayed by `go test` on every system.

## Limits

- One warning is covered. All others are listed as "not reviewed".
- We wrote the scenarios ourselves. Firewalls made by ufw, firewalld and Docker have not been tested.
- It cannot read some rules made with `iptables`, including the very common "allow replies" rule
  (`conntrack`), so many real computers will get `CAN'T TELL`. This is the next thing to fix.
- It sees only this computer's firewall, not one in a router or at a cloud provider.
- It needs `sudo`, because Linux shows firewall rules only to an administrator. It still changes nothing.
- It must run on the same computer that made the report, and it looks at the rules as they are now.
