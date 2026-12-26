# Hostwise

**Is this computer set up safely?** Hostwise checks Windows, macOS and Linux with one free program,
and explains every problem in plain English.

```text
FAIL     Firewall should be on  [firewall, high]
         Found: macos.firewall = off
         Why:   A firewall is a guard at the door. It blocks other devices on
                the network, such as strangers on cafe Wi-Fi, from connecting to
                programs on this computer.
         Fix:   Open System Settings > Network > Firewall and turn it on.

PASS     Disk encryption should be on  [disk-encryption, high]

Score: 83/100
```

- **Read-only.** It never changes your settings.
- **Private.** It sends nothing over the internet, and reports leave out your computer name and username.
- **Honest.** If it cannot tell, it says `UNKNOWN` instead of guessing.
- **Easy to extend.** A check is a short text file. You do not need to be a programmer to add one.

> **Status: early version.** The macOS and Linux (Ubuntu 24.04) results have been compared with real
> machines. The Windows version builds, but nobody has compared its results with a real Windows
> computer yet. If you can help with that, please open an issue.

## Try it

There are no ready-made downloads yet. For now, install [Go](https://go.dev/dl/), download this
repository, and run this in its folder:

```bash
go run . scan
```

To make a program you can copy to another computer, run `go build`. That creates `hostwise`
(`hostwise.exe` on Windows).

## Commands

| Command | What it does |
|---|---|
| `hostwise scan` | Check this computer |
| `hostwise list` | Show every check |
| `hostwise explain firewall` | Explain one check and its fix |
| `hostwise review report.dat` | Double-check a Lynis report made on this computer (Linux, prototype) |
| `hostwise facts` | Show the lookups a check file can use |
| `hostwise validate my-checks` | Look for mistakes in your own check files |

## For teams

```bash
# Stop a pipeline if a high-severity check fails or cannot be read
hostwise scan --fail-on high --strict

# A report for other programs to read
hostwise scan --format json > report.json

# A server that needs SSH, plus your company's own checks
hostwise scan --skip remote-login --checks ./company-checks
```

Exit codes: `0` finished, `1` the `--fail-on` limit was reached, `2` Hostwise could not run properly.

## Second opinion on Lynis (prototype)

Security tools sometimes warn about problems that are not there, and sometimes miss real ones. `review`
reads a [Lynis](https://github.com/CISOfy/lynis) report and checks the firewall again in a different way:

```bash
sudo hostwise review /var/log/lynis-report.dat
```

```text
LIKELY FALSE ALARM  FIRE-4512
  Lynis said: iptables module(s) loaded, but no rules active
  Hostwise:   The firewall blocks unexpected connections. Lynis only counted iptables rules.
    - IPv4 and IPv6: anyone can connect to TCP 22
    - IPv4 and IPv6: everything else is blocked
```

It lists every open door (port) and who can use it. If a working firewall has a large opening, it asks
whether that is on purpose:

```text
OPEN ON PURPOSE?  FIRE-4512
  Lynis said: iptables module(s) loaded, but no rules active
  Hostwise:   The firewall works, but check that these openings are meant to be there.
    - IPv4 and IPv6: anyone can connect to TCP 8000-9000
    - IPv4 and IPv6: everything else is blocked
```

And if Lynis did not mention the firewall but strangers can get in, it says `PROBLEM NOT IN REPORT`.

It covers **one** Lynis test so far, `FIRE-4512`. When it is not sure, it says `CAN'T TELL`, and you
should check the firewall by hand. We compared its answers with real firewalls, by knocking on their
doors. See [how it was tested](docs/SECOND-OPINION.md).

## Learn more

- [How it works](docs/HOW-IT-WORKS.md): the ideas and the code, explained for non-programmers
- [Specification](docs/SPEC.md): scope, the full list of checks, known limits and roadmap
- [Contributing](CONTRIBUTING.md): add your first check
- [Security policy](SECURITY.md)

A good score is a good start, not a guarantee. Hostwise looks at a small set of important settings and
does not detect viruses.

[MIT license](LICENSE): free to use, change and share.
