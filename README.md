# Hostwise

**A second opinion on your security scanner.** Scanners sometimes warn about problems that are not there,
and sometimes stay silent about real ones. Hostwise checks again in a different way, and explains the
answer in plain English.

It starts with one well-known case: the firewall warning `FIRE-4512` of
[Lynis](https://github.com/CISOfy/lynis), a popular free security scanner.

## What it does

A firewall is a guard that decides who may connect to your computer. Lynis *counts* the guard's
instructions. Hostwise *reads* them, and works out which doors (ports) a stranger can get through.

**A false alarm.** Lynis warns, but the firewall does its job. Only door 22 is open:

```text
LIKELY FALSE ALARM  FIRE-4512
  Lynis said: iptables module(s) loaded, but no rules active
  Hostwise:   The firewall blocks unexpected connections. Lynis only counted iptables rules.
    - IPv4 and IPv6: anyone can connect to TCP 22
    - IPv4 and IPv6: everything else is blocked
```

**A missed danger.** Lynis is silent, but the firewall stops nobody. We got this answer on a real Ubuntu
machine with Docker:

```text
PROBLEM NOT IN REPORT  FIRE-4512
  Lynis said: nothing (it ran this test and gave no warning)
  Hostwise:   There is a problem: this computer's firewall does not stop unexpected connections.
    - IPv4 and IPv6: anyone can connect to every port
  To fix it, see: hostwise explain firewall
```

When Hostwise is not sure, it says `CAN'T TELL`, and you should check the firewall by hand.

## Can you trust it?

We built 79 firewalls on a real Linux system and tried to connect to each one. That attempt is the truth:

| What really happened | Firewalls | Lynis warned | Hostwise was right | Hostwise can't tell | Hostwise was wrong |
|---|---|---|---|---|---|
| Strangers were blocked | 24 | 18 | 24 | 0 | 0 |
| Strangers got in | 55 | 49 | 46 | 9 | 0 |

"Right" includes three firewalls where Hostwise names a forwarded port and asks you to check it by hand.
We made many of these firewalls tricky on purpose, so the table does not show how often Lynis is wrong on
normal computers. [How it was tested](docs/SECOND-OPINION.md) has the details, the limits, and 1,500 more
firewalls made by rolling dice.

## Try it

> **Status: test version.** The second opinion works on Linux, was tested on Ubuntu 24.04, and covers
> one Lynis warning so far.

**1. Download it.** It is one file, and there is nothing to install. In a terminal on Linux:

```bash
curl -fLo hostwise https://github.com/prabunatar/hostwise/releases/download/v0.1.0-beta.1/hostwise-linux-amd64
chmod +x hostwise
```

On a Mac, the same two commands work with `hostwise-macos-arm64` (Apple chip) or `hostwise-macos-amd64`
(Intel chip) at the end of the address. On Windows, use PowerShell:

```powershell
curl.exe -fLo hostwise.exe https://github.com/prabunatar/hostwise/releases/download/v0.1.0-beta.1/hostwise-windows-amd64.exe
```

**2. Get a second opinion** (Linux, with Lynis installed):

```bash
sudo lynis audit system
sudo ./hostwise review /var/log/lynis-report.dat
```

`sudo` is needed because Linux shows its firewall rules only to an administrator. Hostwise still only
looks: it never changes a setting, and it sends nothing over the internet.

### Is the download safe?

You should not have to take our word for it:

- **Compare the fingerprint.** `sha256sum hostwise` (on a Mac: `shasum -a 256 hostwise`) must show the same
  long number as the file `SHA256SUMS` on the
  [release page](https://github.com/prabunatar/hostwise/releases/tag/v0.1.0-beta.1).
- **Ask GitHub where it was made.** With the [GitHub CLI](https://cli.github.com),
  `gh attestation verify hostwise --repo prabunatar/hostwise` proves that GitHub built it from this code.
- **Build it yourself.** Install [Go](https://go.dev/dl/), download this repository, and run `go build` in
  its folder.

The files are not signed by Apple or Microsoft yet, so your computer may block one that you download with a
browser. Please do not switch off that protection for Hostwise. Use the commands above, or build it yourself.

## No Lynis? Check your settings

Hostwise also has nine checks of its own, for Windows, macOS and Linux. You do not need Lynis or `sudo`:

```bash
./hostwise scan
```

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

If it cannot tell, it says `UNKNOWN` instead of guessing. The macOS and Linux (Ubuntu 24.04) results
have been compared with real machines. **The Windows results have not.** If you can help with that, please
open an issue.

A good score is a good start, not a guarantee. Hostwise looks at a small set of important settings and
does not detect viruses.

## Commands

Type `./hostwise` instead of `hostwise` (`.\hostwise` on Windows), in the folder where the file is.

| Command | What it does |
|---|---|
| `hostwise review report.dat` | Double-check a Lynis report made on this computer (Linux) |
| `hostwise scan` | Check this computer |
| `hostwise list` | Show every check |
| `hostwise explain firewall` | Explain one check and its fix |
| `hostwise facts` | Show the lookups a check file can use |
| `hostwise validate my-checks` | Look for mistakes in your own check files |

## For teams

```bash
# A second opinion for other programs to read, with every open port
sudo hostwise review --json /var/log/lynis-report.dat > opinion.json

# Stop a pipeline if a high-severity check fails or cannot be read
hostwise scan --fail-on high --strict

# A report for other programs to read
hostwise scan --format json > report.json

# A server that needs SSH, plus your company's own checks
hostwise scan --skip remote-login --checks ./company-checks
```

Exit codes: `0` finished, `1` the `--fail-on` limit of `scan` was reached, `2` Hostwise could not run
properly. `review` does not stop a pipeline when it finds a problem, so read its answer.

## Learn more and help

- [How it works](docs/HOW-IT-WORKS.md): the ideas and the code, explained for non-programmers
- [The evidence](docs/SECOND-OPINION.md): how the second opinion was tested, and what it cannot do
- [Contributing](CONTRIBUTING.md): explain a firewall rule or add a check, no programming needed
- [Specification](docs/SPEC.md): the full list of checks, known limits and roadmap
- [Security policy](SECURITY.md)

[MIT license](LICENSE): free to use, change and share.
