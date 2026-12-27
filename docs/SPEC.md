# Hostwise: specification and scope

**One sentence:** Hostwise is one free program that checks whether a Windows, macOS or Linux
computer is set up safely, and explains each problem in plain English.

## The problem

| Tool | Windows | macOS | Linux |
|---|---|---|---|
| [Lynis](https://github.com/CISOfy/lynis) | no | yes | yes |
| [HardeningKitty](https://github.com/scipag/HardeningKitty) | yes | no | no |
| [osquery](https://github.com/osquery/osquery) | yes | yes | yes, but you write SQL queries and decide what "safe" means |
| **Hostwise** | yes | yes | yes, with the verdict, the reason and the fix included |

A team with mixed laptops has to combine several tools with different output formats. Smaller
cross-platform projects exist too, so "works everywhere" is not enough by itself. Hostwise competes
on being easy to understand and safe to extend.

## Who it is for

1. **Security teams that build applications.** They need the same report from every developer laptop
   and build server, in a format other programs can read, with a way to fail a pipeline.
2. **Beginners.** They need to run one file, read the answer without a security background, and be
   able to add a check without writing Go.

## Principles

1. **Read-only.** Hostwise never changes a setting. It tells you how to.
2. **Offline.** It sends nothing anywhere: no accounts, telemetry or update calls.
3. **Honest.** If it cannot tell, it says `UNKNOWN`. Unknown is never counted as a pass.
4. **No admin needed.** Every built-in check is designed to run as a normal user.
5. **Checks are data, not code.** A check file can only choose from a fixed menu of read-only lookups.
   It cannot contain a command to run.

## Scope of version 0.1

**Included**

- One self-contained program for Windows, macOS and Linux, on Intel/AMD and ARM processors
- Nine checks (below)
- Commands: `scan`, `list`, `explain`, `facts`, `validate`, `version`
- `review`: a [second opinion](SECOND-OPINION.md) on one Lynis warning, on Linux
- Text output for people, JSON output for programs
- `--fail-on` and `--strict` for automated pipelines
- Extra checks loaded from a folder with `--checks`

| Check | Severity | Windows | macOS | Linux |
|---|---|---|---|---|
| `disk-encryption` | high | BitLocker | FileVault | LUKS |
| `firewall` | high | Defender Firewall | Application Firewall | ufw, firewalld, nftables |
| `auto-updates` | high | Windows Update policy | Software Update | apt, dnf |
| `ssh-root-login` | high | - | yes | yes |
| `system-integrity` | high | - | SIP | - |
| `admin-prompt` | high | UAC | - | - |
| `secure-boot` | medium | yes | - | yes |
| `app-trust` | medium | SmartScreen | Gatekeeper | - |
| `remote-login` | medium | Remote Desktop | SSH | SSH |

**Not included, on purpose**

- Fixing settings automatically: a wrong change can lock someone out of their computer
- Antivirus or malware detection: a different problem
- Phones and tablets: iOS and Android do not let an app inspect these system settings
- Compliance certification (CIS, PCI and so on): the checks are not mapped to those standards
- A dashboard, server or account

## How a result is decided

| Status | Meaning |
|---|---|
| `PASS` | The safe setting was confirmed |
| `FAIL` | An unsafe setting was confirmed |
| `UNKNOWN` | It could not be determined, for example because of permissions |
| `N/A` | The check does not apply to this computer |

**Score** = points for passes / points for passes and fails, from 0 to 100. High is worth 5, medium 3
and low 1. `UNKNOWN` and `N/A` are left out of the score and always shown beside it. The score helps
you see progress on one machine. It is not a guarantee of safety.

**Exit codes** (the number a program hands back when it ends, which pipelines read):
`0` finished, `1` the `--fail-on` limit was reached, `2` Hostwise itself could not run properly.

## Threat model: how could Hostwise itself be abused?

| Risk | Defence |
|---|---|
| A contributed check runs a harmful command | Check files cannot hold commands. Commands live only in reviewed Go code |
| A fake `csrutil` or `systemctl` is planted on the machine | Programs are run only from fixed system folders, never from `PATH` |
| A report leaks private data | File contents are never printed. Reports leave out the computer name and username |
| A check file has a typo and silently passes | Unknown fields are rejected, and "what if it is missing?" must be answered explicitly |
| Odd output tampers with the terminal | Control characters are stripped before printing |
| The computer is already compromised | **Not defended.** Malware with admin rights can lie to any local tool |

## Known limits

- Windows firewall results come from local settings. Group Policy or a third-party firewall can differ.
- In `scan`, Linux firewall detection looks for ufw, firewalld and nftables being on. It does not judge
  the rules, and it does not see hand-written iptables rules. `hostwise review` does both.
- `ssh-root-login` reads the general settings and does not evaluate `Match` blocks.
- `auto-updates` on Linux knows apt and dnf only.

## Roadmap

- **0.2** Screen lock check, guest account check, Windows SMBv1 check, HTML report
- **0.3** Compare two reports ("what changed since last week?"), team baseline files
- **0.4** Signed Windows and macOS builds, Homebrew and winget packages
- **Later** FreeBSD support, translations

## Version 0.1 is done when

Until then, downloads are test versions with names such as `v0.1.0-beta.1`.

- [ ] Automated tests pass on Windows, macOS and Linux
- [ ] Someone has compared each check with the real setting on a real machine of each type
- [ ] A new contributor can add a check using only `CONTRIBUTING.md`
