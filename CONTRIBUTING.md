# Contributing

Everyone is welcome, including people making their first contribution. Reporting a confusing sentence
or a wrong result helps as much as code does.

## Add a check without programming

A check is one text file in the `checks` folder. This example asks Linux whether it shuffles where
programs sit in memory, which makes some attacks harder:

```yaml
id: memory-shuffling
title: Memory shuffling should be on
severity: medium
why: >
  Linux can place programs at random spots in memory, so attackers cannot
  predict where to aim. Turning this off makes some attacks easier.
platforms:
  linux:
    probes:
      - file: /proc/sys/kernel/randomize_va_space
        pass_if: { matches: '^2\s*$' }
        if_missing: unknown
    fix: Run "sudo sysctl kernel.randomize_va_space=2".
```

1. Save it as `checks/memory-shuffling.yaml`.
2. Look for mistakes: `go run . validate checks`
3. Try it: `go run . scan --only memory-shuffling`
4. Compare the result with the real setting on your computer. Then **change the setting and check that
   the result changes too**. A check that always passes is worse than no check.
5. Open a pull request and say which system and version you tested on.

### The fields

| Field | Meaning |
|---|---|
| `id` | Short name in lowercase, with dashes |
| `title` | What *should* be true |
| `severity` | `low`, `medium` or `high` |
| `why` | The risk, in words a beginner understands |
| `platforms` | One section for each of `windows`, `macos` and `linux` that applies |
| `require` | `all` probes must pass (the default), or `any` one is enough |
| `probes` | The questions to ask the computer |
| `fix` | Steps to fix it. Warn about anything that could lock someone out |

Each probe uses exactly **one** lookup:

| Lookup | Works on | Answer |
|---|---|---|
| `fact: macos.sip` | See `go run . facts` | A word such as `on` or `off` |
| `file: /etc/example.conf` | macOS, Linux | The text in the file |
| `service: example.service` | Linux | `active` or `inactive` |
| `registry: { key: 'HKLM\...', value: Name }` | Windows | The stored number or text |

Then `pass_if` describes the safe answer, using one of `equals`, `not_equals` or `matches` (a
[text pattern](https://github.com/google/re2/wiki/Syntax)). `if_missing` says what it means when the
file or registry value does not exist: `pass`, `fail` or `unknown`. If you are not sure, use `unknown`.

Add `if_not: unknown` when an unsafe answer is not proof of a problem. For example, Linux has many
firewalls, so not finding one of them does not prove that there is none.

## Add a new fact

Check files cannot run commands. That is on purpose: it means a check file from a stranger cannot harm
your computer. If you need a new command, add it to the menu in `internal/probe/facts.go`, with tests.
A fact must be read-only, must work without admin rights, and must return an error for any answer it
does not recognise.

## Explain a firewall rule

`internal/review/testdata/nft-rules.txt` is a list of firewall rules with their meaning in plain words:

```text
drop:   tcp dport 22-25 accept => IPv4 and IPv6: anyone can connect to TCP 22-25
```

In words: everyone is blocked, except at ports 22 to 25. If you know a kind of rule that is not in the
list, add a line for it. `lab/nft_rules.py` then loads it into a real firewall, knocks on its doors to see
if the meaning is right, and records how Linux prints the rule. It needs a Linux test machine:

```bash
go build
sudo python3 lab/nft_rules.py internal/review/testdata/nft-rules.txt out ./hostwise
cp out/nft-rules.json internal/review/testdata/
```

Do you not have one? Open a pull request with only your line, and someone else can record it.

## Before you open a pull request

```bash
gofmt -w .
go vet ./...
go test ./...
```

GitHub then runs the tests on Windows, macOS and Linux for you.
