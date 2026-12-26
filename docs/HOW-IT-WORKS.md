# How Hostwise works

This guide assumes no programming knowledge.

## The big picture

Think of a home safety inspector with a clipboard:

1. The **checklist** says what to look at and what "safe" looks like.
2. The inspector **looks** at each item, without touching anything.
3. They **judge** what they saw.
4. They write a **report** you can understand.

```text
checks/*.yaml  ->  internal/probe  ->  internal/check  ->  internal/report
 the checklist      the eyes            the judge           the report
```

Each part has one job. Adding a check means changing only the checklist, and supporting a new operating
system mostly means giving the inspector new eyes.

## Following one check: the firewall on a Mac

**1. The checklist.** `checks/firewall.yaml` contains:

```yaml
- fact: macos.firewall
  pass_if: { equals: "on" }
```

In words: "Look up the Mac firewall. The safe answer is *on*." The format is called **YAML**, a way of
writing lists and labels that both people and programs can read.

**2. The eyes.** `internal/probe/facts.go` knows how to answer `macos.firewall`. It runs a small program
that comes with macOS, which replies with something like `Firewall is disabled. (State = 0)`. Hostwise
turns that sentence into one word: `off`.

**3. The judge.** `internal/check/engine.go` compares `off` with the safe answer `on`. They differ, so
the result is `FAIL`.

**4. The report.** `internal/report/report.go` prints the result, the reason and the fix.

## Five ideas worth knowing

### One program, many systems (cross-compiling)

Computers do not understand Go, the language Hostwise is written in. A **compiler** translates it into
instructions for one type of computer. Go can translate for Windows while running on a Mac. The result is
one file with everything inside it, so users have nothing else to install.

Files ending in `_windows.go` are used only in the Windows version. That is where Hostwise reads the
**registry**, the big settings cabinet inside Windows.

### A menu instead of a kitchen pass (allowlisting)

People we have never met can contribute checks. If a check could contain any command, one bad check could
delete your files. So a check can only pick from a fixed menu of safe lookups. Allowing only known-good
things is called an **allowlist**, and it is one of the most useful ideas in security.

### "I don't know" is a real answer (failing safely)

If a setting cannot be read, it is tempting to assume that all is well. Attackers love that assumption.
Hostwise says `UNKNOWN` and keeps it out of the score.

### Do not trust the name on the door (path hijacking)

When you type a command, the computer searches a list of folders called `PATH` and runs the first match.
An attacker can put a fake program in one of those folders. Hostwise ignores that list and only runs
programs from the system's own folders.

### Robots that check our work (automated tests and CI)

A **test** is a small program that checks another one. Ours use a pretend computer: "suppose the firewall
is off, does Hostwise say FAIL?" **CI**, short for continuous integration, runs all the tests on real
Windows, macOS and Linux machines each time someone proposes a change on GitHub.

## How the second opinion works

`hostwise review` answers one question: through which doors can a stranger get into this computer?

### Guards, doors and visitors

A **port** is a numbered door that a program can wait behind. A **firewall** is a guard with a list of
rules, such as "let visitors in at door 22" or "send away everyone from this street". The guard reads the
list from the top and stops at the first rule that decides.

Hostwise reads the same list and imagines a visitor. At each rule it asks: is this about my visitor? The
answer is *never*, *maybe* or *always*. *Maybe* is for things it does not know, such as "at most three
visitors a minute". It then follows both possibilities, and is only sure if they end the same way.

### One visitor for a whole street (equivalence classes)

There are 65,535 doors for each kind of message, and four billion addresses to come from. That is just
IPv4. Trying every combination one by one would take years. But look at this list:

```text
doors 8000 to 9000: let them in
all others:         send them away
```

Door 8001 is treated exactly like door 8002. Something new can only happen where a rule starts or stops
applying. So three visitors are enough: at door 1, at door 8000 and at door 9001. Hostwise puts a mark at
each of those places while it reads the rules, and then sends one visitor for each stretch in between.
Testers call such a stretch an **equivalence class**.

### Visitors choose what suits them (thinking like an attacker)

Visitors also send from a door on their own side, and they choose which one. That matters for a rule like
"let in everything sent from door 53". It is meant for answers from the internet's address book, which
come from that door. But anyone can send from there. So Hostwise tries all the choices that a visitor
has, and reports whatever gets them furthest.

### Rolling dice (randomised testing)

People test what they think of. That is why `lab/random_firewalls.py` makes firewalls by rolling dice,
loads them into a real Linux computer, and knocks on their doors. If Hostwise said "blocked" and a knock
gets in, we have found a mistake. This found several that we would never have thought of.

## Reading the code

Start small and follow this order:

| File | What you will see |
|---|---|
| `checks/firewall.yaml` | One check on three systems |
| `internal/check/check.go` | The shape of a check, described in Go |
| `internal/check/engine.go` | How a result is decided |
| `internal/probe/facts.go` | The menu of lookups |
| `main.go` | How typed commands reach the rest of the program |
| `internal/review/testdata/nft-rules.txt` | What 140 firewall rules mean, in plain words |
| `internal/review/conditions.go` | How a rule becomes a question about a visitor |
| `internal/review/marks.go` | The trick with the stretches |

Some Go words you will meet:

- `func`: a named set of steps, like a recipe
- `struct`: a form with labelled boxes
- `interface`: a job description. Anything that can do the job fits, which is how tests swap the real
  computer for a pretend one
- `if err != nil`: "if something went wrong". Go makes you deal with problems right where they happen

## Try it yourself

1. Run `go run . scan`, then `go run . explain firewall`.
2. In `checks/firewall.yaml`, change the macOS `equals: "on"` to `equals: "off"`. Scan again on a Mac.
   What changed, and why? Change it back.
3. Misspell `severity` in the same file and scan again. Why is it good that Hostwise refuses to run?
4. Follow `CONTRIBUTING.md` to add a check of your own.
