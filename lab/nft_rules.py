#!/usr/bin/env python3
"""Load every rule from nft-rules.txt into Linux, and check what Hostwise says about it.

That file says in plain words what each rule means. Here we find out whether that is
true, by knocking on many doors (see doors.py). We also record how the nft program
prints each rule in nft-rules.json, for the Go tests to replay.

Run as root on a test machine: nft_rules.py <nft-rules.txt> <output folder> <hostwise>
"""
import os, pathlib, random, re, sys
from concurrent.futures import ProcessPoolExecutor

import doors
from firewall_lab import connect_networks, examine, must, run, write_recording


def read(path):
    """Returns the names that rules can use, and a list of ("policy: rule", meaning)."""
    names, tests = {}, []
    for line in path.read_text().splitlines():
        if line.startswith("define "):
            names[line.split()[2]] = line.removeprefix("define ")
        elif line and not line.startswith("#"):
            rule, meaning = line.split(" => ")
            tests.append((" ".join(rule.split()), meaning))
    return names, tests


def check(job):
    w, names, tests, out, hostwise = job
    a, b = f"hwrule{w}a", f"hwrule{w}b"
    results, street = [], None
    report = out / f"report-{w}.dat"
    report.write_text(f"lynis_version=skipped\nhostname={os.uname().nodename}\n")
    try:
        connect_networks(a, b)
        street = doors.Street(a, b)
        for test, meaning in tests:
            policy, rule = test.split(": ", 1)
            used = [text for name, text in names.items() if re.search(rf"\b{name}\b", rule)]
            must("ip", "netns", "exec", a, "nft", "-f", "-", input="flush ruleset\ntable inet t {\n" + "\n".join(used) +
                 f"\nchain c {{\ntype filter hook input priority 0; policy {policy};\n" + rule.replace("; ", "\n") + "\n}\n}\n")
            found = examine(a, street, hostwise, report, random.Random(rule), most=6)
            said = " / ".join(e for e in found["opinion"]["evidence"] if not e.endswith("everything else is blocked"))
            if said != meaning:
                found["wrong"].insert(0, f"Hostwise said: {said}")
            results.append((test, found))
    finally:
        if street:
            street.close()
        for ns in (a, b):
            run("ip", "netns", "del", ns)
    return results


def main():
    if len(sys.argv) != 4 or os.geteuid() != 0:
        sys.exit(__doc__)
    names, tests = read(pathlib.Path(sys.argv[1]))
    out, hostwise = pathlib.Path(sys.argv[2]).resolve(), os.path.abspath(sys.argv[3])
    out.mkdir(parents=True, exist_ok=True)
    workers = max(2, os.cpu_count())
    with ProcessPoolExecutor(workers) as pool:
        jobs = [(w, names, tests[w::workers], out, hostwise) for w in range(workers)]
        found = dict(sum(pool.map(check, jobs), []))
    wrong = 0
    for test, _ in tests:
        wrong += bool(found[test]["wrong"])
        for mistake in found[test]["wrong"][:3]:
            print(f"{test}\n    {mistake}")
    print(f"{len(tests)} rules, {sum(sum(f['said'].values()) for f in found.values())} doors. Rules with a wrong answer: {wrong}")
    write_recording(out / "nft-rules.json", [(test, found[test]["record"]["ruleset"]) for test, _ in tests])
    sys.exit(wrong > 0)


if __name__ == "__main__":
    main()
