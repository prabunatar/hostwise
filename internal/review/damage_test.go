package review

import (
	"encoding/json"
	"maps"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// "Unknown is never a pass" is the most important promise of Hostwise. Here we put
// it to the test: we replace one word in the rules of a firewall by nonsense, and
// then no door may be called blocked that was not blocked before.

// There are too many ways to damage a firewall to try them all in every test run. To
// look further, make this number larger.
const damagePerFirewall = 15

// These are a few doors and visitors that the rules in our recordings are about.
var (
	sampleDoors    = []int{1, 22, 80, 85, 443, 8080, 50000}
	sampleVisitors = []string{"10.99.0.2", "10.0.0.5", "198.51.100.7", "fd99::2", "2001:db8:7::7"}
)

// notBlocked lists the doors that are open, or that may be.
func notBlocked(t *testing.T, openings []Opening) (doors []string) {
	for _, visitor := range sampleVisitors {
		for _, port := range sampleDoors {
			for _, protocol := range []string{"tcp", "udp"} {
				if claim(t, openings, protocol, port, netip.MustParseAddr(visitor)) != "blocked" {
					doors = append(doors, protocol+" "+portNames([]portRange{{port, port}})[0]+" from "+visitor)
				}
			}
		}
	}
	return doors
}

func neverSurer(t *testing.T, damage string, before []string, after Opinion) {
	t.Helper()
	still := notBlocked(t, after.Openings)
	for _, door := range before {
		if !slices.Contains(still, door) {
			t.Errorf("%s is called blocked after this damage: %s\n%q", door, damage, after.Evidence)
			return
		}
	}
}

// damage is one way to change something inside a box.
type damage struct {
	what string
	do   func()
}

// allDamage lists every way to put nonsense inside a box, however deep it is.
func allDamage(box any, replace func(any)) (all []damage) {
	for _, nonsense := range []any{"nonsense", map[string]any{"nonsense": nil}, nil, []any{}} {
		before, _ := json.Marshal(box)
		after, _ := json.Marshal(nonsense)
		_, isList := box.([]any)
		if string(before) == string(after) || isList && (string(after) == "null" || string(after) == "[]") {
			continue // the same as before, or an empty list, which is not nonsense
		}
		all = append(all, damage{string(before) + " became " + string(after), func() { replace(nonsense) }})
	}
	switch box := box.(type) {
	case map[string]any:
		all = append(all, damage{"there is a new label", func() { box["nonsense"] = nil }})
		for _, label := range slices.Sorted(maps.Keys(box)) {
			inside := box[label]
			all = append(all, allDamage(inside, func(v any) { box[label] = v })...)
			all = append(all, damage{label + " got another label", func() { delete(box, label); box["nonsense"] = inside }})
		}
	case []any:
		for i, inside := range box {
			all = append(all, allDamage(inside, func(v any) { box[i] = v })...)
		}
	}
	return all
}

func TestNonsenseNeverBlocks(t *testing.T) {
	recorded := readRecording[json.RawMessage](t, "nft-rules.json")
	for name, r := range readRecording[recording](t, "random-firewalls.json") {
		recorded[name] = r.Ruleset
	}
	for name, original := range recorded {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := notBlocked(t, reviewRules(fakePC{rules: string(original), own: labAddresses}).Openings)
			read := func() (doc map[string]any, all []damage) {
				if err := json.Unmarshal(original, &doc); err != nil {
					t.Fatal(err)
				}
				return doc, allDamage(doc["nftables"], func(v any) { doc["nftables"] = v })
			}
			pick := rand.New(rand.NewSource(1)) // the same "random" choices every time
			for range damagePerFirewall {
				doc, all := read()
				d := all[pick.Intn(len(all))]
				d.do()
				data, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				neverSurer(t, d.what+"\n"+string(data), before, reviewRules(fakePC{rules: string(data), own: labAddresses}))
			}
		})
	}
}

func TestNonsenseInIPTablesNeverBlocks(t *testing.T) {
	for name, r := range readRecording[recording](t, "random-firewalls.json") {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := notBlocked(t, reviewRules(r.pc()).Openings)
			pick := rand.New(rand.NewSource(1))
			for _, tool := range slices.Sorted(maps.Keys(r.IPTables)) {
				lines := strings.Split(r.IPTables[tool], "\n")
				for range damagePerFirewall {
					i := pick.Intn(len(lines))
					words := strings.Fields(lines[i])
					if len(words) == 0 {
						continue
					}
					j := pick.Intn(len(words))
					if words[j] == "!" {
						continue // without it, a rule means the opposite, and that is not nonsense
					}
					with := [][]string{{"nonsense"}, {}, {words[j], "--nonsense"}}[pick.Intn(3)]
					damaged := slices.Clone(lines)
					damaged[i] = strings.Join(slices.Concat(words[:j], with, words[j+1:]), " ")
					pc := r.pc()
					pc.iptables = maps.Clone(r.IPTables)
					pc.iptables[tool] = strings.Join(damaged, "\n")
					neverSurer(t, lines[i]+" became "+damaged[i], before, reviewRules(pc))
				}
			}
		})
	}
}
