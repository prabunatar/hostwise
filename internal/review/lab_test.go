package review

import (
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// These tests replay what happened in the lab, where the firewalls were real and
// so were the visitors. See lab/firewall_lab.py, which makes the recordings.

// recording is one firewall from the lab, with what really happened at its doors.
type recording struct {
	Truth map[string]string // whether anyone got in at TCP port 8080
	Doors struct {
		Ports     []int               // where they knocked
		Strangers map[string][]string // who did, for IPv4 and for IPv6
		// GotIn has labels such as "IPv4 tcp 10.99.0.2", and lists the ports.
		GotIn map[string][]int `json:"got_in"`
	}
	Ruleset  json.RawMessage
	IPTables map[string]string
}

func readRecording[T any](t *testing.T, name string) map[string]T {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var recorded map[string]T
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}
	return recorded
}

func (r recording) pc() fakePC {
	pc := fakePC{rules: string(r.Ruleset), iptables: r.IPTables, own: labAddresses, files: map[string]string{}}
	for _, family := range []string{"ip", "ip6"} {
		if r.IPTables[family+"-legacy"] != "" {
			pc.files["/proc/net/"+family+"_tables_names"] = "filter\n"
		}
	}
	return pc
}

// check compares every door with what Hostwise said, and returns how many there were.
func (r recording) check(t *testing.T, openings []Opening) (doors int) {
	t.Helper()
	for ip, strangers := range r.Doors.Strangers {
		for _, stranger := range strangers {
			for _, protocol := range []string{"tcp", "udp"} {
				gotIn := r.Doors.GotIn[ip+" "+protocol+" "+stranger]
				for _, port := range r.Doors.Ports {
					doors++
					said, really := claim(t, openings, protocol, port, netip.MustParseAddr(stranger)), slices.Contains(gotIn, port)
					if (said == "blocked" && really) || (said == "open" && !really) {
						t.Errorf("%s %d from %s: Hostwise said %s, but got in: %v", protocol, port, stranger, said, really)
					}
				}
			}
		}
	}
	return doors
}

// claim reads the list of openings like anyone else who uses the JSON output:
// what can a visitor from this address expect at this door, at best?
func claim(t *testing.T, openings []Opening, protocol string, port int, from netip.Addr) string {
	t.Helper()
	isIn := func(names []string) bool {
		return slices.ContainsFunc(names, func(name string) bool {
			r, ok := readRange(name)
			if !ok {
				t.Fatalf("unreadable address %q", name)
			}
			return r.contains(from)
		})
	}
	best := "blocked"
	for _, o := range openings {
		ports := map[string][]string{"tcp": o.TCP, "udp": o.UDP}[protocol]
		hit := slices.ContainsFunc(ports, func(name string) bool {
			first, last, ok := strings.Cut(name, "-")
			if !ok {
				last = first
			}
			a, err1 := strconv.Atoi(first)
			b, err2 := strconv.Atoi(last)
			if err1 != nil || err2 != nil {
				t.Fatalf("unreadable port %q", name)
			}
			return a <= port && port <= b
		})
		rank := []string{"blocked", "forwarded", "unclear", "open"}
		if hit && o.IP == ipNames[familyOf(from)] && isIn(o.From) && !isIn(o.Except) &&
			slices.Index(rank, o.Status) > slices.Index(rank, best) {
			best = o.Status
		}
	}
	return best
}

func familyOf(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}
	return "ip6"
}

func TestFirewallLab(t *testing.T) {
	scenarios := readRecording[recording](t, "firewall-lab.json")
	// Every other "ok-" scenario must be a false alarm, and every other "trap-"
	// must be confirmed.
	want := map[string]Verdict{
		"no-rules":            Confirmed,
		"nft-default-drop":    FalseAlarm,
		"nft-final-reject":    FalseAlarm,
		"iptables-few-rules":  FalseAlarm,
		"ok-own-port-forward": CheckOpenings,
	}
	for verdict, names := range map[Verdict]string{
		// These open one extra door, in a way that is easy to overlook.
		FalseAlarm: "named-set verdict-map",
		CheckOpenings: `iptables-port-range ufw-port-range ufw-trusts-network firewalld-trusts-network
			firewalld-rich-rule only-far-away port-forward firewalld-port-forward ufw-with-docker-port`,
		CannotTell: `switched-off iptables-unknown-match counts-by-port port-knocking blocks-a-few-a-minute
			forgets-connections`,
	} {
		for _, name := range strings.Fields(names) {
			want["trap-"+name] = verdict
		}
	}
	for name := range scenarios {
		if want[name] == "" && strings.HasPrefix(name, "ok-") {
			want[name] = FalseAlarm
		} else if want[name] == "" {
			want[name] = Confirmed
		}
	}
	if len(scenarios) != len(want) || len(scenarios) < 79 {
		t.Errorf("%d scenarios recorded, %d expected", len(scenarios), len(want))
	}
	for name, r := range scenarios {
		t.Run(name, func(t *testing.T) {
			got := reviewRules(r.pc())
			if doors := r.check(t, got.Openings); doors < 100 {
				t.Errorf("only %d doors were tried", doors)
			}
			// The knocks cannot follow visitors into a container, but a real
			// connection to port 8080 can.
			for ip, strangers := range r.Doors.Strangers {
				mentioned := slices.ContainsFunc(strangers, func(stranger string) bool {
					return claim(t, got.Openings, "tcp", 8080, netip.MustParseAddr(stranger)) != "blocked"
				})
				if r.Truth[strings.ToLower(ip)] != "blocked" && !mentioned {
					t.Errorf("someone got in at TCP 8080 over %s, but Hostwise did not mention that", ip)
				}
			}
			if got.Verdict != want[name] {
				t.Errorf("got %s, want %s: %v", got.Verdict, want[name], got.Evidence)
			}

			// Without a warning from Lynis, the conclusion must be the same.
			silent := map[Verdict]Verdict{Confirmed: NotInReport, FalseAlarm: NoProblem, CannotTell: CannotTell, CheckOpenings: CheckOpenings}
			opinions := Run(LynisReport{}, r.pc())
			if len(opinions) != 1 || opinions[0].Verdict != silent[want[name]] {
				t.Errorf("without a warning: got %+v, want %s", opinions, silent[want[name]])
			}
		})
	}
}

// TestRandomFirewalls replays firewalls that were made by rolling dice, see
// lab/random_firewalls.py. They combine rules in ways that nobody would think of.
func TestRandomFirewalls(t *testing.T) {
	firewalls := readRecording[recording](t, "random-firewalls.json")
	if len(firewalls) < 50 {
		t.Errorf("only %d firewalls recorded", len(firewalls))
	}
	for name, r := range firewalls {
		t.Run(name, func(t *testing.T) {
			r.check(t, reviewRules(r.pc()).Openings)
		})
	}
}

// TestNFTRules checks what Hostwise says about single rules. The file with the
// answers is made for reading, so have a look at testdata/nft-rules.txt.
func TestNFTRules(t *testing.T) {
	recorded := readRecording[json.RawMessage](t, "nft-rules.json")
	data, err := os.ReadFile("testdata/nft-rules.txt")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(data)) {
		rule, want, ok := strings.Cut(strings.TrimSpace(line), " => ")
		if !ok {
			continue // a title, a definition or an empty line
		}
		rule = strings.Join(strings.Fields(rule), " ")
		t.Run(rule, func(t *testing.T) {
			ruleset, ok := recorded[rule]
			if !ok {
				t.Fatal("there is no recording of this rule yet, see lab/nft_rules.py")
			}
			delete(recorded, rule)
			var said []string
			for _, sentence := range reviewRules(fakePC{rules: string(ruleset), own: labAddresses}).Evidence {
				if !strings.HasSuffix(sentence, "everything else is blocked") {
					said = append(said, sentence)
				}
			}
			if got := strings.Join(said, " / "); got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
		})
	}
	for rule := range maps.Keys(recorded) {
		t.Errorf("%q was recorded, but is no longer in nft-rules.txt", rule)
	}
}
