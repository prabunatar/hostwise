package review

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/prabunatar/hostwise/internal/check"
)

// fakePC pretends to be a computer with the given firewall rules and files.
type fakePC struct {
	rules string
	err   error
	files map[string]string
}

func (f fakePC) FirewallRules() (string, error) { return f.rules, f.err }
func (f fakePC) File(path string) (string, error) {
	if data, ok := f.files[path]; ok {
		return data, nil
	}
	return "", check.ErrMissing
}

const (
	ipv6InUse  = "fd990000000000000000000000000001 02 40 00 80 eth0\n"
	ipv6OnlyLo = "00000000000000000000000000000001 01 80 10 80 lo\n"
)

func reviewRules(pc fakePC) Opinion {
	return Run(LynisReport{Warnings: []Finding{{ID: "FIRE-4512"}}}, pc)[0]
}

// TestFirewallLab replays real rulesets recorded by lab/firewall_lab.py. The
// "truth" is whether a real connection got through, not what a tool said.
func TestFirewallLab(t *testing.T) {
	data, err := os.ReadFile("testdata/firewall-lab.json")
	if err != nil {
		t.Fatal(err)
	}
	var scenarios map[string]struct {
		Truth   map[string]string
		Ruleset json.RawMessage
	}
	if err := json.Unmarshal(data, &scenarios); err != nil {
		t.Fatal(err)
	}
	want := map[string]Verdict{
		"no-rules":                   Confirmed,
		"nft-default-drop":           FalseAlarm,
		"nft-final-reject":           FalseAlarm,
		"iptables-few-rules":         FalseAlarm,
		"ok-drop-in-other-chain":     FalseAlarm,
		"ok-two-tables":              FalseAlarm,
		"ok-drop-beats-accept":       FalseAlarm,
		"ok-iptables-conntrack":      CannotTell,
		"ok-legacy-iptables":         CannotTell,
		"trap-only-counts":           Confirmed,
		"trap-accepts-everything":    Confirmed,
		"trap-accept-in-other-chain": Confirmed,
		"trap-ipv4-only":             Confirmed,
		"trap-wrong-direction":       Confirmed,
		"trap-not-loopback":          Confirmed,
		"trap-return-to-accept":      Confirmed,
		"trap-wide-port-range":       CannotTell,
		"trap-switched-off":          CannotTell,
		"trap-every-port-but-22":     CannotTell,
		"trap-any-address":           CannotTell,
		"trap-new-connections":       CannotTell,
		"trap-named-set":             CannotTell,
		"trap-verdict-map":           CannotTell,
	}
	if len(scenarios) != len(want) {
		t.Errorf("%d scenarios recorded, %d expected", len(scenarios), len(want))
	}
	for name, s := range scenarios {
		t.Run(name, func(t *testing.T) {
			pc := fakePC{rules: string(s.Ruleset), files: map[string]string{"/proc/net/if_inet6": ipv6InUse}}
			if name == "ok-legacy-iptables" {
				pc.files["/proc/net/ip_tables_names"] = "filter\n"
				pc.files["/proc/net/ip6_tables_names"] = "filter\n"
			}
			got := reviewRules(pc)
			safe := s.Truth["ipv4"] == "blocked" && s.Truth["ipv6"] == "blocked"
			if got.Verdict == FalseAlarm && !safe {
				t.Errorf("DANGEROUS: a real problem was called a false alarm: %v", got.Evidence)
			}
			if got.Verdict == Confirmed && safe {
				t.Errorf("a protected computer was called unsafe: %v", got.Evidence)
			}
			if got.Verdict != want[name] {
				t.Errorf("got %s, want %s: %v", got.Verdict, want[name], got.Evidence)
			}
		})
	}
}

func TestUnreadableRulesAreNeverAFalseAlarm(t *testing.T) {
	for name, pc := range map[string]fakePC{
		"no permission": {err: errors.New("try again with sudo")},
		"not json":      {rules: "oops"},
		"empty":         {rules: "{}"},
		"orphan rule":   {rules: `{"nftables":[{"rule":{"family":"ip","table":"t","chain":"c","expr":[]}}]}`},
	} {
		if got := reviewRules(pc).Verdict; got != CannotTell {
			t.Errorf("%s: got %s", name, got)
		}
	}
}

func TestIPv6OnlyCountsWhenInUse(t *testing.T) {
	const ipv4Only = `{"nftables":[{"chain":{"family":"ip","table":"t","name":"c","type":"filter","hook":"input","policy":"drop"}}]}`
	for files, want := range map[string]Verdict{ipv6InUse: Confirmed, ipv6OnlyLo: FalseAlarm} {
		pc := fakePC{rules: ipv4Only, files: map[string]string{"/proc/net/if_inet6": files}}
		if got := reviewRules(pc).Verdict; got != want {
			t.Errorf("addresses %q: got %s, want %s", files, got, want)
		}
	}
}

func TestChainLoopDoesNotHang(t *testing.T) {
	const loop = `{"nftables":[{"chain":{"family":"ip","table":"t","name":"c","type":"filter","hook":"input","policy":"drop"}},
		{"rule":{"family":"ip","table":"t","chain":"c","expr":[{"jump":{"target":"c"}}]}}]}`
	if got := reviewRules(fakePC{rules: loop}).Verdict; got != CannotTell {
		t.Errorf("got %s", got)
	}
}

func TestParseLynis(t *testing.T) {
	rep, err := ParseLynis(strings.NewReader("# comment\nlynis_version=3.1.8\nhostname=pc\nwarning[]=FIRE-4512|no rules active|-|-|\nwarning[]=ABCD-1234|other|-|-|\nsuggestion[]=X-1|no|-|-|\n"))
	if err != nil || rep.Hostname != "pc" || len(rep.Warnings) != 2 || rep.Warnings[0].Message != "no rules active" {
		t.Errorf("got %+v, error %v", rep, err)
	}
	if got := Run(rep, fakePC{rules: "oops"})[1].Verdict; got != NotCovered {
		t.Errorf("an unsupported warning got the verdict %s", got)
	}
	if _, err := ParseLynis(strings.NewReader("shopping list\n")); err == nil {
		t.Error("a file that is not a Lynis report was accepted")
	}
}
