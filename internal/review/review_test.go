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
	// iptables holds the output of the iptables-save programs.
	iptables map[string]string
}

func (f fakePC) FirewallRules() (string, error) { return f.rules, f.err }
func (f fakePC) IPTablesRules(ipv6, legacy bool) (string, error) {
	name := "ip"
	if ipv6 {
		name = "ip6"
	}
	if legacy {
		name += "-legacy"
	}
	if data, ok := f.iptables[name]; ok {
		return data, nil
	}
	return "", errors.New("not found")
}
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
		Truth    map[string]string
		Ruleset  json.RawMessage
		IPTables map[string]string
	}
	if err := json.Unmarshal(data, &scenarios); err != nil {
		t.Fatal(err)
	}
	// Every other "ok-" scenario must be a false alarm, and every other "trap-"
	// must be confirmed. For these traps "can't tell" is good enough for now.
	want := map[string]Verdict{
		"no-rules":           Confirmed,
		"nft-default-drop":   FalseAlarm,
		"nft-final-reject":   FalseAlarm,
		"iptables-few-rules": FalseAlarm,
	}
	for _, name := range strings.Fields(`wide-port-range switched-off every-port-but-22
		any-address new-connections named-set verdict-map iptables-new-allowed
		iptables-not-invalid iptables-port-range iptables-multiport-range
		iptables-not-port iptables-unknown-match iptables-accept-in-chain
		ufw-port-range ufw-trusts-network firewalld-port-range
		firewalld-trusts-network firewalld-rich-rule`) {
		want["trap-"+name] = CannotTell
	}
	for name := range scenarios {
		if want[name] == "" && strings.HasPrefix(name, "ok-") {
			want[name] = FalseAlarm
		} else if want[name] == "" {
			want[name] = Confirmed
		}
	}
	if len(scenarios) != len(want) || len(scenarios) < 52 {
		t.Errorf("%d scenarios recorded, %d expected", len(scenarios), len(want))
	}
	for name, s := range scenarios {
		t.Run(name, func(t *testing.T) {
			pc := fakePC{rules: string(s.Ruleset), iptables: s.IPTables,
				files: map[string]string{"/proc/net/if_inet6": ipv6InUse}}
			for _, family := range []string{"ip", "ip6"} {
				if s.IPTables[family+"-legacy"] != "" {
					pc.files["/proc/net/"+family+"_tables_names"] = "filter\n"
				}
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

			// Without a warning from Lynis, the conclusion must be the same.
			silent := map[Verdict]Verdict{Confirmed: NotInReport, FalseAlarm: NoProblem, CannotTell: CannotTell}
			opinions := Run(LynisReport{}, pc)
			if len(opinions) != 1 || opinions[0].Verdict != silent[want[name]] {
				t.Errorf("without a warning: got %+v, want %s", opinions, silent[want[name]])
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

// TestIPTablesRules puts one rule in front of a policy that would block the
// stranger, or let them in, and checks what Hostwise concludes.
func TestIPTablesRules(t *testing.T) {
	tests := []struct {
		policy, rules string
		want          Access
	}{
		{"DROP", `-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT`, Blocked},
		{"DROP", `-A INPUT -p tcp -m tcp --dport 22:23 -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -p tcp -m tcp --dport 0 -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT ! -i lo -j ACCEPT`, Open},
		{"DROP", `-A INPUT -m comment --comment "-i lo" -j ACCEPT`, Open},
		{"DROP", `-A INPUT -m comment --comment "say \"-j DROP\"" -j ACCEPT`, Open},
		{"DROP", `-A INPUT -m limit --limit 3/min -j LOG --log-prefix "-j ACCEPT "`, Blocked},
		{"DROP", `-A INPUT -m limit --limit 3/min -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -p tcp -m tcp ! --dport 22 -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT`, Blocked},
		{"DROP", `-A INPUT -p tcp -m multiport --dports 80,1024:65535 -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -p tcp -m multiport ! --dports 80,443 -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`, Blocked},
		{"DROP", `-A INPUT -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -m conntrack ! --ctstate INVALID -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -p icmp -j ACCEPT`, Blocked},
		{"DROP", `-A INPUT ! -p icmp -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -m mystery --dport 22 -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -j MARK --set-xmark 0x1/0x1`, Unclear},
		{"DROP", `-A INPUT -j missing-chain`, Unclear},
		{"DROP", `-A INPUT -i`, Unclear},
		{"DROP", `-A INPUT -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m hl --hl-eq 255 -j ACCEPT`, Blocked},
		{"DROP", `-A INPUT -m addrtype --dst-type LOCAL -j ACCEPT`, Open},
		{"DROP", `-A INPUT -m addrtype ! --dst-type LOCAL -j ACCEPT`, Blocked},
		{"DROP", `-A INPUT -m addrtype --dst-type MULTICAST -j ACCEPT`, Blocked},
		{"DROP", `-A INPUT -m addrtype ! --dst-type MULTICAST -j ACCEPT`, Open},
		{"DROP", `-A INPUT -m addrtype --src-type LOCAL -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -m addrtype --dst-type LOCAL --limit-iface-in -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -f -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT ! -f -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -p tcp -m tcp --syn -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -m recent --rcheck --name x --rsource -j ACCEPT`, Unclear},
		{"DROP", `-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT`, Unclear},
		{"ACCEPT", `-A INPUT -f -j DROP`, Unclear},
		{"ACCEPT", `-A INPUT -m mystery --thing -j DROP`, Unclear},
		{"ACCEPT", `-A INPUT -s 10.0.0.0/8 -j DROP`, Unclear},
		{"ACCEPT", `-A INPUT -p tcp -m tcp --dport 22 -j DROP`, Open},
		{"ACCEPT", `-A INPUT -j DROP`, Blocked},
		{"ACCEPT", `-A FORWARD -j DROP`, Open},
	}
	for _, tt := range tests {
		t.Run(tt.policy+" "+tt.rules, func(t *testing.T) {
			chains, err := parseIPTables("*filter\n:INPUT "+tt.policy+" [0:0]\n:FORWARD ACCEPT [0:0]\n"+tt.rules+"\nCOMMIT\n", "ip", "")
			if err != nil {
				t.Fatal(err)
			}
			if got := (ruleset{chains: chains}).access("ip"); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
	for _, bad := range []string{"-A INPUT -j ACCEPT", "*filter\n-A NOPE -j DROP", "*filter\n:INPUT", "*filter\n:INPUT DROP\n-A INPUT --comment \"x", "hello"} {
		if _, err := parseIPTables(bad, "ip", ""); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// A blocked policy with one hidden rule must stay unclear unless both tools
// agree about the chain.
func TestHiddenRules(t *testing.T) {
	const hidden = `{"nftables":[{"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","policy":"drop"}},
		{"rule":{"family":"ip","table":"filter","chain":"INPUT","expr":[{"xt":{"type":"match","name":"conntrack"}},{"accept":null}]}}]}`
	const start, reply = "*filter\n:INPUT DROP [0:0]\n", "-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT\n"
	for name, tt := range map[string]struct {
		iptables map[string]string
		want     Verdict
	}{
		"explained":          {map[string]string{"ip": start + reply}, FalseAlarm},
		"tool is missing":    {nil, CannotTell},
		"different length":   {map[string]string{"ip": start + reply + reply}, CannotTell},
		"unexpected message": {map[string]string{"ip": "table is incompatible, use 'nft' tool"}, CannotTell},
	} {
		if got := reviewRules(fakePC{rules: hidden, iptables: tt.iptables}); got.Verdict != tt.want {
			t.Errorf("%s: got %s, want %s", name, got.Verdict, tt.want)
		}
	}
}

// firewalld lets redirected connections in. That is harmless when nothing on the
// computer redirects, and unclear when something does or might.
func TestRedirectedConnections(t *testing.T) {
	const start = `{"nftables":[{"chain":{"family":"inet","table":"t","name":"in","type":"filter","hook":"input","policy":"drop"}},
		{"chain":{"family":"inet","table":"t","name":"pre","type":"nat","hook":"prerouting","policy":"accept"}},
		{"rule":{"family":"inet","table":"t","chain":"in","expr":[{"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}},{"accept":null}]}}`
	rule := func(action string) string {
		return start + `,{"rule":{"family":"inet","table":"t","chain":"pre","expr":[` + action + `]}}]}`
	}
	legacy := map[string]string{"/proc/net/ip_tables_names": "nat\n"}
	const nat = "*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING "
	for name, tt := range map[string]struct {
		pc   fakePC
		want Verdict
	}{
		"nothing redirects":      {fakePC{rules: start + "]}"}, NoProblem},
		"only hides outgoing":    {fakePC{rules: rule(`{"masquerade":null}`)}, NoProblem},
		"port forward":           {fakePC{rules: rule(`{"dnat":{"addr":"10.0.0.1"}}`)}, CannotTell},
		"redirect":               {fakePC{rules: rule(`{"redirect":{"port":80}}`)}, CannotTell},
		"hidden rule":            {fakePC{rules: rule(`{"xt":{"type":"target","name":"DNAT"}}`)}, CannotTell},
		"old-style port forward": {fakePC{rules: start + "]}", files: legacy, iptables: map[string]string{"ip-legacy": nat + "-j DNAT --to 10.0.0.1"}}, CannotTell},
		"old-style harmless":     {fakePC{rules: start + "]}", files: legacy, iptables: map[string]string{"ip-legacy": nat + "-j RETURN"}}, NoProblem},
		"old-style unreadable":   {fakePC{rules: start + "]}", files: legacy}, CannotTell},
	} {
		if got := Run(LynisReport{}, tt.pc)[0]; got.Verdict != tt.want {
			t.Errorf("%s: got %s, want %s", name, got.Verdict, tt.want)
		}
	}
}

func TestUnreadableLegacyRules(t *testing.T) {
	pc := fakePC{rules: `{"nftables":[]}`, files: map[string]string{"/proc/net/ip_tables_names": "filter\n"}}
	if got := reviewRules(pc).Verdict; got != CannotTell {
		t.Errorf("got %s", got)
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

func TestSilentReportSaysWhetherTheTestRan(t *testing.T) {
	for report, want := range map[string]string{
		"lynis_version=3\ntests_executed=FIRE-4513|FIRE-4512|\n": "gave no warning",
		"lynis_version=3\ntests_skipped=FIRE-4512|\n":            "did not run",
	} {
		rep, err := ParseLynis(strings.NewReader(report))
		if err != nil {
			t.Fatal(err)
		}
		if got := Run(rep, fakePC{rules: "oops"})[0].Message; !strings.Contains(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestText(t *testing.T) {
	var out strings.Builder
	opinions := Run(LynisReport{Warnings: []Finding{{ID: "ABCD-1234", Message: "x"}}}, fakePC{rules: `{"nftables":[]}`})
	if err := Text(&out, "today", opinions); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PROBLEM NOT IN REPORT  FIRE-4512", "hostwise explain firewall", "Not reviewed (treat these as real): ABCD-1234"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing from:\n%s", want, out.String())
		}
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
