package review

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prabunatar/hostwise/internal/check"
)

// fakePC pretends to be a computer with the given firewall rules and files.
type fakePC struct {
	rules string
	err   error
	files map[string]string
	// iptables holds the output of the iptables-save programs.
	iptables map[string]string
	// own holds the addresses of the computer. By default it uses only IPv4.
	own    []netip.Addr
	ownErr error
}

// The computer in the lab has these addresses.
var labAddresses = []netip.Addr{netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("fd99::1"), netip.MustParseAddr("fe80::1")}

func (f fakePC) Addresses() ([]netip.Addr, error) {
	if f.own == nil {
		return labAddresses[:1], f.ownErr
	}
	return f.own, f.ownErr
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

func reviewRules(pc fakePC) Opinion {
	return Run(LynisReport{Warnings: []Finding{{ID: "FIRE-4512"}}}, pc)[0]
}

func TestUnreadableRulesAreNeverAFalseAlarm(t *testing.T) {
	for reason, pc := range map[string]fakePC{
		"could not be read: try again with sudo":     {err: errors.New("try again with sudo")},
		"could not be understood: invalid character": {rules: "oops"},
		"no firewall data found":                     {rules: "{}"},
		"incomplete or belongs to an unknown chain":  {rules: `{"nftables":[{"rule":{"family":"ip","table":"t","chain":"c","expr":[]}}]}`},
	} {
		got := reviewRules(pc)
		if got.Verdict != CannotTell || !strings.Contains(strings.Join(got.Evidence, "\n"), reason) {
			t.Errorf("%s: got %s, %q", reason, got.Verdict, got.Evidence)
		}
	}
}

// inShort writes openings the way the tables in these tests do.
func inShort(openings []Opening) string {
	var parts []string
	for _, o := range openings {
		who := strings.Join(o.From, ", ")
		if o.From[0] == everyoneIn["ip"] || o.From[0] == everyoneIn["ip6"] {
			who = "anyone"
		}
		if len(o.Except) > 0 {
			who += " except " + strings.Join(o.Except, ", ")
		}
		if o.Status != "open" {
			who = o.Status + ": " + who
		}
		parts = append(parts, who+" at "+o.where())
	}
	return strings.Join(parts, "; ")
}

// TestIPTablesRules puts one rule in front of a policy that would block the
// visitor, or let them in, and checks which doors Hostwise finds open.
func TestIPTablesRules(t *testing.T) {
	const everything, perhaps = "anyone at every port", "unclear: anyone at every port"
	tests := []struct{ policy, rules, want string }{
		{"DROP", `-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT`, "anyone at TCP 22"},
		{"DROP", `-A INPUT -p tcp -m tcp --dport 22:23 -j ACCEPT`, "anyone at TCP 22-23"},
		{"DROP", `-A INPUT -p udp -m udp --dport 0:100 -j ACCEPT`, "anyone at UDP 1-100"},
		{"DROP", `-A INPUT -p tcp -m tcp --dport 0 -j ACCEPT`, ""},
		{"DROP", `-A INPUT -p tcp -m tcp --dport http -j ACCEPT`, "unclear: anyone at every TCP port"},
		{"DROP", `-A INPUT ! -i lo -j ACCEPT`, everything},
		{"DROP", `-A INPUT -i lo -j ACCEPT`, ""},
		{"DROP", `-A INPUT -i eth0 -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT -m comment --comment "-i lo" -j ACCEPT`, everything},
		{"DROP", `-A INPUT -m comment --comment "say \"-j DROP\"" -j ACCEPT`, everything},
		{"DROP", `-A INPUT -m limit --limit 3/min -j LOG --log-prefix "-j ACCEPT "`, ""},
		{"DROP", `-A INPUT -m limit --limit 3/min -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT -p tcp -m tcp ! --dport 22 -j ACCEPT`, "anyone at TCP 1-21, 23-65535"},
		{"DROP", `-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT`, "anyone at TCP 80, 443"},
		{"DROP", `-A INPUT -p tcp -m multiport --dports 80,1024:65535 -j ACCEPT`, "anyone at TCP 80, 1024-65535"},
		{"DROP", `-A INPUT -p tcp -m multiport ! --dports 80,443 -j ACCEPT`, "anyone at TCP 1-79, 81-442, 444-65535"},
		{"DROP", `-A INPUT -p tcp -m multiport --ports 80 -j ACCEPT`, "unclear: anyone at every TCP port"},
		{"DROP", `-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`, ""},
		{"DROP", `-A INPUT -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT`, everything},
		{"DROP", `-A INPUT -m conntrack --ctstate UNTRACKED -j ACCEPT`, ""},
		{"DROP", `-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED,DNAT -j ACCEPT`, ""},
		{"DROP", `-A INPUT -m conntrack --ctstate SNAT -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT -m conntrack ! --ctstate INVALID -j ACCEPT`, everything},
		{"DROP", `-A INPUT -p icmp -j ACCEPT`, ""},
		{"DROP", `-A INPUT ! -p icmp -j ACCEPT`, everything},
		{"DROP", `-A INPUT -p tcp -j ACCEPT`, "anyone at every TCP port"},
		{"DROP", `-A INPUT ! -p tcp -j ACCEPT`, "anyone at every UDP port"},
		{"DROP", `-A INPUT -p mystery -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT -m mystery --dport 22 -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT -j MARK --set-xmark 0x1/0x1`, ""},
		{"DROP", `-A INPUT -j NFQUEUE --queue-num 0`, perhaps},
		{"DROP", `-A INPUT -j missing-chain`, perhaps},
		{"DROP", `-A INPUT -i`, perhaps},
		{"DROP", `-A INPUT -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m hl --hl-eq 255 -j ACCEPT`, ""},
		{"DROP", `-A INPUT -m addrtype --dst-type LOCAL -j ACCEPT`, everything},
		{"DROP", `-A INPUT -m addrtype ! --dst-type LOCAL -j ACCEPT`, ""},
		{"DROP", `-A INPUT -m addrtype --dst-type MULTICAST -j ACCEPT`, ""},
		{"DROP", `-A INPUT -m addrtype ! --dst-type MULTICAST -j ACCEPT`, everything},
		{"DROP", `-A INPUT -m addrtype --dst-type BLACKHOLE -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT -m addrtype --src-type LOCAL -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT -m addrtype --dst-type LOCAL --limit-iface-in -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT -f -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT ! -f -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT -m recent --rcheck --name x --rsource -j ACCEPT`, perhaps},
		// A rule without an action only counts, unless an unknown word could be one.
		{"DROP", `-A INPUT -s 10.0.0.0/8`, ""},
		{"DROP", `-A INPUT -m recent --set --name x`, perhaps},
		{"DROP", `-A INPUT -p tcp --teleport ACCEPT`, "unclear: anyone at every TCP port"},
		{"ACCEPT", `-A INPUT -p tcp -m tcp --dport 30:20 -j DROP`, "anyone at every UDP port; unclear: anyone at every TCP port"},
		// A new connection starts with a "syn" flag and no other.
		{"DROP", `-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT`, "anyone at every TCP port"},
		{"DROP", `-A INPUT -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT`, ""},
		{"DROP", `-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG NONE -j ACCEPT`, ""},
		{"DROP", `-A INPUT -p tcp -m tcp --tcp-flags SYN,ACK SYN,ACK -j ACCEPT`, ""},
		{"DROP", `-A INPUT -p tcp -m tcp --tcp-flags SYN SYN,ACK -j ACCEPT`, ""},
		{"DROP", `-A INPUT -p tcp -m tcp --tcp-flags ACK NONE -j ACCEPT`, "anyone at every TCP port"},
		// Visitors may add some other flags, and Linux still lets them connect.
		{"DROP", `-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG SYN -j ACCEPT`, "anyone at every TCP port"},
		{"DROP", `-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG SYN,PSH -j ACCEPT`, "unclear: anyone at every TCP port"},
		{"ACCEPT", `-A INPUT -p udp -j DROP
			-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG SYN -j DROP`, "unclear: anyone at every TCP port"},
		{"ACCEPT", `-A INPUT -p udp -j DROP
			-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j DROP`, ""},
		{"DROP", `-A INPUT -p tcp -m tcp --tcp-flags SYN,MYSTERY SYN -j ACCEPT`, "unclear: anyone at every TCP port"},
		// Who may come in. The computer itself has the address 10.99.0.1.
		{"DROP", `-A INPUT -s 10.0.0.0/8 -j ACCEPT`, "10.0.0.0/8 at every port"},
		{"DROP", `-A INPUT -s 10.0.0.5/32 -p tcp -m tcp --dport 22 -j ACCEPT`, "10.0.0.5 at TCP 22"},
		{"DROP", `-A INPUT ! -s 10.0.0.0/8 -j ACCEPT`, "anyone except 10.0.0.0/8 at every port"},
		{"DROP", `-A INPUT -s 0.0.0.0/1 -j ACCEPT
			-A INPUT -s 128.0.0.0/1 -j ACCEPT`, everything},
		{"DROP", `-A INPUT -s 10.0.0.0/255.0.255.0 -j ACCEPT`, perhaps},
		{"DROP", `-A INPUT -m iprange --src-range 10.0.0.1-10.0.0.9 -j ACCEPT`, "10.0.0.1-10.0.0.9 at every port"},
		{"DROP", `-A INPUT -m iprange --src-range 10.0.0.9-10.0.0.1 -j ACCEPT`, perhaps},
		// Nobody comes from these, so it does not matter what rules say about them.
		{"DROP", `-A INPUT -s 127.0.0.0/8 -j ACCEPT`, ""},
		{"DROP", `-A INPUT -s 224.0.0.0/4 -j ACCEPT`, ""},
		{"ACCEPT", `-A INPUT -s 224.0.0.0/4 -j DROP`, everything},
		{"DROP", `-A INPUT -s 128.0.0.0/1 -j ACCEPT`, "128.0.0.0/1 at every port"},
		{"DROP", `-A INPUT -s 240.0.0.0/4 -j ACCEPT`, "240.0.0.0/4 at every port"},
		{"DROP", `-A INPUT -s 10.1.0.0/16 -j ACCEPT
			-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 22 -j ACCEPT`, "10.0.0.0/16, 10.2.0.0-10.255.255.255 at TCP 22; 10.1.0.0/16 at every port"},
		{"DROP", `-A INPUT -s 10.0.0.5/32 -p tcp -m tcp --dport 22 -j DROP
			-A INPUT -p tcp -m multiport --dports 22,80 -j ACCEPT`, "anyone except 10.0.0.5 at TCP 22, 80; 10.0.0.5 at TCP 80"},
		// Visitors choose the port they send from. The first rule is a classic
		// mistake: it is meant for answers to our own questions.
		{"DROP", `-A INPUT -p udp -m udp --sport 53 -j ACCEPT`, "anyone at every UDP port by sending from port 53"},
		{"DROP", `-A INPUT -p udp -m udp --sport 67 --dport 68 -j ACCEPT`, "anyone at UDP 68 (computers use this to get a network address)"},
		{"DROP", `-A INPUT -p tcp -m multiport --sports 80,443 -j ACCEPT`, "anyone at every TCP port by sending from port 80, 443"},
		{"DROP", `-A INPUT -p tcp -m tcp --sport 1024:65535 --dport 22 -j ACCEPT`, "anyone at TCP 22"},
		{"ACCEPT", `-A INPUT -p tcp -m tcp ! --sport 53 -j DROP
			-A INPUT -p udp -j DROP`, "anyone at every TCP port by sending from port 53"},
		{"ACCEPT", `-A INPUT -p tcp -m tcp --sport 53 -j DROP`, everything},
		{"DROP", `-A INPUT -d 10.99.0.1/32 -j ACCEPT`, everything},
		{"DROP", `-A INPUT -d 10.99.0.7/32 -j ACCEPT`, ""},
		{"DROP", `-A INPUT -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT`, ""},
		{"DROP", `-A INPUT -d 10.99.0.1/32 -s 10.0.0.0/255.0.255.0 -j ACCEPT`, perhaps},
		{"ACCEPT", `-A INPUT -f -j DROP`, perhaps},
		{"ACCEPT", `-A INPUT -m mystery --thing -j DROP`, perhaps},
		{"ACCEPT", `-A INPUT -s 10.0.0.0/8 -j DROP`, "anyone except 10.0.0.0/8 at every port"},
		{"ACCEPT", `-A INPUT -p tcp -m tcp --dport 22 -j DROP`, "anyone at TCP 1-21, 23-65535 and every UDP port"},
		{"ACCEPT", `-A INPUT -j DROP`, ""},
		{"ACCEPT", `-A FORWARD -j DROP`, everything},
		{"ACCEPT", `-A INPUT -p tcp -m tcp --dport 22 -m limit --limit 3/min -j ACCEPT
			-A INPUT -j DROP`, "unclear: anyone at TCP 22"},
	}
	for _, tt := range tests {
		t.Run(tt.policy+" "+tt.rules, func(t *testing.T) {
			got, _ := iptablesOpenings(t, "# Generated by iptables-save\n*filter\n:INPUT "+tt.policy+" [0:0]\n:FORWARD ACCEPT [0:0]\n"+tt.rules+"\nCOMMIT\n")
			if inShort(got) != tt.want {
				t.Errorf("got  %q\nwant %q", inShort(got), tt.want)
			}
		})
	}
	for _, bad := range []string{"-A INPUT -j ACCEPT", "*teleport\n:INPUT DROP [0:0]", "*filter\n-A NOPE -j DROP", "*filter\n:INPUT", "*filter\n:INPUT DROP\n-A INPUT --comment \"x", "hello"} {
		if _, err := newRuleset(labAddresses).readIPTables(bad, "ip", ""); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func iptablesOpenings(t *testing.T, data string) ([]Opening, level) {
	t.Helper()
	rs := newRuleset(labAddresses)
	chains, err := rs.readIPTables(data, "ip", "")
	if err != nil {
		t.Fatal(err)
	}
	rs.chains = chains
	found := rs.survey("ip")
	return found.openings, found.level
}

// A blocked policy with one hidden rule must stay unclear unless both tools
// agree about the chain.
func TestHiddenRules(t *testing.T) {
	const hidden = `{"nftables":[{"table":{"family":"ip","name":"filter"}},
		{"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","prio":0,"policy":"drop"}},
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
	const start = `{"nftables":[{"table":{"family":"inet","name":"t"}},
		{"chain":{"family":"inet","table":"t","name":"in","type":"filter","hook":"input","prio":0,"policy":"drop"}},
		{"chain":{"family":"inet","table":"t","name":"pre","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},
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

// TestPortForwardForOneFamily: "dnat ip to" leaves IPv6 visitors alone.
func TestPortForwardForOneFamily(t *testing.T) {
	const web = `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},`
	for action, want := range map[string]string{
		`{"dnat":{"family":"ip","addr":"10.0.0.1"}}`:           "forwarded: anyone at TCP 80",
		`{"dnat":{"family":"ip6","addr":"fd00::1"}}`:           "forwarded: anyone at TCP 80",
		`{"redirect":{"port":8080}}`:                           "forwarded: anyone at TCP 80; forwarded: anyone at TCP 80",
		`{"dnat":{"family":"teleport","addr":"10.0.0.1"}}`:     "forwarded: anyone at TCP 80; forwarded: anyone at TCP 80",
		`{"tproxy":{"family":"ip","port":90}},{"accept":null}`: "forwarded: anyone at TCP 80",
	} {
		rules := strings.TrimSuffix(nftRules("inet"), "]}") + `,{"chain":{"family":"inet","table":"t","name":"p","hook":"prerouting","prio":-100}},
			{"rule":{"family":"inet","table":"t","chain":"p","expr":[` + web + action + `]}}]}`
		if got := inShort(reviewRules(fakePC{rules: rules, own: labAddresses}).Openings); got != want {
			t.Errorf("%s: got %q, want %q", action, got, want)
		}
	}
}

// TestForgottenConnections is about rules that tell Linux not to keep track of some
// connections. It then no longer knows which ones are new.
func TestForgottenConnections(t *testing.T) {
	const everything, perhaps = "anyone at every port", "unclear: anyone at every port"
	ct := func(key, op, right string) string {
		return `{"match":{"op":"` + op + `","left":{"ct":{"key":"` + key + `"}},"right":` + right + `}},{"accept":null}`
	}
	for rule, want := range map[string]string{
		ct("state", "in", `"new"`):                       perhaps,
		ct("state", "==", `{"set":["new","untracked"]}`): everything,
		ct("state", "in", `"untracked"`):                 perhaps,
		ct("state", "in", `"established"`):               "",
		ct("status", "in", `"dnat"`):                     perhaps,
		ct("status", "!=", `"dnat"`):                     perhaps,
	} {
		forget := strings.TrimSuffix(nftRules("ip", rule), "]}") + `,{"chain":{"family":"ip","table":"t","name":"p","hook":"prerouting","prio":-300}},
			{"rule":{"family":"ip","table":"t","chain":"p","expr":[{"notrack":null}]}}]}`
		if got := inShort(reviewRules(fakePC{rules: forget}).Openings); got != want {
			t.Errorf("%s: got %q, want %q", rule, got, want)
		}
	}
	for _, target := range []string{"CT --notrack", "NOTRACK"} {
		got, _ := iptablesOpenings(t, "*raw\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -m tcp --dport 22 -j "+target+"\nCOMMIT\n"+
			"*filter\n:INPUT DROP [0:0]\n-A INPUT -m conntrack --ctstate NEW -j ACCEPT\nCOMMIT\n")
		if inShort(got) != perhaps {
			t.Errorf("%s: got %q", target, inShort(got))
		}
	}
}

// TestOtherVersionsOfNFT holds output that the nft program in our lab never gives.
// Other versions do, and they must not lead to a wrong "blocked".
func TestOtherVersionsOfNFT(t *testing.T) {
	const everything, perhaps = "anyone at every port", "unclear: anyone at every port"
	chain := func(family, policy string) string {
		return `{"table":{"family":"` + family + `","name":"t"}},
			{"chain":{"family":"` + family + `","table":"t","name":"c","hook":"input","prio":0,"policy":"` + policy + `"}}`
	}
	blocks, accepts := chain("ip", "drop"), chain("ip", "accept")
	rule := func(family, expr string) string {
		return `,{"rule":{"family":"` + family + `","table":"t","chain":"c","expr":[` + expr + `]}}`
	}
	table := func(flags string) string {
		return strings.Replace(blocks, `"name":"t"`, `"name":"t","flags":`+flags, 1)
	}
	set := func(flags string) string {
		return `{"set":{"family":"ip","table":"t","name":"s","flags":` + flags + `,"elem":[]}},` + blocks +
			rule("ip", `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@s"}},{"accept":null}`)
	}
	state := func(op, right string) string {
		return blocks + rule("ip", `{"match":{"op":"`+op+`","left":{"ct":{"key":"state"}},"right":`+right+`}},{"accept":null}`)
	}
	port := func(right string) string {
		return blocks + rule("ip", `{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":`+right+`}},{"accept":null}`)
	}
	sender := func(right string) string {
		return blocks + rule("ip", `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":`+right+`}},{"accept":null}`)
	}
	for name, tt := range map[string]struct{ rules, want string }{
		"switched off, as one word":    {table(`"dormant"`), perhaps},
		"switched off, as a list":      {table(`["dormant"]`), perhaps},
		"nonsense":                     {table(`["Old Doc Yak #3"]`), perhaps},
		"owned by a program":           {table(`["owner","persist"]`), ""},
		"owned, as one word":           {table(`"owner"`), ""},
		"plain list with a flag":       {set(`"interval"`), ""},
		"list that rules can change":   {set(`"dynamic"`), perhaps},
		"list that forgets":            {set(`["interval","timeout"]`), perhaps},
		"exactly this combination":     {state("==", `["established","new"]`), perhaps},
		"not exactly this combination": {state("!=", `["established","new"]`), perhaps},
		"at least one of these":        {state("in", `["established","new"]`), everything},
		"refuses, but whom?":           {chain("inet", "accept") + rule("inet", `{"reject":null}`), perhaps},
		"refuses, only IPv4 here":      {accepts + rule("ip", `{"reject":null}`), ""},
		"unknown statement":            {accepts + rule("ip", `{"teleport":null},{"drop":null}`), perhaps},
		"not even a statement":         {accepts + rule("ip", `"teleport",{"drop":null}`), perhaps},
		"accept for all, with a flag":  {strings.Replace(table(`"dormant"`), `"drop"`, `"accept"`, 1), everything},
		"table that is not mentioned":  {strings.Replace(blocks, `"name":"t"`, `"name":"other"`, 1), perhaps},
		"chain with a new label":       {strings.Replace(blocks, `"prio":0,`, `"prio":0,"teleport":null,`, 1), perhaps},
		"unknown place for a chain":    {strings.Replace(blocks, `"input"`, `"teleport"`, 1), perhaps},
		"no priority":                  {strings.Replace(blocks, `"prio":0,`, ``, 1), perhaps},
		"unknown kind of item":         {blocks + `,{"teleport":{"family":"ip","table":"t","name":"x"}}`, perhaps},
		"current way of writing":       {blocks + `,{"metainfo":{"version":"9.9","json_schema_version":1}}`, ""},
		"new way of writing":           {blocks + `,{"metainfo":{"version":"9.9","json_schema_version":2}}`, perhaps},
		"message inside another one": {accepts + rule("ip",
			`{"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"saddr","tunnel":"vxlan"}},"right":"10.0.0.1"}},{"drop":null}`), perhaps},
		"two things at once": {accepts + rule("ip",
			`{"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"saddr"},"teleport":null},"right":"10.0.0.1"}},{"drop":null}`), perhaps},
		"drops, but not always":       {accepts + rule("ip", `{"drop":{"teleport":null}}`), perhaps},
		"refuses in a new way":        {accepts + rule("ip", `{"reject":"teleport"}`), perhaps},
		"jumps to nowhere":            {accepts + rule("ip", `{"limit":{"rate":1,"per":"second"}},{"drop":null}`) + rule("ip", `{"jump":{"target":null}}`), perhaps},
		"way back, in a new way":      {accepts + rule("ip", `{"match":{"op":"==","left":{"fib":{"result":"teleport","flags":["saddr"]}},"right":false}},{"drop":null}`), perhaps},
		"way back, with a new flag":   {accepts + rule("ip", `{"match":{"op":"==","left":{"fib":{"result":"oif","flags":["saddr","teleport"]}},"right":false}},{"drop":null}`), perhaps},
		"port of who knows what":      {blocks + rule("ip", `{"match":{"op":"==","left":{"payload":{"field":"dport"}},"right":22}},{"accept":null}`), "unclear: anyone at TCP 22 and UDP 22"},
		"port 1.5":                    {port("1.5"), perhaps},
		"port 65536":                  {port("65536"), perhaps},
		"port -1":                     {port("-1"), perhaps},
		"ports 9 to 1":                {port(`{"range":[9,1]}`), perhaps},
		"network of half a bit":       {sender(`{"prefix":{"addr":"10.0.0.0","len":8.5}}`), perhaps},
		"addresses 10.0.0.9 to .1":    {sender(`{"range":["10.0.0.9","10.0.0.1"]}`), perhaps},
		"from an IPv4 to an IPv6 one": {sender(`{"range":["10.0.0.9","fd00::1"]}`), perhaps},
	} {
		if got := inShort(reviewRules(fakePC{rules: `{"nftables":[` + tt.rules + `]}`}).Openings); got != tt.want {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

// TestSeveralChains is about chains that visitors pass one after the other, or that
// they may not pass at all.
func TestSeveralChains(t *testing.T) {
	chain := func(family, name, hook string, priority int, policy string) string {
		return fmt.Sprintf(`{"table":{"family":%q,"name":"t"}},{"chain":{"family":%q,"table":"t","name":%q,"hook":%q,"prio":%d,"policy":%q}}`,
			family, family, name, hook, priority, policy)
	}
	forward := `{"rule":{"family":"ip","table":"t","chain":"a","expr":[{"redirect":{"port":80}}]}}`
	queue := `{"rule":{"family":"ip","table":"t","chain":"a","expr":[{"queue":{"num":1}}]}}`
	for name, tt := range map[string]struct {
		rules []string
		want  string
	}{
		"the second one blocks":      {[]string{chain("ip", "a", "input", 0, "accept"), chain("ip", "b", "input", 5, "drop")}, ""},
		"after something unknown":    {[]string{chain("ip", "a", "input", 0, "accept"), queue, chain("ip", "b", "input", 5, "drop")}, ""},
		"after something else moves": {[]string{chain("ip", "a", "prerouting", 0, "accept"), queue, chain("ip", "b", "input", 5, "drop")}, "unclear: anyone at every port"},
		"on the way in comes first":  {[]string{chain("ip", "a", "prerouting", 100, "accept"), forward, chain("ip", "b", "input", 0, "drop")}, "forwarded: anyone at every port"},
		"only for a bridge":          {[]string{chain("bridge", "a", "input", 0, "drop")}, "unclear: anyone at every port"},
		"only for one connection":    {[]string{chain("netdev", "a", "ingress", 0, "drop")}, "unclear: anyone at every port"},
		"only for passing messages":  {[]string{chain("ip", "a", "forward", 0, "drop")}, "anyone at every port"},
		"only for the other family":  {[]string{chain("ip6", "a", "input", 0, "drop")}, "anyone at every port"},
	} {
		if got := inShort(reviewRules(fakePC{rules: `{"nftables":[` + strings.Join(tt.rules, ",") + `]}`}).Openings); got != tt.want {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func TestUnreadableLegacyRules(t *testing.T) {
	pc := fakePC{rules: `{"nftables":[]}`, files: map[string]string{"/proc/net/ip_tables_names": "filter\n"}}
	if got := reviewRules(pc).Verdict; got != CannotTell {
		t.Errorf("got %s", got)
	}
}

// nftRules returns a firewall that blocks everyone, except for these rules.
func nftRules(family string, rules ...string) string {
	text := `{"nftables":[{"table":{"family":"` + family + `","name":"t"}},
		{"chain":{"family":"` + family + `","table":"t","name":"c","type":"filter","hook":"input","prio":0,"policy":"drop"}}`
	for _, rule := range rules {
		text += `,{"rule":{"family":"` + family + `","table":"t","chain":"c","expr":[` + rule + `]}}`
	}
	return text + "]}"
}

func TestIPv6OnlyCountsWhenInUse(t *testing.T) {
	ipv4Only := nftRules("ip")
	for name, pc := range map[string]fakePC{
		"in use":  {own: labAddresses},
		"offline": {own: []netip.Addr{}},
		"unknown": {ownErr: errors.New("no permission")},
	} {
		pc.rules = ipv4Only
		if got := reviewRules(pc); got.Verdict != Confirmed {
			t.Errorf("IPv6 %s: got %s", name, got.Verdict)
		}
	}
	got := reviewRules(fakePC{rules: ipv4Only})
	if got.Verdict != FalseAlarm || !slices.Contains(got.Evidence, "IPv6: not in use") {
		t.Errorf("without IPv6: got %s, %q", got.Verdict, got.Evidence)
	}
}

// TestOwnAddresses is about rules for only some of the computer's own addresses.
func TestOwnAddresses(t *testing.T) {
	const toOffice = `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.168.1.5"}},{"accept":null}`
	addresses := func(list ...string) (own []netip.Addr) {
		for _, a := range list {
			own = append(own, netip.MustParseAddr(a))
		}
		return own
	}
	for name, tt := range map[string]struct {
		pc      fakePC
		want    string
		verdict Verdict
	}{
		"only that one": {fakePC{own: addresses("192.168.1.5")}, "anyone at every port", Confirmed},
		"one of three":  {fakePC{own: addresses("10.0.0.1", "192.168.1.5", "172.17.0.1")}, "anyone at every port at 192.168.1.5", CheckOpenings},
		"another one":   {fakePC{own: addresses("192.168.1.6")}, "", FalseAlarm},
		"not known":     {fakePC{ownErr: errors.New("no permission")}, "unclear: anyone at every port", CannotTell},
	} {
		tt.pc.rules = nftRules("inet", toOffice)
		if got := reviewRules(tt.pc); inShort(got.Openings) != tt.want || got.Verdict != tt.verdict {
			t.Errorf("%s: got %q and %s, want %q and %s", name, inShort(got.Openings), got.Verdict, tt.want, tt.verdict)
		}
	}
}

// TestHugeFirewalls makes sure that Hostwise neither hangs nor guesses.
func TestHugeFirewalls(t *testing.T) {
	const ssh = `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"accept":null}`
	address := func(i int) string { return fmt.Sprintf("%d.%d.%d.7", 1+i>>14, i>>7&127, i&127) }
	block := func(value string) string {
		return `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":` + value + `}},{"drop":null}`
	}
	var addresses, rules, mixed []string
	for i := range 20_000 {
		addresses = append(addresses, `"`+address(i)+`"`)
	}
	for i := range 3_000 {
		rules = append(rules, block(addresses[i]))
		port := fmt.Sprintf(`{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%d}},{"accept":null}`, 2*i+1)
		mixed = append(mixed, block(addresses[i%200]), port)
	}
	for name, tt := range map[string]struct {
		rules []string
		want  string
	}{
		"a list of 200 addresses":    {[]string{block(`{"set":[` + strings.Join(addresses[:200], ",") + `]}`), ssh}, "open"},
		"a list of 20,000 addresses": {[]string{block(`{"set":[` + strings.Join(addresses, ",") + `]}`), ssh}, "unclear"},
		"3,000 rules":                {append(rules, ssh), "unclear"},
		"too many combinations":      {append(mixed, ssh), "unclear"},
	} {
		start := time.Now()
		got := reviewRules(fakePC{rules: nftRules("ip", tt.rules...)})
		if said := claim(t, got.Openings, "tcp", 22, netip.MustParseAddr("203.0.113.9")); said != tt.want {
			t.Errorf("%s: TCP 22 is %s, want %s", name, said, tt.want)
		}
		if name == "too many combinations" && !strings.Contains(strings.Join(got.Evidence, ""), "too many rules") {
			t.Errorf("%s: it does not say why it gave up: %q", name, got.Evidence)
		}
		t.Logf("%s: %v, %s", name, time.Since(start).Round(time.Millisecond), got.Verdict)
	}
}

// TestJSON checks the part of the output that other programs read. An empty list of
// openings is good news, so it must never be there when Hostwise does not know.
func TestJSON(t *testing.T) {
	for rules, want := range map[string]string{
		nftRules("ip"): `"openings":[]`,
		nftRules("ip", `{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":53}},{"accept":null}`): `"openings":[{"ip":"IPv4",` +
			`"status":"open","from":["0.0.0.0/0"],"tcp":[],"udp":["1-65535"],"from_ports":["53"]}]`,
		"oops": `"openings":[{"ip":"IPv4","status":"unclear","from":["0.0.0.0/0"],"tcp":["1-65535"],"udp":["1-65535"]}]`,
	} {
		data, err := json.Marshal(reviewRules(fakePC{rules: rules}))
		if err != nil || !strings.Contains(string(data), want) {
			t.Errorf("%s\nis missing from\n%s (error %v)", want, data, err)
		}
	}
	other := Run(LynisReport{Warnings: []Finding{{ID: "ABCD-1234"}}}, fakePC{})[0]
	if data, _ := json.Marshal(other); strings.Contains(string(data), "openings") {
		t.Errorf("a warning about something else mentions openings: %s", data)
	}
}

func TestChainLoopDoesNotHang(t *testing.T) {
	if got := reviewRules(fakePC{rules: nftRules("ip", `{"jump":{"target":"c"}}`)}).Verdict; got != CannotTell {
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
	warnings := []Finding{{ID: "ABCD-1234", Message: "x"}}
	const forward = `{"nftables":[{"table":{"family":"ip","name":"t"}},
		{"chain":{"family":"ip","table":"t","name":"c","hook":"input","prio":0,"policy":"drop"}},
		{"chain":{"family":"ip","table":"t","name":"p","hook":"prerouting","prio":-100,"policy":"accept"}},
		{"rule":{"family":"ip","table":"t","chain":"p","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"dnat":{"addr":"172.17.0.2"}}]}}]}`
	for _, tt := range []struct {
		rules string
		want  []string
	}{
		{`{"nftables":[]}`, []string{"PROBLEM NOT IN REPORT  FIRE-4512", "IPv4: anyone can connect to every port\n",
			"hostwise explain firewall", "Not reviewed (treat these as real): ABCD-1234"}},
		{forward, []string{"OPEN ON PURPOSE?  FIRE-4512", "a port forward, such as Docker makes, takes anyone on TCP 8080 past these rules",
			"IPv4: everything else is blocked\n"}},
	} {
		var out strings.Builder
		if err := Text(&out, "today", Run(LynisReport{Warnings: warnings}, fakePC{rules: tt.rules})); err != nil {
			t.Fatal(err)
		}
		for _, want := range tt.want {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%q is missing from:\n%s", want, out.String())
			}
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
