package review

import (
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// TestRandomRules builds thousands of random firewalls from conditions whose
// meaning we know. It then picks random visitors and works out what happens to
// each one in a second, much simpler way: rule by rule, with no clever steps.
// Hostwise has to give exactly the same answer, and "unclear" only where the
// answer really depends on something unknown.
func TestRandomRules(t *testing.T) {
	type packet struct {
		protocol string
		port     int
		from     netip.Addr
	}
	network := netip.MustParsePrefix("10.0.0.0/8")
	inner := netip.MustParsePrefix("10.20.0.0/16")
	conditions := []struct {
		text  string
		match func(packet) applies
		// After an unknown condition, Hostwise cannot tell its settings from the
		// next condition, so it ignores the rest of the rule.
		hidesRest bool
	}{
		{"-i lo", func(packet) applies { return never }, false},
		{"! -i lo", func(packet) applies { return always }, false},
		{"-i eth0", func(packet) applies { return maybe }, false},
		{"-f", func(packet) applies { return maybe }, true},
		{"-m mystery --a", func(packet) applies { return maybe }, true},
		{"-m mystery --a b", func(packet) applies { return maybe }, true},
		{"-m limit --limit 3/min", func(packet) applies { return maybe }, false},
		{"-s 10.0.0.0/8", func(p packet) applies { return known(network.Contains(p.from)) }, false},
		{"! -s 10.20.0.0/16", func(p packet) applies { return known(!inner.Contains(p.from)) }, false},
		{"-s 200.1.2.3/32", func(p packet) applies { return known(p.from.String() == "200.1.2.3") }, false},
		{"-p udp", func(p packet) applies { return known(p.protocol == "udp") }, false},
		{"! -p tcp", func(p packet) applies { return known(p.protocol != "tcp") }, false},
		{"-p tcp -m tcp --dport 22", func(p packet) applies { return known(p.protocol == "tcp" && p.port == 22) }, false},
		{"-p tcp -m tcp ! --dport 22", func(p packet) applies { return known(p.protocol == "tcp" && p.port != 22) }, false},
		{"-p udp -m udp --dport 20:30", func(p packet) applies { return known(p.protocol == "udp" && p.port >= 20 && p.port <= 30) }, false},
		{"-p tcp -m multiport --dports 22,25:99,8080", func(p packet) applies {
			return known(p.protocol == "tcp" && (p.port == 22 || p.port >= 25 && p.port <= 99 || p.port == 8080))
		}, false},
		{"-m conntrack --ctstate ESTABLISHED", func(packet) applies { return never }, false},
		{"-m conntrack ! --ctstate INVALID", func(packet) applies { return always }, false},
		{"-m addrtype --dst-type LOCAL", func(packet) applies { return always }, false},
		{"-m addrtype --dst-type LOCAL --limit-iface-in", func(packet) applies { return maybe }, true},
		{`-m comment --comment "-j DROP"`, func(packet) applies { return always }, false},
		{`-m comment --comment "-j"`, func(packet) applies { return always }, false},
	}
	ports := []int{1, 19, 20, 21, 22, 23, 24, 25, 30, 31, 99, 100, 8079, 8080, 8081, 65535}
	addresses := []string{"1.1.1.1", "9.255.255.255", "10.0.0.0", "10.19.255.255", "10.20.0.0", "10.20.255.255",
		"10.21.0.0", "10.255.255.255", "11.0.0.0", "200.1.2.2", "200.1.2.3", "200.1.2.4", "255.255.255.255"}
	pick := rand.New(rand.NewSource(1)) // the same "random" choices every time

	type randomRule struct {
		match  []func(packet) applies
		action string
	}
	for range 5_000 {
		policy := []string{"ACCEPT", "DROP"}[pick.Intn(2)]
		var text strings.Builder
		var rules []randomRule
		for range 1 + pick.Intn(6) {
			r := randomRule{action: []string{"ACCEPT", "DROP", "REJECT", "LOG"}[pick.Intn(4)]}
			text.WriteString("-A INPUT ")
			hidden := false
			for range pick.Intn(3) {
				c := conditions[pick.Intn(len(conditions))]
				text.WriteString(c.text + " ")
				if !hidden {
					r.match = append(r.match, c.match)
				} else if strings.HasSuffix(c.text, `"-j"`) {
					r.action = "?" // this comment now looks like the start of an action
				}
				hidden = hidden || c.hidesRest
			}
			text.WriteString("-j " + strings.Replace(r.action, "?", "ACCEPT", 1) + "\n")
			rules = append(rules, r)
		}
		openings, _ := iptablesOpenings(t, "*filter\n:INPUT "+policy+" [0:0]\n"+text.String())

		for range 20 {
			p := packet{[]string{"tcp", "udp"}[pick.Intn(2)], ports[pick.Intn(len(ports))], netip.MustParseAddr(addresses[pick.Intn(len(addresses))])}
			ends := []string{}
			for _, r := range append(slices.Clone(rules), randomRule{action: policy}) {
				match := always
				for _, m := range r.match {
					match = min(match, m(p))
				}
				if match == never || r.action == "LOG" {
					continue
				}
				if r.action == "?" {
					ends = append(ends, "ACCEPT", "DROP")
					continue
				}
				ends = append(ends, r.action)
				if match == always {
					break
				}
			}
			canGetIn := slices.Contains(ends, "ACCEPT")
			canBeBlocked := slices.Contains(ends, "DROP") || slices.Contains(ends, "REJECT")
			want := map[[2]bool]string{{true, false}: "open", {false, true}: "blocked", {true, true}: "unclear"}[[2]bool{canGetIn, canBeBlocked}]
			if got := claim(t, openings, p.protocol, p.port, p.from); got != want {
				t.Fatalf("%s %d from %s: got %s, want %s\npolicy %s\n%s\n%s", p.protocol, p.port, p.from, got, want, policy, text.String(), inShort(openings))
			}
		}
	}
}
