package review

import (
	"math/rand"
	"strings"
	"testing"
)

// TestRandomRules builds thousands of random firewalls from conditions whose
// meaning we know, and works out the answer in a second, much simpler way.
// Hostwise may say "unclear", but it must never contradict that answer.
func TestRandomRules(t *testing.T) {
	conditions := []struct {
		text  string
		match applies
	}{
		{"-i lo", never},
		{"! -i lo", always},
		{"-i eth0", maybe},
		{"-f", maybe},
		{"-s 10.0.0.0/8", maybe},
		{"-m mystery --a", maybe},
		{"-m mystery --a b", maybe},
		{"-m limit --limit 3/min", maybe},
		{"-p tcp -m tcp --dport 22", never},
		{"-p tcp -m tcp ! --dport 22", maybe},
		{"-m conntrack --ctstate ESTABLISHED", never},
		{"-m addrtype --dst-type LOCAL", always},
		{"-m addrtype --dst-type LOCAL --limit-iface-in", maybe},
		{`-m comment --comment "-j DROP"`, always},
		{`-m comment --comment "-j"`, always},
	}
	pick := rand.New(rand.NewSource(1)) // the same "random" rules every time
	for range 50_000 {
		policy := []string{"ACCEPT", "DROP"}[pick.Intn(2)]
		var rules strings.Builder
		canAccept, canDrop, reachable := false, false, true
		for range 1 + pick.Intn(4) {
			rules.WriteString("-A INPUT ")
			match := always
			for range pick.Intn(3) {
				c := conditions[pick.Intn(len(conditions))]
				rules.WriteString(c.text + " ")
				match = min(match, c.match)
			}
			action := []string{"ACCEPT", "DROP", "REJECT", "LOG"}[pick.Intn(4)]
			rules.WriteString("-j " + action + "\n")
			if !reachable || match == never || action == "LOG" {
				continue
			}
			canAccept = canAccept || action == "ACCEPT"
			canDrop = canDrop || action != "ACCEPT"
			reachable = match != always
		}
		if reachable {
			canAccept = canAccept || policy == "ACCEPT"
			canDrop = canDrop || policy == "DROP"
		}
		chains, err := parseIPTables("*filter\n:INPUT "+policy+" [0:0]\n"+rules.String(), "ip", "")
		if err != nil {
			t.Fatal(err)
		}
		got := (ruleset{chains: chains}).access("ip")
		if (got == Blocked && canAccept) || (got == Open && canDrop) {
			t.Fatalf("got %s, but can accept: %v, can drop: %v\npolicy %s\n%s", got, canAccept, canDrop, policy, rules.String())
		}
	}
}
