package review

import (
	"cmp"
	"net/netip"
	"slices"
)

// This file follows an imaginary visitor through the firewall rules. Whenever a
// rule might or might not be about them, it keeps track of both possibilities.
// Only when every possibility ends the same way is the answer definite.

// outcome is a set of ways a rule or chain can end. Several can be possible.
type outcome uint8

const (
	accept outcome = 1 << iota // the visitor gets past this chain
	drop                       // the visitor is blocked
	next                       // carry on with the next rule
	back                       // go back to the chain that sent us here
	moved                      // a port forward sends the visitor somewhere else
	lost                       // something we do not understand happens to them

	anything = accept | drop | next | back | lost
)

// rule is a firewall rule after translation. Rules for nft and for iptables look
// very different, but they end up in this same form.
type rule struct {
	when []condition // the rule is about a visitor if all of these are
	then action
	// hidden is set when nft did not show everything about the rule.
	hidden bool
}

// action is what a rule does. It uses only one of these fields.
type action struct {
	end     outcome
	chain   string // visit the rules in this chain...
	leave   bool   // ...and do not come back to the next rule afterwards
	choices []rule // pick one of these, such as "port 22: accept, port 23: drop"
}

type chain struct {
	family, table, name string
	hook                string // where the chain meets traffic, if it does so directly
	priority            int    // lower goes first
	policy              outcome
	rules               []rule
	// optional is set when the chain may not see every visitor, or none at all.
	optional bool
}

type chainID struct{ family, table, name string }

type ruleset struct {
	chains  map[chainID]*chain
	own     []netip.Addr // the addresses of this computer
	notrack bool         // a rule tells Linux not to keep track of some connections
	unusual bool         // a rule treats visitors who do unusual things differently
	// Marks show where rules start and stop applying, see marks.go.
	ports, fromPorts portMarks
	from, to         addressMarks
	steps            int
}

// Limits that keep a huge firewall from taking minutes. Past them, the answer is
// "maybe", never a guess.
const (
	maxAddressMarks = 500
	maxSteps        = 20_000_000
)

func newRuleset(own []netip.Addr) *ruleset {
	rs := &ruleset{chains: map[chainID]*chain{}, own: own,
		ports: portMarks{}, fromPorts: portMarks{}, from: addressMarks{}, to: addressMarks{}}
	rs.from.add(impossible)
	return rs
}

// route lists the chains that visitors pass on their way in, in order.
func (rs *ruleset) route(family string) []*chain {
	order := map[string]int{"ingress": 1, "prerouting": 2, "input": 3}
	var route []*chain
	for _, c := range rs.chains {
		if order[c.hook] > 0 && slices.Contains([]string{family, "inet", "netdev", "bridge"}, c.family) {
			route = append(route, c)
		}
	}
	slices.SortFunc(route, func(a, b *chain) int {
		return cmp.Or(cmp.Compare(order[a.hook], order[b.hook]), cmp.Compare(a.priority, b.priority),
			cmp.Compare(a.table, b.table), cmp.Compare(a.name, b.name))
	})
	return route
}

// visit sends a visitor along the route and says how far they get.
func (rs *ruleset) visit(route []*chain, v visitor) status {
	possible := accept
	for _, c := range route {
		end := rs.walk(c.rules, c, v, 0)
		if end&(next|back) != 0 { // reached the end, so the chain's policy decides
			end = end&^(next|back) | c.policy
		}
		if c.optional {
			end |= accept
		}
		if c.hook == "input" {
			end &^= lost // too late to be moved, so being blocked is final
		}
		// To get in, a visitor has to be accepted by every chain on the route.
		possible = possible&^accept | end
		if possible&accept == 0 {
			break
		}
	}
	switch {
	case possible == accept:
		return open
	case possible == drop:
		return shut
	case possible&moved != 0 && possible&lost == 0:
		return forwarded
	}
	return unsure
}

// walk returns every way that a visitor's trip through some rules can end.
func (rs *ruleset) walk(rules []rule, c *chain, v visitor, depth int) outcome {
	var possible outcome
	for _, r := range rules {
		rs.steps++
		if rs.steps > maxSteps {
			return anything
		}
		match := all(r.when, v)
		if match == never {
			continue
		}
		end := rs.act(r.then, c, v, depth)
		possible |= end &^ next
		if match == always && end&next == 0 {
			return possible
		}
	}
	return possible | next
}

func (rs *ruleset) act(a action, c *chain, v visitor, depth int) outcome {
	if a.choices != nil {
		return rs.walk(a.choices, c, v, depth)
	}
	if a.chain == "" {
		return a.end
	}
	target := rs.chains[chainID{c.family, c.table, a.chain}]
	if target == nil || depth >= 16 { // Linux does not allow more than 16 either
		return anything
	}
	end := rs.walk(target.rules, target, v, depth+1)
	if end&(next|back) != 0 {
		end &^= next | back
		if a.leave {
			end |= back
		} else {
			end |= next
		}
	}
	return end
}

// hidesDetails reports whether nft left out part of some rule. It then shows
// only the name of an iptables extension ("xt") and not what it does.
func (rs *ruleset) hidesDetails(family string) bool {
	for _, c := range rs.chains {
		if c.family == family && slices.ContainsFunc(c.rules, func(r rule) bool { return r.hidden }) {
			return true
		}
	}
	return false
}

// fillIn replaces the rules that nft could not explain with the iptables
// version of the same rule. Rules are paired by position, so a chain is left
// alone unless both tools list the same number of rules.
func (rs *ruleset) fillIn(details map[chainID]*chain) {
	for id, c := range rs.chains {
		d := details[id]
		if d == nil || len(d.rules) != len(c.rules) {
			continue
		}
		for i := range c.rules {
			if c.rules[i].hidden {
				c.rules[i] = d.rules[i]
			}
		}
	}
}
