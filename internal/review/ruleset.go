package review

import (
	"encoding/json"
	"errors"
)

// This file answers one question: if a stranger on the network tries to connect
// to a port that nobody opened on purpose, does the firewall let them in?
//
// It follows an imaginary stranger through the rules. Whenever a rule might or
// might not apply, it keeps track of both possibilities. Only when every
// possibility ends the same way does it give a definite answer.

// outcome is a set of ways a rule or chain can end. Several can be possible.
type outcome uint8

const (
	accept   outcome = 1 << iota // the stranger gets past this chain
	drop                         // the stranger is blocked
	next                         // carry on with the next rule
	back                         // go back to the chain that sent us here
	anything = accept | drop | next | back
)

// applies says whether a rule is about our stranger.
type applies int

const (
	never applies = iota
	maybe
	always
)

// Access is the answer for one kind of traffic.
type Access string

const (
	Blocked Access = "blocked"
	Open    Access = "open"
	Unclear Access = "unclear"
)

type statement map[string]json.RawMessage

type chain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Policy string `json:"policy"`
	rules  []rule
}

// rule is written either the nft way or the iptables way.
type rule struct {
	nft        []statement
	iptables   []string
	isIPTables bool
}

type chainID struct{ family, table, name string }

type ruleset struct {
	chains map[chainID]*chain
	// odd is set when a table has flags. A table can be switched off that way,
	// so its rules may not count.
	odd map[[2]string]bool
	// mayRedirect is set when there could be redirect rules we have not seen.
	mayRedirect bool
}

// parseRuleset reads the output of "nft -j list ruleset". It includes rules made
// with the modern iptables command, but not those of the old "legacy" one.
func parseRuleset(data string) (ruleset, error) {
	rs := ruleset{chains: map[chainID]*chain{}, odd: map[[2]string]bool{}}
	var doc struct {
		Items []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(data), &doc); err != nil {
		return rs, err
	}
	if doc.Items == nil {
		return rs, errors.New("no firewall data found")
	}
	for _, item := range doc.Items {
		if raw, ok := item["table"]; ok {
			var t struct {
				Family, Name string
				Flags        json.RawMessage
			}
			if err := json.Unmarshal(raw, &t); err != nil {
				return rs, err
			}
			if t.Flags != nil {
				rs.odd[[2]string{t.Family, t.Name}] = true
			}
		}
		if raw, ok := item["chain"]; ok {
			c := &chain{}
			if err := json.Unmarshal(raw, c); err != nil {
				return rs, err
			}
			rs.chains[chainID{c.Family, c.Table, c.Name}] = c
		}
		if raw, ok := item["rule"]; ok {
			var r struct {
				Family, Table, Chain string
				Expr                 []statement
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				return rs, err
			}
			c := rs.chains[chainID{r.Family, r.Table, r.Chain}]
			if c == nil {
				return rs, errors.New("a rule belongs to an unknown chain")
			}
			c.rules = append(c.rules, rule{nft: r.Expr})
		}
	}
	return rs, nil
}

// access decides what happens to a stranger using IPv4 ("ip") or IPv6 ("ip6").
func (rs ruleset) access(ipFamily string) Access {
	result := Open
	for _, c := range rs.chains {
		// Only these entry points see traffic that is meant for this computer.
		if c.Hook != "input" && c.Hook != "prerouting" && c.Hook != "ingress" {
			continue
		}
		if c.Family != ipFamily && c.Family != "inet" && c.Family != "netdev" {
			continue
		}
		end := rs.walk(c, ipFamily, 0)
		if end&(next|back) != 0 { // reached the end, so the chain's policy decides
			end &^= next | back
			if c.Policy == "drop" {
				end |= drop
			} else {
				end |= accept
			}
		}
		if rs.odd[[2]string{c.Family, c.Table}] {
			end = accept | drop
		}
		switch {
		case end == drop && c.Hook == "input" && c.Type == "filter":
			// One chain that always blocks is enough: no other chain can undo it.
			return Blocked
		case end != accept:
			result = Unclear
		}
	}
	return result
}

// walk returns every way that a stranger's trip through a chain can end.
func (rs ruleset) walk(c *chain, ipFamily string, depth int) outcome {
	if depth > 16 {
		return anything
	}
	var possible outcome
	for _, r := range c.rules {
		match, action := rs.judge(r, c, ipFamily, depth)
		switch match {
		case never:
			continue
		case maybe:
			possible |= action &^ next
		case always:
			possible |= action &^ next
			if action&next == 0 {
				return possible
			}
		}
	}
	return possible | next
}

// judge decides whether a rule is about our stranger and what it then does.
func (rs ruleset) judge(r rule, c *chain, ipFamily string, depth int) (applies, outcome) {
	if r.isIPTables {
		return rs.judgeIPTables(r.iptables, c, ipFamily, depth)
	}
	match := always
	for _, st := range r.nft {
		m, action := rs.step(st, c, ipFamily, depth)
		match = min(match, m)
		if match == never || action != next {
			return match, action // an action such as accept ends the rule
		}
	}
	return match, next
}

// follow works out what happens when a rule sends our stranger to another
// chain. After a jump they can come back to the next rule, after a goto not.
func (rs ruleset) follow(name string, isJump bool, c *chain, ipFamily string, depth int) outcome {
	target := rs.chains[chainID{c.Family, c.Table, name}]
	if target == nil {
		return anything
	}
	end := rs.walk(target, ipFamily, depth+1)
	if end&(next|back) != 0 {
		end &^= next | back
		if isJump {
			end |= next
		} else {
			end |= back
		}
	}
	return end
}

// step looks at one part of a rule: a condition or an action.
func (rs ruleset) step(st statement, c *chain, ipFamily string, depth int) (applies, outcome) {
	if len(st) != 1 {
		return maybe, anything
	}
	for kind, raw := range st {
		switch kind {
		case "match":
			return rs.matches(raw, ipFamily), next
		case "limit": // applies only some of the time, such as 3 times a minute
			return maybe, next
		case "counter", "log", "comment":
			return always, next
		case "accept", "dnat", "snat", "masquerade", "redirect":
			return always, accept
		case "drop", "reject":
			return always, drop
		case "return":
			return always, back
		case "continue":
			return always, next
		case "jump", "goto":
			var to struct{ Target string }
			if json.Unmarshal(raw, &to) != nil {
				return maybe, anything
			}
			return always, rs.follow(to.Target, kind == "jump", c, ipFamily, depth)
		}
	}
	return maybe, anything // something we do not understand could do anything
}

// matches decides whether a condition is about our stranger: someone else on
// the network, starting a new TCP or UDP connection to this computer's own
// address, on a port not named here.
func (rs ruleset) matches(raw json.RawMessage, ipFamily string) applies {
	var m struct {
		Op    string
		Left  map[string]json.RawMessage
		Right json.RawMessage
	}
	if json.Unmarshal(raw, &m) != nil || len(m.Left) != 1 {
		return maybe
	}
	var field struct {
		Key, Protocol, Field, Result string
		Flags                        []string
	}
	for kind, left := range m.Left {
		if json.Unmarshal(left, &field) != nil {
			return maybe
		}
		if kind == "payload" {
			// A rule about IPv4 addresses can never match IPv6 traffic, and so on.
			if (field.Protocol == "ip" && ipFamily == "ip6") || (field.Protocol == "ip6" && ipFamily == "ip") {
				return never
			}
			if field.Protocol == "icmp" || field.Protocol == "icmpv6" {
				return never
			}
		}
		values, ok := plainValues(m.Right)
		if !ok {
			return maybe
		}
		is := m.Op == "==" || m.Op == "in"
		switch {
		case kind == "ct" && field.Key == "state" && is && only(values, "established", "related", "invalid"):
			return never
		case kind == "ct" && field.Key == "status" && is && only(values, "dnat") && !rs.redirects():
			return never // nothing on this computer redirects connections
		case kind == "fib" && field.Result == "type" && len(field.Flags) == 1 && field.Flags[0] == "daddr" && len(values) == 1:
			if name, ok := values[0].(string); ok && (is || m.Op == "!=") {
				return addressedTo(name, !is)
			}
		case kind == "meta" && (field.Key == "iif" || field.Key == "iifname") && only(values, "lo"):
			if is {
				return never
			}
			if m.Op == "!=" {
				return always
			}
		case kind == "meta" && field.Key == "l4proto" && is && only(values, "icmp", "ipv6-icmp"):
			return never
		case kind == "meta" && field.Key == "nfproto" && is && len(values) == 1:
			if (values[0] == "ipv4" && ipFamily == "ip") || (values[0] == "ipv6" && ipFamily == "ip6") {
				return always
			}
			if values[0] == "ipv4" || values[0] == "ipv6" {
				return never
			}
		case kind == "payload" && field.Protocol == "ip" && field.Field == "protocol" && is && only(values, "icmp"),
			kind == "payload" && field.Protocol == "ip6" && field.Field == "nexthdr" && is && only(values, "ipv6-icmp"):
			return never
		case kind == "payload" && field.Field == "dport" && is && numbers(values):
			return never // a port that was opened (or closed) on purpose
		}
	}
	return maybe
}

// addressedTo answers questions about the kind of address the stranger connects
// to. It is always this computer's own ("local") address.
func addressedTo(kind string, negated bool) applies {
	answer := maybe
	switch kind {
	case "local":
		answer = always
	case "broadcast", "multicast", "anycast", "unicast":
		answer = never
	}
	if negated {
		answer = always - answer // swaps never and always, and keeps maybe
	}
	return answer
}

// redirects reports whether any rule might send a connection somewhere else,
// such as a port forward.
func (rs ruleset) redirects() bool {
	if rs.mayRedirect {
		return true
	}
	for _, c := range rs.chains {
		for _, r := range c.rules {
			for i, word := range r.iptables {
				if (word == "-j" || word == "-g") && i+1 < len(r.iptables) {
					switch r.iptables[i+1] {
					case "ACCEPT", "DROP", "REJECT", "RETURN", "LOG", "NFLOG", "MASQUERADE", "SNAT", "MARK", "CONNMARK":
					default:
						if rs.chains[chainID{c.Family, c.Table, r.iptables[i+1]}] == nil {
							return true // DNAT, REDIRECT, or something we do not know
						}
					}
				}
			}
			for _, st := range r.nft {
				for _, kind := range []string{"dnat", "redirect", "tproxy", "xt"} {
					if _, ok := st[kind]; ok {
						return true
					}
				}
			}
		}
	}
	return false
}

// plainValues reads one value or a simple list. Ranges and named sets are not
// plain, because they can cover far more than they seem to.
func plainValues(raw json.RawMessage) ([]any, bool) {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil, false
	}
	if set, ok := v.(map[string]any); ok && len(set) == 1 {
		v = set["set"]
	}
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	for _, item := range list {
		switch x := item.(type) {
		case float64:
		case string:
			if x == "" || x[0] == '@' {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	return list, len(list) > 0
}

func only(values []any, allowed ...string) bool {
	for _, v := range values {
		found := false
		for _, a := range allowed {
			found = found || v == a
		}
		if !found {
			return false
		}
	}
	return true
}

func numbers(values []any) bool {
	for _, v := range values {
		if _, ok := v.(float64); !ok {
			return false
		}
	}
	return true
}
