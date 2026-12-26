package review

import (
	"net/netip"
	"slices"
	"strings"
)

// This file holds the vocabulary that firewall rules are translated to. Every
// condition in a rule becomes a question about one visitor, and the answer is
// never, maybe or always. "Maybe" means that Hostwise does not know, so it keeps
// both possibilities in mind.

// visitor is an imaginary stranger: someone else on the network, who starts a
// new connection to this computer.
type visitor struct {
	family   string     // "ip" for IPv4 or "ip6" for IPv6
	protocol string     // "tcp" or "udp"
	from     netip.Addr // the address they come from
	port     int        // the door they knock on
	// Visitors choose these two themselves: the port on their own side, and which
	// of our addresses they use.
	fromPort int
	to       netip.Addr
	// An unusual visitor does things that programs do not normally do, but could.
	unusual bool
}

// applies says whether a condition, or a whole rule, is about a visitor.
type applies int

const (
	never applies = iota
	maybe
	always
)

type condition func(visitor) applies

// unknown is used for every condition that Hostwise does not understand.
func unknown(visitor) applies { return maybe }

// known turns a plain yes or no into an answer.
func known(yes bool) applies {
	if yes {
		return always
	}
	return never
}

// everyone is a condition with the same answer for every visitor.
func everyone(yes bool) condition {
	return func(visitor) applies { return known(yes) }
}

// unlessUnusual is for conditions that unusual visitors can change as they like.
func (rs *ruleset) unlessUnusual(is condition) condition {
	rs.unusual = true
	return func(v visitor) applies {
		if v.unusual {
			return maybe
		}
		return is(v)
	}
}

// all asks several questions. It is only as sure as the least sure answer.
func all(questions []condition, v visitor) applies {
	sure := always
	for _, is := range questions {
		if sure = min(sure, is(v)); sure == never {
			break
		}
	}
	return sure
}

// anyOf is about everyone that at least one of these conditions is about.
func anyOf(conditions []condition) condition {
	return func(v visitor) applies {
		best := never
		for _, is := range conditions {
			best = max(best, is(v))
		}
		return best
	}
}

// not turns a condition around. It swaps never and always, and keeps maybe.
func not(c condition) condition {
	return func(v visitor) applies { return always - c(v) }
}

func familyIs(family string) condition {
	if ipNames[family] == "" {
		return unknown
	}
	return func(v visitor) applies { return known(v.family == family) }
}

// protocolIs knows that visitors use TCP or UDP. Rules about the other protocols
// on this list, such as ping messages ("icmp"), are never about them.
func protocolIs(names []string) condition {
	others := []string{"tcp", "udp", "icmp", "icmpv6", "ipv6-icmp", "igmp", "esp", "ah", "gre", "sctp", "vrrp", "udplite"}
	return func(v visitor) applies {
		if slices.Contains(names, v.protocol) {
			return always
		}
		for _, name := range names {
			if !slices.Contains(others, name) {
				return maybe
			}
		}
		return never
	}
}

// stateIs is about the memory that Linux has of earlier connections. A visitor
// starts a new one, unless some rule tells Linux not to keep track.
func (rs *ruleset) stateIs(names []string) condition {
	var isNew, untracked, strange bool
	for _, name := range names {
		switch strings.ToLower(name) {
		case "new":
			isNew = true
		case "untracked":
			untracked = true
		case "established", "related", "invalid":
		case "dnat": // redirected visitors never get to a rule like this, see "moved"
		default:
			strange = true
		}
	}
	return func(visitor) applies {
		switch {
		case isNew && (untracked || !rs.notrack):
			return always
		case isNew || strange || (untracked && rs.notrack):
			return maybe
		}
		return never
	}
}

// wasMoved is about visitors that a port forward sent here. Those never get to a
// rule like this, see "moved". Without tracking, Linux cannot answer the question.
func (rs *ruleset) wasMoved(visitor) applies {
	if rs.notrack {
		return maybe
	}
	return never
}

// arrivesVia is about the network connection a visitor comes in through. "lo" is
// how a computer talks to itself, so no stranger ever uses it.
func arrivesVia(names []string) condition {
	for _, name := range names {
		if name != "lo" {
			return unknown
		}
	}
	return everyone(false)
}

// addressedTo is about the kind of address a visitor connects to. It is always
// this computer's own, which Linux calls "local".
func addressedTo(kinds []string) condition {
	if slices.Contains(kinds, "local") {
		return everyone(true)
	}
	for _, kind := range kinds {
		if kind != "broadcast" && kind != "multicast" && kind != "anycast" && kind != "unicast" {
			return unknown
		}
	}
	return everyone(false)
}

// flagsAre is about the marks on a TCP message. The first message of a new
// connection must have the mark "syn", and not "fin", "rst" or "ack". It normally
// has no others, but Linux does not mind them. Only the flags in mask are compared.
func (rs *ruleset) flagsAre(mask, want []string) condition {
	fixed, extra := []string{"syn", "fin", "rst", "ack"}, []string{"psh", "urg", "ecn", "cwr"}
	known := slices.Concat(fixed, extra)
	if slices.ContainsFunc(slices.Concat(mask, want), func(flag string) bool { return !slices.Contains(known, flag) }) {
		return unknown
	}
	usual, canChange := true, false
	for _, flag := range known {
		looks, wants := slices.Contains(mask, flag), slices.Contains(want, flag)
		switch {
		case wants && !looks:
			return everyone(false) // nobody can have a flag that is ignored
		case looks && slices.Contains(fixed, flag) && wants != (flag == "syn"):
			return everyone(false)
		case looks && slices.Contains(extra, flag):
			usual, canChange = usual && !wants, true
		}
	}
	if canChange {
		return rs.unlessUnusual(everyone(usual))
	}
	return everyone(usual)
}

// portIn asks whether the visitor knocks on one of these doors.
func (rs *ruleset) portIn(ranges []portRange) condition {
	rs.ports.add(ranges)
	return func(v visitor) applies { return known(portListed(ranges, v.port)) }
}

// fromPortIn asks whether the visitor sends from one of these ports.
func (rs *ruleset) fromPortIn(ranges []portRange) condition {
	rs.fromPorts.add(ranges)
	return func(v visitor) applies { return known(portListed(ranges, v.fromPort)) }
}

func portListed(ranges []portRange, port int) bool {
	return slices.ContainsFunc(ranges, func(r portRange) bool { return r.first <= port && port <= r.last })
}

// fromIn asks whether the visitor comes from one of these addresses. Very long
// lists would take too much time, so those stay unknown.
func (rs *ruleset) fromIn(ranges []addressRange) condition {
	if len(rs.from)+2*len(ranges) > maxAddressMarks {
		return unknown
	}
	rs.from.add(ranges)
	return func(v visitor) applies { return known(anyContains(ranges, v.from)) }
}

// toIn asks whether the visitor uses one of these addresses of ours.
func (rs *ruleset) toIn(ranges []addressRange) condition {
	rs.to.add(ranges)
	return func(v visitor) applies {
		if !v.to.IsValid() { // we could not find out our own addresses
			return maybe
		}
		return known(anyContains(ranges, v.to))
	}
}
