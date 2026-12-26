package review

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// This file tries every door and writes down which ones open, and to whom.

// status says how far a visitor gets, from nowhere to all the way in.
type status byte

const (
	shut      status = iota // blocked
	forwarded               // sent on by a port forward, before the main rules
	unsure                  // depends on something that Hostwise does not check
	open                    // let in
)

// way is a way in through one door. It may only work for those who send from
// certain ports, or who use certain addresses of ours. Both are lists, such as
// "53, 67", and empty if it makes no difference.
type way struct {
	status        status
	fromPorts, to string
}

// Opening is a set of doors that the firewall does not keep shut. If several
// openings are about the same visitor and door, then the simplest one works. The
// others may not: who can just walk in from any port does not need a special one.
type Opening struct {
	IP     string   `json:"ip"`     // "IPv4" or "IPv6"
	Status string   `json:"status"` // "open", "unclear" or "forwarded"
	From   []string `json:"from"`   // who gets in; 0.0.0.0/0 and ::/0 mean anyone
	Except []string `json:"except,omitempty"`
	TCP    []string `json:"tcp"` // ports, such as "22" or "8000-9000"
	UDP    []string `json:"udp"`
	// Visitors have to send from one of these ports, or use one of these
	// addresses of ours. Left out if it makes no difference.
	FromPorts []string `json:"from_ports,omitempty"`
	To        []string `json:"to,omitempty"`
}

// level says how well a firewall protects the computer, from best to worst.
type level int

const (
	protected    level = iota // at most a few doors are open
	questionable              // many doors are open, or some go around the firewall
	unclear                   // Hostwise does not understand enough of the rules
	unprotected               // anyone can get in almost anywhere
)

const (
	fewPorts     = 100          // more than this is hardly opened one by one
	mostPorts    = lastPort / 2 // more than this, and few doors are left to protect
	crowd        = 1.0 / 8      // this share of all addresses is no longer a private network
	ordinaryPort = 50000        // programs normally send from a high port like this one
)

// survey is what we found out about all doors, for IPv4 or for IPv6.
type survey struct {
	family   string
	openings []Opening
	level    level
	shut     bool   // some door is shut, at least to normal visitors from somewhere
	problem  string // why we could not do this survey
}

// unreadable is the survey for rules that we cannot read or follow. Every door
// may be open then, and we say so instead of leaving it out.
func unreadable(family, problem string) survey {
	all := []string{"1-65535"}
	return survey{family: family, level: unclear, problem: problem, openings: []Opening{
		{IP: ipNames[family], Status: statusNames[unsure], From: []string{everyoneIn[family]}, TCP: all, UDP: all},
	}}
}

// group is a set of addresses whose visitors are all treated the same.
type group struct {
	from     []addressRange
	share    float64 // which part of all addresses this is
	tcp, udp [][]way // for each stretch of ports, all ways in
}

// tryAll knocks on every stretch of doors from every stretch of addresses, and
// groups the addresses by what happened. It gives up if that takes too long.
func (rs *ruleset) tryAll(family string, ports []portRange) (groups []*group, ok bool) {
	rs.steps = 0
	try, known := rs.attempt(family), map[string]*group{}
	var neighbours *group
	for _, from := range rs.from.stretches(family) {
		if neighbours != nil && anyContains(impossible, from.first) {
			neighbours.add(from) // it makes no difference, and gives simpler answers
			continue
		}
		g := &group{}
		for _, p := range ports {
			g.tcp = append(g.tcp, try.knock(visitor{family: family, protocol: "tcp", from: from.first, port: p.first}))
			g.udp = append(g.udp, try.knock(visitor{family: family, protocol: "udp", from: from.first, port: p.first}))
		}
		if rs.steps > maxSteps {
			return nil, false
		}
		what := fmt.Sprint(g.tcp, g.udp)
		if known[what] == nil {
			known[what] = g
		}
		neighbours = known[what]
		neighbours.add(from)
	}
	// "Anyone" is the group that holds most of all addresses, so it goes first.
	return slices.SortedFunc(maps.Values(known), func(a, b *group) int {
		return cmp.Or(cmp.Compare(b.share, a.share), a.from[0].first.Compare(b.from[0].first))
	}), true
}

// survey finds out which doors open, and to whom.
func (rs *ruleset) survey(family string) survey {
	ports := rs.ports.stretches()
	groups, ok := rs.tryAll(family, ports)
	if !ok {
		return unreadable(family, "there are too many rules to try every door in a reasonable time")
	}
	s := survey{family: family, openings: []Opening{}}
	share := map[level]float64{}
	for i, g := range groups {
		share[g.level(ports)] += g.share
		s.shut = s.shut || slices.ContainsFunc(slices.Concat(g.tcp, g.udp), func(ways []way) bool { return !gets(ways, way{}) })
		for _, w := range g.ways() {
			o := g.opening(family, ports, w)
			if i > 0 {
				anyone := groups[0].opening(family, ports, w)
				if slices.Equal(o.TCP, anyone.TCP) && slices.Equal(o.UDP, anyone.UDP) {
					continue // already said
				}
			} else {
				o.From = []string{everyoneIn[family]}
				for _, other := range groups[1:] {
					if !other.getsAsFar(g, w) {
						o.Except = append(o.Except, addressNames(other.from)...)
					}
				}
			}
			s.openings = append(s.openings, o)
		}
	}
	switch {
	case share[unprotected] >= crowd:
		s.level = unprotected
	case share[unprotected]+share[unclear] >= crowd:
		s.level = unclear
	case len(share) > 1 || share[questionable] > 0:
		s.level = questionable
	}
	return s
}

// attempt holds the choices that visitors have on their way to any door.
type attempt struct {
	rules     *ruleset
	route     []*chain
	to        [][]netip.Addr // our addresses; the rules treat those in one list the same
	fromPorts []portRange
}

func (rs *ruleset) attempt(family string) attempt {
	try := attempt{rules: rs, route: rs.route(family), fromPorts: rs.fromPorts.stretches()}
	for _, stretch := range rs.to.stretches(family) {
		same := slices.DeleteFunc(slices.Clone(rs.own), func(a netip.Addr) bool { return !stretch.contains(a) })
		if len(same) > 0 {
			try.to = append(try.to, same)
		}
	}
	if try.to == nil {
		try.to = [][]netip.Addr{{netip.Addr{}}} // not known
	}
	return try
}

// knock tries one door in every way, because visitors choose whatever gets them
// furthest. It returns all ways that get them somewhere, the best ones first.
func (try attempt) knock(v visitor) []way {
	worksAt := map[way][]string{}
	for _, to := range try.to {
		got := make([]status, len(try.fromPorts))
		for i, from := range try.fromPorts {
			v.to, v.fromPort = to[0], from.first
			got[i] = try.rules.visit(try.route, v)
			if try.rules.unusual {
				trickster := v
				trickster.unusual = true
				got[i] = max(got[i], try.rules.visit(try.route, trickster))
			}
		}
		for status := open; status > shut; status-- {
			good := pick(try.fromPorts, func(i int) bool { return got[i] == status })
			w := way{status: status}
			ordinary := portListed(good, ordinaryPort)
			if !ordinary {
				w.fromPorts = strings.Join(portNames(good), ", ")
			}
			if len(good) > 0 {
				for _, a := range to {
					worksAt[w] = append(worksAt[w], ownName(a))
				}
			}
			if ordinary {
				break // nobody needs a special port to get less far
			}
		}
	}
	ways, all := []way{}, len(slices.Concat(try.to...))
	for w, names := range worksAt {
		if len(names) < all {
			slices.Sort(names)
			w.to = strings.Join(slices.Compact(names), ", ")
		}
		ways = append(ways, w)
	}
	slices.SortFunc(ways, compareWays)
	return ways
}

func compareWays(a, b way) int {
	return cmp.Or(cmp.Compare(b.status, a.status), cmp.Compare(a.fromPorts, b.fromPorts), cmp.Compare(a.to, b.to))
}

// gets reports whether one of these ways gets visitors at least as far as w does,
// without needing a port or address that w does not need.
func gets(ways []way, w way) bool {
	return slices.ContainsFunc(ways, func(our way) bool {
		return our.status >= w.status && (our.fromPorts == "" || our.fromPorts == w.fromPorts) && (our.to == "" || our.to == w.to)
	})
}

func (g *group) add(r addressRange) {
	g.share += position(r.last) - position(r.first)
	if last := len(g.from) - 1; last >= 0 && g.from[last].last.Next() == r.first {
		g.from[last].last = r.last
		return
	}
	g.from = append(g.from, r)
}

// ways lists all the different ways in that this group has, at any door.
func (g *group) ways() []way {
	different := map[way]bool{}
	for _, ways := range slices.Concat(g.tcp, g.udp) {
		for _, w := range ways {
			different[w] = true
		}
	}
	return slices.SortedFunc(maps.Keys(different), compareWays)
}

// opening lists the doors where this group has a certain way in.
func (g *group) opening(family string, ports []portRange, w way) Opening {
	split := func(list string) []string {
		return strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' })
	}
	return Opening{IP: ipNames[family], Status: statusNames[w.status], From: addressNames(g.from),
		TCP:       portNames(pick(ports, func(i int) bool { return slices.Contains(g.tcp[i], w) })),
		UDP:       portNames(pick(ports, func(i int) bool { return slices.Contains(g.udp[i], w) })),
		FromPorts: split(w.fromPorts), To: split(w.to)}
}

// getsAsFar reports whether this group gets at least as far as another group does
// in a certain way, at every door.
func (g *group) getsAsFar(other *group, w way) bool {
	for i := range other.tcp {
		if (slices.Contains(other.tcp[i], w) && !gets(g.tcp[i], w)) || (slices.Contains(other.udp[i], w) && !gets(g.udp[i], w)) {
			return false
		}
	}
	return true
}

// level says how much is open to this group. It counts TCP and UDP ports apart
// and looks at whichever has more.
func (g *group) level(ports []portRange) level {
	count := func(counts func(way) bool) int {
		tcp, udp := 0, 0
		for i, p := range ports {
			if slices.ContainsFunc(g.tcp[i], counts) {
				tcp += p.last - p.first + 1
			}
			if slices.ContainsFunc(g.udp[i], counts) {
				udp += p.last - p.first + 1
			}
		}
		return max(tcp, udp)
	}
	switch {
	case count(func(w way) bool { return w.status == open && w.to == "" }) > mostPorts:
		return unprotected
	case count(func(w way) bool { return w.status == unsure || w.status == forwarded }) > fewPorts:
		return unclear
	case count(func(w way) bool { return w.status == open }) > fewPorts,
		count(func(w way) bool { return w.status == forwarded }) > 0:
		return questionable
	}
	return protected
}

// position places an address on a line from 0 to 1.
func position(a netip.Addr) float64 {
	result, scale := 0.0, 1.0
	for _, b := range a.AsSlice() {
		scale /= 256
		result += float64(b) * scale
	}
	return result
}
