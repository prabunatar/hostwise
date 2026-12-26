package review

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// This file puts what we found into words.

var (
	ipNames     = map[string]string{"ip": "IPv4", "ip6": "IPv6"}
	everyoneIn  = map[string]string{"ip": "0.0.0.0/0", "ip6": "::/0"}
	statusNames = map[status]string{open: "open", unsure: "unclear", forwarded: "forwarded"}
)

// describe turns surveys into sentences. What is true for both IPv4 and IPv6 is
// said only once.
func describe(surveys []survey) []string {
	var order []string
	about := map[string][]string{}
	say := func(s survey, sentence string) {
		if about[sentence] == nil {
			order = append(order, sentence)
		}
		about[sentence] = append(about[sentence], ipNames[s.family])
	}
	for _, status := range []status{open, unsure, forwarded} {
		for _, s := range surveys {
			for _, o := range s.openings {
				if s.problem == "" && o.Status == statusNames[status] {
					say(s, o.sentence())
				}
			}
		}
	}
	for _, s := range surveys {
		switch {
		case s.problem != "":
			say(s, s.problem)
		case len(s.openings) == 0:
			say(s, "every port is blocked")
		case s.shut:
			say(s, "everything else is blocked")
		}
	}
	sentences := []string{}
	for _, sentence := range order {
		sentences = append(sentences, strings.Join(about[sentence], " and ")+": "+sentence)
	}
	return sentences
}

func (o Opening) sentence() string {
	who, where := shorten(o.From), o.where()
	if slices.Contains(o.From, everyoneIn["ip"]) || slices.Contains(o.From, everyoneIn["ip6"]) {
		who = "anyone"
	}
	if len(o.Except) > 0 {
		who += " except " + shorten(o.Except)
	}
	switch o.Status {
	case statusNames[open]:
		return who + " can connect to " + where
	case statusNames[forwarded]:
		return "a port forward, such as Docker makes, takes " + who + " on " + where + " past these rules, so check that by hand"
	}
	return who + " may be able to connect to " + where + ", depending on something Hostwise does not check"
}

// where lists the doors, such as "TCP 22, 8000-9000 and UDP 53".
func (o Opening) where() string {
	const all = "1-65535"
	tcp, udp := shorten(o.TCP), shorten(o.UDP)
	var parts []string
	for _, p := range []struct{ protocol, ports string }{{"TCP", tcp}, {"UDP", udp}} {
		if p.ports == all {
			parts = append(parts, "every "+p.protocol+" port")
		} else if p.ports != "" {
			parts = append(parts, p.protocol+" "+p.ports)
		}
	}
	where := strings.Join(parts, " and ")
	if where == "UDP 68" || where == "UDP 546" { // ufw and firewalld always open these
		return where + " (computers use this to get a network address)"
	}
	if tcp == all && udp == all {
		where = "every port"
	}
	if len(o.To) > 0 {
		where += " at " + shorten(o.To)
	}
	if len(o.FromPorts) > 0 {
		where += " by sending from port " + shorten(o.FromPorts)
	}
	return where
}

// shorten keeps a long list readable. The JSON output always has all of it.
func shorten(list []string) string {
	const most = 10
	if len(list) > most {
		return strings.Join(list[:most], ", ") + fmt.Sprintf(" (and %d more)", len(list)-most)
	}
	return strings.Join(list, ", ")
}

// pick returns the stretches that we want, and joins the ones that touch.
func pick(ports []portRange, wanted func(int) bool) []portRange {
	var picked []portRange
	for i, p := range ports {
		if !wanted(i) {
			continue
		}
		if last := len(picked) - 1; last >= 0 && picked[last].last+1 == p.first {
			picked[last].last = p.last
		} else {
			picked = append(picked, p)
		}
	}
	return picked
}

// portNames writes ports as "22" or "8000-9000".
func portNames(ports []portRange) []string {
	names := []string{}
	for _, p := range ports {
		if p.first == p.last {
			names = append(names, fmt.Sprint(p.first))
		} else {
			names = append(names, fmt.Sprintf("%d-%d", p.first, p.last))
		}
	}
	return names
}

// addressNames writes addresses the way people do: "10.0.0.5", "10.0.0.0/8", or
// "10.0.0.1-10.0.0.9" if there is no shorter way.
func addressNames(ranges []addressRange) []string {
	names := []string{}
	for _, r := range ranges {
		name := fmt.Sprintf("%s-%s", r.first, r.last)
		for bits := 0; bits <= r.first.BitLen(); bits++ {
			p := netip.PrefixFrom(r.first, bits)
			if p.Masked() == p && lastAddress(p) == r.last {
				name = strings.TrimSuffix(p.String(), fmt.Sprintf("/%d", r.first.BitLen()))
				break
			}
		}
		names = append(names, name)
	}
	return names
}

// ownName names one of our own addresses. Every computer has "link-local" ones
// for use inside its own network. Those can reveal which hardware it has, so we
// only say what kind of address it is.
func ownName(a netip.Addr) string {
	if a.Is6() && a.IsLinkLocalUnicast() {
		return "fe80::/10"
	}
	return a.String()
}
