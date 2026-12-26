package review

import (
	"errors"
	"strconv"
	"strings"
)

// This file translates rules written the iptables way, such as:
//
//	-A INPUT -p tcp --dport 22 -j ACCEPT
//
// It only trusts conditions it knows. Any other condition makes the rule a
// "maybe", and an action it does not know could do anything.

// hooks says where the built-in iptables chains meet incoming traffic, and
// priorities which table goes first. Linux uses these same numbers.
var (
	hooks      = map[string]string{"INPUT": "input", "PREROUTING": "prerouting"}
	priorities = map[string]int{"raw": -300, "mangle": -150, "nat": -100, "filter": 0, "security": 50}
)

// readIPTables reads the output of iptables-save into chains. The table names
// get a prefix, so that old-style rules are kept apart from modern ones.
func (rs *ruleset) readIPTables(data, family, prefix string) (map[chainID]*chain, error) {
	chains := map[chainID]*chain{}
	table, priority := "", 0
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || line[0] == '#' || line == "COMMIT":
		case line[0] == '*':
			var ok bool
			if priority, ok = priorities[line[1:]]; !ok {
				return nil, errors.New("unexpected table in the iptables rules")
			}
			table = prefix + line[1:]
		case line[0] == ':': // for example ":INPUT DROP [0:0]"
			words := strings.Fields(line[1:])
			if table == "" || len(words) < 2 {
				return nil, errors.New("unexpected chain in the iptables rules")
			}
			c := &chain{family: family, table: table, name: words[0], hook: hooks[words[0]], priority: priority, policy: accept}
			if words[1] == "DROP" {
				c.policy = drop
			}
			chains[chainID{family, table, c.name}] = c
		case strings.HasPrefix(line, "-A "):
			words, err := splitQuoted(line)
			if err != nil || len(words) < 2 {
				return nil, errors.New("unexpected rule in the iptables rules")
			}
			c := chains[chainID{family, table, words[1]}]
			if c == nil {
				return nil, errors.New("an iptables rule belongs to an unknown chain")
			}
			c.rules = append(c.rules, rs.iptablesRule(words[2:]))
		default:
			return nil, errors.New("unexpected line in the iptables rules")
		}
	}
	return chains, nil
}

// splitQuoted splits a line into words and keeps "quoted text" together, so a
// comment such as "-j DROP" is never mistaken for an instruction.
func splitQuoted(line string) ([]string, error) {
	var words []string
	var word strings.Builder
	inWord, inQuotes, escaped := false, false, false
	for _, r := range line {
		switch {
		case escaped:
			word.WriteRune(r)
			escaped = false
		case r == '\\' && inQuotes:
			escaped = true
		case r == '"':
			inQuotes, inWord = !inQuotes, true
		case r == ' ' && !inQuotes:
			if inWord {
				words = append(words, word.String())
				word.Reset()
			}
			inWord = false
		default:
			word.WriteRune(r)
			inWord = true
		}
	}
	if inQuotes || escaped {
		return nil, errors.New("a quote is not closed")
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, nil
}

// iptablesRule translates the words of one rule.
func (rs *ruleset) iptablesRule(words []string) rule {
	r := rule{then: action{end: next}}
	acts := false    // set when we find an action; a rule without one only counts
	strange := false // set when we meet a condition we do not know
	detour := false  // set when the rule is about messages with travel instructions
	for i := 0; i < len(words); i++ {
		// After an unknown condition we cannot tell its settings from other
		// options, so skip ahead to the action. The action itself is still clear.
		if strange && words[i] != "-j" && words[i] != "-g" {
			continue
		}
		negated := words[i] == "!"
		if negated {
			i++
		}
		if i+1 >= len(words) { // every option we know is followed by a value
			return rule{when: []condition{unknown}, then: action{end: anything}}
		}
		option, value := words[i], words[i+1]
		i++

		var is condition
		switch option {
		case "-j", "-g":
			// Whatever follows are settings of the action itself.
			r.then, acts = rs.iptablesAction(option, value), true
			i = len(words)
		case "-m":
			switch value {
			case "conntrack", "state", "tcp", "udp", "icmp", "icmp6", "comment", "multiport",
				"iprange", "addrtype", "limit", "hl", "ttl", "rt":
				// These only announce the options that follow.
			default:
				strange = true
			}
		case "--comment":
		case "-i":
			is = arrivesVia([]string{value})
		case "-p":
			is = protocolIs([]string{value})
		case "-s", "--src-range", "-d", "--dst-range":
			if r, ok := readRange(value); !ok {
				is = unknown
			} else if strings.HasPrefix(option, "-d") || option == "--dst-range" {
				is = rs.toIn([]addressRange{r})
			} else {
				is = rs.fromIn([]addressRange{r})
			}
		case "--dport", "--dports":
			is = iptablesPorts(rs.portIn, value)
		case "--sport", "--sports":
			is = iptablesPorts(rs.fromPortIn, value)
		case "--ctstate", "--state":
			is = rs.stateIs(strings.Split(value, ","))
		case "--dst-type":
			is = addressedTo(strings.Split(strings.ToLower(value), ","))
		case "--tcp-flags": // looks at the first list of flags, and expects the second
			if i+1 < len(words) {
				is = rs.flagsAre(flagNames(value), flagNames(words[i+1]))
				i++
			}
		case "--rt-type":
			detour = true
		case "--icmp-type", "--icmpv6-type", "--src-type",
			"--limit", "--limit-burst", "--hl-eq", "--ttl-eq":
			is = unknown
		default:
			strange = true
			i-- // it may not have a value, so look at the next word again
		}
		if is != nil && negated {
			is = not(is)
		}
		if is != nil {
			r.when = append(r.when, is)
		}
	}
	if strange && !acts {
		r.then.end = anything // one of the words we do not know could be an action
	}
	if detour && r.then.end == drop {
		// Visitors do not normally use these instructions, and would not start
		// if it gets them blocked.
		r.when = append(r.when, everyone(false))
	} else if strange || detour {
		r.when = append(r.when, unknown)
	}
	return r
}

func (rs *ruleset) iptablesAction(option, target string) action {
	switch target {
	case "ACCEPT", "MASQUERADE", "SNAT":
		return action{end: accept}
	case "DROP", "REJECT":
		return action{end: drop}
	case "RETURN":
		return action{end: back}
	case "DNAT", "REDIRECT", "TPROXY", "NETMAP":
		return action{end: moved}
	case "CT", "NOTRACK":
		rs.notrack = true
		return action{end: next}
	case "LOG", "NFLOG", "MARK", "CONNMARK", "TRACE", "TCPMSS", "CHECKSUM", "SET", "DSCP", "TOS", "TTL", "HL", "CLASSIFY":
		return action{end: next} // these write something down and carry on
	}
	return action{chain: target, leave: option == "-g"} // a chain, or something unknown
}

// iptablesPorts understands lists such as "22,80,8000:9000".
func iptablesPorts(ask func([]portRange) condition, list string) condition {
	var ports []portRange
	for _, part := range strings.Split(list, ",") {
		first, last, isRange := strings.Cut(part, ":")
		if !isRange {
			last = first
		}
		a, err1 := strconv.ParseUint(first, 10, 16)
		b, err2 := strconv.ParseUint(last, 10, 16)
		if err1 != nil || err2 != nil || a > b {
			return unknown
		}
		ports = append(ports, portRange{int(a), int(b)})
	}
	return ask(ports)
}

func flagNames(list string) []string {
	if list == "NONE" {
		return nil
	}
	return strings.Split(strings.ToLower(list), ",")
}
