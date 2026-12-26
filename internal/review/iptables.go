package review

import (
	"errors"
	"strconv"
	"strings"
)

// This file understands rules written the iptables way, such as:
//
//	-A INPUT -p tcp --dport 22 -j ACCEPT
//
// It only trusts conditions it knows. Any other condition makes the rule a
// "maybe", and an action it does not know could do anything.

// hooks says where the built-in iptables chains meet incoming traffic.
var hooks = map[string]string{"INPUT": "input", "PREROUTING": "prerouting"}

// parseIPTables reads the output of iptables-save into chains. The table names
// get a prefix, so that old-style rules are kept apart from modern ones.
func parseIPTables(data, family, prefix string) (map[chainID]*chain, error) {
	chains := map[chainID]*chain{}
	table := ""
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || line[0] == '#' || line == "COMMIT":
		case line[0] == '*':
			table = prefix + line[1:]
		case line[0] == ':': // for example ":INPUT DROP [0:0]"
			words := strings.Fields(line[1:])
			if table == "" || len(words) < 2 {
				return nil, errors.New("unexpected chain in the iptables rules")
			}
			c := &chain{Family: family, Table: table, Name: words[0], Hook: hooks[words[0]], Type: "filter"}
			if table == prefix+"nat" {
				c.Type = "nat"
			}
			if words[1] == "DROP" {
				c.Policy = "drop"
			}
			chains[chainID{family, table, c.Name}] = c
		case strings.HasPrefix(line, "-A "):
			words, err := splitQuoted(line)
			if err != nil || len(words) < 2 {
				return nil, errors.New("unexpected rule in the iptables rules")
			}
			c := chains[chainID{family, table, words[1]}]
			if c == nil {
				return nil, errors.New("an iptables rule belongs to an unknown chain")
			}
			c.rules = append(c.rules, rule{iptables: words[2:], isIPTables: true})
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

// needsIPTables reports whether nft hid part of a rule. It then shows only the
// name of the iptables extension ("xt") and not what it does.
func needsIPTables(r rule) bool {
	for _, st := range r.nft {
		if _, ok := st["xt"]; ok {
			return true
		}
	}
	return false
}

func (rs ruleset) hidesDetails(family string) bool {
	for _, c := range rs.chains {
		for _, r := range c.rules {
			if c.Family == family && needsIPTables(r) {
				return true
			}
		}
	}
	return false
}

// fillIn replaces the rules that nft could not explain with the iptables
// version of the same rule. Rules are paired by position, so a chain is left
// alone unless both tools list the same number of rules.
func (rs ruleset) fillIn(details map[chainID]*chain) {
	for id, c := range rs.chains {
		d := details[id]
		if d == nil || len(d.rules) != len(c.rules) {
			continue
		}
		for i := range c.rules {
			if needsIPTables(c.rules[i]) {
				c.rules[i] = d.rules[i]
			}
		}
	}
}

// judgeIPTables decides whether a rule is about our stranger and what it does.
func (rs ruleset) judgeIPTables(words []string, c *chain, ipFamily string, depth int) (applies, outcome) {
	match, action := always, next
	strange := false // set when we meet a condition we do not know
	narrow := func(a applies) { match = min(match, a) }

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
		if i+1 >= len(words) {
			return maybe, anything // every option we know is followed by a value
		}
		option, value := words[i], words[i+1]
		i++
		switch option {
		case "-j", "-g":
			// Whatever follows are settings of the action itself.
			action = rs.iptablesAction(option, value, c, ipFamily, depth)
			i = len(words)
		case "-m":
			switch value {
			case "conntrack", "state", "tcp", "udp", "icmp", "icmp6", "comment", "multiport",
				"addrtype", "limit", "hl", "ttl", "rt":
				// These only announce the options that follow.
			default:
				strange = true
			}
		case "--comment":
		case "-i":
			switch {
			case value != "lo":
				narrow(maybe)
			case !negated:
				narrow(never)
			}
		case "-p":
			if !negated && (value == "icmp" || value == "ipv6-icmp" || value == "icmpv6") {
				narrow(never)
			} else {
				narrow(maybe)
			}
		case "--ctstate", "--state":
			if !negated && everyPart(value, func(s string) bool {
				return s == "RELATED" || s == "ESTABLISHED" || s == "INVALID"
			}) {
				narrow(never)
			} else {
				narrow(maybe)
			}
		case "--dport", "--dports":
			if !negated && everyPart(value, isPort) {
				narrow(never) // a port that was opened (or closed) on purpose
			} else {
				narrow(maybe)
			}
		case "--dst-type":
			narrow(addressedTo(strings.ToLower(value), negated))
		case "-s", "-d", "--sport", "--sports", "--icmp-type", "--icmpv6-type", "--src-type",
			"--limit", "--limit-burst", "--hl-eq", "--ttl-eq", "--rt-type":
			narrow(maybe)
		default:
			strange = true
			i-- // it may not have a value, so look at the next word again
		}
	}
	if strange {
		match = maybe
	}
	return match, action
}

func (rs ruleset) iptablesAction(option, target string, c *chain, ipFamily string, depth int) outcome {
	if option == "-j" {
		switch target {
		case "ACCEPT":
			return accept
		case "DROP", "REJECT":
			return drop
		case "RETURN":
			return back
		case "LOG", "NFLOG":
			return next
		}
	}
	return rs.follow(target, option == "-j", c, ipFamily, depth)
}

func everyPart(list string, ok func(string) bool) bool {
	for _, part := range strings.Split(list, ",") {
		if !ok(part) {
			return false
		}
	}
	return true
}

// isPort is true for one plain port number, and false for a range like 1:65535.
func isPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0
}
