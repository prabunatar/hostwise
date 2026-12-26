package review

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

// This file translates the output of "nft -j list ruleset". The -j asks for
// JSON, a format of nested boxes with labels, such as:
//
//	{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}
//
// Anything it does not recognise becomes "unknown", and never a guess.

// dig opens nested boxes by their labels. It returns nil if one is missing.
func dig(box any, labels ...string) any {
	for _, label := range labels {
		inside, _ := box.(map[string]any)
		box = inside[label]
	}
	return box
}

func text(box any, labels ...string) string {
	s, _ := dig(box, labels...).(string)
	return s
}

// list turns a box into a list. Some versions of nft write a list with one value
// as just that value.
func list(box any) []any {
	switch box := box.(type) {
	case nil:
		return nil
	case []any:
		return box
	}
	return []any{box}
}

// contents lists everything that these boxes can hold, as far as we know.
var contents = map[string][]string{
	"": nil, "left": nil, "right": nil, "key": nil, "data": nil, "val": nil, // always exactly one thing
	"table":   {"family", "name", "handle", "flags", "comment"},
	"chain":   {"family", "table", "name", "handle", "type", "hook", "prio", "policy", "dev", "comment"},
	"rule":    {"family", "table", "chain", "handle", "index", "expr", "comment"},
	"set":     listContents,
	"map":     listContents,
	"elem":    {"val", "comment", "counter", "last"},
	"match":   {"op", "left", "right"},
	"payload": {"protocol", "field"},
	"meta":    {"key"},
	"ct":      {"key"},
	"fib":     {"result", "flags"},
	"prefix":  {"addr", "len"},
	"reject":  {"type", "expr"},
	"jump":    {"target"},
	"goto":    {"target"},
	"vmap":    {"key", "data"},
	"mangle":  {"key", "value"},
}

var listContents = []string{"family", "table", "name", "handle", "type", "map", "policy", "flags", "elem", "stmt",
	"timeout", "gc-interval", "size", "count", "auto-merge", "comment",
	"op", "set", "key", "data"} // these are for lists that are part of a rule

// covered is what we see instead of a box with something unknown inside.
const covered = "?"

// coverUp hides every box that holds something we do not know, because that may
// change what the rest of the box means. Newer versions of nft, for example, can
// write "tunnel" next to "protocol" and "field". The rule is then about a message
// that travels inside another one, and no longer about the visitor.
func coverUp(label string, box any) any {
	switch box := box.(type) {
	case []any:
		for i, inside := range box {
			box[i] = coverUp("", inside)
		}
	case map[string]any:
		expected, ok := contents[label]
		if ok && expected == nil && len(box) != 1 {
			return covered
		}
		for name, inside := range box {
			if expected != nil && !slices.Contains(expected, name) {
				return covered
			}
			box[name] = coverUp(name, inside)
		}
	}
	return box
}

// readNFT reads all firewall rules, except those of old-style iptables.
func (rs *ruleset) readNFT(data string) error {
	var doc struct {
		Items []map[string]any `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(data), &doc); err != nil {
		return err
	}
	if doc.Items == nil {
		return errors.New("no firewall data found")
	}

	// Rules can refer to tables, chains and lists, so read those first.
	works := map[string]bool{} // whether a table is certainly switched on
	sets := map[chainID][]any{}
	for _, item := range doc.Items {
		if len(item) != 1 {
			return errors.New("a part of the list is empty or damaged")
		}
		for kind, box := range item {
			box = coverUp(kind, box)
			item[kind] = box
			id := chainID{text(box, "family"), text(box, "table"), text(box, "name")}
			switch kind {
			case "table":
				works[id.family+" "+id.name] = hasOnly(dig(box, "flags"), "owner", "persist")
			case "chain":
				c, err := readChain(id, box)
				if err != nil {
					return err
				}
				rs.chains[id] = c
			case "set", "map":
				// Other sets change by themselves while messages come in.
				if hasOnly(dig(box, "flags"), "interval", "constant") {
					sets[id] = list(dig(box, "elem"))
				}
			case "metainfo":
				if version := dig(box, "json_schema_version"); version != nil && version != float64(1) {
					return errors.New("this version of nft writes them in a way that is new to Hostwise")
				}
			case "rule", "counter", "quota", "limit", "ct helper", "ct timeout", "ct expectation", "flowtable", "secmark", "synproxy":
				// Rules come next, and the others do nothing unless a rule uses them.
			default:
				return fmt.Errorf("%q is new to Hostwise", kind)
			}
		}
	}
	for _, c := range rs.chains {
		// An "ingress" chain sees only one of the network connections, and a
		// "bridge" table only what crosses a bridge.
		c.optional = c.hook == "ingress" || c.family == "bridge" || !works[c.family+" "+c.table]
	}
	for _, item := range doc.Items {
		box, ok := item["rule"]
		if !ok {
			continue
		}
		id := chainID{text(box, "family"), text(box, "table"), text(box, "chain")}
		c := rs.chains[id]
		parts, _ := dig(box, "expr").([]any)
		if c == nil || len(parts) == 0 {
			return errors.New("a rule is incomplete or belongs to an unknown chain")
		}
		t := nftTranslator{rs, id, sets}
		c.rules = append(c.rules, t.rule(parts))
	}
	return nil
}

// readChain reads what nft says about a chain, without its rules.
func readChain(id chainID, box any) (*chain, error) {
	c := &chain{family: id.family, table: id.table, name: id.name, hook: text(box, "hook"), policy: accept}
	if text(box, "policy") == "drop" {
		c.policy = drop
	}
	// A chain either meets traffic directly, and then it has both a hook and a
	// priority, or it waits for a rule that sends visitors there.
	known := []string{"", "ingress", "prerouting", "input", "forward", "output", "postrouting", "egress"}
	priority, hasPriority := dig(box, "prio").(float64)
	if box == covered || !slices.Contains(known, c.hook) || hasPriority != (c.hook != "") {
		return nil, fmt.Errorf("it is not clear what the chain %q does", id.name)
	}
	c.priority = int(priority)
	return c, nil
}

// hasOnly reports whether all flags are ones that we know to be harmless. Some
// versions of nft print nonsense for table flags, and that is never harmless.
func hasOnly(flags any, harmless ...any) bool {
	return !slices.ContainsFunc(list(flags), func(flag any) bool { return !slices.Contains(harmless, flag) })
}

// nftTranslator translates the rules of one chain.
type nftTranslator struct {
	rs    *ruleset
	chain chainID
	sets  map[chainID][]any // lists with a name, such as "blocked"
}

// rule translates the parts of a rule: conditions first, and then an action.
func (t nftTranslator) rule(parts []any) rule {
	r := rule{then: action{end: next}}
	for _, part := range parts {
		statement, _ := part.(map[string]any)
		if len(statement) != 1 {
			return t.mystery(r)
		}
		for kind, box := range statement {
			if end, ok := verdicts[kind]; ok && box == nil {
				r.then.end = end
				return r
			}
			switch kind {
			case "match":
				r.when = append(r.when, t.match(box)...)
				continue
			case "limit", "quota", "ct count", "set", "meter": // applies some of the time, such as 3 times a minute
				r.when = append(r.when, unknown)
				continue
			case "counter", "last", "log", "comment", "ct helper", "ct timeout": // only takes notes
				if asks(box) {
					r.when = append(r.when, unknown)
				}
				continue
			case "notrack":
				t.rs.notrack = true
				continue
			case "mangle": // writes a mark on the message, or changes its contents
				if dig(box, "key", "meta") == nil && dig(box, "key", "ct") == nil {
					return t.mystery(r)
				}
				if _, plain := dig(box, "value").(float64); !plain {
					r.when = append(r.when, unknown)
				}
				continue
			case "reject":
				if _, ok := box.(map[string]any); !ok && box != nil {
					return t.mystery(r)
				}
				r.when = append(r.when, t.refusal(text(box, "type"), parts))
				r.then.end = drop
			case "snat", "masquerade", "dnat", "redirect", "tproxy":
				if family := text(box, "family"); family != "" {
					r.when = append(r.when, familyIs(family))
				}
				r.then.end = moved
				if kind == "snat" || kind == "masquerade" { // only changes the sender's address
					r.then.end = accept
				}
			case "jump", "goto":
				r.then = action{chain: text(box, "target"), leave: kind == "goto"}
				if r.then.chain == "" {
					return t.mystery(r)
				}
			case "vmap":
				choices, ok := t.choices(box)
				if !ok {
					return t.mystery(r)
				}
				r.then = action{choices: choices}
			case "xt":
				r.hidden = true
				return t.mystery(r)
			default:
				return t.mystery(r)
			}
			return r
		}
	}
	return r
}

// verdicts are the actions that need no explanation.
var verdicts = map[string]outcome{"accept": accept, "drop": drop, "return": back, "continue": next}

// asks reports whether there is a question inside a box. "ct helper set tcp dport
// map { 21 : "ftp" }" has one, and for any other port the rule stops there.
func asks(box any) bool {
	labels, _ := box.(map[string]any)
	for _, inside := range labels {
		for _, part := range list(inside) {
			if _, ok := part.(map[string]any); ok {
				return true
			}
		}
	}
	return false
}

// refusal returns the condition that hides in how a rule refuses visitors. IPv4 and
// IPv6 have their own messages for that, so "reject with icmp" is about IPv4 only.
func (t nftTranslator) refusal(kind string, parts []any) condition {
	switch kind {
	case "icmpx": // stands for whichever of the two fits
		return everyone(true)
	case "icmp":
		return familyIs("ip")
	case "icmpv6":
		return familyIs("ip6")
	}
	// With "tcp reset", nft forgets to say whether the rule is about only one of
	// them. Old versions do so for other refusals too. That does not matter if the
	// chain or another part of the rule makes it clear.
	obvious := t.chain.family == "ip" || t.chain.family == "ip6" || slices.ContainsFunc(parts, func(part any) bool {
		return strings.HasPrefix(text(part, "match", "left", "payload", "protocol"), "ip")
	})
	if obvious {
		return everyone(true)
	}
	return unknown
}

// mystery is for a rule with a part that we do not understand. It may or may not
// be about a visitor, and it could do anything to them.
func (t nftTranslator) mystery(r rule) rule {
	r.when = append(r.when, unknown)
	r.then = action{end: anything}
	return r
}

// choices translates a list such as { 22 : accept, 23 : drop } into one rule for
// each choice.
func (t nftTranslator) choices(box any) ([]rule, bool) {
	pairs, ok := t.values(dig(box, "data"))
	choices := []rule{}
	for _, item := range pairs {
		pair, _ := item.([]any)
		if len(pair) != 2 {
			return nil, false
		}
		is := map[string]any{"op": "==", "left": dig(box, "key"), "right": pair[0]}
		choices = append(choices, t.rule([]any{map[string]any{"match": is}, pair[1]}))
	}
	return choices, ok
}

// match translates a comparison. The left side says what to look at, and the
// right side holds the values to compare it with.
func (t nftTranslator) match(box any) []condition {
	left, op, right := dig(box, "left"), text(box, "op"), dig(box, "right")
	if flags := t.tcpFlags(left, op, right); flags != nil {
		return []condition{protocolIs([]string{"tcp"}), flags}
	}
	values, ok := t.values(right)
	if _, isList := right.([]any); isList && op != "in" {
		ok = false // this means one exact combination, and not "one of these"
	}
	if parts := list(dig(left, "concat")); ok && parts != nil && op == "==" {
		return []condition{t.combination(parts, values)}
	}

	// Only TCP visitors knock on a TCP port, and so on. That stays true when the
	// rule says "not", so it is a condition of its own.
	about, field := everyone(true), left
	if parts := list(dig(left, "&")); len(parts) == 2 {
		field = parts[0] // it looks at only a part of this field
	}
	switch protocol := text(field, "payload", "protocol"); {
	case dig(field, "payload") == nil, protocol == "th": // "th" is the port of any protocol
	case protocol == "ip", protocol == "ip6":
		about = familyIs(protocol)
	default:
		about = protocolIs([]string{protocol})
	}

	is := unknown
	switch {
	case !ok:
	case text(left, "payload", "field") == "dport":
		is = nftPorts(t.rs.portIn, op, values)
	case text(left, "payload", "field") == "sport":
		is = nftPorts(t.rs.fromPortIn, op, values)
	case op == "==" || op == "in":
		is = t.isOneOf(left, values)
	case op == "!=":
		is = not(t.isOneOf(left, values))
	}
	return []condition{about, is}
}

func nftPorts(ask func([]portRange) condition, op string, values []any) condition {
	ports, ok := each(values, asPorts)
	switch {
	case !ok:
		return unknown
	case op == "==" || op == "in":
		return ask(ports)
	case op == "!=":
		return not(ask(ports))
	case len(ports) != 1:
		return unknown
	}
	n := ports[0].first
	switch op {
	case "<":
		return ask([]portRange{{0, n - 1}})
	case "<=":
		return ask([]portRange{{0, n}})
	case ">":
		return ask([]portRange{{n + 1, lastPort}})
	case ">=":
		return ask([]portRange{{n, lastPort}})
	}
	return unknown
}

// combination is for rules that compare several things at once, such as
// "ip saddr . tcp dport { 10.0.0.5 . 22, 10.0.0.6 . 80 }".
func (t nftTranslator) combination(parts, values []any) condition {
	var options []condition
	for _, value := range values {
		pieces := list(dig(value, "concat"))
		if len(pieces) != len(parts) {
			return unknown
		}
		var option []condition
		for i, part := range parts {
			option = append(option, t.match(map[string]any{"op": "==", "left": part, "right": pieces[i]})...)
		}
		options = append(options, func(v visitor) applies { return all(option, v) })
	}
	return anyOf(options)
}

func (t nftTranslator) isOneOf(left any, values []any) condition {
	protocol, field := text(left, "payload", "protocol"), text(left, "payload", "field")
	if (protocol == "ip" || protocol == "ip6") && (field == "saddr" || field == "daddr") {
		addresses, ok := each(values, asAddresses)
		switch {
		case !ok:
			return unknown
		case field == "saddr":
			return t.rs.fromIn(addresses)
		}
		return t.rs.toIn(addresses)
	}

	// "fib" looks something up in the list of routes that Linux keeps.
	looksAt, finds := list(dig(left, "fib", "flags")), text(left, "fib", "result")
	if finds == "oif" && slices.Contains(looksAt, any("saddr")) && hasOnly(looksAt, "saddr", "mark", "iif") && len(values) == 1 {
		// Is there a way back to the visitor? Without one, they could not connect.
		if exists, ok := values[0].(bool); ok {
			return everyone(exists)
		}
	}

	names, ok := each(values, asName)
	if !ok {
		return unknown
	}
	only := "" // the value, if there is just one
	if len(names) == 1 {
		only = names[0]
	}
	meta, ct := text(left, "meta", "key"), text(left, "ct", "key")
	switch {
	case protocol == "ip" && field == "protocol", meta == "l4proto":
		return protocolIs(names)
	case protocol == "ip6" && field == "nexthdr" && only == "ipv6-icmp":
		return everyone(false)
	case (meta == "nfproto" && only == "ipv4") || (meta == "protocol" && only == "ip"):
		return familyIs("ip")
	case (meta == "nfproto" && only == "ipv6") || (meta == "protocol" && only == "ip6"):
		return familyIs("ip6")
	case meta == "iif", meta == "iifname":
		return arrivesVia(names)
	case ct == "state":
		return t.rs.stateIs(names)
	case ct == "status" && only == "dnat":
		return t.rs.wasMoved
	case finds == "type" && slices.Equal(looksAt, []any{"daddr"}):
		return addressedTo(names)
	case finds == "type" && slices.Equal(looksAt, []any{"daddr", "iif"}):
		// This is about the addresses of the network connection they arrive through.
		// Visitors might use the address of another one instead.
		return t.rs.unlessUnusual(addressedTo(names))
	}
	return unknown
}

// tcpFlags understands the ways to ask about flags. It returns nil if the
// comparison is about something else.
//
//	tcp flags syn,ack                has at least one of these flags
//	tcp flags ! syn,ack              has none of them
//	tcp flags == syn                 has this flag and no other
//	tcp flags { syn, ack }           has one of them, and no other
//	tcp flags & (syn | ack) == syn   looks only at these two, and finds only "syn"
func (t nftTranslator) tcpFlags(left any, op string, right any) condition {
	mask := []string{"fin", "syn", "rst", "psh", "ack", "urg", "ecn", "cwr"}
	if parts := list(dig(left, "&")); len(parts) == 2 {
		left = parts[0]
		mask = combinedFlags(parts[1])
	}
	if text(left, "payload", "protocol") != "tcp" || text(left, "payload", "field") != "flags" {
		return nil
	}
	options := list(dig(right, "set"))
	if options == nil {
		options = []any{right}
	}
	var is []condition
	for _, option := range options {
		flags := combinedFlags(option)
		switch op {
		case "==", "!=":
			is = append(is, t.rs.flagsAre(mask, flags))
		case "in":
			is = append(is, not(t.rs.flagsAre(flags, nil)))
		case "!":
			is = append(is, t.rs.flagsAre(flags, nil))
		default:
			is = append(is, unknown)
		}
	}
	if op == "!=" {
		return not(anyOf(is))
	}
	return anyOf(is)
}

// combinedFlags understands "syn", ["syn", "ack"] and {"|": ["syn", "ack"]}, also
// when they are nested. For anything else it adds a flag that does not exist, so
// that flagsAre becomes unknown.
func combinedFlags(box any) []string {
	if box == float64(0) {
		return nil // no flags at all
	}
	if joined := dig(box, "|"); joined != nil {
		box = joined
	}
	var flags []string
	for _, part := range list(box) {
		if name, ok := part.(string); ok {
			flags = append(flags, name)
		} else if dig(part, "|") != nil {
			flags = append(flags, combinedFlags(part)...)
		} else {
			flags = append(flags, "?")
		}
	}
	if flags == nil {
		return []string{"?"}
	}
	return flags
}

// values lists what a rule compares with: one value, a list, or the name of a
// set that is defined elsewhere, such as "@blocked".
func (t nftTranslator) values(box any) ([]any, bool) {
	if name, ok := box.(string); ok && strings.HasPrefix(name, "@") {
		items, ok := t.sets[chainID{t.chain.family, t.chain.table, name[1:]}]
		return unwrap(items), ok // only these can be empty
	}
	if set := dig(box, "set"); set != nil {
		box = set
	}
	items := unwrap(list(box))
	return items, len(items) > 0
}

// unwrap opens items that have a comment or a counter, and so a box of their own.
func unwrap(items []any) []any {
	values := []any{}
	for _, item := range items {
		if value := dig(item, "elem", "val"); value != nil {
			item = value
		}
		values = append(values, item)
	}
	return values
}

// each translates a whole list. It fails if one of the values is not understood.
func each[T any](values []any, translate func(any) (T, bool)) ([]T, bool) {
	translated := []T{}
	for _, v := range values {
		item, ok := translate(v)
		if !ok {
			return nil, false
		}
		translated = append(translated, item)
	}
	return translated, true
}

func asName(v any) (string, bool) {
	name, ok := v.(string)
	return name, ok
}

// asPorts understands 22 and {"range": [8000, 9000]}.
func asPorts(v any) (portRange, bool) {
	if ends := list(dig(v, "range")); len(ends) == 2 {
		first, ok1 := asPorts(ends[0])
		last, ok2 := asPorts(ends[1])
		return portRange{first.first, last.last}, ok1 && ok2 && first.first <= last.last
	}
	n, ok := v.(float64)
	return portRange{int(n), int(n)}, ok && n >= 0 && n <= lastPort && n == math.Trunc(n)
}

// asAddresses understands "10.0.0.5", {"range": ["10.0.0.1", "10.0.0.9"]} and
// {"prefix": {"addr": "10.0.0.0", "len": 8}}.
func asAddresses(v any) (addressRange, bool) {
	if ends := list(dig(v, "range")); len(ends) == 2 {
		first, ok1 := asAddresses(ends[0])
		last, ok2 := asAddresses(ends[1])
		r := addressRange{first.first, last.last}
		return r, ok1 && ok2 && r.inOrder()
	}
	if length := dig(v, "prefix", "len"); length != nil {
		return readRange(fmt.Sprintf("%s/%v", text(v, "prefix", "addr"), length))
	}
	name, _ := v.(string)
	return readRange(name)
}
