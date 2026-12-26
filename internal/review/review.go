package review

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/prabunatar/hostwise/internal/check"
)

// Verdict is our second opinion on a warning.
type Verdict string

const (
	Confirmed  Verdict = "confirmed"
	FalseAlarm Verdict = "likely_false_alarm"
	CannotTell Verdict = "cannot_tell"
	NotCovered Verdict = "not_covered"
)

// Opinion is a warning together with our verdict and the reasons for it.
type Opinion struct {
	Finding
	Verdict  Verdict  `json:"verdict"`
	Summary  string   `json:"summary"`
	Evidence []string `json:"evidence"`
}

// Computer is what a review may look at. It only ever reads.
type Computer interface {
	FirewallRules() (string, error)
	// IPTablesRules lists rules the iptables way, for IPv4 or IPv6, and for
	// either modern or old-style ("legacy") rules.
	IPTablesRules(ipv6, legacy bool) (string, error)
	File(path string) (string, error)
}

// Run reviews every warning in a report.
func Run(rep LynisReport, pc Computer) []Opinion {
	opinions := []Opinion{}
	for _, f := range rep.Warnings {
		f.ID, f.Message = check.Clean(f.ID), check.Clean(f.Message)
		o := Opinion{Finding: f, Verdict: NotCovered, Summary: "Hostwise cannot review this warning yet.", Evidence: []string{}}
		if f.ID == "FIRE-4512" {
			reviewFirewall(&o, pc)
		}
		opinions = append(opinions, o)
	}
	return opinions
}

// reviewFirewall double-checks "iptables module(s) loaded, but no rules active".
// Lynis counts the rules that iptables lists and warns if there are five or
// fewer. We ask instead whether strangers are actually kept out.
func reviewFirewall(o *Opinion, pc Computer) {
	cannotTell := func(why string) {
		o.Verdict, o.Summary = CannotTell, "Hostwise could not get a clear answer, so treat this warning as real."
		o.Evidence = append(o.Evidence, check.Clean(why))
	}
	data, err := pc.FirewallRules()
	if err != nil {
		cannotTell("firewall rules: " + err.Error())
		return
	}
	rules, err := parseRuleset(data)
	if err != nil {
		cannotTell("firewall rules could not be understood: " + err.Error())
		return
	}

	families := []struct{ family, name, legacy string }{{"ip", "IPv4", "/proc/net/ip_tables_names"}}
	if usesIPv6(pc) {
		families = append(families, struct{ family, name, legacy string }{"ip6", "IPv6", "/proc/net/ip6_tables_names"})
	} else {
		o.Evidence = append(o.Evidence, "IPv6: not in use")
	}
	count := map[Access]int{}
	for _, f := range families {
		if rules.hidesDetails(f.family) {
			// If this fails, the rules simply stay unexplained, which means "unclear".
			if data, err := pc.IPTablesRules(f.family == "ip6", false); err == nil {
				if details, err := parseIPTables(data, f.family, ""); err == nil {
					rules.fillIn(details)
				}
			}
		}
		legacyRead := !hasLegacyRules(pc, f.legacy) || addLegacyRules(rules, pc, f.family)
		result := rules.access(f.family)
		note := ""
		if result == Open && !legacyRead {
			result, note = Unclear, " (old-style iptables rules exist, but could not be read)"
		}
		count[result]++
		o.Evidence = append(o.Evidence, fmt.Sprintf("%s: unexpected connections are %s%s", f.name, describe(result), note))
	}
	switch {
	case count[Open] > 0:
		o.Verdict = Confirmed
		o.Summary = "The risk is real: this computer's firewall does not stop unexpected connections."
	case count[Unclear] > 0:
		o.Verdict = CannotTell
		o.Summary = "Hostwise could not get a clear answer, so treat this warning as real."
	default:
		o.Verdict = FalseAlarm
		o.Summary = "The firewall blocks unexpected connections. Lynis only counted iptables rules."
	}
}

func describe(a Access) string {
	switch a {
	case Blocked:
		return "blocked, except on ports opened on purpose"
	case Open:
		return "allowed in"
	}
	return "unclear, because some rules are too complex for Hostwise"
}

// usesIPv6 is true unless Linux clearly says that only the internal "lo"
// connection, or nothing at all, has an IPv6 address.
func usesIPv6(pc Computer) bool {
	data, err := pc.File("/proc/net/if_inet6")
	if errors.Is(err, check.ErrMissing) {
		return false
	}
	if err != nil {
		return true
	}
	for _, line := range strings.Split(data, "\n") {
		words := strings.Fields(line)
		if len(words) > 0 && words[len(words)-1] != "lo" {
			return true
		}
	}
	return false
}

func addLegacyRules(rules ruleset, pc Computer, family string) bool {
	data, err := pc.IPTablesRules(family == "ip6", true)
	if err != nil {
		return false
	}
	chains, err := parseIPTables(data, family, "legacy ")
	if err != nil {
		return false
	}
	for id, c := range chains {
		rules.chains[id] = c
	}
	return true
}

func hasLegacyRules(pc Computer, path string) bool {
	data, err := pc.File(path)
	if errors.Is(err, check.ErrMissing) {
		return false
	}
	return err != nil || strings.TrimSpace(data) != ""
}

// Text writes the opinions for people to read.
func Text(w io.Writer, date string, opinions []Opinion) error {
	labels := map[Verdict]string{
		Confirmed: "CONFIRMED", FalseAlarm: "LIKELY FALSE ALARM", CannotTell: "CAN'T TELL",
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Second opinion on a Lynis report from %s\n\n", check.Clean(date))
	var skipped []string
	for _, o := range opinions {
		if o.Verdict == NotCovered {
			skipped = append(skipped, o.ID)
			continue
		}
		fmt.Fprintf(&b, "%s  %s\n  Lynis said: %s\n  Hostwise:   %s\n", labels[o.Verdict], o.ID, o.Message, o.Summary)
		for _, e := range o.Evidence {
			fmt.Fprintf(&b, "    - %s\n", e)
		}
		b.WriteString("\n")
	}
	if len(opinions) == 0 {
		b.WriteString("The report has no warnings.\n")
	}
	if len(skipped) > 0 {
		fmt.Fprintf(&b, "Not reviewed (treat these as real): %s\n", strings.Join(skipped, ", "))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
