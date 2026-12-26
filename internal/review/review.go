package review

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/prabunatar/hostwise/internal/check"
)

// Verdict is our second opinion on a warning.
type Verdict string

const (
	Confirmed  Verdict = "confirmed"
	FalseAlarm Verdict = "likely_false_alarm"
	CannotTell Verdict = "cannot_tell"
	// CheckOpenings is for a firewall that works, but has openings that surprise
	// many people. Only the owner knows whether they are there on purpose.
	CheckOpenings Verdict = "check_openings"
	NotCovered    Verdict = "not_covered"
	// These two are for things that the report does not warn about.
	NotInReport Verdict = "not_in_report"
	NoProblem   Verdict = "no_problem"
)

// firewallTest is the Lynis test that looks for a firewall without rules.
const firewallTest = "FIRE-4512"

// Opinion is a warning together with our verdict and the reasons for it.
type Opinion struct {
	Finding
	Verdict  Verdict  `json:"verdict"`
	Summary  string   `json:"summary"`
	Evidence []string `json:"evidence"`
	// Openings lists every door that is not certainly shut. An empty list means
	// that all of them are. It is left out if the warning is not about doors.
	Openings []Opening `json:"openings,omitzero"`
}

// Computer is what a review may look at. It only ever reads.
type Computer interface {
	FirewallRules() (string, error)
	// IPTablesRules lists rules the iptables way, for IPv4 or IPv6, and for
	// either modern or old-style ("legacy") rules.
	IPTablesRules(ipv6, legacy bool) (string, error)
	File(path string) (string, error)
	// Addresses lists the addresses that others can reach this computer at.
	Addresses() ([]netip.Addr, error)
}

// Run reviews every warning in a report. It also checks the firewall when there
// is no warning about it, because Lynis can miss a firewall that stops nobody.
func Run(rep LynisReport, pc Computer) []Opinion {
	opinions := []Opinion{}
	firewallDone := false
	for _, f := range rep.Warnings {
		f.ID, f.Message = check.Clean(f.ID), check.Clean(f.Message)
		o := Opinion{Finding: f, Verdict: NotCovered, Summary: "Hostwise cannot review this warning yet.", Evidence: []string{}}
		if f.ID == firewallTest {
			firewallDone = true
			reviewFirewall(&o, pc, true)
		}
		opinions = append(opinions, o)
	}
	if !firewallDone {
		o := Opinion{Finding: Finding{ID: firewallTest, Message: "nothing (it ran this test and gave no warning)"}}
		if !rep.Ran[firewallTest] {
			o.Message = "nothing (it did not run this test)"
		}
		reviewFirewall(&o, pc, false)
		opinions = append(opinions, o)
	}
	return opinions
}

// reviewFirewall double-checks "iptables module(s) loaded, but no rules active".
// Lynis counts the rules that iptables lists and warns if there are five or
// fewer. We ask instead whether strangers are actually kept out, and we also ask
// when Lynis gave no warning.
func reviewFirewall(o *Opinion, pc Computer, warned bool) {
	var found level
	found, o.Openings, o.Evidence = firewallDoors(pc)
	switch {
	case found == unprotected && warned:
		o.Verdict = Confirmed
		o.Summary = "The risk is real: this computer's firewall does not stop unexpected connections."
	case found == unprotected:
		o.Verdict = NotInReport
		o.Summary = "There is a problem: this computer's firewall does not stop unexpected connections."
	case found == protected && warned:
		o.Verdict = FalseAlarm
		o.Summary = "The firewall blocks unexpected connections. Lynis only counted iptables rules."
	case found == protected:
		o.Verdict = NoProblem
		o.Summary = "The firewall blocks unexpected connections."
	case found == questionable:
		o.Verdict = CheckOpenings
		o.Summary = "The firewall works, but check that these openings are meant to be there."
	case warned:
		o.Verdict = CannotTell
		o.Summary = "Hostwise could not get a clear answer, so treat this warning as real."
	default:
		o.Verdict = CannotTell
		o.Summary = "Hostwise could not get a clear answer, so check the firewall by hand."
	}
}

// firewallDoors finds every door that others on the network can get in through.
// The level is that of the worst IP version, because one open way in is enough.
func firewallDoors(pc Computer) (worst level, openings []Opening, evidence []string) {
	own, err := pc.Addresses()
	if err != nil {
		own = nil // not knowing our addresses makes some answers less precise
	}
	families := []string{"ip", "ip6"}
	if len(own) > 0 && !slices.ContainsFunc(own, netip.Addr.Is6) {
		families = families[:1]
		evidence = append(evidence, "IPv6: not in use")
	}

	rules, problem := newRuleset(own), ""
	if data, err := pc.FirewallRules(); err != nil {
		problem = "the rules could not be read: " + check.Clean(err.Error())
	} else if err := rules.readNFT(data); err != nil {
		problem = "the rules could not be understood: " + check.Clean(err.Error())
	}
	var surveys []survey
	for _, family := range families {
		s := unreadable(family, problem)
		if problem == "" {
			s = surveyDoors(rules, pc, family)
		}
		surveys = append(surveys, s)
		openings = append(openings, s.openings...)
		worst = max(worst, s.level)
	}
	if openings == nil {
		openings = []Opening{} // we looked, and every door is shut
	}
	return worst, openings, append(evidence, describe(surveys)...)
}

// surveyDoors adds what the nft program does not show, and then tries the doors.
func surveyDoors(rules *ruleset, pc Computer, family string) survey {
	if rules.hidesDetails(family) {
		// If this fails, these rules stay unexplained, and so their doors unclear.
		if data, err := pc.IPTablesRules(family == "ip6", false); err == nil {
			if details, err := rules.readIPTables(data, family, ""); err == nil {
				rules.fillIn(details)
			}
		}
	}
	if hasLegacyRules(pc, family) && !addLegacyRules(rules, pc, family) {
		return unreadable(family, "there are old-style iptables rules that could not be read")
	}
	return rules.survey(family)
}

func addLegacyRules(rules *ruleset, pc Computer, family string) bool {
	data, err := pc.IPTablesRules(family == "ip6", true)
	if err != nil {
		return false
	}
	chains, err := rules.readIPTables(data, family, "legacy ")
	if err != nil {
		return false
	}
	maps.Copy(rules.chains, chains)
	return true
}

func hasLegacyRules(pc Computer, family string) bool {
	data, err := pc.File("/proc/net/" + family + "_tables_names")
	if errors.Is(err, check.ErrMissing) {
		return false
	}
	return err != nil || strings.TrimSpace(data) != ""
}

// Text writes the opinions for people to read.
func Text(w io.Writer, date string, opinions []Opinion) error {
	labels := map[Verdict]string{
		Confirmed: "CONFIRMED", FalseAlarm: "LIKELY FALSE ALARM", CannotTell: "CAN'T TELL",
		NotInReport: "PROBLEM NOT IN REPORT", NoProblem: "NO PROBLEM FOUND", CheckOpenings: "OPEN ON PURPOSE?",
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
		if o.Verdict == Confirmed || o.Verdict == NotInReport {
			b.WriteString("  To fix it, see: hostwise explain firewall\n")
		}
		b.WriteString("\n")
	}
	if len(skipped) > 0 {
		fmt.Fprintf(&b, "Not reviewed (treat these as real): %s\n", strings.Join(skipped, ", "))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
