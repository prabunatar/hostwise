package check

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Result is what happened when a check ran.
type Result struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	Status   Status   `json:"status"`
	Evidence []string `json:"evidence"`
	Why      string   `json:"why"`
	Fix      string   `json:"fix,omitempty"`
}

// Run performs one check for the given operating system.
func Run(c Check, osName string, p Prober) Result {
	r := Result{ID: c.ID, Title: c.Title, Severity: c.Severity, Why: c.Why, Evidence: []string{}}
	plat, ok := c.Platforms[osName]
	if !ok {
		r.Status = NotApplicable
		return r
	}
	var statuses []Status
	for _, pr := range plat.Probes {
		status, evidence := runProbe(pr, p)
		statuses = append(statuses, status)
		r.Evidence = append(r.Evidence, evidence)
	}
	r.Status = combine(statuses, plat.Require)
	if r.Status == Fail || r.Status == Unknown {
		r.Fix = plat.Fix
	}
	return r
}

// combine turns several probe results into one. A result that depends on
// something we could not read stays Unknown. It never becomes a pass.
func combine(statuses []Status, require string) Status {
	count := map[Status]int{}
	for _, s := range statuses {
		count[s]++
	}
	decisive, other := Fail, Pass // "all": a single fail settles it
	if require == "any" {
		decisive, other = Pass, Fail // "any": a single pass settles it
	}
	switch {
	case count[decisive] > 0:
		return decisive
	case count[Unknown] > 0:
		return Unknown
	case count[other] > 0:
		return other
	}
	return NotApplicable
}

func runProbe(pr Probe, p Prober) (Status, string) {
	name, value, err := read(pr, p)
	switch {
	case errors.Is(err, ErrNotApplicable):
		return NotApplicable, Clean(name + ": " + err.Error())
	case errors.Is(err, ErrMissing) && pr.IfMissing != "":
		return pr.IfMissing, Clean(name + ": " + ErrMissing.Error())
	case err != nil:
		return Unknown, Clean(name + ": " + err.Error())
	}

	ok, err := pr.PassIf.met(value)
	if err != nil {
		return Unknown, Clean(name + ": " + err.Error())
	}
	status := Fail
	if pr.IfNot != "" {
		status = pr.IfNot
	}
	if ok {
		status = Pass
	}
	if pr.File != "" {
		// Never show what is inside a file: it could hold private data.
		if ok {
			return status, Clean(name + ": has the expected setting")
		}
		return status, Clean(name + ": does not have the expected setting")
	}
	return status, Clean(fmt.Sprintf("%s = %s", name, value))
}

func read(pr Probe, p Prober) (name, value string, err error) {
	switch {
	case pr.Fact != "":
		value, err = p.Fact(pr.Fact)
		return pr.Fact, value, err
	case pr.File != "":
		value, err = p.File(pr.File)
		return pr.File, value, err
	case pr.Service != "":
		value, err = p.Service(pr.Service)
		return "service " + pr.Service, value, err
	case pr.Registry != nil:
		value, err = p.Registry(pr.Registry.Key, pr.Registry.Value)
		return pr.Registry.Key + `\` + pr.Registry.Value, value, err
	}
	return "probe", "", errors.New("nothing to look up")
}

func (e Expect) met(value string) (bool, error) {
	switch {
	case e.Equals != nil:
		return strings.EqualFold(value, *e.Equals), nil
	case e.NotEquals != nil:
		return !strings.EqualFold(value, *e.NotEquals), nil
	case e.Matches != nil:
		re, err := regexp.Compile(*e.Matches)
		if err != nil {
			return false, err
		}
		return re.MatchString(value), nil
	}
	return false, errors.New("the check does not say what is expected")
}

// Clean removes control characters, which could otherwise be used to change
// how a terminal displays the report, and shortens very long text.
func Clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "..."
	}
	return strings.TrimSpace(s)
}
