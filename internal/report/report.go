// Package report turns results into something a person or a program can read.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/prabunatar/hostwise/internal/check"
)

// Report is one full scan. It leaves out the computer name and username so it
// can be shared safely.
type Report struct {
	SchemaVersion int                  `json:"schema_version"`
	Version       string               `json:"hostwise_version"`
	OS            string               `json:"os"`
	Arch          string               `json:"arch"`
	ScannedAt     string               `json:"scanned_at"`
	Score         *int                 `json:"score"` // null when nothing could be decided
	Summary       map[check.Status]int `json:"summary"`
	Results       []check.Result       `json:"results"`
}

// New sorts the results (problems first) and works out the score.
func New(version, osName, arch, scannedAt string, results []check.Result) Report {
	r := Report{
		SchemaVersion: 1, Version: version, OS: osName, Arch: arch, ScannedAt: scannedAt,
		Summary: map[check.Status]int{check.Pass: 0, check.Fail: 0, check.Unknown: 0, check.NotApplicable: 0},
		Results: append([]check.Result{}, results...),
	}
	order := map[check.Status]int{check.Fail: 0, check.Unknown: 1, check.Pass: 2, check.NotApplicable: 3}
	sort.SliceStable(r.Results, func(i, j int) bool {
		a, b := r.Results[i], r.Results[j]
		if a.Status != b.Status {
			return order[a.Status] < order[b.Status]
		}
		return a.Severity.Weight() > b.Severity.Weight()
	})

	earned, possible := 0, 0
	for _, res := range r.Results {
		r.Summary[res.Status]++
		switch res.Status {
		case check.Pass:
			earned += res.Severity.Weight()
			possible += res.Severity.Weight()
		case check.Fail:
			possible += res.Severity.Weight()
		}
	}
	if possible > 0 {
		score := earned * 100 / possible
		r.Score = &score
	}
	return r
}

// JSON writes the report for other programs to read.
func (r Report) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Text writes the report for people to read.
func (r Report) Text(w io.Writer, color bool) error {
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	labels := map[check.Status]string{
		check.Fail:    paint("1;31", "FAIL   "),
		check.Unknown: paint("1;33", "UNKNOWN"),
		check.Pass:    paint("1;32", "PASS   "),
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Hostwise %s on %s/%s\n\n", r.Version, r.OS, r.Arch)
	for _, res := range r.Results {
		if res.Status == check.NotApplicable {
			continue
		}
		fmt.Fprintf(&b, "%s  %s  [%s, %s]\n", labels[res.Status], res.Title, res.ID, res.Severity)
		if res.Status == check.Pass {
			continue
		}
		for _, e := range res.Evidence {
			fmt.Fprintf(&b, "         Found: %s\n", e)
		}
		b.WriteString(Wrap("Why:   ", res.Why, 9))
		b.WriteString(Wrap("Fix:   ", res.Fix, 9))
		b.WriteString("\n")
	}
	if r.Score == nil {
		b.WriteString("\nScore: not available, because no check gave a clear answer\n")
	} else {
		fmt.Fprintf(&b, "\nScore: %d/100\n", *r.Score)
	}
	fmt.Fprintf(&b, "%d passed, %d failed, %d unknown, %d not applicable\n",
		r.Summary[check.Pass], r.Summary[check.Fail], r.Summary[check.Unknown], r.Summary[check.NotApplicable])
	if r.Summary[check.Unknown] > 0 {
		b.WriteString("Unknown results are not counted in the score. Please check them by hand.\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Wrap breaks text into lines of about 80 characters, indented under a label.
func Wrap(label, text string, indent int) string {
	pad := strings.Repeat(" ", indent)
	line := pad + label
	next := pad + strings.Repeat(" ", len(label))
	var b strings.Builder
	empty := true
	for _, word := range strings.Fields(text) {
		if !empty && len(line)+1+len(word) > 80 {
			b.WriteString(line + "\n")
			line, empty = next, true
		}
		if !empty {
			line += " "
		}
		line += word
		empty = false
	}
	b.WriteString(line + "\n")
	return b.String()
}
