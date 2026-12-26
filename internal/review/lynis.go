// Package review gives a second opinion on warnings from other security tools.
package review

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// Finding is one warning from a Lynis report.
type Finding struct {
	ID      string `json:"id"`
	Message string `json:"message"`
}

// LynisReport is the part of a Lynis report that Hostwise needs.
type LynisReport struct {
	Hostname string
	Date     string
	Warnings []Finding
	// Ran holds the tests that Lynis actually ran. It skips many of them when
	// it is started without sudo.
	Ran map[string]bool
}

// ParseLynis reads lynis-report.dat, which has one "key=value" on each line.
// Warnings look like: warning[]=FIRE-4512|message|details|solution|
func ParseLynis(r io.Reader) (LynisReport, error) {
	rep := LynisReport{Ran: map[string]bool{}}
	isLynis := false
	lines := bufio.NewScanner(r)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(lines.Text()), "=")
		if !ok {
			continue
		}
		switch key {
		case "lynis_version":
			isLynis = true
		case "hostname":
			rep.Hostname = value
		case "report_datetime_start":
			rep.Date = value
		case "tests_executed": // FIRE-4513|FIRE-4512|...
			for _, id := range strings.Split(value, "|") {
				rep.Ran[id] = true
			}
		case "warning[]":
			parts := strings.Split(value, "|")
			f := Finding{ID: parts[0]}
			if len(parts) > 1 {
				f.Message = parts[1]
			}
			rep.Warnings = append(rep.Warnings, f)
		}
	}
	if err := lines.Err(); err != nil {
		return rep, err
	}
	if !isLynis {
		return rep, errors.New("this does not look like a Lynis report (usually /var/log/lynis-report.dat)")
	}
	return rep, nil
}
