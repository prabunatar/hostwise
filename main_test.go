package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prabunatar/hostwise/internal/probe"
)

// answers pretends that every lookup on the computer gives the same reply.
type answers struct {
	value string
	err   error
}

func (a answers) Fact(string) (string, error)             { return a.value, a.err }
func (a answers) File(string) (string, error)             { return a.value, a.err }
func (a answers) Service(string) (string, error)          { return a.value, a.err }
func (a answers) Registry(string, string) (string, error) { return a.value, a.err }

func TestExitCodes(t *testing.T) {
	safe, unsafe, unclear := answers{value: "on"}, answers{value: "off"}, answers{err: errors.New("denied")}
	tests := []struct {
		name string
		args string
		pc   answers
		want int
	}{
		{"problems alone do not fail", "scan", unsafe, exitOK},
		{"fail-on with a problem", "scan --fail-on high", unsafe, exitProblems},
		{"fail-on without a problem", "scan --fail-on high --only firewall", safe, exitOK},
		{"fail-on ignores lower severity", "scan --fail-on high --only app-trust", unsafe, exitOK},
		{"unknown passes the gate", "scan --fail-on low", unclear, exitOK},
		{"strict stops unknown", "scan --fail-on low --strict", unclear, exitProblems},
		{"strict needs fail-on", "scan --strict", safe, exitError},
		{"bad severity", "scan --fail-on huge", safe, exitError},
		{"bad format", "scan --format xml", safe, exitError},
		{"unknown check", "scan --only nope", safe, exitError},
		{"check for another system", "scan --only admin-prompt", safe, exitError},
		{"unknown command", "dance", safe, exitError},
		{"scan help", "scan -h", safe, exitOK},
		{"explain", "explain firewall", safe, exitOK},
		{"list", "list", safe, exitOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if got := run(strings.Fields(tt.args), &out, &errOut, tt.pc, "macos"); got != tt.want {
				t.Errorf("got exit code %d, want %d\n%s%s", got, tt.want, out.String(), errOut.String())
			}
		})
	}
}

func TestJSON(t *testing.T) {
	var out, errOut bytes.Buffer
	run([]string{"scan", "--format", "json"}, &out, &errOut, answers{err: errors.New("denied")}, "linux")
	var got struct {
		Score   *int           `json:"score"`
		Summary map[string]int `json:"summary"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, out.String())
	}
	if got.Score != nil {
		t.Errorf("score is %d, but nothing could be decided", *got.Score)
	}
	if got.Summary["unknown"] == 0 || got.Summary["pass"] != 0 {
		t.Errorf("unreadable settings must be unknown: %v", got.Summary)
	}
}

func TestExtraChecks(t *testing.T) {
	dir := t.TempDir()
	data := "id: my-check\ntitle: My check\nseverity: low\nwhy: Because.\nplatforms:\n  macos:\n    probes:\n      - fact: macos.sip\n        pass_if: { equals: \"on\" }\n    fix: Fix it.\n"
	if err := os.WriteFile(filepath.Join(dir, "my-check.yaml"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	args := []string{"scan", "--checks", dir, "--only", "my-check"}
	if code := run(args, &out, &errOut, answers{value: "on"}, "macos"); code != exitOK || !strings.Contains(out.String(), "My check") {
		t.Errorf("exit code %d\n%s%s", code, out.String(), errOut.String())
	}
}

func TestReviewRefusesOtherComputers(t *testing.T) {
	report := filepath.Join(t.TempDir(), "lynis-report.dat")
	data := "lynis_version=3.1.8\nhostname=some-other-computer\nwarning[]=FIRE-4512|x|-|-|\n"
	if err := os.WriteFile(report, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	for osName, want := range map[string]string{"linux": "different computer", "macos": "linux only"} {
		var out, errOut bytes.Buffer
		code := run([]string{"review", report}, &out, &errOut, answers{}, osName)
		if code != exitError || !strings.Contains(errOut.String(), want) {
			t.Errorf("%s: exit code %d, %s", osName, code, errOut.String())
		}
	}
}

// TestThisComputer runs a real scan, so CI exercises the real lookups on
// Windows, macOS and Linux. It does not demand a certain result, only that a
// scan completes and that at least one setting could be read.
func TestThisComputer(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"scan"}, &out, &errOut, probe.New(), probe.OSName())
	t.Log("\n" + out.String() + errOut.String())
	if code != exitOK {
		t.Errorf("exit code %d", code)
	}
	if strings.Contains(out.String(), "Score: not available") {
		t.Error("no setting could be read")
	}
}
