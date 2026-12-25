package check

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"
)

// fakeProber pretends to be a computer that always gives the same answers.
type fakeProber struct {
	value string
	err   error
}

func (f fakeProber) Fact(string) (string, error)             { return f.value, f.err }
func (f fakeProber) File(string) (string, error)             { return f.value, f.err }
func (f fakeProber) Service(string) (string, error)          { return f.value, f.err }
func (f fakeProber) Registry(string, string) (string, error) { return f.value, f.err }

func text(s string) *string { return &s }

func TestCombine(t *testing.T) {
	tests := []struct {
		name     string
		require  string
		statuses []Status
		want     Status
	}{
		{"all: every probe passes", "all", []Status{Pass, Pass}, Pass},
		{"all: one failure is enough", "all", []Status{Pass, Unknown, Fail}, Fail},
		{"all: unknown is never a pass", "all", []Status{Pass, Unknown}, Unknown},
		{"all is the default", "", []Status{Pass, Fail}, Fail},
		{"any: one pass is enough", "any", []Status{Fail, Unknown, Pass}, Pass},
		{"any: unknown is never a fail", "any", []Status{Fail, Unknown}, Unknown},
		{"any: every probe fails", "any", []Status{Fail, Fail}, Fail},
		{"not applicable is ignored", "all", []Status{NotApplicable, Pass}, Pass},
		{"only not applicable", "all", []Status{NotApplicable}, NotApplicable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := combine(tt.statuses, tt.require); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestRunProbe(t *testing.T) {
	on := Expect{Equals: text("on")}
	tests := []struct {
		name  string
		probe Probe
		fake  fakeProber
		want  Status
	}{
		{"safe answer", Probe{Fact: "x", PassIf: on}, fakeProber{value: "on"}, Pass},
		{"unsafe answer", Probe{Fact: "x", PassIf: on}, fakeProber{value: "off"}, Fail},
		{"error is unknown", Probe{Fact: "x", PassIf: on}, fakeProber{err: errors.New("denied")}, Unknown},
		{"missing uses if_missing", Probe{File: "/x", PassIf: on, IfMissing: Fail}, fakeProber{err: ErrMissing}, Fail},
		{"missing without if_missing", Probe{Fact: "x", PassIf: on}, fakeProber{err: ErrMissing}, Unknown},
		{"error ignores if_missing", Probe{File: "/x", PassIf: on, IfMissing: Pass}, fakeProber{err: errors.New("denied")}, Unknown},
		{"if_not softens a fail", Probe{Fact: "x", PassIf: on, IfNot: Unknown}, fakeProber{value: "off"}, Unknown},
		{"if_not keeps a pass", Probe{Fact: "x", PassIf: on, IfNot: Unknown}, fakeProber{value: "on"}, Pass},
		{"not applicable", Probe{Fact: "x", PassIf: on}, fakeProber{err: ErrNotApplicable}, NotApplicable},
		{"not_equals", Probe{Fact: "x", PassIf: Expect{NotEquals: text("yes")}}, fakeProber{value: "no"}, Pass},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := runProbe(tt.probe, tt.fake); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestFileContentsAreNeverShown(t *testing.T) {
	for _, pattern := range []string{"secret", "something else"} {
		p := Probe{File: "/x", PassIf: Expect{Matches: &pattern}, IfMissing: Fail}
		if _, evidence := runProbe(p, fakeProber{value: "secret-password"}); strings.Contains(evidence, "secret-password") {
			t.Errorf("evidence shows the file contents: %q", evidence)
		}
	}
}

func TestCleanRemovesTerminalCodes(t *testing.T) {
	if got := Clean("a\x1b[2Jb\nc\u202e"); strings.ContainsAny(got, "\x1b\n\u202e") {
		t.Errorf("control characters are still there: %q", got)
	}
}

const goodCheck = `
id: example
title: Example should be on
severity: low
why: Because.
platforms:
  linux:
    probes:
      - file: /etc/example.conf
        pass_if: { matches: "yes" }
        if_missing: fail
    fix: Turn it on.
`

func TestLoad(t *testing.T) {
	facts := map[string]string{"macos.example": "macos"}
	tests := []struct {
		name, old, new string
		wantErr        string // "" means the file should be accepted
	}{
		{"good file", "", "", ""},
		{"command is refused", "file: /etc/example.conf", "command: rm -rf /", "field command not found"},
		{"misspelled field", "severity: low", "severty: low", "field severty not found"},
		{"bad severity", "severity: low", "severity: huge", "severity must be"},
		{"bad pattern", `matches: "yes"`, `matches: "("`, "not a valid pattern"},
		{"no answer for missing file", "if_missing: fail", "", "if_missing is required"},
		{"if_not cannot be pass", "if_missing: fail", "if_missing: fail\n        if_not: pass", "if_not must be"},
		{"relative path", "/etc/example.conf", "example.conf", "full path"},
		{"path with ..", "/etc/example.conf", "/etc/../x", "full path"},
		{"unknown fact", "file: /etc/example.conf", "fact: nope", "does not exist"},
		{"fact for another system", "file: /etc/example.conf", "fact: macos.example", "only works on macos"},
		{"service that looks like an option", "file: /etc/example.conf", `service: "--now"`, "not allowed"},
		{"registry on linux", "file: /etc/example.conf", `registry: { key: 'HKLM\x', value: y }`, "windows only"},
		{"two lookups at once", "file: /etc/example.conf", "file: /etc/example.conf\n        service: a", "exactly one of"},
		{"missing fix", "fix: Turn it on.", "", "fix is missing"},
		{"unknown platform", "  linux:", "  amiga:", "must be windows, macos or linux"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(goodCheck, tt.old) {
				t.Fatalf("test is broken: %q is not in the example", tt.old)
			}
			data := goodCheck
			if tt.old != "" {
				data = strings.Replace(goodCheck, tt.old, tt.new, 1)
			}
			_, err := Load(fstest.MapFS{"a.yaml": {Data: []byte(data)}}, facts)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("got error %v, want one containing %q", err, tt.wantErr)
			}
		})
	}

	t.Run("same id twice", func(t *testing.T) {
		file := &fstest.MapFile{Data: []byte(goodCheck)}
		_, err := Load(fstest.MapFS{"a.yaml": file, "b.yaml": file}, facts)
		if err == nil || !strings.Contains(err.Error(), "already used") {
			t.Fatalf("got %v", err)
		}
	})
}
