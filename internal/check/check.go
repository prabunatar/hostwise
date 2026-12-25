// Package check describes what a security check is and decides its result.
//
// It knows nothing about Windows, macOS or Linux. It asks a Prober questions
// ("what is this setting?") and compares the answers with what is safe.
package check

import "errors"

// Severity says how much a failed check matters.
type Severity string

const (
	Low    Severity = "low"
	Medium Severity = "medium"
	High   Severity = "high"
)

// Weight is how many points a check is worth in the score. Unknown severities are worth 0.
func (s Severity) Weight() int {
	switch s {
	case High:
		return 5
	case Medium:
		return 3
	case Low:
		return 1
	}
	return 0
}

// Status is the outcome of a check.
type Status string

const (
	Pass          Status = "pass"
	Fail          Status = "fail"
	Unknown       Status = "unknown"
	NotApplicable Status = "not_applicable"
)

// Check is one YAML file from the checks folder.
type Check struct {
	ID        string              `yaml:"id"`
	Title     string              `yaml:"title"`
	Severity  Severity            `yaml:"severity"`
	Why       string              `yaml:"why"`
	Platforms map[string]Platform `yaml:"platforms"`
}

// Platform holds the part of a check that differs per operating system.
type Platform struct {
	// Require is "all" (every probe must pass, the default) or "any" (one is enough).
	Require string  `yaml:"require"`
	Probes  []Probe `yaml:"probes"`
	Fix     string  `yaml:"fix"`
}

// Probe is one question about the computer. Exactly one of Fact, File, Service
// or Registry is set. There is deliberately no way to write a command here.
type Probe struct {
	Fact      string       `yaml:"fact"`
	File      string       `yaml:"file"`
	Service   string       `yaml:"service"`
	Registry  *RegistryRef `yaml:"registry"`
	PassIf    Expect       `yaml:"pass_if"`
	IfMissing Status       `yaml:"if_missing"`
	// IfNot is the result when the answer is not the safe one. It is "fail"
	// unless the check says "unknown", for lookups that cannot see everything.
	IfNot Status `yaml:"if_not"`
}

// RegistryRef points at one value in the Windows registry.
type RegistryRef struct {
	Key   string `yaml:"key"`
	Value string `yaml:"value"`
}

// Expect is the safe answer. Exactly one field is set.
type Expect struct {
	Equals    *string `yaml:"equals"`
	NotEquals *string `yaml:"not_equals"`
	Matches   *string `yaml:"matches"`
}

// Prober answers questions about the computer. The real one is in the probe
// package. Tests use a fake one, so they can pretend to be any computer.
type Prober interface {
	Fact(name string) (string, error)
	File(path string) (string, error)
	Service(name string) (string, error)
	Registry(key, value string) (string, error)
}

var (
	// ErrMissing means the setting or file does not exist.
	ErrMissing = errors.New("not present")
	// ErrNotApplicable means the question makes no sense on this computer.
	ErrNotApplicable = errors.New("does not apply to this computer")
)
