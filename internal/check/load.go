package check

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	idPattern      = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	servicePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]*$`)
	osNames        = map[string]bool{"windows": true, "macos": true, "linux": true}
)

// Load reads every .yaml file at the top of a folder. factOS lists the menu of
// facts and the operating system each belongs to ("" means any). All mistakes
// are reported together, so a contributor can fix them in one go.
func Load(fsys fs.FS, factOS map[string]string) ([]Check, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	var checks []Check
	var problems []error
	seen := map[string]string{}
	for _, e := range entries {
		ext := path.Ext(e.Name())
		if e.IsDir() || (ext != ".yaml" && ext != ".yml") {
			continue
		}
		data, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			problems = append(problems, err)
			continue
		}
		c, err := parse(data)
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", e.Name(), err))
			continue
		}
		for _, msg := range c.problems(factOS) {
			problems = append(problems, fmt.Errorf("%s: %s", e.Name(), msg))
		}
		if first, dup := seen[c.ID]; dup {
			problems = append(problems, fmt.Errorf("%s: id %q is already used by %s", e.Name(), c.ID, first))
		}
		seen[c.ID] = e.Name()
		checks = append(checks, c)
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	if len(checks) == 0 {
		return nil, errors.New("no .yaml check files found")
	}
	sort.Slice(checks, func(i, j int) bool { return checks[i].ID < checks[j].ID })
	return checks, nil
}

func parse(data []byte) (Check, error) {
	var c Check
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true) // a misspelled field is an error, not something to ignore
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return c, errors.New("file is empty")
		}
		return c, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return c, errors.New("put one check in each file")
	}
	c.Why = strings.TrimSpace(c.Why)
	for name, p := range c.Platforms {
		p.Fix = strings.TrimSpace(p.Fix)
		c.Platforms[name] = p
	}
	return c, nil
}

func (c Check) problems(factOS map[string]string) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }

	if !idPattern.MatchString(c.ID) {
		add("id %q must use lowercase letters, numbers and dashes", c.ID)
	}
	if c.Title == "" {
		add("title is missing")
	}
	if c.Why == "" {
		add("why is missing: explain the risk in plain English")
	}
	if c.Severity.Weight() == 0 {
		add("severity must be low, medium or high")
	}
	if len(c.Platforms) == 0 {
		add("platforms is missing")
	}
	for osName, p := range c.Platforms {
		if !osNames[osName] {
			add("platform %q must be windows, macos or linux", osName)
			continue
		}
		if p.Fix == "" {
			add("%s: fix is missing", osName)
		}
		if p.Require != "" && p.Require != "all" && p.Require != "any" {
			add("%s: require must be all or any", osName)
		}
		if len(p.Probes) == 0 {
			add("%s: probes is missing", osName)
		}
		for i, pr := range p.Probes {
			for _, msg := range pr.problems(osName, factOS) {
				add("%s: probe %d: %s", osName, i+1, msg)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (pr Probe) problems(osName string, factOS map[string]string) []string {
	var out []string
	kinds := 0
	if pr.Fact != "" {
		kinds++
		if want, ok := factOS[pr.Fact]; !ok {
			out = append(out, fmt.Sprintf("fact %q does not exist (see: hostwise facts)", pr.Fact))
		} else if want != "" && want != osName {
			out = append(out, fmt.Sprintf("fact %q only works on %s", pr.Fact, want))
		}
	}
	if pr.File != "" {
		kinds++
		if osName == "windows" {
			out = append(out, "file works on macos and linux only; use registry on windows")
		} else if !path.IsAbs(pr.File) || path.Clean(pr.File) != pr.File {
			out = append(out, "file must be a full path such as /etc/example.conf")
		}
	}
	if pr.Service != "" {
		kinds++
		if osName != "linux" {
			out = append(out, "service works on linux only")
		} else if !servicePattern.MatchString(pr.Service) {
			out = append(out, "service has characters that are not allowed")
		}
	}
	if pr.Registry != nil {
		kinds++
		key := pr.Registry.Key
		if osName != "windows" {
			out = append(out, "registry works on windows only")
		} else if !strings.HasPrefix(key, `HKLM\`) && !strings.HasPrefix(key, `HKCU\`) {
			out = append(out, `registry key must start with HKLM\ or HKCU\`)
		}
		if pr.Registry.Value == "" {
			out = append(out, "registry value is missing")
		}
	}
	if kinds != 1 {
		out = append(out, "use exactly one of fact, file, service or registry")
	}

	expects := 0
	if pr.PassIf.Equals != nil {
		expects++
	}
	if pr.PassIf.NotEquals != nil {
		expects++
	}
	if pr.PassIf.Matches != nil {
		expects++
		if _, err := regexp.Compile(*pr.PassIf.Matches); err != nil {
			out = append(out, "matches is not a valid pattern: "+err.Error())
		}
	}
	if expects != 1 {
		out = append(out, "pass_if needs exactly one of equals, not_equals or matches")
	}

	if pr.IfNot != "" && pr.IfNot != Fail && pr.IfNot != Unknown {
		out = append(out, "if_not must be fail or unknown")
	}

	switch pr.IfMissing {
	case Pass, Fail, Unknown:
	case "":
		if pr.File != "" || pr.Registry != nil {
			out = append(out, "if_missing is required for file and registry (pass, fail or unknown)")
		}
	default:
		out = append(out, "if_missing must be pass, fail or unknown")
	}
	return out
}
