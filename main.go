// Hostwise checks whether a computer is set up safely and explains the results.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/prabunatar/hostwise/checks"
	"github.com/prabunatar/hostwise/internal/check"
	"github.com/prabunatar/hostwise/internal/probe"
	"github.com/prabunatar/hostwise/internal/report"
	"github.com/prabunatar/hostwise/internal/review"
)

// version is filled in by the release build.
var version = ""

const (
	exitOK       = 0
	exitProblems = 1
	exitError    = 2
)

const usage = `Hostwise checks whether this computer is set up safely.
It only reads settings. It changes nothing and sends nothing.

Usage:
  hostwise scan [options]     check this computer
  hostwise list               show every check
  hostwise explain <id>       explain one check and how to fix it
  hostwise review <report>    double-check a Lynis report on this computer (Linux, early)
  hostwise facts              show the lookups that check files can use
  hostwise validate <folder>  test your own check files for mistakes
  hostwise version            show the version

Run "hostwise scan -h" for the scan options.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, probe.New(), probe.OSName()))
}

// run is separate from main so that tests can call it with a pretend computer.
func run(args []string, stdout, stderr io.Writer, prober check.Prober, osName string) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	var err error
	code := exitOK
	switch command, rest := args[0], args[1:]; command {
	case "scan":
		code, err = scan(rest, stdout, stderr, prober, osName)
	case "list":
		err = list(stdout)
	case "explain":
		err = explain(rest, stdout)
	case "review":
		err = reviewLynis(rest, stdout, osName)
	case "facts":
		facts(stdout)
	case "validate":
		err = validate(rest, stdout)
	case "version", "--version":
		fmt.Fprintln(stdout, "hostwise", versionText())
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		err = fmt.Errorf("unknown command %q (try: hostwise help)", command)
	}
	if err != nil {
		fmt.Fprintln(stderr, "hostwise:", err)
		return exitError
	}
	return code
}

func scan(args []string, stdout, stderr io.Writer, prober check.Prober, osName string) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "text (for people) or json (for programs)")
	failOn := fs.String("fail-on", "", "exit with code 1 if a check of this severity or higher fails: low, medium or high")
	strict := fs.Bool("strict", false, "with --fail-on, treat UNKNOWN like a failure")
	only := fs.String("only", "", "run only these checks, separated by commas")
	skip := fs.String("skip", "", "leave out these checks, separated by commas")
	extra := fs.String("checks", "", "also load check files from this folder")
	noColor := fs.Bool("no-color", false, "turn off colors")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK, nil
		}
		return exitError, errors.New("could not understand the scan options")
	}
	if fs.NArg() > 0 {
		return exitError, fmt.Errorf("unexpected %q", fs.Arg(0))
	}
	if *format != "text" && *format != "json" {
		return exitError, errors.New("--format must be text or json")
	}
	limit := check.Severity(*failOn).Weight()
	if *failOn != "" && limit == 0 {
		return exitError, errors.New("--fail-on must be low, medium or high")
	}
	if *strict && limit == 0 {
		return exitError, errors.New("--strict needs --fail-on")
	}

	all, err := loadChecks(*extra)
	if err != nil {
		return exitError, err
	}
	selected, err := choose(all, *only, *skip)
	if err != nil {
		return exitError, err
	}

	var results []check.Result
	for _, c := range selected {
		results = append(results, check.Run(c, osName, prober))
	}
	rep := report.New(versionText(), osName, runtime.GOARCH, time.Now().UTC().Format(time.RFC3339), results)
	if rep.Summary[check.NotApplicable] == len(results) {
		return exitError, fmt.Errorf("none of the selected checks apply to this computer (%s)", osName)
	}

	if *format == "json" {
		err = rep.JSON(stdout)
	} else {
		color := !*noColor && os.Getenv("NO_COLOR") == "" && supportsColor(stdout)
		err = rep.Text(stdout, color)
	}
	if err != nil {
		return exitError, err
	}

	if limit > 0 {
		for _, r := range results {
			bad := r.Status == check.Fail || (*strict && r.Status == check.Unknown)
			if bad && r.Severity.Weight() >= limit {
				return exitProblems, nil
			}
		}
	}
	return exitOK, nil
}

func loadChecks(extraDir string) ([]check.Check, error) {
	all, err := check.Load(checks.Files, probe.FactOS())
	if err != nil || extraDir == "" {
		return all, err
	}
	extra, err := check.Load(os.DirFS(extraDir), probe.FactOS())
	if err != nil {
		return nil, fmt.Errorf("checks in %s: %w", extraDir, err)
	}
	builtIn := map[string]bool{}
	for _, c := range all {
		builtIn[c.ID] = true
	}
	for _, c := range extra {
		if builtIn[c.ID] {
			return nil, fmt.Errorf("your check %q has the same id as a built-in check", c.ID)
		}
	}
	return append(all, extra...), nil
}

func choose(all []check.Check, only, skip string) ([]check.Check, error) {
	exists := map[string]bool{}
	for _, c := range all {
		exists[c.ID] = true
	}
	parse := func(text string) (map[string]bool, error) {
		ids := map[string]bool{}
		for _, id := range strings.Split(text, ",") {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if !exists[id] {
				return nil, fmt.Errorf("there is no check called %q (try: hostwise list)", id)
			}
			ids[id] = true
		}
		return ids, nil
	}
	onlyIDs, err := parse(only)
	if err != nil {
		return nil, err
	}
	skipIDs, err := parse(skip)
	if err != nil {
		return nil, err
	}
	var out []check.Check
	for _, c := range all {
		if (len(onlyIDs) == 0 || onlyIDs[c.ID]) && !skipIDs[c.ID] {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no checks left to run")
	}
	return out, nil
}

func list(w io.Writer) error {
	all, err := loadChecks("")
	if err != nil {
		return err
	}
	for _, c := range all {
		fmt.Fprintf(w, "%-18s %-7s %-22s %s\n", c.ID, c.Severity, strings.Join(platforms(c), ","), c.Title)
	}
	return nil
}

func explain(args []string, w io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: hostwise explain <id>")
	}
	all, err := loadChecks("")
	if err != nil {
		return err
	}
	for _, c := range all {
		if c.ID != args[0] {
			continue
		}
		fmt.Fprintf(w, "%s  [%s]\n\n%s\n", c.Title, c.Severity, report.Wrap("", c.Why, 0))
		for _, osName := range platforms(c) {
			fmt.Fprintf(w, "Fix on %s:\n%s\n", osName, report.Wrap("", c.Platforms[osName].Fix, 2))
		}
		return nil
	}
	return fmt.Errorf("there is no check called %q (try: hostwise list)", args[0])
}

// reviewLynis gives a second opinion on a report made on this same computer.
func reviewLynis(args []string, w io.Writer, osName string) error {
	asJSON := len(args) == 2 && args[0] == "--json"
	if len(args) != 1 && !asJSON {
		return errors.New("usage: hostwise review [--json] <lynis-report.dat>")
	}
	if osName != "linux" {
		return errors.New("review works on linux only for now")
	}
	f, err := os.Open(args[len(args)-1])
	if err != nil {
		return err
	}
	defer f.Close()
	rep, err := review.ParseLynis(f)
	if err != nil {
		return err
	}
	// Checking computer B cannot tell us whether a warning about computer A is wrong.
	name, err := os.Hostname()
	if err != nil {
		return err
	}
	short := func(s string) string { s, _, _ = strings.Cut(s, "."); return strings.ToLower(s) }
	if short(rep.Hostname) != short(name) {
		return errors.New("this report was made on a different computer, so it cannot be double-checked here")
	}
	opinions := review.Run(rep, probe.New())
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(opinions)
	}
	return review.Text(w, rep.Date, opinions)
}

func facts(w io.Writer) {
	var names []string
	for name := range probe.Facts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(w, "%-24s %s\n", name, probe.Facts[name].Description)
	}
}

func validate(args []string, w io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: hostwise validate <folder>")
	}
	found, err := check.Load(os.DirFS(args[0]), probe.FactOS())
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "%d check file(s) look good\n", len(found))
	return nil
}

func platforms(c check.Check) []string {
	var names []string
	for name := range c.Platforms {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func versionText() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}
