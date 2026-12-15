package policy

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"nemesscan/internal/cli"
)

// forbidden marks exploit-only material that must not leave internal/poc.
var forbidden = []string{
	"NEMESIIS",
	"Shared Sub New",
	"aspnet_webadmin",
	"/(X(A))/",
	"VBCodeGenerator",
	"UrlSegmentMaxLength",
	"IsSuspiciousPhysicalPath",
	"GenerateLinePragma",
	"winsxs",
	"WinSxS",
}

// pocDir is the only package allowed to carry the request chain.
const pocDir = "internal/poc"

// allowedInFile lists words that a file needs for a user-facing flag name even
// though they are exploit vocabulary. The flag names mirror the reference
// implementation, so operators can switch between the two.
var allowedInFile = map[string][]string{
	"internal/cli/cli.go":      {"winsxs", "WinSxS", "UrlSegmentMaxLength"},
	"internal/cli/cli_test.go": {"winsxs"},
}

func TestGoSourcesDoNotContainExploitMarkers(t *testing.T) {
	root := moduleRoot(t)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "policy_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if isPocPath(rel) {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(body)
		allowed := allowedInFile[rel]
		for _, needle := range forbidden {
			if slices.Contains(allowed, needle) {
				continue
			}
			if strings.Contains(text, needle) {
				t.Errorf("%s contains exploit marker %q", rel, needle)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func isPocPath(rel string) bool {
	rel = filepath.ToSlash(rel)
	return rel == pocDir || strings.HasPrefix(rel, pocDir+"/")
}

// TestCommandExecutionStaysBehindThePocSwitch keeps the dangerous path
// opt-in and local-execution free. --cmd exists by request, but it must not run
// without --poc enable, and it must never touch the scanning host.
func TestCommandExecutionStaysBehindThePocSwitch(t *testing.T) {
	root := moduleRoot(t)
	pocFiles, err := filepath.Glob(filepath.Join(root, pocDir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	if len(pocFiles) == 0 {
		t.Fatalf("no Go files under %s", pocDir)
	}
	for _, path := range pocFiles {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(body)
		rel, _ := filepath.Rel(root, path)
		if strings.Contains(text, `"os/exec"`) {
			t.Errorf("%s must not execute anything on the scanning host", rel)
		}
		if strings.Contains(text, "exec.Command") {
			t.Errorf("%s must not build local commands", rel)
		}
		if strings.Contains(text, "Runtime.exec") || strings.Contains(text, "/bin/sh") {
			t.Errorf("%s must not run a local shell", rel)
		}
	}
	pocSource, err := os.ReadFile(filepath.Join(root, pocDir, "poc.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pocSource), `VerifyCommand = "whoami"`) {
		t.Error("verification must default to the fixed whoami command")
	}

	// --cmd must require --poc enable. Without the switch the scanner sends
	// only GET /, so an operator command can never leave it by accident.
	var sink bytes.Buffer
	if _, err := cli.Parse([]string{"--target", "192.0.2.10", "--cmd", "whoami"}, &sink); !errors.Is(err, cli.ErrUsage) {
		t.Errorf("--cmd without --poc enable must be a usage error, got %v", err)
	}
	cfg, err := cli.Parse([]string{"--target", "192.0.2.10", "--poc", "enable", "--cmd", "whoami"}, &sink)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Options.Poc || cfg.Options.PocCommand != "whoami" {
		t.Errorf("--cmd was not applied: %+v", cfg.Options)
	}
}

// TestEveryFlagIsDocumented keeps the READMEs from drifting again: a flag
// that --help lists must appear in both README option tables.
func TestEveryFlagIsDocumented(t *testing.T) {
	var usage bytes.Buffer
	if _, err := cli.Parse([]string{"--help"}, &usage); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("help: %v", err)
	}
	flags := helpFlags(usage.String())
	if len(flags) < 5 {
		t.Fatalf("only %d flags found in the help text", len(flags))
	}
	root := moduleRoot(t)
	for _, name := range []string{"README.md", "README.tr.md"} {
		body, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		text := string(body)
		for _, fl := range flags {
			// Short flags are documented together with their long form,
			// for example "| `--target`, `-t` |".
			if strings.Contains(text, "`--"+fl+"`") || strings.Contains(text, "`-"+fl+"`") {
				continue
			}
			t.Errorf("%s does not document --%s", name, fl)
		}
	}
}

// helpFlags returns the long flag names listed by PrintDefaults.
func helpFlags(usage string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(usage, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-") || strings.HasPrefix(line, "--") {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimPrefix(line, "-"), " ")
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
