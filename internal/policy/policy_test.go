package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// forbidden marks exploit-only material that must not be reimplemented here.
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
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(body)
		for _, needle := range forbidden {
			if strings.Contains(text, needle) {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s contains exploit marker %q", rel, needle)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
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
