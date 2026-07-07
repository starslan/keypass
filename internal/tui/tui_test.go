package tui

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"keypass/internal/vault"
)

func TestDiscoverVaultFilesReturnsCurrentDirectoryVaults(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"personal.kpass", "work.KPASS", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("test"), 0o600); err != nil {
			t.Fatalf("WriteFile(%q) returned error: %v", name, err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "nested.kpass"), 0o700); err != nil {
		t.Fatalf("Mkdir returned error: %v", err)
	}

	paths, err := discoverVaultFiles(dir)
	if err != nil {
		t.Fatalf("discoverVaultFiles returned error: %v", err)
	}

	got := names(paths)
	want := []string{"personal.kpass", "work.KPASS"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("discoverVaultFiles names = %#v, want %#v", got, want)
	}
}

func TestRenderEntriesDoesNotPrintPasswords(t *testing.T) {
	var out bytes.Buffer
	renderEntries(&out, []vault.Entry{
		{
			Title:    "GitHub",
			Username: "dev",
			Password: "super-secret",
			URL:      "https://github.com",
			Group:    "work",
			Tags:     []string{"code", "git"},
		},
	})

	rendered := out.String()
	for _, want := range []string{"GitHub", "dev", "https://github.com", "work", "code, git"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered entries missing %q: %s", want, rendered)
		}
	}
	if strings.Contains(rendered, "super-secret") {
		t.Fatalf("rendered entries leaked password: %s", rendered)
	}
}

func names(paths []string) []string {
	result := make([]string, len(paths))
	for i, path := range paths {
		result[i] = filepath.Base(path)
	}
	return result
}
