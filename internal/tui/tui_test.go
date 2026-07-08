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

func TestRenderEntryDetailsMasksPassword(t *testing.T) {
	var out bytes.Buffer
	renderEntryDetails(&out, vault.Entry{
		Title:    "GitHub",
		Username: "dev",
		Password: "super-secret",
		Notes:    "recovery codes elsewhere",
	})

	rendered := out.String()
	for _, want := range []string{"dev", "recovery codes elsewhere", "Password: ********"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered entry details missing %q: %s", want, rendered)
		}
	}
	if strings.Contains(rendered, "super-secret") {
		t.Fatalf("rendered entry details leaked password: %s", rendered)
	}
}

func TestEntryCommandHelpers(t *testing.T) {
	command, argument := splitCommand("edit 12")
	if command != "edit" || argument != "12" {
		t.Fatalf("splitCommand = (%q, %q), want (edit, 12)", command, argument)
	}

	entries := []vault.Entry{{ID: "entry-1"}, {ID: "entry-2"}}
	entry, ok := entryByNumber(entries, "2")
	if !ok || entry.ID != "entry-2" {
		t.Fatalf("entryByNumber returned (%#v, %v), want entry-2", entry, ok)
	}
	if _, ok := entryByNumber(entries, "3"); ok {
		t.Fatal("entryByNumber accepted an out-of-range number")
	}
}

func TestParseTagsLeavesNormalizationToVault(t *testing.T) {
	got := parseTags(" github, work ,")
	want := []string{" github", " work ", ""}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("parseTags = %#v, want %#v", got, want)
	}
}

func names(paths []string) []string {
	result := make([]string, len(paths))
	for i, path := range paths {
		result[i] = filepath.Base(path)
	}
	return result
}
