package tui

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"keypass/internal/storage"
	"keypass/internal/vault"
)

func TestRunCreatesVaultFromUI(t *testing.T) {
	dir := t.TempDir()
	const masterPassword = "correct horse battery staple"
	var out bytes.Buffer

	err := Run(context.Background(), Config{
		In:         strings.NewReader("new\nnested/personal\nPersonal Vault\n" + masterPassword + "\n" + masterPassword + "\nq\n"),
		Out:        &out,
		WorkingDir: dir,
	})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	path := filepath.Join(dir, "nested", "personal.kpass")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("created vault file Stat returned error: %v", err)
	}
	created, err := storage.Load(path, masterPassword)
	if err != nil {
		t.Fatalf("storage.Load created vault returned error: %v", err)
	}
	if created.Name != "Personal Vault" {
		t.Fatalf("created vault name = %q, want %q", created.Name, "Personal Vault")
	}
	if entries := created.ListEntries(); len(entries) != 0 {
		t.Fatalf("created vault has %d entries, want 0", len(entries))
	}
	if strings.Contains(out.String(), masterPassword) {
		t.Fatal("UI output leaked the master password")
	}
}

func TestRunRetriesEmptyAndMismatchedMasterPasswords(t *testing.T) {
	dir := t.TempDir()
	const (
		rejectedPassword = "rejected-secret"
		masterPassword   = "accepted-secret"
	)
	var out bytes.Buffer

	err := Run(context.Background(), Config{
		In: strings.NewReader(strings.Join([]string{
			"n",
			"retry-passwords",
			"Retry Vault",
			"",
			rejectedPassword,
			"different-secret",
			masterPassword,
			masterPassword,
			"q",
			"",
		}, "\n")),
		Out:        &out,
		WorkingDir: dir,
	})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	path := filepath.Join(dir, "retry-passwords.kpass")
	if _, err := storage.Load(path, masterPassword); err != nil {
		t.Fatalf("storage.Load created vault returned error: %v", err)
	}
	rendered := out.String()
	for _, want := range []string{
		"Master password cannot be empty.",
		"Master passwords do not match.",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("UI output missing %q: %s", want, rendered)
		}
	}
	for _, secret := range []string{rejectedPassword, "different-secret", masterPassword} {
		if strings.Contains(rendered, secret) {
			t.Fatalf("UI output leaked a master password: %s", rendered)
		}
	}
}

func TestRunRefusesToOverwriteExistingVault(t *testing.T) {
	dir := t.TempDir()
	existingPath := filepath.Join(dir, "existing.kpass")
	original := []byte("do not overwrite")
	if err := os.WriteFile(existingPath, original, 0o600); err != nil {
		t.Fatalf("WriteFile existing vault returned error: %v", err)
	}
	const masterPassword = "new-vault-secret"
	var out bytes.Buffer

	err := Run(context.Background(), Config{
		In: strings.NewReader(strings.Join([]string{
			"n",
			"existing.kpass",
			"created-instead",
			"New Vault",
			masterPassword,
			masterPassword,
			"q",
			"",
		}, "\n")),
		Out:        &out,
		WorkingDir: dir,
	})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	got, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatalf("ReadFile existing vault returned error: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("existing vault was modified: got %q, want %q", got, original)
	}
	if _, err := storage.Load(filepath.Join(dir, "created-instead.kpass"), masterPassword); err != nil {
		t.Fatalf("storage.Load fallback vault returned error: %v", err)
	}
	rendered := out.String()
	if !strings.Contains(rendered, "A file already exists at that vault path.") {
		t.Fatalf("UI output missing existing-file error: %s", rendered)
	}
	if strings.Contains(rendered, masterPassword) {
		t.Fatal("UI output leaked the master password")
	}
}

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
