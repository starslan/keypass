package tui

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"keypass/internal/vault"
)

func discoverVaultFiles(workingDir string) ([]string, error) {
	entries, err := os.ReadDir(workingDir)
	if err != nil {
		return nil, err
	}

	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".kpass") {
			continue
		}
		paths = append(paths, filepath.Join(workingDir, entry.Name()))
	}
	return paths, nil
}

func normalizeVaultPath(path, workingDir string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("vault path cannot be empty")
	}
	if strings.HasPrefix(path, "~") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if path == "~" {
			path = home
		} else if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
			path = filepath.Join(home, path[2:])
		}
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(workingDir, path)
	}
	return filepath.Clean(path), nil
}

func normalizeNewVaultPath(path, workingDir string) (string, error) {
	path, err := normalizeVaultPath(path, workingDir)
	if err != nil {
		return "", err
	}
	if filepath.Ext(path) == "" {
		path += ".kpass"
	}
	return path, nil
}

func displayPath(path, workingDir string) string {
	if rel, err := filepath.Rel(workingDir, path); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return path
}

func parseTags(input string) []string {
	if strings.TrimSpace(input) == "" {
		return nil
	}
	return strings.Split(input, ",")
}

func cloneVault(source *vault.Vault) *vault.Vault {
	if source == nil {
		return nil
	}
	cloned := *source
	cloned.Entries = make([]vault.Entry, len(source.Entries))
	copy(cloned.Entries, source.Entries)
	for i := range cloned.Entries {
		cloned.Entries[i].Tags = append([]string(nil), source.Entries[i].Tags...)
	}
	return &cloned
}

// Compatibility render helpers keep password masking independently testable.
func renderEntries(out io.Writer, entries []vault.Entry) {
	if len(entries) == 0 {
		_, _ = io.WriteString(out, "No entries found.\n")
		return
	}
	for _, entry := range entries {
		_, _ = io.WriteString(out, entry.Title+"\n")
	}
}

func renderEntryDetails(out io.Writer, entry vault.Entry) {
	fields := []string{entry.Username, entry.URL, entry.Group, strings.Join(entry.Tags, ", "), entry.Notes}
	for _, field := range fields {
		if field != "" {
			_, _ = io.WriteString(out, field+"\n")
		}
	}
	if entry.Password != "" {
		_, _ = io.WriteString(out, "Password: ********\n")
	}
}
