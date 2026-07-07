package tui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	vaultcrypto "keypass/internal/crypto"
	"keypass/internal/storage"
	"keypass/internal/vault"
)

// Config controls the terminal UI runtime.
type Config struct {
	In         io.Reader
	Out        io.Writer
	WorkingDir string
}

// Run starts the minimal terminal UI for choosing, unlocking, and browsing a vault.
func Run(ctx context.Context, config Config) error {
	ui, err := newUI(config)
	if err != nil {
		return err
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		vaultPath, err := ui.selectVault()
		if err != nil {
			return err
		}
		if vaultPath == "" {
			return nil
		}

		openedVault, err := ui.unlockVault(vaultPath)
		if err != nil {
			return err
		}
		if openedVault == nil {
			continue
		}

		switchVault, err := ui.browseEntries(openedVault, vaultPath)
		if err != nil {
			return err
		}
		if !switchVault {
			return nil
		}
	}
}

type ui struct {
	in         io.Reader
	out        io.Writer
	reader     *bufio.Reader
	workingDir string
}

func newUI(config Config) (*ui, error) {
	in := config.In
	if in == nil {
		in = os.Stdin
	}
	out := config.Out
	if out == nil {
		out = os.Stdout
	}
	workingDir := strings.TrimSpace(config.WorkingDir)
	if workingDir == "" {
		var err error
		workingDir, err = os.Getwd()
		if err != nil {
			return nil, err
		}
	}

	return &ui{
		in:         in,
		out:        out,
		reader:     bufio.NewReader(in),
		workingDir: workingDir,
	}, nil
}

func (u *ui) selectVault() (string, error) {
	for {
		clearScreen(u.out)
		fmt.Fprintln(u.out, "keypass")
		fmt.Fprintln(u.out, "Select vault")
		fmt.Fprintln(u.out)

		paths, err := discoverVaultFiles(u.workingDir)
		if err != nil {
			return "", err
		}
		for i, path := range paths {
			fmt.Fprintf(u.out, "%d. %s\n", i+1, displayPath(path, u.workingDir))
		}
		if len(paths) == 0 {
			fmt.Fprintln(u.out, "No .kpass files found in the current directory.")
		}

		fmt.Fprintln(u.out)
		fmt.Fprintln(u.out, "Enter a number, type a vault path, or q to quit.")
		answer, err := u.prompt("> ")
		if err != nil {
			return "", err
		}
		answer = strings.TrimSpace(answer)
		if answer == "" && len(paths) == 1 {
			return paths[0], nil
		}
		if isQuit(answer) {
			return "", nil
		}
		if index, err := strconv.Atoi(answer); err == nil {
			if index >= 1 && index <= len(paths) {
				return paths[index-1], nil
			}
			fmt.Fprintln(u.out, "Invalid vault number.")
			if err := u.wait(); err != nil {
				return "", err
			}
			continue
		}

		path, err := normalizeVaultPath(answer, u.workingDir)
		if err != nil {
			fmt.Fprintln(u.out, err)
			if err := u.wait(); err != nil {
				return "", err
			}
			continue
		}
		if _, err := os.Stat(path); err != nil {
			fmt.Fprintf(u.out, "Cannot open vault path: %v\n", err)
			if err := u.wait(); err != nil {
				return "", err
			}
			continue
		}
		return path, nil
	}
}

func (u *ui) unlockVault(path string) (*vault.Vault, error) {
	for {
		clearScreen(u.out)
		fmt.Fprintln(u.out, "Unlock vault")
		fmt.Fprintln(u.out, displayPath(path, u.workingDir))
		fmt.Fprintln(u.out)
		fmt.Fprintln(u.out, "Enter the master password, or leave empty to go back.")

		password, err := u.promptPassword("Master password: ")
		if err != nil {
			return nil, err
		}
		if password == "" {
			return nil, nil
		}

		openedVault, err := storage.Load(path, password)
		if err == nil {
			return openedVault, nil
		}
		if errors.Is(err, vaultcrypto.ErrDecrypt) {
			fmt.Fprintln(u.out, "Unable to unlock vault: wrong master password or corrupted vault.")
		} else {
			fmt.Fprintf(u.out, "Unable to unlock vault: %v\n", err)
		}
		if err := u.wait(); err != nil {
			return nil, err
		}
	}
}

func (u *ui) browseEntries(openedVault *vault.Vault, path string) (bool, error) {
	query := ""
	for {
		clearScreen(u.out)
		fmt.Fprintf(u.out, "Vault: %s (%s)\n", openedVault.Name, displayPath(path, u.workingDir))
		if query != "" {
			fmt.Fprintf(u.out, "Search: %q\n", query)
		}
		fmt.Fprintln(u.out)

		entries := openedVault.Search(query)
		renderEntries(u.out, entries)
		fmt.Fprintln(u.out)
		fmt.Fprintln(u.out, "Commands: / search, Enter clear search, s switch vault, q quit")

		answer, err := u.prompt("> ")
		if err != nil {
			return false, err
		}
		answer = strings.TrimSpace(answer)
		switch {
		case answer == "":
			query = ""
		case isQuit(answer):
			return false, nil
		case strings.EqualFold(answer, "s"):
			return true, nil
		case strings.HasPrefix(answer, "/"):
			query = strings.TrimSpace(strings.TrimPrefix(answer, "/"))
		default:
			query = answer
		}
	}
}

func renderEntries(out io.Writer, entries []vault.Entry) {
	if len(entries) == 0 {
		fmt.Fprintln(out, "No entries found.")
		return
	}

	for i, entry := range entries {
		fmt.Fprintf(out, "%d. %s", i+1, entry.Title)
		if entry.Username != "" {
			fmt.Fprintf(out, "  user: %s", entry.Username)
		}
		if entry.Group != "" {
			fmt.Fprintf(out, "  group: %s", entry.Group)
		}
		if entry.URL != "" {
			fmt.Fprintf(out, "  url: %s", entry.URL)
		}
		if len(entry.Tags) > 0 {
			fmt.Fprintf(out, "  tags: %s", strings.Join(entry.Tags, ", "))
		}
		fmt.Fprintln(out)
	}
}

func (u *ui) prompt(label string) (string, error) {
	fmt.Fprint(u.out, label)
	line, err := u.reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (u *ui) promptPassword(label string) (string, error) {
	inFile, inOK := u.in.(*os.File)
	if inOK && runtime.GOOS != "windows" && setTerminalEcho(inFile, false) == nil {
		defer func() {
			_ = setTerminalEcho(inFile, true)
		}()
		fmt.Fprint(u.out, label)
		password, err := u.reader.ReadString('\n')
		fmt.Fprintln(u.out)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(password, "\r\n"), nil
	}

	return u.prompt(label)
}

func (u *ui) wait() error {
	_, err := u.prompt("Press Enter to continue...")
	return err
}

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

func normalizeVaultPath(path string, workingDir string) (string, error) {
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

func displayPath(path string, workingDir string) string {
	if rel, err := filepath.Rel(workingDir, path); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return path
}

func clearScreen(out io.Writer) {
	fmt.Fprint(out, "\033[H\033[2J")
}

func isQuit(input string) bool {
	return strings.EqualFold(strings.TrimSpace(input), "q") || strings.EqualFold(strings.TrimSpace(input), "quit")
}

func setTerminalEcho(in *os.File, enabled bool) error {
	mode := "-echo"
	if enabled {
		mode = "echo"
	}
	cmd := exec.Command("stty", mode)
	cmd.Stdin = in
	return cmd.Run()
}
