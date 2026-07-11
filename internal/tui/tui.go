package tui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/term"

	"keypass/internal/clipboard"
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

		selection, err := ui.selectVault()
		if err != nil {
			return err
		}
		if selection == nil {
			return nil
		}

		session := selection.session
		if session == nil {
			session, err = ui.unlockVault(selection.path)
			if err != nil {
				return err
			}
		}
		if session == nil {
			continue
		}

		switchVault, err := ui.browseEntries(ctx, session.openedVault, selection.path, session.masterPassword)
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

type unlockedVault struct {
	openedVault    *vault.Vault
	masterPassword string
}

type vaultSelection struct {
	path    string
	session *unlockedVault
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

func (u *ui) selectVault() (*vaultSelection, error) {
	for {
		clearScreen(u.out)
		fmt.Fprintln(u.out, "keypass")
		fmt.Fprintln(u.out, "Select vault")
		fmt.Fprintln(u.out)

		paths, err := discoverVaultFiles(u.workingDir)
		if err != nil {
			return nil, err
		}
		for i, path := range paths {
			fmt.Fprintf(u.out, "%d. %s\n", i+1, displayPath(path, u.workingDir))
		}
		if len(paths) == 0 {
			fmt.Fprintln(u.out, "No .kpass files found in the current directory.")
		}

		fmt.Fprintln(u.out)
		fmt.Fprintln(u.out, "Enter a number, type a vault path, n/new to create, or q to quit.")
		answer, err := u.prompt("> ")
		if err != nil {
			return nil, err
		}
		answer = strings.TrimSpace(answer)
		if answer == "" && len(paths) == 1 {
			return &vaultSelection{path: paths[0]}, nil
		}
		if isQuit(answer) {
			return nil, nil
		}
		if strings.EqualFold(answer, "n") || strings.EqualFold(answer, "new") {
			selection, err := u.createVault()
			if err != nil {
				return nil, err
			}
			if selection != nil {
				return selection, nil
			}
			continue
		}
		if index, err := strconv.Atoi(answer); err == nil {
			if index >= 1 && index <= len(paths) {
				return &vaultSelection{path: paths[index-1]}, nil
			}
			fmt.Fprintln(u.out, "Invalid vault number.")
			if err := u.wait(); err != nil {
				return nil, err
			}
			continue
		}

		path, err := normalizeVaultPath(answer, u.workingDir)
		if err != nil {
			fmt.Fprintln(u.out, err)
			if err := u.wait(); err != nil {
				return nil, err
			}
			continue
		}
		if _, err := os.Stat(path); err != nil {
			fmt.Fprintf(u.out, "Cannot open vault path: %v\n", err)
			if err := u.wait(); err != nil {
				return nil, err
			}
			continue
		}
		return &vaultSelection{path: path}, nil
	}
}

func (u *ui) createVault() (*vaultSelection, error) {
	clearScreen(u.out)
	fmt.Fprintln(u.out, "Create vault")
	fmt.Fprintln(u.out, "Leave the path empty to go back.")
	fmt.Fprintln(u.out)

	var path string
	for {
		answer, err := u.prompt("Vault path: ")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(answer) == "" {
			return nil, nil
		}

		path, err = normalizeNewVaultPath(answer, u.workingDir)
		if err != nil {
			fmt.Fprintf(u.out, "Invalid vault path: %v\n", err)
			continue
		}
		if _, err := os.Stat(path); err == nil {
			fmt.Fprintln(u.out, "A file already exists at that vault path.")
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(u.out, "Cannot use vault path: %v\n", err)
			continue
		}
		break
	}

	var name string
	for {
		answer, err := u.prompt("Vault name: ")
		if err != nil {
			return nil, err
		}
		name = strings.TrimSpace(answer)
		if name != "" {
			break
		}
		fmt.Fprintln(u.out, "Vault name cannot be empty.")
	}

	var masterPassword string
	for {
		password, err := u.promptPassword("Master password: ")
		if err != nil {
			return nil, err
		}
		if password == "" {
			fmt.Fprintln(u.out, "Master password cannot be empty.")
			continue
		}
		confirmation, err := u.promptPassword("Confirm master password: ")
		if err != nil {
			return nil, err
		}
		if password != confirmation {
			fmt.Fprintln(u.out, "Master passwords do not match.")
			continue
		}
		masterPassword = password
		break
	}

	createdVault, err := vault.New(name)
	if err != nil {
		return nil, err
	}
	if err := storage.Save(path, createdVault, masterPassword); err != nil {
		return nil, err
	}

	return &vaultSelection{
		path: path,
		session: &unlockedVault{
			openedVault:    createdVault,
			masterPassword: masterPassword,
		},
	}, nil
}

func (u *ui) unlockVault(path string) (*unlockedVault, error) {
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
			return &unlockedVault{
				openedVault:    openedVault,
				masterPassword: password,
			}, nil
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

func (u *ui) browseEntries(ctx context.Context, openedVault *vault.Vault, path string, masterPassword string) (bool, error) {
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
		fmt.Fprintln(u.out, "Commands: number view, n new, e N edit, d N delete, c N copy password")
		fmt.Fprintln(u.out, "          /query search, Enter clear search, s switch vault, q quit")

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
		case strings.EqualFold(answer, "n") || strings.EqualFold(answer, "new"):
			if err := u.createEntry(openedVault, path, masterPassword); err != nil {
				return false, err
			}
		case strings.HasPrefix(answer, "/"):
			query = strings.TrimSpace(strings.TrimPrefix(answer, "/"))
		default:
			command, argument := splitCommand(answer)
			switch {
			case command == "":
				query = answer
			case command == "e" || command == "edit":
				entry, ok := entryByNumber(entries, argument)
				if !ok {
					if err := u.showInvalidEntryNumber(); err != nil {
						return false, err
					}
					continue
				}
				if err := u.editEntry(openedVault, path, masterPassword, entry); err != nil {
					return false, err
				}
			case command == "d" || command == "delete" || command == "rm":
				entry, ok := entryByNumber(entries, argument)
				if !ok {
					if err := u.showInvalidEntryNumber(); err != nil {
						return false, err
					}
					continue
				}
				if err := u.deleteEntry(openedVault, path, masterPassword, entry); err != nil {
					return false, err
				}
			case command == "c" || command == "copy":
				entry, ok := entryByNumber(entries, argument)
				if !ok {
					if err := u.showInvalidEntryNumber(); err != nil {
						return false, err
					}
					continue
				}
				if err := u.copyPassword(ctx, entry); err != nil {
					return false, err
				}
			default:
				entry, ok := entryByNumber(entries, answer)
				if !ok {
					query = answer
					continue
				}
				if err := u.viewEntry(ctx, entry); err != nil {
					return false, err
				}
			}
		}
	}
}

func (u *ui) createEntry(openedVault *vault.Vault, path string, masterPassword string) error {
	clearScreen(u.out)
	fmt.Fprintln(u.out, "New entry")
	fmt.Fprintln(u.out, "Leave title empty to cancel.")
	fmt.Fprintln(u.out)

	input, ok, err := u.promptEntryInput(vault.Entry{})
	if err != nil || !ok {
		return err
	}
	if _, err := openedVault.CreateEntry(input); err != nil {
		fmt.Fprintf(u.out, "Unable to create entry: %v\n", err)
		return u.wait()
	}
	if err := storage.Save(path, openedVault, masterPassword); err != nil {
		return err
	}
	fmt.Fprintln(u.out, "Entry saved.")
	return u.wait()
}

func (u *ui) editEntry(openedVault *vault.Vault, path string, masterPassword string, entry vault.Entry) error {
	clearScreen(u.out)
	fmt.Fprintf(u.out, "Edit entry: %s\n", entry.Title)
	fmt.Fprintln(u.out, "Leave fields empty to keep current values. Leave title empty when prompted with no current title to cancel.")
	fmt.Fprintln(u.out)

	input, ok, err := u.promptEntryInput(entry)
	if err != nil || !ok {
		return err
	}
	if _, err := openedVault.UpdateEntry(entry.ID, input); err != nil {
		fmt.Fprintf(u.out, "Unable to update entry: %v\n", err)
		return u.wait()
	}
	if err := storage.Save(path, openedVault, masterPassword); err != nil {
		return err
	}
	fmt.Fprintln(u.out, "Entry updated.")
	return u.wait()
}

func (u *ui) deleteEntry(openedVault *vault.Vault, path string, masterPassword string, entry vault.Entry) error {
	clearScreen(u.out)
	fmt.Fprintf(u.out, "Delete entry: %s\n", entry.Title)
	answer, err := u.prompt("Type y to delete: ")
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(answer), "y") {
		return nil
	}
	if err := openedVault.DeleteEntry(entry.ID); err != nil {
		fmt.Fprintf(u.out, "Unable to delete entry: %v\n", err)
		return u.wait()
	}
	if err := storage.Save(path, openedVault, masterPassword); err != nil {
		return err
	}
	fmt.Fprintln(u.out, "Entry deleted.")
	return u.wait()
}

func (u *ui) viewEntry(ctx context.Context, entry vault.Entry) error {
	clearScreen(u.out)
	fmt.Fprintf(u.out, "Entry: %s\n", entry.Title)
	fmt.Fprintln(u.out)
	renderEntryDetails(u.out, entry)
	fmt.Fprintln(u.out)
	fmt.Fprintln(u.out, "Commands: c copy password, Enter back")

	answer, err := u.prompt("> ")
	if err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(answer), "c") || strings.EqualFold(strings.TrimSpace(answer), "copy") {
		return u.copyPassword(ctx, entry)
	}
	return nil
}

func (u *ui) copyPassword(ctx context.Context, entry vault.Entry) error {
	if entry.Password == "" {
		fmt.Fprintln(u.out, "Entry has no password to copy.")
		return u.wait()
	}
	if err := clipboard.Write(ctx, entry.Password); err != nil {
		fmt.Fprintf(u.out, "Unable to copy password: %v\n", err)
		return u.wait()
	}
	fmt.Fprintln(u.out, "Password copied to clipboard.")
	return u.wait()
}

func (u *ui) promptEntryInput(current vault.Entry) (vault.EntryInput, bool, error) {
	title, err := u.promptDefault("Title", current.Title)
	if err != nil {
		return vault.EntryInput{}, false, err
	}
	if strings.TrimSpace(title) == "" {
		return vault.EntryInput{}, false, nil
	}

	username, err := u.promptDefault("Username", current.Username)
	if err != nil {
		return vault.EntryInput{}, false, err
	}
	password, err := u.promptPasswordDefault(current.Password)
	if err != nil {
		return vault.EntryInput{}, false, err
	}
	url, err := u.promptDefault("URL", current.URL)
	if err != nil {
		return vault.EntryInput{}, false, err
	}
	group, err := u.promptDefault("Group", current.Group)
	if err != nil {
		return vault.EntryInput{}, false, err
	}
	tags, err := u.promptDefault("Tags comma-separated", strings.Join(current.Tags, ", "))
	if err != nil {
		return vault.EntryInput{}, false, err
	}
	notes, err := u.promptDefault("Notes", current.Notes)
	if err != nil {
		return vault.EntryInput{}, false, err
	}

	return vault.EntryInput{
		Title:    title,
		Username: username,
		Password: password,
		URL:      url,
		Notes:    notes,
		Group:    group,
		Tags:     parseTags(tags),
	}, true, nil
}

func (u *ui) promptDefault(label string, current string) (string, error) {
	if current == "" {
		return u.prompt(label + ": ")
	}
	answer, err := u.prompt(fmt.Sprintf("%s [%s]: ", label, current))
	if err != nil {
		return "", err
	}
	if answer == "" {
		return current, nil
	}
	return answer, nil
}

func (u *ui) promptPasswordDefault(current string) (string, error) {
	if current == "" {
		return u.promptPassword("Password: ")
	}
	answer, err := u.promptPassword("Password [********]: ")
	if err != nil {
		return "", err
	}
	if answer == "" {
		return current, nil
	}
	return answer, nil
}

func (u *ui) showInvalidEntryNumber() error {
	fmt.Fprintln(u.out, "Invalid entry number.")
	return u.wait()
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

func renderEntryDetails(out io.Writer, entry vault.Entry) {
	if entry.Username != "" {
		fmt.Fprintf(out, "Username: %s\n", entry.Username)
	}
	if entry.URL != "" {
		fmt.Fprintf(out, "URL: %s\n", entry.URL)
	}
	if entry.Group != "" {
		fmt.Fprintf(out, "Group: %s\n", entry.Group)
	}
	if len(entry.Tags) > 0 {
		fmt.Fprintf(out, "Tags: %s\n", strings.Join(entry.Tags, ", "))
	}
	if entry.Notes != "" {
		fmt.Fprintf(out, "Notes: %s\n", entry.Notes)
	}
	if entry.Password != "" {
		fmt.Fprintln(out, "Password: ********")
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
	if inOK && term.IsTerminal(int(inFile.Fd())) {
		fmt.Fprint(u.out, label)
		password, err := term.ReadPassword(int(inFile.Fd()))
		fmt.Fprintln(u.out)
		if err != nil {
			return "", err
		}
		return string(password), nil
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

func normalizeNewVaultPath(path string, workingDir string) (string, error) {
	path, err := normalizeVaultPath(path, workingDir)
	if err != nil {
		return "", err
	}
	if filepath.Ext(path) == "" {
		path += ".kpass"
	}
	return path, nil
}

func displayPath(path string, workingDir string) string {
	if rel, err := filepath.Rel(workingDir, path); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return path
}

func splitCommand(input string) (string, string) {
	fields := strings.Fields(input)
	if len(fields) == 0 {
		return "", ""
	}
	if len(fields) == 1 {
		return strings.ToLower(fields[0]), ""
	}
	return strings.ToLower(fields[0]), fields[1]
}

func entryByNumber(entries []vault.Entry, value string) (vault.Entry, bool) {
	index, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || index < 1 || index > len(entries) {
		return vault.Entry{}, false
	}
	return entries[index-1], true
}

func parseTags(input string) []string {
	if strings.TrimSpace(input) == "" {
		return nil
	}
	return strings.Split(input, ",")
}

func clearScreen(out io.Writer) {
	fmt.Fprint(out, "\033[H\033[2J")
}

func isQuit(input string) bool {
	return strings.EqualFold(strings.TrimSpace(input), "q") || strings.EqualFold(strings.TrimSpace(input), "quit")
}
