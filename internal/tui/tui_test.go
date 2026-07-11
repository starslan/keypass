package tui

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	vaultcrypto "keypass/internal/crypto"
	"keypass/internal/storage"
	"keypass/internal/vault"
)

type fakeStore struct {
	loaded      *vault.Vault
	loadErr     error
	saveErr     error
	createErr   error
	saved       *vault.Vault
	path        string
	password    string
	loadCalls   int
	saveCalls   int
	createCalls int
}

func (s *fakeStore) Load(path, password string) (*vault.Vault, error) {
	s.loadCalls++
	s.path, s.password = path, password
	return s.loaded, s.loadErr
}

func (s *fakeStore) Save(path string, openedVault *vault.Vault, password string) error {
	s.saveCalls++
	s.path, s.password, s.saved = path, password, cloneVault(openedVault)
	return s.saveErr
}

func (s *fakeStore) Create(path string, openedVault *vault.Vault, password string) error {
	s.createCalls++
	s.path, s.password, s.saved = path, password, cloneVault(openedVault)
	return s.createErr
}

type fakeClipboard struct {
	text      string
	err       error
	calls     int
	readText  string
	readErr   error
	readCalls int
}

func (c *fakeClipboard) Read(_ context.Context) (string, error) {
	c.readCalls++
	return c.readText, c.readErr
}

func (c *fakeClipboard) Write(_ context.Context, text string) error {
	c.calls++
	c.text = text
	return c.err
}

func TestModelLoadsVaultsAndNavigatesToUnlock(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"one.kpass", "two.KPASS", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("test"), 0o600); err != nil {
			t.Fatalf("WriteFile(%q) returned error: %v", name, err)
		}
	}
	m := newTestModel(t, dir, &fakeStore{}, &fakeClipboard{})

	loaded := m.Init()().(vaultsLoadedMsg)
	updated, _ := m.Update(loaded)
	m = updated.(model)
	if len(m.paths) != 2 {
		t.Fatalf("loaded %d vault paths, want 2", len(m.paths))
	}

	updated, _ = m.Update(key("down"))
	m = updated.(model)
	wantPath := m.paths[1]
	updated, _ = m.Update(key("enter"))
	m = updated.(model)
	if m.screen != screenUnlock || m.currentPath != wantPath {
		t.Fatalf("after enter screen/path = (%v, %q), want (%v, %q)", m.screen, m.currentPath, screenUnlock, wantPath)
	}
}

func TestCreateVaultRoundTripAndPathNormalization(t *testing.T) {
	dir := t.TempDir()
	const masterPassword = "correct horse battery staple"
	m := newTestModel(t, dir, fileStore{}, &fakeClipboard{})
	m.beginCreate()
	setCreateValues(&m, "nested/personal", "Personal Vault", masterPassword, masterPassword)

	updated, cmd := m.submitCreate()
	m = updated.(model)
	if !m.busy {
		t.Fatal("submitCreate did not enter busy state")
	}
	result := runCommand[vaultSavedMsg](t, cmd)
	updated, _ = m.Update(result)
	m = updated.(model)

	path := filepath.Join(dir, "nested", "personal.kpass")
	created, err := storage.Load(path, masterPassword)
	if err != nil {
		t.Fatalf("storage.Load created vault returned error: %v", err)
	}
	if created.Name != "Personal Vault" || len(created.ListEntries()) != 0 {
		t.Fatalf("created vault = %#v, want named empty vault", created)
	}
	if m.screen != screenBrowse || m.openedVault == nil {
		t.Fatalf("after save screen/vault = (%v, %#v), want browse with vault", m.screen, m.openedVault)
	}
	assertSecretsAbsent(t, m.render(), masterPassword)
}

func TestCreateVaultValidationAndNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	existingPath := filepath.Join(dir, "existing.kpass")
	original := []byte("do not overwrite")
	if err := os.WriteFile(existingPath, original, 0o600); err != nil {
		t.Fatalf("WriteFile existing vault returned error: %v", err)
	}
	m := newTestModel(t, dir, &fakeStore{}, &fakeClipboard{})
	m.beginCreate()

	tests := []struct {
		name     string
		path     string
		vault    string
		password string
		confirm  string
		want     string
	}{
		{"existing path", "existing.kpass", "Vault", "secret", "secret", "already exists"},
		{"empty name", "new.kpass", "", "secret", "secret", "name cannot be empty"},
		{"empty password", "new.kpass", "Vault", "", "", "password cannot be empty"},
		{"mismatch", "new.kpass", "Vault", "secret-one", "secret-two", "do not match"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			current := m
			setCreateValues(&current, test.path, test.vault, test.password, test.confirm)
			updated, cmd := current.submitCreate()
			got := updated.(model)
			if cmd != nil {
				t.Fatal("invalid form unexpectedly returned a command")
			}
			if !strings.Contains(got.status, test.want) {
				t.Fatalf("status = %q, want substring %q", got.status, test.want)
			}
			assertSecretsAbsent(t, got.render(), test.password, test.confirm)
		})
	}

	got, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatalf("ReadFile existing vault returned error: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("existing vault was modified: got %q, want %q", got, original)
	}
}

func TestCreateVaultFormUsesInlineStyledLabelsAndRowSpacing(t *testing.T) {
	m := newTestModel(t, t.TempDir(), &fakeStore{}, &fakeClipboard{})
	m.beginCreate()
	setCreateValues(&m, "personal.kpass", "Personal", "", "")

	body, _ := m.viewCreate()
	pathOnOneLine := false
	nameOnOneLine := false
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, "Vault path") && strings.Contains(line, "personal.kpass") {
			pathOnOneLine = true
		}
		if strings.Contains(line, "Vault name") && strings.Contains(line, "Personal") {
			nameOnOneLine = true
		}
	}
	if !pathOnOneLine || !nameOnOneLine {
		t.Fatalf("create labels and values are not on the same lines: %q", body)
	}
	if !strings.Contains(body, createLabelStyle.Render("Vault path")) {
		t.Fatalf("create label does not use the styled background: %q", body)
	}
	if !strings.Contains(body, "\n\n") {
		t.Fatalf("create form rows have no spacing: %q", body)
	}
}

func TestUnlockUsesGenericErrorAndDoesNotRenderPassword(t *testing.T) {
	store := &fakeStore{loadErr: vaultcrypto.ErrDecrypt}
	m := newTestModel(t, t.TempDir(), store, &fakeClipboard{})
	m.currentPath = filepath.Join(m.workingDir, "personal.kpass")
	m.beginUnlock()
	const secret = "unlock-secret"
	m.unlockInput.SetValue(secret)
	assertSecretsAbsent(t, m.render(), secret)

	updated, cmd := m.updateUnlock(key("enter"))
	m = updated.(model)
	result := runCommand[vaultLoadedMsg](t, cmd)
	updated, _ = m.Update(result)
	m = updated.(model)

	if m.masterPassword != "" || m.unlockInput.Value() != "" {
		t.Fatal("failed unlock retained the master password")
	}
	if strings.Contains(m.status, secret) {
		t.Fatal("unlock status leaked the master password")
	}
	if m.status != "Unable to unlock vault: wrong master password or corrupted vault." {
		t.Fatalf("status = %q, want generic decrypt error", m.status)
	}
}

func TestBrowseSearchDetailsAndClipboardNeverRenderPassword(t *testing.T) {
	openedVault := mustVault(t, "Work")
	entry, err := openedVault.CreateEntry(vault.EntryInput{
		Title: "GitHub", Username: "dev", Password: "entry-secret", Group: "work", Tags: []string{"code"},
	})
	if err != nil {
		t.Fatalf("CreateEntry returned error: %v", err)
	}
	clip := &fakeClipboard{}
	m := newTestModel(t, t.TempDir(), &fakeStore{}, clip)
	m.openedVault, m.screen, m.masterPassword = openedVault, screenBrowse, "master-secret"

	updated, _ := m.Update(key("/"))
	m = updated.(model)
	if !m.searching {
		t.Fatal("/ did not activate search")
	}
	m.searchInput.SetValue("git")
	if got := m.visibleEntries(); len(got) != 1 || got[0].ID != entry.ID {
		t.Fatalf("visibleEntries = %#v, want GitHub entry", got)
	}

	m.searching = false
	updated, _ = m.Update(key("enter"))
	m = updated.(model)
	if m.screen != screenDetail {
		t.Fatalf("screen = %v, want detail", m.screen)
	}
	rendered := m.render()
	for _, want := range []string{"GitHub", "dev", "Password:", "********"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("detail missing %q: %s", want, rendered)
		}
	}
	assertSecretsAbsent(t, rendered, "entry-secret", "master-secret")

	updated, cmd := m.Update(key("c"))
	m = updated.(model)
	result := runCommand[clipboardWrittenMsg](t, cmd)
	updated, _ = m.Update(result)
	m = updated.(model)
	if clip.calls != 1 || clip.text != "entry-secret" {
		t.Fatalf("clipboard = (%d, %q), want password copied once", clip.calls, clip.text)
	}
	assertSecretsAbsent(t, m.render(), "entry-secret", "master-secret")
}

func TestEntryCreateEditAndDeletePersistThroughStore(t *testing.T) {
	openedVault := mustVault(t, "Personal")
	store := &fakeStore{}
	m := newTestModel(t, t.TempDir(), store, &fakeClipboard{})
	m.openedVault = openedVault
	m.currentPath = filepath.Join(m.workingDir, "personal.kpass")
	m.masterPassword = "master-secret"
	m.screen = screenBrowse

	m.beginEntryForm(vault.Entry{}, false)
	setEntryValues(&m, "Email", "me", "entry-secret", "https://mail.test", "personal", "mail, important", "notes")
	assertSecretsAbsent(t, m.render(), "entry-secret", "master-secret")
	updated, cmd := m.submitEntry()
	m = finishSave(t, updated.(model), cmd)
	if len(m.openedVault.ListEntries()) != 1 || store.saveCalls != 1 {
		t.Fatalf("after create entries/save calls = (%d, %d), want (1, 1)", len(m.openedVault.ListEntries()), store.saveCalls)
	}

	entry := m.openedVault.ListEntries()[0]
	m.beginEntryForm(entry, true)
	setEntryValues(&m, "Primary Email", "me", "entry-secret", "https://mail.test", "personal", "mail", "updated")
	updated, cmd = m.submitEntry()
	m = finishSave(t, updated.(model), cmd)
	if got := m.openedVault.ListEntries()[0].Title; got != "Primary Email" {
		t.Fatalf("edited title = %q, want Primary Email", got)
	}

	m.screen = screenDelete
	updated, cmd = m.updateDelete(key("y"))
	m = finishSave(t, updated.(model), cmd)
	if len(m.openedVault.ListEntries()) != 0 || store.saveCalls != 3 {
		t.Fatalf("after delete entries/save calls = (%d, %d), want (0, 3)", len(m.openedVault.ListEntries()), store.saveCalls)
	}
	assertSecretsAbsent(t, m.render(), "entry-secret", "master-secret")
}

func TestEntryFormPastesClipboardWithCtrlV(t *testing.T) {
	clip := &fakeClipboard{readText: "pasted-secret"}
	m := newTestModel(t, t.TempDir(), &fakeStore{}, clip)
	m.openedVault = mustVault(t, "Personal")
	m.screen = screenBrowse
	m.beginEntryForm(vault.Entry{}, false)
	m.entry.focused = 2
	m.entry.inputs[0].Blur()
	m.entry.inputs[2].Focus()

	updated, cmd := m.Update(key("ctrl+v"))
	m = updated.(model)
	if !m.busy {
		t.Fatal("Ctrl+V did not start asynchronous clipboard read")
	}
	result := runCommand[clipboardReadMsg](t, cmd)
	updated, _ = m.Update(result)
	m = updated.(model)

	if clip.readCalls != 1 {
		t.Fatalf("clipboard read calls = %d, want 1", clip.readCalls)
	}
	if got := m.entry.inputs[2].Value(); got != "pasted-secret" {
		t.Fatalf("password field = %q, want pasted value", got)
	}
	assertSecretsAbsent(t, m.render(), "pasted-secret")
}

func TestEntryFormAcceptsTerminalPasteWhenEditing(t *testing.T) {
	m := newTestModel(t, t.TempDir(), &fakeStore{}, &fakeClipboard{})
	m.openedVault = mustVault(t, "Personal")
	m.screen = screenBrowse
	m.beginEntryForm(vault.Entry{Title: "Email", Username: "old-user"}, true)
	m.entry.inputs[0].Blur()
	m.entry.focused = 1
	m.entry.inputs[1].Focus()

	updated, _ := m.Update(tea.PasteMsg{Content: "pasted-user"})
	m = updated.(model)

	if got := m.entry.inputs[1].Value(); !strings.Contains(got, "pasted-user") {
		t.Fatalf("username field = %q, want terminal paste content", got)
	}
}

func TestEntryFormNavigatesWithArrowKeys(t *testing.T) {
	m := newTestModel(t, t.TempDir(), &fakeStore{}, &fakeClipboard{})
	m.beginEntryForm(vault.Entry{}, false)

	updated, _ := m.Update(key("down"))
	m = updated.(model)
	if m.entry.focused != 1 {
		t.Fatalf("focused field after down = %d, want 1", m.entry.focused)
	}

	updated, _ = m.Update(key("up"))
	m = updated.(model)
	if m.entry.focused != 0 {
		t.Fatalf("focused field after up = %d, want 0", m.entry.focused)
	}
}

func TestEntryFormRendersLabelAndValueOnSameLine(t *testing.T) {
	m := newTestModel(t, t.TempDir(), &fakeStore{}, &fakeClipboard{})
	m.beginEntryForm(vault.Entry{Title: "Email", Notes: "Account notes"}, true)

	body, _ := m.viewEntryForm()
	titleOnOneLine := false
	notesOnOneLine := false
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, "Title") && strings.Contains(line, "Email") {
			titleOnOneLine = true
		}
		if strings.Contains(line, "Notes") && strings.Contains(line, "Account notes") {
			notesOnOneLine = true
		}
	}
	if !titleOnOneLine || !notesOnOneLine {
		t.Fatalf("labels and values are not on the same lines: %q", body)
	}
	if !strings.Contains(body, "\n\n") {
		t.Fatalf("entry form rows have no spacing: %q", body)
	}
}

func TestStaleAsyncMessagesDoNotClearBusyState(t *testing.T) {
	m := newTestModel(t, t.TempDir(), &fakeStore{}, &fakeClipboard{})
	m.currentPath = filepath.Join(m.workingDir, "personal.kpass")

	var opID uint64
	m, opID = m.beginAsync(asyncUnlock)
	m.status = "Unlocking vault..."

	updated, _ := m.Update(vaultsLoadedMsg{paths: []string{"other.kpass"}})
	got := updated.(model)
	if !got.busy || got.asyncKind != asyncUnlock || got.asyncID != opID {
		t.Fatalf("stale vault list refresh cleared busy state: busy=%v kind=%v id=%d want id=%d", got.busy, got.asyncKind, got.asyncID, opID)
	}

	updated, _ = m.Update(vaultLoadedMsg{opID: opID - 1, err: vaultcrypto.ErrDecrypt})
	got = updated.(model)
	if !got.busy {
		t.Fatal("stale unlock response cleared busy state")
	}
}

func TestHelpRendersAbovePanel(t *testing.T) {
	m := newTestModel(t, t.TempDir(), &fakeStore{}, &fakeClipboard{})
	m.beginCreate()

	rendered := m.render()
	helpIndex := strings.Index(rendered, "↑/↓ navigate")
	panelContentIndex := strings.Index(rendered, "Create vault")
	if helpIndex < 0 || panelContentIndex < 0 || helpIndex > panelContentIndex {
		t.Fatalf("help is not rendered above the panel: %q", rendered)
	}
}

func TestWindowResizeAndSessionClear(t *testing.T) {
	m := newTestModel(t, t.TempDir(), &fakeStore{}, &fakeClipboard{})
	m.openedVault = mustVault(t, "Vault")
	m.currentPath = "vault.kpass"
	m.masterPassword = "secret"
	m.screen = screenBrowse

	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = updated.(model)
	if m.width != 120 || m.height != 40 {
		t.Fatalf("size = %dx%d, want 120x40", m.width, m.height)
	}
	updated, _ = m.Update(key("s"))
	m = updated.(model)
	if m.masterPassword != "" || m.openedVault != nil || m.screen != screenSelect {
		t.Fatalf("switch vault did not clear session: %#v", m)
	}
}

func TestCtrlCFromEntryFormLeavesRenderableClearedModel(t *testing.T) {
	m := newTestModel(t, t.TempDir(), &fakeStore{}, &fakeClipboard{})
	m.openedVault = mustVault(t, "Vault")
	m.screen = screenBrowse
	m.beginEntryForm(vault.Entry{}, false)

	updated, _ := m.Update(key("ctrl+c"))
	m = updated.(model)

	if m.screen != screenSelect || len(m.entry.inputs) != 0 {
		t.Fatalf("after Ctrl+C screen/input count = (%v, %d), want select with cleared form", m.screen, len(m.entry.inputs))
	}
	_ = m.render()
}

func TestDiscoverVaultFilesAndRenderHelpers(t *testing.T) {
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
	if len(paths) != 2 {
		t.Fatalf("discoverVaultFiles returned %d paths, want 2", len(paths))
	}

	var out bytes.Buffer
	renderEntryDetails(&out, vault.Entry{Title: "GitHub", Username: "dev", Password: "super-secret"})
	if strings.Contains(out.String(), "super-secret") || !strings.Contains(out.String(), "********") {
		t.Fatalf("renderEntryDetails did not mask password: %s", out.String())
	}
}

func TestParseTagsLeavesNormalizationToVault(t *testing.T) {
	got := parseTags(" github, work ,")
	want := []string{" github", " work ", ""}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("parseTags = %#v, want %#v", got, want)
	}
}

func newTestModel(t *testing.T, dir string, store vaultStore, clipboard clipboardAccess) model {
	t.Helper()
	m := newModel(context.Background(), dir, store, clipboard)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 32})
	return updated.(model)
}

func mustVault(t *testing.T, name string) *vault.Vault {
	t.Helper()
	openedVault, err := vault.New(name)
	if err != nil {
		t.Fatalf("vault.New returned error: %v", err)
	}
	return openedVault
}

func setCreateValues(m *model, path, name, password, confirmation string) {
	values := []string{path, name, password, confirmation}
	for i, value := range values {
		m.create.inputs[i].SetValue(value)
	}
}

func setEntryValues(m *model, title, username, password, url, group, tags, notes string) {
	values := []string{title, username, password, url, group, tags}
	for i, value := range values {
		m.entry.inputs[i].SetValue(value)
	}
	m.entry.notes.SetValue(notes)
}

func finishSave(t *testing.T, m model, cmd tea.Cmd) model {
	t.Helper()
	result := runCommand[vaultSavedMsg](t, cmd)
	updated, _ := m.Update(result)
	return updated.(model)
}

func runCommand[T tea.Msg](t *testing.T, cmd tea.Cmd) T {
	t.Helper()
	var zero T
	if cmd == nil {
		t.Fatal("expected command, got nil")
	}
	msg := cmd()
	if result, ok := msg.(T); ok {
		return result
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, child := range batch {
			if child == nil {
				continue
			}
			childMsg := child()
			if result, ok := childMsg.(T); ok {
				return result
			}
		}
	}
	t.Fatalf("command returned %T, want %T", msg, zero)
	return zero
}

func key(value string) tea.KeyPressMsg {
	k := tea.Key{}
	switch value {
	case "enter":
		k.Code = tea.KeyEnter
	case "esc":
		k.Code = tea.KeyEscape
	case "up":
		k.Code = tea.KeyUp
	case "down":
		k.Code = tea.KeyDown
	case "tab":
		k.Code = tea.KeyTab
	case "shift+tab":
		k.Code, k.Mod = tea.KeyTab, tea.ModShift
	case "ctrl+s":
		k.Code, k.Mod = 's', tea.ModCtrl
	case "ctrl+v":
		k.Code, k.Mod = 'v', tea.ModCtrl
	case "ctrl+c":
		k.Code, k.Mod = 'c', tea.ModCtrl
	default:
		k.Code, k.Text = []rune(value)[0], value
	}
	return tea.KeyPressMsg(k)
}

func assertSecretsAbsent(t *testing.T, rendered string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(rendered, secret) {
			t.Fatalf("rendered UI leaked secret %q: %s", secret, rendered)
		}
	}
}
