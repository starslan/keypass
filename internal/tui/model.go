package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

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

type screen int

const (
	screenSelect screen = iota
	screenCreate
	screenUnlock
	screenBrowse
	screenDetail
	screenEntryForm
	screenDelete
)

type saveKind int

const (
	saveCreate saveKind = iota
	saveEntry
)

type asyncKind int

const (
	asyncNone asyncKind = iota
	asyncLoadVaults
	asyncUnlock
	asyncSave
	asyncClipboardWrite
	asyncClipboardRead
)

type vaultsLoadedMsg struct {
	opID    uint64
	tracked bool
	paths   []string
	err     error
}

type vaultLoadedMsg struct {
	opID        uint64
	openedVault *vault.Vault
	err         error
}

type vaultSavedMsg struct {
	opID uint64
	kind saveKind
	err  error
}

type clipboardWrittenMsg struct {
	opID uint64
	err  error
}

type clipboardReadMsg struct {
	opID uint64
	text string
	err  error
}

type createForm struct {
	inputs  []textinput.Model
	focused int
}

type entryForm struct {
	inputs   []textinput.Model
	notes    textinput.Model
	focused  int
	editing  bool
	entryID  string
	original vault.Entry
}

const (
	createLabelWidth = 18
	entryLabelWidth  = 12
)

type model struct {
	ctx        context.Context
	workingDir string
	store      vaultStore
	clipboard  clipboardAccess

	screen         screen
	previousScreen screen
	width          int
	height         int
	status         string
	busy           bool
	asyncKind      asyncKind
	asyncID        uint64
	asyncSeq       uint64
	spinner        spinner.Model

	paths          []string
	selectedVault  int
	openPathMode   bool
	pathInput      textinput.Model
	currentPath    string
	openedVault    *vault.Vault
	masterPassword string

	create       createForm
	unlockInput  textinput.Model
	entry        entryForm
	pendingVault *vault.Vault

	selectedEntry int
	searching     bool
	searchInput   textinput.Model
}

// Run starts the fullscreen terminal UI.
func Run(ctx context.Context, config Config) error {
	workingDir := strings.TrimSpace(config.WorkingDir)
	if workingDir == "" {
		var err error
		workingDir, err = os.Getwd()
		if err != nil {
			return err
		}
	}

	m := newModel(ctx, workingDir, fileStore{}, systemClipboard{})
	options := []tea.ProgramOption{tea.WithContext(ctx)}
	if config.In != nil {
		options = append(options, tea.WithInput(config.In))
	}
	if config.Out != nil {
		options = append(options, tea.WithOutput(config.Out))
	}
	_, err := tea.NewProgram(m, options...).Run()
	return err
}

func newModel(ctx context.Context, workingDir string, store vaultStore, clipboard clipboardAccess) model {
	pathInput := newInput("Vault path")
	searchInput := newInput("Search")
	unlockInput := newPasswordInput("Master password")
	s := spinner.New(spinner.WithSpinner(spinner.MiniDot))

	return model{
		ctx:         ctx,
		workingDir:  workingDir,
		store:       store,
		clipboard:   clipboard,
		screen:      screenSelect,
		pathInput:   pathInput,
		searchInput: searchInput,
		unlockInput: unlockInput,
		spinner:     s,
	}
}

func newInput(placeholder string) textinput.Model {
	input := textinput.New()
	input.Prompt = ""
	input.Placeholder = placeholder
	input.CharLimit = 512
	return input
}

func newPasswordInput(placeholder string) textinput.Model {
	input := newInput(placeholder)
	input.EchoMode = textinput.EchoPassword
	input.EchoCharacter = '•'
	return input
}

func (m model) Init() tea.Cmd {
	return m.loadVaultPaths()
}

func (m model) loadVaultPaths() tea.Cmd {
	return m.loadVaultPathsCmd(0, false)
}

func (m model) loadVaultPathsCmd(opID uint64, tracked bool) tea.Cmd {
	workingDir := m.workingDir
	return func() tea.Msg {
		paths, err := discoverVaultFiles(workingDir)
		return vaultsLoadedMsg{opID: opID, tracked: tracked, paths: paths, err: err}
	}
}

func (m model) beginAsync(kind asyncKind) (model, uint64) {
	m.asyncSeq++
	m.asyncKind = kind
	m.asyncID = m.asyncSeq
	m.busy = true
	return m, m.asyncID
}

func (m model) finishAsync(opID uint64, kind asyncKind) (model, bool) {
	if !m.busy || m.asyncID != opID || m.asyncKind != kind {
		return m, false
	}
	m.busy = false
	m.asyncKind = asyncNone
	return m, true
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if key, ok := msg.(tea.KeyPressMsg); ok && key.String() == "ctrl+c" {
		m.screen = screenSelect
		m.clearSession()
		return m, tea.Quit
	}

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.resizeInputs()
	case spinner.TickMsg:
		if m.busy {
			var cmd tea.Cmd
			m.spinner, cmd = m.spinner.Update(msg)
			return m, cmd
		}
	case vaultsLoadedMsg:
		if msg.tracked {
			var ok bool
			m, ok = m.finishAsync(msg.opID, asyncLoadVaults)
			if !ok {
				return m, nil
			}
			if msg.err != nil {
				m.status = "Unable to scan vaults: " + msg.err.Error()
				return m, nil
			}
		} else if msg.err != nil {
			return m, nil
		}
		m.paths = msg.paths
		m.clampVaultSelection()
	case vaultLoadedMsg:
		var ok bool
		m, ok = m.finishAsync(msg.opID, asyncUnlock)
		if !ok {
			return m, nil
		}
		if msg.err != nil {
			m.masterPassword = ""
			m.unlockInput.SetValue("")
			if errors.Is(msg.err, vaultcrypto.ErrDecrypt) {
				m.status = "Unable to unlock vault: wrong master password or corrupted vault."
			} else {
				m.status = "Unable to unlock vault: " + msg.err.Error()
			}
			return m, nil
		}
		m.openedVault = msg.openedVault
		m.selectedEntry = 0
		m.searchInput.SetValue("")
		m.searching = false
		m.status = ""
		m.screen = screenBrowse
	case vaultSavedMsg:
		var ok bool
		m, ok = m.finishAsync(msg.opID, asyncSave)
		if !ok {
			return m, nil
		}
		if msg.err != nil {
			if errors.Is(msg.err, storage.ErrVaultExists) {
				m.status = "A file already exists at that vault path."
			} else {
				m.status = "Unable to save vault: " + msg.err.Error()
			}
			m.pendingVault = nil
			if msg.kind == saveCreate {
				m.masterPassword = ""
				m.currentPath = ""
			}
			return m, nil
		}
		if m.pendingVault == nil {
			m.status = "Unable to save vault."
			return m, nil
		}
		m.openedVault = m.pendingVault
		m.pendingVault = nil
		m.selectedEntry = 0
		m.status = "Vault saved."
		m.screen = screenBrowse
		if msg.kind == saveCreate {
			m.clearCreateForm()
		}
		return m, m.loadVaultPaths()
	case clipboardWrittenMsg:
		var ok bool
		m, ok = m.finishAsync(msg.opID, asyncClipboardWrite)
		if !ok {
			return m, nil
		}
		if msg.err != nil {
			m.status = "Unable to copy password: " + msg.err.Error()
		} else {
			m.status = "Password copied to clipboard."
		}
	case clipboardReadMsg:
		var ok bool
		m, ok = m.finishAsync(msg.opID, asyncClipboardRead)
		if !ok {
			return m, nil
		}
		if msg.err != nil {
			m.status = "Unable to paste from clipboard: " + msg.err.Error()
			return m, nil
		}
		if m.screen == screenEntryForm {
			m.status = "Pasted from clipboard."
			return m.pasteIntoEntry(msg.text)
		}
	}

	if m.busy {
		return m, nil
	}
	key, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return m.updateFocusedControl(msg)
	}

	switch m.screen {
	case screenSelect:
		return m.updateSelect(key)
	case screenCreate:
		return m.updateCreate(key)
	case screenUnlock:
		return m.updateUnlock(key)
	case screenBrowse:
		return m.updateBrowse(msg, key)
	case screenDetail:
		return m.updateDetail(key)
	case screenEntryForm:
		return m.updateEntryForm(msg, key)
	case screenDelete:
		return m.updateDelete(key)
	default:
		return m, nil
	}
}

func (m model) updateSelect(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.openPathMode {
		switch key.String() {
		case "esc":
			m.openPathMode = false
			m.pathInput.Blur()
			m.pathInput.SetValue("")
		case "enter":
			path, err := normalizeVaultPath(m.pathInput.Value(), m.workingDir)
			if err != nil {
				m.status = err.Error()
				return m, nil
			}
			if _, err := os.Stat(path); err != nil {
				m.status = "Cannot open vault path: " + err.Error()
				return m, nil
			}
			m.currentPath = path
			m.openPathMode = false
			m.pathInput.Blur()
			m.beginUnlock()
		default:
			var cmd tea.Cmd
			m.pathInput, cmd = m.pathInput.Update(key)
			return m, cmd
		}
		return m, nil
	}

	switch key.String() {
	case "q":
		m.clearSession()
		return m, tea.Quit
	case "up", "k":
		if m.selectedVault > 0 {
			m.selectedVault--
		}
	case "down", "j":
		if m.selectedVault+1 < len(m.paths) {
			m.selectedVault++
		}
	case "enter":
		if len(m.paths) > 0 {
			m.currentPath = m.paths[m.selectedVault]
			m.beginUnlock()
		}
	case "n":
		m.beginCreate()
	case "o", "p":
		m.status = ""
		m.openPathMode = true
		return m, m.pathInput.Focus()
	case "r":
		var opID uint64
		m, opID = m.beginAsync(asyncLoadVaults)
		return m, tea.Batch(m.loadVaultPathsCmd(opID, true), m.spinner.Tick)
	}
	return m, nil
}

func (m *model) beginCreate() {
	m.status = ""
	m.screen = screenCreate
	m.create = createForm{inputs: []textinput.Model{
		newInput("Path, for example personal.kpass"),
		newInput("Vault name"),
		newPasswordInput("Master password"),
		newPasswordInput("Confirm master password"),
	}}
	m.create.inputs[0].Focus()
	m.resizeInputs()
}

func (m model) updateCreate(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch key.String() {
	case "esc":
		m.clearCreateForm()
		m.screen = screenSelect
		return m, nil
	case "tab", "down":
		return m.moveCreateFocus(1)
	case "shift+tab", "up":
		return m.moveCreateFocus(-1)
	case "enter", "ctrl+s":
		if key.String() == "enter" && m.create.focused < len(m.create.inputs)-1 {
			return m.moveCreateFocus(1)
		}
		return m.submitCreate()
	default:
		var cmd tea.Cmd
		m.create.inputs[m.create.focused], cmd = m.create.inputs[m.create.focused].Update(key)
		return m, cmd
	}
}

func (m model) moveCreateFocus(delta int) (tea.Model, tea.Cmd) {
	m.create.inputs[m.create.focused].Blur()
	m.create.focused = (m.create.focused + delta + len(m.create.inputs)) % len(m.create.inputs)
	return m, m.create.inputs[m.create.focused].Focus()
}

func (m model) submitCreate() (tea.Model, tea.Cmd) {
	path, err := normalizeNewVaultPath(m.create.inputs[0].Value(), m.workingDir)
	if err != nil {
		m.status = "Invalid vault path: " + err.Error()
		return m, nil
	}
	if _, err := os.Stat(path); err == nil {
		m.status = "A file already exists at that vault path."
		return m, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		m.status = "Cannot use vault path: " + err.Error()
		return m, nil
	}
	name := strings.TrimSpace(m.create.inputs[1].Value())
	if name == "" {
		m.status = "Vault name cannot be empty."
		return m, nil
	}
	password := m.create.inputs[2].Value()
	if password == "" {
		m.status = "Master password cannot be empty."
		return m, nil
	}
	if password != m.create.inputs[3].Value() {
		m.status = "Master passwords do not match."
		return m, nil
	}
	createdVault, err := vault.New(name)
	if err != nil {
		m.status = "Unable to create vault."
		return m, nil
	}

	m.currentPath = path
	m.masterPassword = password
	m.pendingVault = createdVault
	var opID uint64
	m, opID = m.beginAsync(asyncSave)
	m.status = "Creating encrypted vault..."
	store := m.store
	return m, tea.Batch(func() tea.Msg {
		return vaultSavedMsg{opID: opID, kind: saveCreate, err: store.Create(path, createdVault, password)}
	}, m.spinner.Tick)
}

func (m *model) beginUnlock() {
	m.status = ""
	m.screen = screenUnlock
	m.unlockInput.SetValue("")
	m.unlockInput.Focus()
	m.resizeInputs()
}

func (m model) updateUnlock(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch key.String() {
	case "esc":
		m.unlockInput.SetValue("")
		m.unlockInput.Blur()
		m.currentPath = ""
		m.screen = screenSelect
	case "enter":
		password := m.unlockInput.Value()
		if password == "" {
			m.status = "Master password cannot be empty."
			return m, nil
		}
		m.masterPassword = password
		var opID uint64
		m, opID = m.beginAsync(asyncUnlock)
		m.status = "Unlocking vault..."
		store, path := m.store, m.currentPath
		return m, tea.Batch(func() tea.Msg {
			openedVault, err := store.Load(path, password)
			return vaultLoadedMsg{opID: opID, openedVault: openedVault, err: err}
		}, m.spinner.Tick)
	default:
		var cmd tea.Cmd
		m.unlockInput, cmd = m.unlockInput.Update(key)
		return m, cmd
	}
	return m, nil
}

func (m model) updateBrowse(msg tea.Msg, key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.searching {
		switch key.String() {
		case "esc":
			m.searching = false
			m.searchInput.Blur()
		case "enter":
			m.searching = false
			m.searchInput.Blur()
			m.selectedEntry = 0
		default:
			var cmd tea.Cmd
			m.searchInput, cmd = m.searchInput.Update(msg)
			m.selectedEntry = 0
			return m, cmd
		}
		return m, nil
	}

	entries := m.visibleEntries()
	switch key.String() {
	case "q":
		m.clearSession()
		return m, tea.Quit
	case "up", "k":
		if m.selectedEntry > 0 {
			m.selectedEntry--
		}
	case "down", "j":
		if m.selectedEntry+1 < len(entries) {
			m.selectedEntry++
		}
	case "/":
		m.searching = true
		return m, m.searchInput.Focus()
	case "esc":
		if m.searchInput.Value() != "" {
			m.searchInput.SetValue("")
			m.selectedEntry = 0
		}
	case "enter":
		if len(entries) > 0 {
			m.screen = screenDetail
		}
	case "n":
		m.beginEntryForm(vault.Entry{}, false)
	case "e":
		if entry, ok := m.currentEntry(); ok {
			m.beginEntryForm(entry, true)
		}
	case "d":
		if _, ok := m.currentEntry(); ok {
			m.screen = screenDelete
		}
	case "c":
		return m.copyCurrentPassword()
	case "s":
		m.clearSession()
		m.screen = screenSelect
		m.status = ""
		var opID uint64
		m, opID = m.beginAsync(asyncLoadVaults)
		return m, tea.Batch(m.loadVaultPathsCmd(opID, true), m.spinner.Tick)
	}
	return m, nil
}

func (m model) updateDetail(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch key.String() {
	case "esc", "backspace", "q":
		m.screen = screenBrowse
	case "c":
		return m.copyCurrentPassword()
	case "e":
		if entry, ok := m.currentEntry(); ok {
			m.beginEntryForm(entry, true)
		}
	case "d":
		if _, ok := m.currentEntry(); ok {
			m.screen = screenDelete
		}
	}
	return m, nil
}

func (m *model) beginEntryForm(entry vault.Entry, editing bool) {
	m.previousScreen = m.screen
	m.screen = screenEntryForm
	m.status = ""
	m.entry = newEntryForm(entry, editing)
	m.entry.inputs[0].Focus()
	m.resizeInputs()
}

func newEntryForm(entry vault.Entry, editing bool) entryForm {
	values := []string{entry.Title, entry.Username, entry.Password, entry.URL, entry.Group, strings.Join(entry.Tags, ", ")}
	placeholders := []string{"Title", "Username", "Password", "URL", "Group", "Tags, comma-separated"}
	inputs := make([]textinput.Model, len(values))
	for i := range inputs {
		if i == 2 {
			inputs[i] = newPasswordInput(placeholders[i])
		} else {
			inputs[i] = newInput(placeholders[i])
		}
		inputs[i].SetValue(values[i])
	}
	notes := newInput("Notes")
	notes.SetValue(entry.Notes)
	return entryForm{
		inputs:   inputs,
		notes:    notes,
		editing:  editing,
		entryID:  entry.ID,
		original: entry,
	}
}

func (m model) updateEntryForm(msg tea.Msg, key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch key.String() {
	case "esc":
		m.clearEntryForm()
		m.screen = m.previousScreen
		return m, nil
	case "tab", "down":
		return m.moveEntryFocus(1)
	case "shift+tab", "up":
		return m.moveEntryFocus(-1)
	case "ctrl+s":
		return m.submitEntry()
	case "ctrl+v":
		var opID uint64
		m, opID = m.beginAsync(asyncClipboardRead)
		m.status = "Reading clipboard..."
		clipboard, ctx := m.clipboard, m.ctx
		return m, tea.Batch(func() tea.Msg {
			text, err := clipboard.Read(ctx)
			return clipboardReadMsg{opID: opID, text: text, err: err}
		}, m.spinner.Tick)
	}

	var cmd tea.Cmd
	if m.entry.focused < len(m.entry.inputs) {
		m.entry.inputs[m.entry.focused], cmd = m.entry.inputs[m.entry.focused].Update(msg)
	} else {
		m.entry.notes, cmd = m.entry.notes.Update(msg)
	}
	return m, cmd
}

func (m model) pasteIntoEntry(text string) (tea.Model, tea.Cmd) {
	paste := tea.PasteMsg{Content: text}
	if m.entry.focused < len(m.entry.inputs) {
		var cmd tea.Cmd
		m.entry.inputs[m.entry.focused], cmd = m.entry.inputs[m.entry.focused].Update(paste)
		return m, cmd
	}
	var cmd tea.Cmd
	m.entry.notes, cmd = m.entry.notes.Update(paste)
	return m, cmd
}

func (m model) moveEntryFocus(delta int) (tea.Model, tea.Cmd) {
	m.blurEntryFields()
	count := len(m.entry.inputs) + 1
	m.entry.focused = (m.entry.focused + delta + count) % count
	if m.entry.focused < len(m.entry.inputs) {
		return m, m.entry.inputs[m.entry.focused].Focus()
	}
	return m, m.entry.notes.Focus()
}

func (m model) submitEntry() (tea.Model, tea.Cmd) {
	input := vault.EntryInput{
		Title:    m.entry.inputs[0].Value(),
		Username: m.entry.inputs[1].Value(),
		Password: m.entry.inputs[2].Value(),
		URL:      m.entry.inputs[3].Value(),
		Group:    m.entry.inputs[4].Value(),
		Tags:     parseTags(m.entry.inputs[5].Value()),
		Notes:    m.entry.notes.Value(),
	}
	candidate := cloneVault(m.openedVault)
	var err error
	if m.entry.editing {
		_, err = candidate.UpdateEntry(m.entry.entryID, input)
	} else {
		_, err = candidate.CreateEntry(input)
	}
	if err != nil {
		m.status = "Unable to save entry: " + err.Error()
		return m, nil
	}
	m.pendingVault = candidate
	var opID uint64
	m, opID = m.beginAsync(asyncSave)
	m.status = "Saving encrypted vault..."
	store, path, password := m.store, m.currentPath, m.masterPassword
	return m, tea.Batch(func() tea.Msg {
		return vaultSavedMsg{opID: opID, kind: saveEntry, err: store.Save(path, candidate, password)}
	}, m.spinner.Tick)
}

func (m model) updateDelete(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch key.String() {
	case "n", "esc", "q":
		m.screen = screenBrowse
	case "y", "enter":
		entry, ok := m.currentEntry()
		if !ok {
			m.screen = screenBrowse
			return m, nil
		}
		candidate := cloneVault(m.openedVault)
		if err := candidate.DeleteEntry(entry.ID); err != nil {
			m.status = "Unable to delete entry: " + err.Error()
			m.screen = screenBrowse
			return m, nil
		}
		m.pendingVault = candidate
		var opID uint64
		m, opID = m.beginAsync(asyncSave)
		m.status = "Saving encrypted vault..."
		store, path, password := m.store, m.currentPath, m.masterPassword
		return m, tea.Batch(func() tea.Msg {
			return vaultSavedMsg{opID: opID, kind: saveEntry, err: store.Save(path, candidate, password)}
		}, m.spinner.Tick)
	}
	return m, nil
}

func (m model) copyCurrentPassword() (tea.Model, tea.Cmd) {
	entry, ok := m.currentEntry()
	if !ok {
		return m, nil
	}
	if entry.Password == "" {
		m.status = "Entry has no password to copy."
		return m, nil
	}
	var opID uint64
	m, opID = m.beginAsync(asyncClipboardWrite)
	m.status = "Copying password..."
	writer, ctx, password := m.clipboard, m.ctx, entry.Password
	return m, tea.Batch(func() tea.Msg {
		return clipboardWrittenMsg{opID: opID, err: writer.Write(ctx, password)}
	}, m.spinner.Tick)
}

func (m model) updateFocusedControl(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.screen == screenBrowse && m.searching {
		var cmd tea.Cmd
		m.searchInput, cmd = m.searchInput.Update(msg)
		return m, cmd
	}
	if m.screen == screenEntryForm {
		var cmd tea.Cmd
		if m.entry.focused < len(m.entry.inputs) {
			m.entry.inputs[m.entry.focused], cmd = m.entry.inputs[m.entry.focused].Update(msg)
		} else {
			m.entry.notes, cmd = m.entry.notes.Update(msg)
		}
		return m, cmd
	}
	return m, nil
}

func (m model) visibleEntries() []vault.Entry {
	if m.openedVault == nil {
		return nil
	}
	return m.openedVault.Search(m.searchInput.Value())
}

func (m model) currentEntry() (vault.Entry, bool) {
	entries := m.visibleEntries()
	if m.selectedEntry < 0 || m.selectedEntry >= len(entries) {
		return vault.Entry{}, false
	}
	return entries[m.selectedEntry], true
}

func (m *model) clampVaultSelection() {
	if len(m.paths) == 0 {
		m.selectedVault = 0
	} else if m.selectedVault >= len(m.paths) {
		m.selectedVault = len(m.paths) - 1
	}
}

func (m *model) resizeInputs() {
	width := m.width - 12
	if width < 20 {
		width = 20
	}
	if width > 90 {
		width = 90
	}
	m.pathInput.SetWidth(width)
	m.searchInput.SetWidth(width)
	m.unlockInput.SetWidth(width)
	for i := range m.create.inputs {
		m.create.inputs[i].SetWidth(width - createLabelWidth - 1)
	}
	for i := range m.entry.inputs {
		m.entry.inputs[i].SetWidth(width - entryLabelWidth - 1)
	}
	if len(m.entry.inputs) > 0 {
		m.entry.notes.SetWidth(width - entryLabelWidth - 1)
	}
}

func (m *model) clearCreateForm() {
	for i := range m.create.inputs {
		m.create.inputs[i].SetValue("")
		m.create.inputs[i].Blur()
	}
	m.create = createForm{}
}

func (m *model) clearEntryForm() {
	for i := range m.entry.inputs {
		m.entry.inputs[i].SetValue("")
		m.entry.inputs[i].Blur()
	}
	if len(m.entry.inputs) > 0 {
		m.entry.notes.SetValue("")
		m.entry.notes.Blur()
	}
	m.entry = entryForm{}
}

func (m *model) blurEntryFields() {
	for i := range m.entry.inputs {
		m.entry.inputs[i].Blur()
	}
	m.entry.notes.Blur()
}

func (m *model) clearSession() {
	m.masterPassword = ""
	m.currentPath = ""
	m.openedVault = nil
	m.pendingVault = nil
	m.unlockInput.SetValue("")
	m.searchInput.SetValue("")
	m.clearCreateForm()
	m.clearEntryForm()
}

func (m model) View() tea.View {
	view := tea.NewView(m.render())
	view.AltScreen = true
	view.WindowTitle = "keypass"
	return view
}

var (
	titleStyle       = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("86"))
	subtleStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	selectedStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62"))
	errorStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	panelStyle       = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("63")).Padding(1, 2)
	createLabelStyle = newFieldLabelStyle(createLabelWidth)
	entryLabelStyle  = newFieldLabelStyle(entryLabelWidth)
)

func newFieldLabelStyle(width int) lipgloss.Style {
	return lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("230")).
		Background(lipgloss.Color("62")).
		Width(width).
		PaddingLeft(1).
		MarginRight(1)
}

func (m model) render() string {
	header := titleStyle.Render("keypass")
	if m.openedVault != nil {
		header += subtleStyle.Render("  /  " + m.openedVault.Name)
	}

	var body, help string
	switch m.screen {
	case screenSelect:
		body, help = m.viewSelect()
	case screenCreate:
		body, help = m.viewCreate()
	case screenUnlock:
		body, help = m.viewUnlock()
	case screenBrowse:
		body, help = m.viewBrowse()
	case screenDetail:
		body, help = m.viewDetail()
	case screenEntryForm:
		body, help = m.viewEntryForm()
	case screenDelete:
		body, help = m.viewDelete()
	}

	status := m.status
	if m.busy {
		status = m.spinner.View() + " " + status
	}
	if status != "" {
		status = "\n" + errorStyle.Render(status)
	}
	content := header + "\n\n" + subtleStyle.Render(help) + "\n\n" + panelStyle.Render(body) + status
	return content
}

func (m model) viewSelect() (string, string) {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Vaults") + "\n\n")
	if m.openPathMode {
		b.WriteString("Open vault path\n\n" + m.pathInput.View())
		return b.String(), "enter open • esc cancel"
	}
	if len(m.paths) == 0 {
		b.WriteString("No .kpass files found in " + m.workingDir)
	} else {
		for i, path := range m.paths {
			row := fmt.Sprintf("  %-40s", displayPath(path, m.workingDir))
			if i == m.selectedVault {
				row = selectedStyle.Render("> " + displayPath(path, m.workingDir))
			}
			b.WriteString(row + "\n")
		}
	}
	return b.String(), "↑/↓ navigate • enter unlock • n new • o open path • r refresh • q quit"
}

func (m model) viewCreate() (string, string) {
	labels := []string{"Vault path", "Vault name", "Master password", "Confirm password"}
	var b strings.Builder
	b.WriteString(titleStyle.Render("Create vault") + "\n\n")
	for i, input := range m.create.inputs {
		b.WriteString(lipgloss.JoinHorizontal(
			lipgloss.Top,
			createLabelStyle.Render(labels[i]),
			input.View(),
		) + "\n\n")
	}
	return strings.TrimSpace(b.String()), "↑/↓ navigate • ctrl+s create • esc cancel"
}

func (m model) viewUnlock() (string, string) {
	body := titleStyle.Render("Unlock vault") + "\n" +
		subtleStyle.Render(displayPath(m.currentPath, m.workingDir)) + "\n\n" +
		"Master password\n" + m.unlockInput.View()
	return body, "enter unlock • esc back"
}

func (m model) viewBrowse() (string, string) {
	entries := m.visibleEntries()
	var b strings.Builder
	query := m.searchInput.Value()
	if m.searching {
		b.WriteString("Search: " + m.searchInput.View() + "\n\n")
	} else if query != "" {
		b.WriteString(subtleStyle.Render("Filter: "+query) + "\n\n")
	}
	b.WriteString(fmt.Sprintf("%-3s %-28s %-22s %-16s\n", "", "TITLE", "USERNAME", "GROUP"))
	b.WriteString(strings.Repeat("─", 72) + "\n")
	if len(entries) == 0 {
		b.WriteString("No entries found.")
	} else {
		for i, entry := range entries {
			row := fmt.Sprintf("  %-28s %-22s %-16s", truncate(entry.Title, 28), truncate(entry.Username, 22), truncate(entry.Group, 16))
			if i == m.selectedEntry {
				row = selectedStyle.Render("> " + fmt.Sprintf("%-28s %-22s %-16s", truncate(entry.Title, 28), truncate(entry.Username, 22), truncate(entry.Group, 16)))
			}
			b.WriteString(row + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n"), "↑/↓ navigate • enter details • / search • n new • e edit • d delete • c copy • s switch • q quit"
}

func (m model) viewDetail() (string, string) {
	entry, ok := m.currentEntry()
	if !ok {
		return "Entry not found.", "esc back"
	}
	var b strings.Builder
	b.WriteString(titleStyle.Render(entry.Title) + "\n\n")
	writeDetail := func(label, value string) {
		if value != "" {
			fmt.Fprintf(&b, "%-10s %s\n", label+":", value)
		}
	}
	writeDetail("Username", entry.Username)
	writeDetail("Password", "********")
	writeDetail("URL", entry.URL)
	writeDetail("Group", entry.Group)
	writeDetail("Tags", strings.Join(entry.Tags, ", "))
	writeDetail("Notes", entry.Notes)
	return strings.TrimRight(b.String(), "\n"), "e edit • d delete • c copy password • esc back"
}

func (m model) viewEntryForm() (string, string) {
	labels := []string{"Title", "Username", "Password", "URL", "Group", "Tags"}
	action := "New entry"
	if m.entry.editing {
		action = "Edit entry"
	}
	var b strings.Builder
	b.WriteString(titleStyle.Render(action) + "\n\n")
	for i, input := range m.entry.inputs {
		b.WriteString(lipgloss.JoinHorizontal(
			lipgloss.Top,
			entryLabelStyle.Render(labels[i]),
			input.View(),
		) + "\n\n")
	}
	b.WriteString(lipgloss.JoinHorizontal(
		lipgloss.Top,
		entryLabelStyle.Render("Notes"),
		m.entry.notes.View(),
	))
	return strings.TrimSpace(b.String()), "↑/↓ navigate • ctrl+v paste • ctrl+s save • esc cancel"
}

func (m model) viewDelete() (string, string) {
	entry, ok := m.currentEntry()
	if !ok {
		return "Entry not found.", "esc back"
	}
	return titleStyle.Render("Delete entry?") + "\n\n" + entry.Title + "\n\nThis cannot be undone.", "y/enter confirm • n/esc cancel"
}

func truncate(value string, width int) string {
	runes := []rune(value)
	if len(runes) <= width {
		return value
	}
	if width <= 1 {
		return string(runes[:width])
	}
	return string(runes[:width-1]) + "…"
}
