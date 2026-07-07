package vault

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"
)

const CurrentVersion = 1

var (
	ErrEntryNotFound    = errors.New("entry not found")
	ErrDuplicateEntryID = errors.New("entry id already exists")
	ErrInvalidEntry     = errors.New("invalid entry")
	ErrInvalidVault     = errors.New("invalid vault")
)

// Entry is a single password record stored inside an encrypted vault payload.
type Entry struct {
	ID        string
	Title     string
	Username  string
	Password  string
	URL       string
	Notes     string
	Group     string
	Tags      []string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// EntryInput contains user-editable entry fields.
type EntryInput struct {
	Title    string
	Username string
	Password string
	URL      string
	Notes    string
	Group    string
	Tags     []string
}

// Vault is the decrypted in-memory representation of a vault file.
type Vault struct {
	Version   int
	ID        string
	Name      string
	Entries   []Entry
	UpdatedAt time.Time
}

// New creates an empty vault with a generated stable ID.
func New(name string) (*Vault, error) {
	id, err := newID()
	if err != nil {
		return nil, err
	}

	return NewWithID(id, name, time.Now().UTC())
}

// NewWithID creates an empty vault with an explicit ID.
func NewWithID(id, name string, now time.Time) (*Vault, error) {
	vault := &Vault{
		Version:   CurrentVersion,
		ID:        strings.TrimSpace(id),
		Name:      strings.TrimSpace(name),
		Entries:   []Entry{},
		UpdatedAt: normalizeTime(now),
	}
	if vault.ID == "" || vault.Name == "" {
		return nil, ErrInvalidVault
	}

	return vault, nil
}

// NewEntry creates an entry with a generated stable ID.
func NewEntry(input EntryInput) (Entry, error) {
	id, err := newID()
	if err != nil {
		return Entry{}, err
	}

	return NewEntryWithID(id, input, time.Now().UTC())
}

// NewEntryWithID creates an entry with an explicit ID.
func NewEntryWithID(id string, input EntryInput, now time.Time) (Entry, error) {
	entry := Entry{ID: strings.TrimSpace(id)}
	applyInput(&entry, input)

	if entry.ID == "" || entry.Title == "" {
		return Entry{}, ErrInvalidEntry
	}

	entry.CreatedAt = normalizeTime(now)
	entry.UpdatedAt = entry.CreatedAt
	return entry, nil
}

// CreateEntry creates, validates, and appends a new entry to the vault.
func (v *Vault) CreateEntry(input EntryInput) (Entry, error) {
	entry, err := NewEntry(input)
	if err != nil {
		return Entry{}, err
	}
	if err := v.AddEntry(entry); err != nil {
		return Entry{}, err
	}

	return entry.clone(), nil
}

// AddEntry appends an existing entry to the vault.
func (v *Vault) AddEntry(entry Entry) error {
	if err := validateVault(v); err != nil {
		return err
	}

	entry.ID = strings.TrimSpace(entry.ID)
	entry.Title = strings.TrimSpace(entry.Title)
	entry.Group = strings.TrimSpace(entry.Group)
	entry.Tags = normalizeTags(entry.Tags)
	if entry.ID == "" || entry.Title == "" {
		return ErrInvalidEntry
	}
	if v.entryIndex(entry.ID) >= 0 {
		return ErrDuplicateEntryID
	}

	now := time.Now().UTC()
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = now
	}
	if entry.UpdatedAt.IsZero() {
		entry.UpdatedAt = entry.CreatedAt
	}

	v.Entries = append(v.Entries, entry.clone())
	v.touch(entry.UpdatedAt)
	return nil
}

// Entry returns a copy of the entry with the given ID.
func (v *Vault) Entry(id string) (Entry, bool) {
	if v == nil {
		return Entry{}, false
	}

	index := v.entryIndex(id)
	if index < 0 {
		return Entry{}, false
	}

	return v.Entries[index].clone(), true
}

// UpdateEntry replaces user-editable fields while preserving ID and creation time.
func (v *Vault) UpdateEntry(id string, input EntryInput) (Entry, error) {
	if err := validateVault(v); err != nil {
		return Entry{}, err
	}

	index := v.entryIndex(id)
	if index < 0 {
		return Entry{}, ErrEntryNotFound
	}

	entry := v.Entries[index]
	applyInput(&entry, input)
	if entry.Title == "" {
		return Entry{}, ErrInvalidEntry
	}

	entry.UpdatedAt = time.Now().UTC()
	v.Entries[index] = entry.clone()
	v.touch(entry.UpdatedAt)
	return entry.clone(), nil
}

// DeleteEntry removes an entry from the vault.
func (v *Vault) DeleteEntry(id string) error {
	if err := validateVault(v); err != nil {
		return err
	}

	index := v.entryIndex(id)
	if index < 0 {
		return ErrEntryNotFound
	}

	copy(v.Entries[index:], v.Entries[index+1:])
	v.Entries[len(v.Entries)-1] = Entry{}
	v.Entries = v.Entries[:len(v.Entries)-1]
	v.touch(time.Now().UTC())
	return nil
}

// ListEntries returns copies of all entries in insertion order.
func (v *Vault) ListEntries() []Entry {
	if v == nil || len(v.Entries) == 0 {
		return []Entry{}
	}

	entries := make([]Entry, len(v.Entries))
	for i, entry := range v.Entries {
		entries[i] = entry.clone()
	}
	return entries
}

// Search returns entries whose title, username, URL, group, or tags contain query.
func (v *Vault) Search(query string) []Entry {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return v.ListEntries()
	}

	var matches []Entry
	for _, entry := range v.ListEntries() {
		if entry.matches(query) {
			matches = append(matches, entry)
		}
	}
	return matches
}

// Groups returns the unique non-empty groups used by entries, sorted by name.
func (v *Vault) Groups() []string {
	if v == nil {
		return []string{}
	}

	groups := map[string]struct{}{}
	for _, entry := range v.Entries {
		group := strings.TrimSpace(entry.Group)
		if group != "" {
			groups[group] = struct{}{}
		}
	}

	result := make([]string, 0, len(groups))
	for group := range groups {
		result = append(result, group)
	}
	sort.Strings(result)
	return result
}

// EntriesByGroup returns all entries assigned to a group.
func (v *Vault) EntriesByGroup(group string) []Entry {
	group = strings.TrimSpace(group)
	if group == "" || v == nil {
		return []Entry{}
	}

	var entries []Entry
	for _, entry := range v.ListEntries() {
		if entry.Group == group {
			entries = append(entries, entry)
		}
	}
	return entries
}

func (v *Vault) entryIndex(id string) int {
	id = strings.TrimSpace(id)
	if id == "" || v == nil {
		return -1
	}

	for i, entry := range v.Entries {
		if entry.ID == id {
			return i
		}
	}
	return -1
}

func (v *Vault) touch(updatedAt time.Time) {
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	v.UpdatedAt = normalizeTime(updatedAt)
}

func (entry Entry) clone() Entry {
	entry.Tags = append([]string(nil), entry.Tags...)
	return entry
}

func (entry Entry) matches(query string) bool {
	fields := []string{entry.Title, entry.Username, entry.URL, entry.Group}
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), query) {
			return true
		}
	}

	for _, tag := range entry.Tags {
		if strings.Contains(strings.ToLower(tag), query) {
			return true
		}
	}

	return false
}

func applyInput(entry *Entry, input EntryInput) {
	entry.Title = strings.TrimSpace(input.Title)
	entry.Username = strings.TrimSpace(input.Username)
	entry.Password = input.Password
	entry.URL = strings.TrimSpace(input.URL)
	entry.Notes = input.Notes
	entry.Group = strings.TrimSpace(input.Group)
	entry.Tags = normalizeTags(input.Tags)
}

func normalizeTags(tags []string) []string {
	seen := map[string]struct{}{}
	normalized := make([]string, 0, len(tags))
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		key := strings.ToLower(tag)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		normalized = append(normalized, tag)
	}
	return normalized
}

func validateVault(v *Vault) error {
	if v == nil || strings.TrimSpace(v.ID) == "" || strings.TrimSpace(v.Name) == "" {
		return ErrInvalidVault
	}
	return nil
}

func normalizeTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
