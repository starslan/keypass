package vault

import (
	"errors"
	"testing"
	"time"
)

func TestNewWithIDValidatesAndInitializesVault(t *testing.T) {
	now := time.Date(2026, 7, 7, 12, 0, 0, 0, time.FixedZone("UTC+3", 3*60*60))

	v, err := NewWithID(" vault-1 ", " Personal ", now)
	if err != nil {
		t.Fatalf("NewWithID returned error: %v", err)
	}

	if v.Version != CurrentVersion {
		t.Fatalf("version = %d, want %d", v.Version, CurrentVersion)
	}
	if v.ID != "vault-1" || v.Name != "Personal" {
		t.Fatalf("vault identity = (%q, %q), want trimmed values", v.ID, v.Name)
	}
	if len(v.Entries) != 0 {
		t.Fatalf("entries length = %d, want 0", len(v.Entries))
	}
	if v.UpdatedAt.Location() != time.UTC {
		t.Fatalf("updated time location = %v, want UTC", v.UpdatedAt.Location())
	}
}

func TestNewWithIDRejectsMissingIdentity(t *testing.T) {
	for _, tc := range []struct {
		name      string
		id        string
		vaultName string
	}{
		{name: "empty id", id: "", vaultName: "Personal"},
		{name: "empty name", id: "vault-1", vaultName: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewWithID(tc.id, tc.vaultName, time.Now())
			if !errors.Is(err, ErrInvalidVault) {
				t.Fatalf("error = %v, want %v", err, ErrInvalidVault)
			}
		})
	}
}

func TestAddEntryValidatesAndCopiesEntry(t *testing.T) {
	v := mustVault(t)
	entry := mustEntry(t, "entry-1", EntryInput{
		Title:    " GitHub ",
		Username: " rstarostenko ",
		Password: "secret",
		Group:    " work ",
		Tags:     []string{" github ", "Work", "github", ""},
	})

	if err := v.AddEntry(entry); err != nil {
		t.Fatalf("AddEntry returned error: %v", err)
	}

	entry.Tags[0] = "mutated"
	stored, ok := v.Entry("entry-1")
	if !ok {
		t.Fatal("Entry did not find stored entry")
	}

	if stored.Title != "GitHub" || stored.Username != "rstarostenko" || stored.Group != "work" {
		t.Fatalf("stored entry was not normalized: %#v", stored)
	}
	if got, want := stored.Tags, []string{"github", "Work"}; !equalStrings(got, want) {
		t.Fatalf("tags = %#v, want %#v", got, want)
	}

	stored.Tags[0] = "mutated-again"
	again, _ := v.Entry("entry-1")
	if again.Tags[0] != "github" {
		t.Fatalf("Entry returned mutable internal tags: %#v", again.Tags)
	}
}

func TestAddEntryRejectsDuplicateID(t *testing.T) {
	v := mustVault(t)
	entry := mustEntry(t, "entry-1", EntryInput{Title: "GitHub"})

	if err := v.AddEntry(entry); err != nil {
		t.Fatalf("AddEntry returned error: %v", err)
	}
	if err := v.AddEntry(entry); !errors.Is(err, ErrDuplicateEntryID) {
		t.Fatalf("error = %v, want %v", err, ErrDuplicateEntryID)
	}
}

func TestUpdateEntryPreservesIdentityAndCreationTime(t *testing.T) {
	v := mustVault(t)
	createdAt := time.Date(2026, 7, 7, 10, 0, 0, 0, time.UTC)
	entry := mustEntryAt(t, "entry-1", EntryInput{Title: "Old", Password: "old"}, createdAt)
	if err := v.AddEntry(entry); err != nil {
		t.Fatalf("AddEntry returned error: %v", err)
	}

	updated, err := v.UpdateEntry("entry-1", EntryInput{
		Title:    "New",
		Username: "me",
		Password: "new",
		Group:    "personal",
		Tags:     []string{"banking"},
	})
	if err != nil {
		t.Fatalf("UpdateEntry returned error: %v", err)
	}

	if updated.ID != "entry-1" || !updated.CreatedAt.Equal(createdAt) {
		t.Fatalf("identity or creation time changed: %#v", updated)
	}
	if updated.Title != "New" || updated.Password != "new" || updated.Group != "personal" {
		t.Fatalf("entry fields were not updated: %#v", updated)
	}
	if !updated.UpdatedAt.After(createdAt) {
		t.Fatalf("UpdatedAt = %v, want after %v", updated.UpdatedAt, createdAt)
	}
}

func TestUpdateEntryRejectsMissingEntryAndEmptyTitle(t *testing.T) {
	v := mustVault(t)
	entry := mustEntry(t, "entry-1", EntryInput{Title: "GitHub"})
	if err := v.AddEntry(entry); err != nil {
		t.Fatalf("AddEntry returned error: %v", err)
	}

	if _, err := v.UpdateEntry("missing", EntryInput{Title: "Nope"}); !errors.Is(err, ErrEntryNotFound) {
		t.Fatalf("missing error = %v, want %v", err, ErrEntryNotFound)
	}
	if _, err := v.UpdateEntry("entry-1", EntryInput{Title: " "}); !errors.Is(err, ErrInvalidEntry) {
		t.Fatalf("invalid error = %v, want %v", err, ErrInvalidEntry)
	}
}

func TestDeleteEntryRemovesEntry(t *testing.T) {
	v := mustVault(t)
	first := mustEntry(t, "entry-1", EntryInput{Title: "First"})
	second := mustEntry(t, "entry-2", EntryInput{Title: "Second"})
	if err := v.AddEntry(first); err != nil {
		t.Fatalf("AddEntry first returned error: %v", err)
	}
	if err := v.AddEntry(second); err != nil {
		t.Fatalf("AddEntry second returned error: %v", err)
	}

	if err := v.DeleteEntry("entry-1"); err != nil {
		t.Fatalf("DeleteEntry returned error: %v", err)
	}
	if _, ok := v.Entry("entry-1"); ok {
		t.Fatal("deleted entry is still present")
	}
	entries := v.ListEntries()
	if len(entries) != 1 || entries[0].ID != "entry-2" {
		t.Fatalf("entries after delete = %#v, want only entry-2", entries)
	}
	if err := v.DeleteEntry("missing"); !errors.Is(err, ErrEntryNotFound) {
		t.Fatalf("missing error = %v, want %v", err, ErrEntryNotFound)
	}
}

func TestGroupsEntriesByGroupAndSearch(t *testing.T) {
	v := mustVault(t)
	entries := []Entry{
		mustEntry(t, "entry-1", EntryInput{Title: "GitHub", Username: "dev", URL: "https://github.com", Group: "work", Tags: []string{"code"}}),
		mustEntry(t, "entry-2", EntryInput{Title: "Bank", Username: "me", URL: "https://bank.example", Group: "personal", Tags: []string{"finance"}}),
		mustEntry(t, "entry-3", EntryInput{Title: "Server", Username: "root", Group: "work", Tags: []string{"ssh"}}),
	}
	for _, entry := range entries {
		if err := v.AddEntry(entry); err != nil {
			t.Fatalf("AddEntry returned error: %v", err)
		}
	}

	if got, want := v.Groups(), []string{"personal", "work"}; !equalStrings(got, want) {
		t.Fatalf("Groups = %#v, want %#v", got, want)
	}

	workEntries := v.EntriesByGroup("work")
	if len(workEntries) != 2 {
		t.Fatalf("EntriesByGroup length = %d, want 2", len(workEntries))
	}

	for _, tc := range []struct {
		query string
		ids   []string
	}{
		{query: "git", ids: []string{"entry-1"}},
		{query: "ROOT", ids: []string{"entry-3"}},
		{query: "finance", ids: []string{"entry-2"}},
		{query: "work", ids: []string{"entry-1", "entry-3"}},
		{query: "", ids: []string{"entry-1", "entry-2", "entry-3"}},
	} {
		t.Run(tc.query, func(t *testing.T) {
			matches := v.Search(tc.query)
			if got := entryIDs(matches); !equalStrings(got, tc.ids) {
				t.Fatalf("Search(%q) ids = %#v, want %#v", tc.query, got, tc.ids)
			}
		})
	}
}

func mustVault(t *testing.T) *Vault {
	t.Helper()

	v, err := NewWithID("vault-1", "Personal", time.Date(2026, 7, 7, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewWithID returned error: %v", err)
	}
	return v
}

func mustEntry(t *testing.T, id string, input EntryInput) Entry {
	t.Helper()
	return mustEntryAt(t, id, input, time.Date(2026, 7, 7, 10, 0, 0, 0, time.UTC))
}

func mustEntryAt(t *testing.T, id string, input EntryInput, now time.Time) Entry {
	t.Helper()

	entry, err := NewEntryWithID(id, input, now)
	if err != nil {
		t.Fatalf("NewEntryWithID returned error: %v", err)
	}
	return entry
}

func entryIDs(entries []Entry) []string {
	ids := make([]string, len(entries))
	for i, entry := range entries {
		ids[i] = entry.ID
	}
	return ids
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
