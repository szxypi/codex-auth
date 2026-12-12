package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSnapshotDedupeAndRetention(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ts := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	store.Now = func() time.Time {
		ts = ts.Add(time.Second)
		return ts
	}

	// Identical payload should deduplicate.
	if err := store.Snapshot(Active, []byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := store.Snapshot(Active, []byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	managed, err := store.Managed(Active)
	if err != nil {
		t.Fatal(err)
	}
	if len(managed) != 1 {
		t.Fatalf("expected 1 deduplicated backup, got %d", len(managed))
	}

	// Create 7 distinct backups; retention is 5.
	for i := 2; i <= 7; i++ {
		if err := store.Snapshot(Active, []byte(`{"a":`+string(rune('0'+i))+`}`)); err != nil {
			t.Fatal(err)
		}
	}
	// Unknown files must never be touched by Prune.
	unknown := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(unknown, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	managed, err = store.Managed(Active)
	if err != nil {
		t.Fatal(err)
	}
	if len(managed) != Retention {
		t.Fatalf("expected %d retained backups, got %d", Retention, len(managed))
	}
	if _, err := os.Stat(unknown); err != nil {
		t.Fatalf("expected unknown file preserved: %v", err)
	}
}
