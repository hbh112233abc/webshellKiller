package watcher

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestFileWatcherCreation(t *testing.T) {
	fw, err := New([]string{".php"}, nil, 100*time.Millisecond, func(e FileEvent) {})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer fw.Stop()
}

func TestFileWatcherDetectsWrite(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.php")
	os.WriteFile(filePath, []byte("<?php echo 'init';"), 0644)

	var mu sync.Mutex
	var events []FileEvent
	done := make(chan struct{}, 1)

	fw, err := New([]string{".php"}, nil, 100*time.Millisecond, func(e FileEvent) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
		done <- struct{}{}
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer fw.Stop()

	if err := fw.Watch(tmpDir); err != nil {
		t.Fatalf("Watch failed: %v", err)
	}

	fw.Start()

	os.WriteFile(filePath, []byte("<?php echo 'modified';"), 0644)

	select {
	case <-done:
		time.Sleep(150 * time.Millisecond)
		mu.Lock()
		if len(events) == 0 {
			t.Error("Expected at least 1 event")
		}
		mu.Unlock()
	case <-time.After(3 * time.Second):
		t.Fatal("Timed out waiting for file event")
	}
}

func TestFileWatcherIgnoresNonPHP(t *testing.T) {
	tmpDir := t.TempDir()
	txtPath := filepath.Join(tmpDir, "test.txt")
	os.WriteFile(txtPath, []byte("hello"), 0644)

	var mu sync.Mutex
	var events []FileEvent

	fw, err := New([]string{".php"}, nil, 100*time.Millisecond, func(e FileEvent) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer fw.Stop()

	if err := fw.Watch(tmpDir); err != nil {
		t.Fatalf("Watch failed: %v", err)
	}

	fw.Start()

	os.WriteFile(txtPath, []byte("modified"), 0644)

	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	if len(events) != 0 {
		t.Errorf("Expected 0 events for .txt file, got %d", len(events))
	}
	mu.Unlock()
}

func TestEventTypeString(t *testing.T) {
	tests := []struct {
		et       EventType
		expected string
	}{
		{EventCreate, "create"},
		{EventModify, "modify"},
		{EventRemove, "remove"},
		{EventType(99), "unknown"},
	}

	for _, tt := range tests {
		if got := tt.et.String(); got != tt.expected {
			t.Errorf("EventType(%d).String() = %s, want %s", tt.et, got, tt.expected)
		}
	}
}
