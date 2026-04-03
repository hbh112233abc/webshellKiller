package watcher

import (
	"sync"
	"testing"
	"time"
)

func TestDebouncerCoalesces(t *testing.T) {
	var mu sync.Mutex
	var events []FileEvent
	done := make(chan struct{})

	deb := NewDebouncer(50*time.Millisecond, func(e FileEvent) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
		if len(events) >= 1 {
			close(done)
		}
	})

	event := FileEvent{Type: EventModify, FilePath: "test.php", Timestamp: time.Now()}
	deb.Push(event)
	deb.Push(event)
	deb.Push(event)

	select {
	case <-done:
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		count := len(events)
		mu.Unlock()
		if count != 1 {
			t.Errorf("Expected 1 event (coalesced), got %d", count)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Timed out waiting for debounced event")
	}

	deb.Stop()
}

func TestDebouncerDifferentFiles(t *testing.T) {
	var mu sync.Mutex
	var events []FileEvent
	done := make(chan struct{}, 2)

	deb := NewDebouncer(50*time.Millisecond, func(e FileEvent) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
		done <- struct{}{}
	})

	deb.Push(FileEvent{Type: EventModify, FilePath: "a.php", Timestamp: time.Now()})
	deb.Push(FileEvent{Type: EventModify, FilePath: "b.php", Timestamp: time.Now()})

	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Timed out waiting for events")
		}
	}

	mu.Lock()
	count := len(events)
	mu.Unlock()
	if count != 2 {
		t.Errorf("Expected 2 events (different files), got %d", count)
	}

	deb.Stop()
}

func TestDebouncerStop(t *testing.T) {
	var count int
	deb := NewDebouncer(10*time.Millisecond, func(e FileEvent) {
		count++
	})

	deb.Push(FileEvent{Type: EventModify, FilePath: "test.php", Timestamp: time.Now()})
	deb.Stop()

	time.Sleep(50 * time.Millisecond)
	if count != 0 {
		t.Errorf("Expected 0 events after stop, got %d", count)
	}
}
