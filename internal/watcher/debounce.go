package watcher

import (
	"sync"
	"time"
)

type Debouncer struct {
	mu       sync.Mutex
	timers   map[string]*time.Timer
	interval time.Duration
	handler  func(FileEvent)
}

func NewDebouncer(interval time.Duration, handler func(FileEvent)) *Debouncer {
	return &Debouncer{
		timers:   make(map[string]*time.Timer),
		interval: interval,
		handler:  handler,
	}
}

func (d *Debouncer) Push(event FileEvent) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if timer, ok := d.timers[event.FilePath]; ok {
		timer.Stop()
	}

	d.timers[event.FilePath] = time.AfterFunc(d.interval, func() {
		d.mu.Lock()
		delete(d.timers, event.FilePath)
		d.mu.Unlock()
		d.handler(event)
	})
}

func (d *Debouncer) Stop() {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, timer := range d.timers {
		timer.Stop()
	}
	d.timers = make(map[string]*time.Timer)
}
