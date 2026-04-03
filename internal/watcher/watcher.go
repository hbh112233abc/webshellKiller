package watcher

import (
	"io/fs"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
)

type Handler func(event FileEvent)

type FileWatcher struct {
	watcher    *fsnotify.Watcher
	debouncer  *Debouncer
	extensions map[string]bool
	exclude    map[string]bool
	stopCh     chan struct{}
}

func New(extensions []string, excludeDirs []string, debounceInterval time.Duration, handler Handler) (*FileWatcher, error) {
	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}

	extMap := make(map[string]bool)
	for _, ext := range extensions {
		extMap[ext] = true
	}
	excludeMap := make(map[string]bool)
	for _, d := range excludeDirs {
		excludeMap[d] = true
	}

	fw := &FileWatcher{
		watcher:    fsw,
		debouncer:  NewDebouncer(debounceInterval, handler),
		extensions: extMap,
		exclude:    excludeMap,
		stopCh:     make(chan struct{}),
	}

	return fw, nil
}

func (fw *FileWatcher) Watch(paths ...string) error {
	for _, p := range paths {
		err := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if fw.exclude[d.Name()] {
					return filepath.SkipDir
				}
				return fw.watcher.Add(path)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (fw *FileWatcher) Start() {
	go func() {
		for {
			select {
			case event, ok := <-fw.watcher.Events:
				if !ok {
					return
				}
				if !fw.extensions[filepath.Ext(event.Name)] {
					continue
				}

				var eventType EventType
				switch {
				case event.Op&fsnotify.Create != 0:
					eventType = EventCreate
				case event.Op&fsnotify.Write != 0:
					eventType = EventModify
				case event.Op&fsnotify.Remove != 0:
					eventType = EventRemove
				default:
					continue
				}

				fw.debouncer.Push(FileEvent{
					Type:      eventType,
					FilePath:  event.Name,
					Timestamp: time.Now(),
				})
			case <-fw.watcher.Errors:
			case <-fw.stopCh:
				return
			}
		}
	}()
}

func (fw *FileWatcher) Stop() {
	close(fw.stopCh)
	fw.debouncer.Stop()
	fw.watcher.Close()
}
