package scanner

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

type CacheEntry struct {
	MTime    time.Time `json:"mtime"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

type FileCache struct {
	mu      sync.RWMutex
	entries map[string]CacheEntry
	path    string
}

func NewFileCache(path string) *FileCache {
	fc := &FileCache{
		entries: make(map[string]CacheEntry),
		path:    path,
	}
	fc.Load()
	return fc
}

func (fc *FileCache) Load() error {
	data, err := os.ReadFile(fc.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	fc.mu.Lock()
	defer fc.mu.Unlock()
	return json.Unmarshal(data, &fc.entries)
}

func (fc *FileCache) Save() error {
	fc.mu.RLock()
	defer fc.mu.RUnlock()

	data, err := json.MarshalIndent(fc.entries, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(fc.path, data, 0644)
}

func (fc *FileCache) IsUnchanged(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}

	fc.mu.RLock()
	defer fc.mu.RUnlock()

	entry, ok := fc.entries[path]
	if !ok {
		return false
	}

	return info.ModTime().Equal(entry.MTime) && info.Size() == entry.Size
}

func (fc *FileCache) Update(path string, info os.FileInfo) {
	fc.mu.Lock()
	defer fc.mu.Unlock()

	fc.entries[path] = CacheEntry{
		MTime:    info.ModTime(),
		Size:     info.Size(),
		Modified: time.Now(),
	}
}

func (fc *FileCache) Clear() {
	fc.mu.Lock()
	defer fc.mu.Unlock()

	fc.entries = make(map[string]CacheEntry)
}
