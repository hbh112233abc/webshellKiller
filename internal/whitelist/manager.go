package whitelist

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

type Manager struct {
	mu    sync.RWMutex
	exact map[string]bool
	globs []string
}

func New() *Manager {
	return &Manager{
		exact: make(map[string]bool),
	}
}

func (m *Manager) AddExact(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.exact[filepath.Clean(path)] = true
}

func (m *Manager) AddGlob(pattern string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.globs = append(m.globs, pattern)
}

func (m *Manager) LoadFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	var entries []string
	if err := json.Unmarshal(data, &entries); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, entry := range entries {
		if isGlobPattern(entry) {
			m.globs = append(m.globs, entry)
		} else {
			m.exact[filepath.Clean(entry)] = true
		}
	}

	return nil
}

func (m *Manager) SaveFile(path string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var entries []string
	for k := range m.exact {
		entries = append(entries, k)
	}
	entries = append(entries, m.globs...)

	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(path, data, 0644)
}

func (m *Manager) Check(path string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	clean := filepath.Clean(path)
	if m.exact[clean] {
		return true
	}

	for _, pattern := range m.globs {
		if matched, _ := filepath.Match(pattern, clean); matched {
			return true
		}
	}

	return false
}

func isGlobPattern(s string) bool {
	for _, c := range s {
		if c == '*' || c == '?' || c == '[' {
			return true
		}
	}
	return false
}
