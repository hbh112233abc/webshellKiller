package whitelist

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWhitelistExactMatch(t *testing.T) {
	m := New()
	m.AddExact("/path/to/file.php")

	if !m.Check("/path/to/file.php") {
		t.Error("Should match exact path")
	}
	if m.Check("/path/to/other.php") {
		t.Error("Should not match different path")
	}
}

func TestWhitelistGlobMatch(t *testing.T) {
	m := New()
	m.AddGlob("*.php")

	if !m.Check("test.php") {
		t.Error("Should match glob *.php")
	}
	if m.Check("test.txt") {
		t.Error("Should not match different extension")
	}
}

func TestWhitelistLoadFile(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "whitelist.json")
	content := `["/exact/path.php", "*.test.php"]`
	os.WriteFile(path, []byte(content), 0644)

	m := New()
	if err := m.LoadFile(path); err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}

	if !m.Check("/exact/path.php") {
		t.Error("Should match exact path from file")
	}
	if !m.Check("foo.test.php") {
		t.Error("Should match glob from file")
	}
}

func TestWhitelistSaveAndReload(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "whitelist.json")

	m := New()
	m.AddExact("/saved/path.php")
	m.AddGlob("*.saved.php")

	if err := m.SaveFile(path); err != nil {
		t.Fatalf("SaveFile failed: %v", err)
	}

	m2 := New()
	if err := m2.LoadFile(path); err != nil {
		t.Fatalf("Reload LoadFile failed: %v", err)
	}

	if !m2.Check("/saved/path.php") {
		t.Error("Should reload exact path")
	}
	if !m2.Check("test.saved.php") {
		t.Error("Should reload glob pattern")
	}
}

func TestWhitelistMissingFile(t *testing.T) {
	m := New()
	err := m.LoadFile("nonexistent.json")
	if err != nil {
		t.Errorf("LoadFile should not error on missing file, got: %v", err)
	}
}
