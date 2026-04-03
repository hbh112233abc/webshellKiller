package scanner

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func setupTestDir(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	os.WriteFile(filepath.Join(tmpDir, "a.php"), []byte("<?php echo 'a';"), 0644)
	os.WriteFile(filepath.Join(tmpDir, "b.php"), []byte("<?php echo 'b';"), 0644)
	os.WriteFile(filepath.Join(tmpDir, "c.txt"), []byte("not php"), 0644)

	subDir := filepath.Join(tmpDir, "vendor")
	os.MkdirAll(subDir, 0755)
	os.WriteFile(filepath.Join(subDir, "v.php"), []byte("<?php vendor"), 0644)

	return tmpDir
}

func TestWalkFindsPHPFiles(t *testing.T) {
	tmpDir := setupTestDir(t)
	var mu sync.Mutex
	var found []string

	err := Walk(tmpDir, []string{".php"}, nil, 10*1024*1024, 2, func(path string, content []byte) {
		mu.Lock()
		found = append(found, filepath.Base(path))
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	if len(found) != 3 {
		t.Errorf("Expected 3 PHP files, got %d: %v", len(found), found)
	}
}

func TestWalkExcludesDirs(t *testing.T) {
	tmpDir := setupTestDir(t)
	var mu sync.Mutex
	var found []string

	err := Walk(tmpDir, []string{".php"}, []string{"vendor"}, 10*1024*1024, 2, func(path string, content []byte) {
		mu.Lock()
		found = append(found, filepath.Base(path))
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	for _, f := range found {
		if f == "v.php" {
			t.Error("Should not find files in excluded dirs")
		}
	}
}

func TestWalkExtensionFilter(t *testing.T) {
	tmpDir := setupTestDir(t)
	var mu sync.Mutex
	var found []string

	err := Walk(tmpDir, []string{".txt"}, nil, 10*1024*1024, 2, func(path string, content []byte) {
		mu.Lock()
		found = append(found, filepath.Base(path))
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	if len(found) != 1 || found[0] != "c.txt" {
		t.Errorf("Expected 1 txt file, got %d: %v", len(found), found)
	}
}

func TestWalkMaxFileSize(t *testing.T) {
	tmpDir := t.TempDir()
	os.WriteFile(filepath.Join(tmpDir, "big.php"), []byte("<?php "+string(make([]byte, 1000))), 0644)

	var found int
	err := Walk(tmpDir, []string{".php"}, nil, 500, 2, func(path string, content []byte) {
		found++
	})
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	if found != 0 {
		t.Errorf("Expected 0 files (too big), got %d", found)
	}
}

func TestWalkEmptyDir(t *testing.T) {
	tmpDir := t.TempDir()
	var found int

	err := Walk(tmpDir, []string{".php"}, nil, 10*1024*1024, 2, func(path string, content []byte) {
		found++
	})
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	if found != 0 {
		t.Errorf("Expected 0 files in empty dir, got %d", found)
	}
}
