package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCacheIsUnchanged(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.php")
	os.WriteFile(filePath, []byte("<?php echo 'test';"), 0644)

	cachePath := filepath.Join(tmpDir, "cache.json")
	cache := NewFileCache(cachePath)

	info, _ := os.Stat(filePath)
	cache.Update(filePath, info)

	if !cache.IsUnchanged(filePath) {
		t.Error("Should be unchanged after update")
	}
}

func TestCacheDetectsChange(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.php")
	os.WriteFile(filePath, []byte("<?php echo 'test';"), 0644)

	cachePath := filepath.Join(tmpDir, "cache.json")
	cache := NewFileCache(cachePath)

	info, _ := os.Stat(filePath)
	cache.Update(filePath, info)

	os.WriteFile(filePath, []byte("<?php echo 'modified';"), 0644)

	if cache.IsUnchanged(filePath) {
		t.Error("Should detect modification")
	}
}

func TestCacheSaveAndLoad(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.php")
	os.WriteFile(filePath, []byte("<?php echo 'test';"), 0644)

	cachePath := filepath.Join(tmpDir, "cache.json")
	cache := NewFileCache(cachePath)

	info, _ := os.Stat(filePath)
	cache.Update(filePath, info)

	if err := cache.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	cache2 := NewFileCache(cachePath)
	if !cache2.IsUnchanged(filePath) {
		t.Error("Should be unchanged after reload")
	}
}

func TestCacheMissingFile(t *testing.T) {
	tmpDir := t.TempDir()
	cachePath := filepath.Join(tmpDir, "cache.json")
	cache := NewFileCache(cachePath)

	nonExistent := filepath.Join(tmpDir, "nope.php")
	if cache.IsUnchanged(nonExistent) {
		t.Error("Should return false for missing file")
	}
}

func TestCacheClear(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.php")
	os.WriteFile(filePath, []byte("test"), 0644)

	cachePath := filepath.Join(tmpDir, "cache.json")
	cache := NewFileCache(cachePath)

	info, _ := os.Stat(filePath)
	cache.Update(filePath, info)

	cache.Clear()

	if cache.IsUnchanged(filePath) {
		t.Error("Should be unknown after clear")
	}
}

func TestCacheMissingFileLoad(t *testing.T) {
	cache := NewFileCache("/nonexistent/cache.json")

	if len(cache.entries) != 0 {
		t.Error("Should have empty entries for missing cache file")
	}
}

func TestCacheDetectsSizeChange(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.php")
	os.WriteFile(filePath, []byte("short"), 0644)

	cachePath := filepath.Join(tmpDir, "cache.json")
	cache := NewFileCache(cachePath)

	info, _ := os.Stat(filePath)
	cache.Update(filePath, info)

	os.WriteFile(filePath, []byte("this is a much longer content that changes the file size"), 0644)

	if cache.IsUnchanged(filePath) {
		t.Error("Should detect size change")
	}
}

func TestCacheFileCacheImplementsCacheChecker(t *testing.T) {
	var _ CacheChecker = (*FileCache)(nil)
}
