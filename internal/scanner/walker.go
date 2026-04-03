package scanner

import (
	"io/fs"
	"path/filepath"
	"sync"
)

type FileHandler func(filePath string, content []byte)

func Walk(root string, extensions []string, excludeDirs []string, maxFileSize int64, workerCount int, handler FileHandler) error {
	extMap := make(map[string]bool)
	for _, ext := range extensions {
		extMap[ext] = true
	}
	excludeMap := make(map[string]bool)
	for _, dir := range excludeDirs {
		excludeMap[dir] = true
	}

	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if excludeMap[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !extMap[filepath.Ext(path)] {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() > maxFileSize {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return err
	}

	if len(files) == 0 {
		return nil
	}

	jobs := make(chan string, len(files))
	for _, f := range files {
		jobs <- f
	}
	close(jobs)

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				content, err := ReadFile(path, maxFileSize)
				if err != nil {
					continue
				}
				handler(path, content)
			}
		}()
	}

	wg.Wait()
	return nil
}
