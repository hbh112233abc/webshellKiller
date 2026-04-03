package scanner

import (
	"fmt"
	"os"
)

func ReadFile(path string, maxSize int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}

	if info.Size() > maxSize {
		return nil, fmt.Errorf("file %s exceeds max size %d bytes", path, maxSize)
	}

	return os.ReadFile(path)
}
