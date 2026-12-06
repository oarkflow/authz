//go:build !unix

package fabric

import "os"

// On platforms without flock the lock is a no-op: run one store per file.
func lockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
}

func unlockFile(f *os.File) {
	if f != nil {
		f.Close()
	}
}
