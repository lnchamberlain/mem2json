//go:build !unix

package main

import "os"

// mapCapture reads the whole capture into memory (no mmap on this platform).
func mapCapture(path string) ([]byte, error) {
	return os.ReadFile(path)
}
