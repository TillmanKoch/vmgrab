package network

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUniquePCAPPath(t *testing.T) {
	dir := t.TempDir()

	path, err := uniquePCAPPath(dir, "test-vm")
	if err != nil {
		t.Fatalf("uniquePCAPPath() error = %v", err)
	}
	if want := filepath.Join(dir, "test-vm.pcap"); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}

	if err := os.WriteFile(path, []byte("pcap"), 0644); err != nil {
		t.Fatalf("write first pcap: %v", err)
	}

	path, err = uniquePCAPPath(dir, "test-vm")
	if err != nil {
		t.Fatalf("uniquePCAPPath() error = %v", err)
	}
	if want := filepath.Join(dir, "test-vm1.pcap"); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
}

func TestUniquePCAPPathSanitizesVMName(t *testing.T) {
	dir := t.TempDir()

	path, err := uniquePCAPPath(dir, "default/test vm")
	if err != nil {
		t.Fatalf("uniquePCAPPath() error = %v", err)
	}
	if want := filepath.Join(dir, "default-test_vm.pcap"); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
}
