package network

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Capture writes a PCAP file by running tcpdump on the host-side VM interface
// The command is built as argv, not through a shell
func Capture(opts CaptureOptions, pid int) (*CaptureResult, error) {
	// Keep defaults here too, so tests and future callers do not depend on Cobra.
	if opts.Filter == "" {
		opts.Filter = "tcp or udp"
	}
	if opts.Duration <= 0 {
		opts.Duration = 30 * time.Second
	}
	if opts.OutputDir == "" {
		opts.OutputDir = "/tmp"
	}
	if _, err := exec.LookPath("tcpdump"); err != nil {
		return nil, fmt.Errorf("tcpdump not found in PATH")
	}
	if err := os.MkdirAll(opts.OutputDir, 0755); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}

	// Find the host interface that carries the VM traffic, usually vnetX
	iface, err := DiscoverInterface(opts.VMName, pid, opts.Interface, opts.Verbose)
	if err != nil {
		return nil, err
	}

	outputPath, err := uniquePCAPPath(opts.OutputDir, opts.VMName)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), opts.Duration)
	defer cancel()

	// -s 0 captures full packets. -U writes packets quickly while tcpdump runs
	args := []string{"tcpdump", "-i", iface.Name, "-s", "0", "-U", "-w", outputPath}
	args = append(args, strings.Fields(opts.Filter)...)
	cmd := exec.CommandContext(ctx, "sudo", args...)
	if opts.Verbose {
		fmt.Printf("→ Running: %s\n", cmd.String())
	}

	start := time.Now()
	out, err := cmd.CombinedOutput()
	// The timeout is the normal stop condition for --duration
	if ctx.Err() == context.DeadlineExceeded {
		err = nil
	}
	if err != nil {
		return nil, fmt.Errorf("tcpdump failed: %w (output: %s)", err, string(out))
	}

	var size int64
	if info, statErr := os.Stat(outputPath); statErr == nil {
		size = info.Size()
	}
	return &CaptureResult{
		Interface:  iface,
		OutputPath: outputPath,
		Duration:   time.Since(start),
		Filter:     opts.Filter,
		Bytes:      size,
	}, nil
}

// sanitizeFileName makes VM names safe for a single output filename
// This prevents names like "namespace/pod" from creating directories
func sanitizeFileName(name string) string {
	replacer := strings.NewReplacer("/", "-", "\\", "-", " ", "_")
	return replacer.Replace(name)
}

// uniquePCAPPath returns the next free PCAP filename for a VM
// Repeated captures stay compact and easy to compare:
//
//	test-vm.pcap
//	test-vm1.pcap
//	test-vm2.pcap
func uniquePCAPPath(outputDir string, vmName string) (string, error) {
	base := sanitizeFileName(vmName)
	for i := 0; ; i++ {
		name := fmt.Sprintf("%s.pcap", base)
		if i > 0 {
			name = fmt.Sprintf("%s%d.pcap", base, i)
		}
		path := filepath.Join(outputDir, name)
		if _, err := os.Stat(path); err == nil {
			continue
		} else if os.IsNotExist(err) {
			return path, nil
		} else {
			return "", fmt.Errorf("check output path %s: %w", path, err)
		}
	}
}
