package network

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// DiscoverInterface finds the host-side tap/vnet interface for a VM
// The order goes from most explicit to most generic:
//  1. user override
//  2. virsh domiflist
//  3. virsh dumpxml
//  4. QEMU command line
func DiscoverInterface(vmName string, pid int, override string, verbose bool) (Interface, error) {
	if override != "" {
		return Interface{Name: override, Source: "flag"}, nil
	}

	if iface, err := discoverViaDomiflist(vmName, verbose); err == nil {
		return iface, nil
	}
	if iface, err := discoverViaDumpXML(vmName, verbose); err == nil {
		return iface, nil
	}
	if pid > 0 {
		if iface, err := discoverViaQEMUCmdline(pid); err == nil {
			return iface, nil
		}
	}

	return Interface{}, fmt.Errorf("could not find network interface for VM %s (try --interface vnetX)", vmName)
}

// discoverViaDomiflist asks libvirt for the VM's current interfaces
// The host tap device is in the first column:
//
//	Interface   Type      Source   Model
//	vnet0       bridge    virbr0   virtio
func discoverViaDomiflist(vmName string, verbose bool) (Interface, error) {
	if _, err := exec.LookPath("virsh"); err != nil {
		return Interface{}, err
	}
	cmd := exec.Command("sudo", "virsh", "domiflist", vmName)
	if verbose {
		fmt.Printf("→ Running: %s\n", cmd.String())
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return Interface{}, fmt.Errorf("virsh domiflist failed: %w", err)
	}
	name := ParseDomiflistInterface(string(out))
	if name == "" {
		return Interface{}, fmt.Errorf("no interface in virsh domiflist output")
	}
	return Interface{Name: name, Source: "virsh domiflist"}, nil
}

// ParseDomiflistInterface extracts the first usable host interface
// It is separate from command execution so tests do not need libvirt
func ParseDomiflistInterface(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Interface") || strings.HasPrefix(line, "---") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] != "-" && fields[0] != "network" && fields[0] != "bridge" {
			return fields[0]
		}
	}
	return ""
}

// discoverViaDumpXML falls back to libvirt XML when domiflist is not enough
func discoverViaDumpXML(vmName string, verbose bool) (Interface, error) {
	if _, err := exec.LookPath("virsh"); err != nil {
		return Interface{}, err
	}
	cmd := exec.Command("sudo", "virsh", "dumpxml", vmName)
	if verbose {
		fmt.Printf("→ Running: %s\n", cmd.String())
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return Interface{}, fmt.Errorf("virsh dumpxml failed: %w", err)
	}
	name := ParseDumpXMLInterface(string(out))
	if name == "" {
		return Interface{}, fmt.Errorf("no interface target in virsh dumpxml output")
	}
	return Interface{Name: name, Source: "virsh dumpxml"}, nil
}

// ParseDumpXMLInterface extracts <target dev='vnetX'/> from libvirt XML
// That target device is the host-side tap interface
func ParseDumpXMLInterface(xml string) string {
	re := regexp.MustCompile(`<target\s+dev=['"]([^'"]+)['"]`)
	m := re.FindStringSubmatch(xml)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// discoverViaQEMUCmdline looks for ifname=... in the QEMU command line
func discoverViaQEMUCmdline(pid int) (Interface, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return Interface{}, err
	}
	cmdline := strings.ReplaceAll(string(data), "\x00", " ")
	name := ParseQEMUInterface(cmdline)
	if name == "" {
		return Interface{}, fmt.Errorf("no tap ifname in qemu cmdline")
	}
	return Interface{Name: name, Source: "qemu cmdline"}, nil
}

// ParseQEMUInterface extracts ifname=tap/vnet values from QEMU command lines
// Examples:
//
//	-netdev tap,id=hostnet0,ifname=tap0,script=no
//	-net tap,ifname=vnet2
func ParseQEMUInterface(cmdline string) string {
	re := regexp.MustCompile(`(?:^|[, ])ifname=([^,\s]+)`)
	m := re.FindStringSubmatch(cmdline)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}
