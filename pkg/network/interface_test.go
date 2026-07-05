package network

import "testing"

func TestParseDomiflistInterface(t *testing.T) {
	output := `
 Interface   Type      Source    Model    MAC
------------------------------------------------------------
 vnet7       bridge    virbr0    virtio   52:54:00:aa:bb:cc
`
	if got := ParseDomiflistInterface(output); got != "vnet7" {
		t.Fatalf("ParseDomiflistInterface() = %q, want %q", got, "vnet7")
	}
}

func TestParseDumpXMLInterface(t *testing.T) {
	xml := `<domain><devices><interface type='network'><target dev='vnet3'/></interface></devices></domain>`
	if got := ParseDumpXMLInterface(xml); got != "vnet3" {
		t.Fatalf("ParseDumpXMLInterface() = %q, want %q", got, "vnet3")
	}
}

func TestParseQEMUInterface(t *testing.T) {
	cmdline := `qemu-system-x86_64 -netdev tap,id=hostnet0,ifname=tap42,script=no,downscript=no`
	if got := ParseQEMUInterface(cmdline); got != "tap42" {
		t.Fatalf("ParseQEMUInterface() = %q, want %q", got, "tap42")
	}
}
