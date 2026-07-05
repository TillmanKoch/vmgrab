// Package network contains VM network capture and PCAP analysis code.
// It has two main parts:
//   - capture: find the VM's host-side interface and run tcpdump
//   - analysis: read a PCAP file and summarize TCP/UDP flows
package network

import "time"

// Interface describes the host-side device that carries VM traffic
// Name is usually a libvirt tap device like "vnet0"
// Source records how the interface was found
type Interface struct {
	Name   string
	Source string
}

// CaptureOptions controls one network capture
type CaptureOptions struct {
	VMName string

	// Interface is optional
	Interface string

	// OutputDir receives the PCAP file
	OutputDir string

	// Filter is passed to tcpdump as a BPF filter
	Filter string

	// Duration limits how long tcpdump runs
	Duration time.Duration
	Verbose  bool
}

// CaptureResult describes a completed network dump
type CaptureResult struct {
	Interface  Interface
	OutputPath string
	Duration   time.Duration
	Filter     string
	Bytes      int64
}

// AnalyzeOptions controls PCAP analysis
type AnalyzeOptions struct {
	FilePath string

	// Search is a plain string search over retained flow payload bytes
	// TLS is not decrypted; encrypted flows only show metadata
	Search string

	// MaxPayload limits how many payload bytes are kept per flow
	MaxPayload int
	Verbose    bool
}

// FlowKey identifies one directional TCP or UDP flow
// Direction matters. Request and response traffic are separate flows
type FlowKey struct {
	SrcIP   string
	DstIP   string
	SrcPort uint16
	DstPort uint16
	Proto   string
}

// HTTPMessage contains one readable HTTP request or response
// This is intentionally small: start line, raw headers, and raw body only
type HTTPMessage struct {
	StartLine string
	Headers   []string
	Body      string
}

// TLSInfo contains metadata visible without decrypting TLS
// Payload stays encrypted. SNI may be empty if it is not visible
type TLSInfo struct {
	Version string
	SNI     string
}

// Flow summarizes packets and payload for one directional flow
type Flow struct {
	Key     FlowKey
	Packets int
	Bytes   int

	// Payload stores a bounded payload sample. It is not full stream reassembly
	Payload  []byte
	Readable bool

	AppProtocol string
	HTTP        []HTTPMessage
	DNSQueries  []string
	TLS         *TLSInfo
	SearchFound bool
}

// AnalysisResult is the high-level result for one PCAP file
type AnalysisResult struct {
	FilePath string
	Filter   string
	Flows    []*Flow
}
