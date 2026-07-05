package network

import (
	"fmt"
	"path/filepath"
	"strings"
)

// FormatAnalysis renders a human-readable network report
// Keeping formatting here keeps the Cobra command small
func FormatAnalysis(result *AnalysisResult, search string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "VMGrab Network Analysis\n")
	fmt.Fprintf(&b, "=======================\n\n")
	fmt.Fprintf(&b, "File: %s\n", filepath.Base(result.FilePath))
	fmt.Fprintf(&b, "Filter: %s\n\n", result.Filter)
	fmt.Fprintf(&b, "Flows found: %d\n\n", len(result.Flows))

	for i, flow := range result.Flows {
		fmt.Fprintf(&b, "[%d] %s %s:%d -> %s:%d\n",
			i+1, flow.Key.Proto, flow.Key.SrcIP, flow.Key.SrcPort, flow.Key.DstIP, flow.Key.DstPort)
		fmt.Fprintf(&b, "    Protocol: %s\n", flow.AppProtocol)
		fmt.Fprintf(&b, "    Packets: %d\n", flow.Packets)
		fmt.Fprintf(&b, "    Bytes: %s\n", FormatBytes(int64(flow.Bytes)))
		if flow.Readable {
			fmt.Fprintf(&b, "    Payload: readable\n")
		} else {
			fmt.Fprintf(&b, "    Payload: encrypted/binary\n")
		}

		switch flow.AppProtocol {
		case "HTTP":
			for _, msg := range flow.HTTP {
				fmt.Fprintf(&b, "\n    HTTP:\n")
				fmt.Fprintf(&b, "    %s\n", msg.StartLine)
				for _, h := range msg.Headers {
					if h != "" {
						fmt.Fprintf(&b, "    %s\n", h)
					}
				}
				if msg.Body != "" {
					fmt.Fprintf(&b, "\n    Body:\n")
					fmt.Fprintf(&b, "    %s\n", sanitizePayload([]byte(msg.Body)))
				}
			}
		case "DNS":
			for _, q := range flow.DNSQueries {
				fmt.Fprintf(&b, "\n    Query:\n")
				fmt.Fprintf(&b, "    %s\n", q)
			}
		case "TLS":
			fmt.Fprintf(&b, "\n    TLS:\n")
			fmt.Fprintf(&b, "    Version: %s\n", flow.TLS.Version)
			if flow.TLS.SNI != "" {
				fmt.Fprintf(&b, "    SNI: %s\n", flow.TLS.SNI)
			}
		default:
			if flow.Readable && len(flow.Payload) > 0 {
				fmt.Fprintf(&b, "\n    Payload:\n")
				fmt.Fprintf(&b, "    %s\n", sanitizePayload(flow.Payload))
			}
		}

		if search != "" {
			fmt.Fprintf(&b, "\n    Search:\n")
			if flow.SearchFound {
				fmt.Fprintf(&b, "    [FOUND] %s\n", search)
			} else {
				fmt.Fprintf(&b, "    [NOT FOUND] %s\n", search)
			}
		}
		fmt.Fprintf(&b, "\n")
	}
	return b.String()
}

// FormatBytes formats byte counts for display
// This stays local so the network package does not import cmd
func FormatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}
