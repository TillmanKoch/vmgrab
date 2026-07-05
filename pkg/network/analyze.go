package network

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
)

const (
	// Classic PCAP link type 1 means each packet starts with Ethernet
	linkTypeEthernet = 1
	ipProtoTCP       = 6
	ipProtoUDP       = 17
)

// Analyze reads a PCAP file and builds TCP/UDP flow summaries
// This first version is simple on purpose. It does not do TCP stream reassembly, IPv6, VLAN tags, or IP fragment reassembly
func Analyze(opts AnalyzeOptions) (*AnalysisResult, error) {
	if opts.MaxPayload <= 0 {
		opts.MaxPayload = 4096
	}
	f, err := os.Open(opts.FilePath)
	if err != nil {
		return nil, fmt.Errorf("open pcap: %w", err)
	}
	defer f.Close()

	reader, err := newPCAPReader(f)
	if err != nil {
		return nil, err
	}
	if reader.linkType != linkTypeEthernet {
		return nil, fmt.Errorf("unsupported pcap link type %d (only Ethernet is supported)", reader.linkType)
	}

	// Flows are directional, so client-to-server and server-to-client are split
	flows := map[FlowKey]*Flow{}
	for {
		data, err := reader.NextPacket()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		packet, ok := decodeEthernetIPv4(data)
		if !ok || (packet.Proto != "TCP" && packet.Proto != "UDP") {
			continue
		}
		key := FlowKey{
			SrcIP: packet.SrcIP.String(), DstIP: packet.DstIP.String(),
			SrcPort: packet.SrcPort, DstPort: packet.DstPort, Proto: packet.Proto,
		}
		flow := flows[key]
		if flow == nil {
			flow = &Flow{Key: key}
			flows[key] = flow
		}
		flow.Packets++
		flow.Bytes += len(data)

		// Keep only a limited payload sample per flow
		if len(packet.Payload) > 0 && len(flow.Payload) < opts.MaxPayload {
			remain := opts.MaxPayload - len(flow.Payload)
			if len(packet.Payload) < remain {
				remain = len(packet.Payload)
			}
			flow.Payload = append(flow.Payload, packet.Payload[:remain]...)
		}
	}

	result := &AnalysisResult{FilePath: opts.FilePath, Filter: "tcp or udp"}
	for _, flow := range flows {
		classifyFlow(flow, opts.Search)
		result.Flows = append(result.Flows, flow)
	}
	sort.Slice(result.Flows, func(i, j int) bool {
		if result.Flows[i].Packets == result.Flows[j].Packets {
			return result.Flows[i].Bytes > result.Flows[j].Bytes
		}
		return result.Flows[i].Packets > result.Flows[j].Packets
	})
	return result, nil
}

// decodedPacket is the small packet view needed for flow aggregation
type decodedPacket struct {
	SrcIP, DstIP     net.IP
	SrcPort, DstPort uint16
	Proto            string
	Payload          []byte
}

// decodeEthernetIPv4 extracts TCP/UDP metadata and payload from Ethernet IPv4
// Unsupported or malformed packets return ok=false
func decodeEthernetIPv4(data []byte) (decodedPacket, bool) {
	if len(data) < 14 {
		return decodedPacket{}, false
	}
	etherType := binary.BigEndian.Uint16(data[12:14])
	if etherType != 0x0800 {
		return decodedPacket{}, false
	}

	// Ethernet has a 14-byte header. This version only handles plain IPv4
	ip := data[14:]
	if len(ip) < 20 || ip[0]>>4 != 4 {
		return decodedPacket{}, false
	}
	ihl := int(ip[0]&0x0f) * 4
	if len(ip) < ihl {
		return decodedPacket{}, false
	}
	proto := ip[9]
	srcIP := net.IPv4(ip[12], ip[13], ip[14], ip[15])
	dstIP := net.IPv4(ip[16], ip[17], ip[18], ip[19])
	l4 := ip[ihl:]

	switch proto {
	case ipProtoTCP:
		if len(l4) < 20 {
			return decodedPacket{}, false
		}
		// TCP data offset includes optional TCP headers
		offset := int(l4[12]>>4) * 4
		if len(l4) < offset {
			return decodedPacket{}, false
		}
		return decodedPacket{
			SrcIP: srcIP, DstIP: dstIP,
			SrcPort: binary.BigEndian.Uint16(l4[0:2]),
			DstPort: binary.BigEndian.Uint16(l4[2:4]),
			Proto:   "TCP", Payload: l4[offset:],
		}, true
	case ipProtoUDP:
		if len(l4) < 8 {
			return decodedPacket{}, false
		}
		return decodedPacket{
			SrcIP: srcIP, DstIP: dstIP,
			SrcPort: binary.BigEndian.Uint16(l4[0:2]),
			DstPort: binary.BigEndian.Uint16(l4[2:4]),
			Proto:   "UDP", Payload: l4[8:],
		}, true
	default:
		return decodedPacket{}, false
	}
}

// classifyFlow assigns a best-effort application protocol label
// Order matters: DNS first, then HTTP, then TLS
func classifyFlow(flow *Flow, search string) {
	flow.Readable = isMostlyPrintable(flow.Payload)
	if search != "" && bytes.Contains(flow.Payload, []byte(search)) {
		flow.SearchFound = true
	}
	if queries := parseDNSQueries(flow.Payload); len(queries) > 0 &&
		(flow.Key.SrcPort == 53 || flow.Key.DstPort == 53) {
		flow.AppProtocol = "DNS"
		flow.DNSQueries = queries
		flow.Readable = true
		return
	}
	if messages := parseHTTP(flow.Payload); len(messages) > 0 {
		flow.AppProtocol = "HTTP"
		flow.HTTP = messages
		flow.Readable = true
		return
	}
	if tls := parseTLS(flow.Payload); tls != nil || flow.Key.SrcPort == 443 || flow.Key.DstPort == 443 {
		flow.AppProtocol = "TLS"
		if tls == nil {
			tls = &TLSInfo{Version: "unknown"}
		}
		flow.TLS = tls
		flow.Readable = false
		return
	}
	flow.AppProtocol = "Unknown"
}

// isMostlyPrintable checks if payload is useful to display as text
func isMostlyPrintable(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	printable := 0
	for _, b := range data {
		if b == '\r' || b == '\n' || b == '\t' || (b >= 32 && b <= 126) {
			printable++
		}
	}
	return float64(printable)/float64(len(data)) > 0.75
}

// sanitizePayload replaces binary/control bytes with dots for terminal output
func sanitizePayload(data []byte) string {
	var b strings.Builder
	for _, c := range data {
		switch {
		case c == '\r' || c == '\n' || c == '\t' || (c >= 32 && c <= 126):
			b.WriteByte(c)
		default:
			b.WriteByte('.')
		}
	}
	return b.String()
}
