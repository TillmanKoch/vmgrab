package network

import (
	"encoding/binary"
	"fmt"
	"io"
)

// pcapReader is a small classic-PCAP reader
// It only supports the classic format written by tcpdump -w. PCAPNG is out of scope for this first version
type pcapReader struct {
	r        io.Reader
	order    binary.ByteOrder
	linkType uint32
}

// newPCAPReader parses the global 24-byte PCAP header
// The magic number tells us the byte order. The link type tells us how packets should be decoded
func newPCAPReader(r io.Reader) (*pcapReader, error) {
	header := make([]byte, 24)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, fmt.Errorf("read pcap header: %w", err)
	}

	var order binary.ByteOrder
	switch string(header[:4]) {
	case "\xd4\xc3\xb2\xa1", "\x4d\x3c\xb2\xa1":
		// Little-endian classic PCAP, including the nanosecond variant
		order = binary.LittleEndian
	case "\xa1\xb2\xc3\xd4", "\xa1\xb2\x3c\x4d":
		// Big-endian classic PCAP, including the nanosecond variant
		order = binary.BigEndian
	default:
		return nil, fmt.Errorf("unsupported pcap magic 0x%x", header[:4])
	}

	return &pcapReader{
		r:        r,
		order:    order,
		linkType: order.Uint32(header[20:24]),
	}, nil
}

// NextPacket returns the next captured packet
// We ignore timestamps because the report only needs packets, bytes, and payload samples
func (p *pcapReader) NextPacket() ([]byte, error) {
	header := make([]byte, 16)
	if _, err := io.ReadFull(p.r, header); err != nil {
		return nil, err
	}
	inclLen := p.order.Uint32(header[8:12])
	if inclLen == 0 {
		return nil, nil
	}
	data := make([]byte, inclLen)
	if _, err := io.ReadFull(p.r, data); err != nil {
		return nil, err
	}
	return data, nil
}
