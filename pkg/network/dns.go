package network

import "fmt"

// parseDNSQueries extracts DNS question names from packet payload
// The analyzer only calls this for flows on port 53
func parseDNSQueries(payload []byte) []string {
	if len(payload) < 12 {
		return nil
	}
	// Bytes 4..5 contain QDCOUNT, the number of DNS questions
	qdCount := int(payload[4])<<8 | int(payload[5])
	if qdCount == 0 || qdCount > 20 {
		return nil
	}

	var queries []string
	offset := 12
	for i := 0; i < qdCount && offset < len(payload); i++ {
		name, next, ok := readDNSName(payload, offset, 0)
		if !ok || next+4 > len(payload) {
			return queries
		}
		qtype := uint16(payload[next])<<8 | uint16(payload[next+1])
		queries = append(queries, fmt.Sprintf("%s %s", name, dnsTypeName(qtype)))
		offset = next + 4
	}
	return queries
}

// readDNSName reads a DNS label sequence and follows compression pointers
// The depth guard prevents infinite loops on malformed packets
func readDNSName(data []byte, offset int, depth int) (string, int, bool) {
	if depth > 8 {
		return "", offset, false
	}
	var out []byte
	jumped := false
	for {
		if offset >= len(data) {
			return "", offset, false
		}
		l := int(data[offset])
		if l == 0 {
			offset++
			break
		}
		// DNS name compression pointer: 11xxxxxx xxxxxxxx
		if l&0xc0 == 0xc0 {
			if offset+1 >= len(data) {
				return "", offset, false
			}
			ptr := ((l & 0x3f) << 8) | int(data[offset+1])
			name, _, ok := readDNSName(data, ptr, depth+1)
			if !ok {
				return "", offset, false
			}
			if len(out) > 0 && name != "" {
				out = append(out, '.')
			}
			out = append(out, name...)
			offset += 2
			jumped = true
			break
		}
		offset++
		if offset+l > len(data) {
			return "", offset, false
		}
		if len(out) > 0 {
			out = append(out, '.')
		}
		out = append(out, data[offset:offset+l]...)
		offset += l
	}
	if jumped {
		return string(out), offset, true
	}
	return string(out), offset, true
}

// dnsTypeName renders common DNS query type names
func dnsTypeName(qtype uint16) string {
	switch qtype {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 15:
		return "MX"
	case 28:
		return "AAAA"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}
