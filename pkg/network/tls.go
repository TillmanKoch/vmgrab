package network

import "fmt"

// parseTLS extracts TLS metadata visible before encrypted application data
// It does not decrypt TLS. It only reads simple handshake metadata
func parseTLS(payload []byte) *TLSInfo {
	if len(payload) < 5 || payload[0] != 0x16 || payload[1] != 0x03 {
		return nil
	}
	info := &TLSInfo{Version: tlsVersion(payload[1], payload[2])}
	if sni := parseTLSSNI(payload); sni != "" {
		info.SNI = sni
	}
	return info
}

// tlsVersion maps record-layer version bytes to a display label
// This is metadata, not a cryptographic verdict
func tlsVersion(major, minor byte) string {
	if major != 0x03 {
		return fmt.Sprintf("0x%02x%02x", major, minor)
	}
	switch minor {
	case 0x01:
		return "TLS 1.0"
	case 0x02:
		return "TLS 1.1"
	case 0x03:
		return "TLS 1.2"
	case 0x04:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("TLS 0x%02x", minor)
	}
}

// parseTLSSNI extracts Server Name Indication from a ClientHello
// This is best-effort. Missing SNI is not a parsing error
func parseTLSSNI(payload []byte) string {
	if len(payload) < 43 || payload[5] != 0x01 {
		return ""
	}
	// Skip record header, handshake header, client version, and random
	p := 5 + 4 + 2 + 32
	if p >= len(payload) {
		return ""
	}
	sessionLen := int(payload[p])
	p += 1 + sessionLen
	if p+2 > len(payload) {
		return ""
	}
	cipherLen := int(payload[p])<<8 | int(payload[p+1])
	p += 2 + cipherLen
	if p >= len(payload) {
		return ""
	}
	compressionLen := int(payload[p])
	p += 1 + compressionLen
	if p+2 > len(payload) {
		return ""
	}
	extLen := int(payload[p])<<8 | int(payload[p+1])
	p += 2
	end := p + extLen
	for p+4 <= len(payload) && p+4 <= end {
		typ := int(payload[p])<<8 | int(payload[p+1])
		l := int(payload[p+2])<<8 | int(payload[p+3])
		p += 4
		if p+l > len(payload) {
			return ""
		}
		// Extension type 0 is server_name. Use the first host_name entry
		if typ == 0 && l >= 5 {
			sni := payload[p : p+l]
			nameLen := int(sni[3])<<8 | int(sni[4])
			if 5+nameLen <= len(sni) {
				return string(sni[5 : 5+nameLen])
			}
		}
		p += l
	}
	return ""
}
