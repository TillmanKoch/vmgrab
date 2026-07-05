package network

import "testing"

func TestParseHTTP(t *testing.T) {
	payload := []byte("POST /api/store HTTP/1.1\r\nHost: 10.0.0.5:8080\r\nContent-Type: application/json\r\n\r\n{\"secret\":\"VMGRAB_TEST_SECRET\"}")
	msgs := parseHTTP(payload)
	if len(msgs) != 1 {
		t.Fatalf("parseHTTP() returned %d messages, want 1", len(msgs))
	}
	if msgs[0].StartLine != "POST /api/store HTTP/1.1" {
		t.Fatalf("StartLine = %q", msgs[0].StartLine)
	}
	if msgs[0].Body != "{\"secret\":\"VMGRAB_TEST_SECRET\"}" {
		t.Fatalf("Body = %q", msgs[0].Body)
	}
}

func TestParseDNSQueries(t *testing.T) {
	payload := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x03, 'a', 'p', 'i',
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x04, 't', 'e', 's', 't',
		0x00, 0x00, 0x01, 0x00, 0x01,
	}
	queries := parseDNSQueries(payload)
	if len(queries) != 1 {
		t.Fatalf("parseDNSQueries() returned %d queries, want 1", len(queries))
	}
	if queries[0] != "api.example.test A" {
		t.Fatalf("query = %q", queries[0])
	}
}

func TestClassifyTLSByPort(t *testing.T) {
	flow := &Flow{Key: FlowKey{Proto: "TCP", SrcPort: 51424, DstPort: 443}}
	classifyFlow(flow, "secret")
	if flow.AppProtocol != "TLS" {
		t.Fatalf("AppProtocol = %q, want TLS", flow.AppProtocol)
	}
	if flow.Readable {
		t.Fatal("TLS flow should not be marked readable")
	}
}
