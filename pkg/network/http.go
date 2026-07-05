package network

import "strings"

// httpPrefixes identify basic plaintext HTTP requests and responses
// HTTP/2 over TLS is classified as TLS
var httpPrefixes = []string{
	"GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "TRACE ",
	"HTTP/1.0 ", "HTTP/1.1 ", "HTTP/2 ",
}

// parseHTTP extracts one readable HTTP message from retained payload bytes
// This is not a full HTTP parser. It is only for simple plaintext traffic
func parseHTTP(payload []byte) []HTTPMessage {
	text := string(payload)
	if !looksLikeHTTP(text) {
		return nil
	}

	// HTTP/1.x separates headers and body with a blank CRLF line
	parts := strings.SplitN(text, "\r\n\r\n", 2)
	head := parts[0]
	body := ""
	if len(parts) == 2 {
		body = strings.TrimRight(parts[1], "\x00")
	}
	lines := strings.Split(head, "\r\n")
	if len(lines) == 0 {
		return nil
	}
	return []HTTPMessage{{
		StartLine: lines[0],
		Headers:   lines[1:],
		Body:      body,
	}}
}

// looksLikeHTTP checks for an HTTP method or status line prefix
func looksLikeHTTP(text string) bool {
	for _, prefix := range httpPrefixes {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}
