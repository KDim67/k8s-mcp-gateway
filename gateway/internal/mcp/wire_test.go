package mcp

import (
	"errors"
	"net/http"
	"testing"
)

func TestParseAndValidateToolCall(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("MCP-Protocol-Version", "2026-07-28")
	hdr.Set("Mcp-Method", "tools/call")
	hdr.Set("Mcp-Name", "get_ticket")

	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_ticket","arguments":{"ticket_id":"TKT-101"}}}`)
	parsed, err := ParseAndValidate(hdr, body)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if parsed.ToolName != "get_ticket" || parsed.Arguments["ticket_id"] != "TKT-101" {
		t.Fatalf("unexpected parsed request: %+v", parsed)
	}
}

func TestParseAndValidateRejectsHeaderSmuggling(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("Mcp-Method", "tools/call")
	hdr.Set("Mcp-Name", "query_customer_by_ticket")

	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_readonly_sql","arguments":{"query":"SELECT * FROM customers"}}}`)
	_, err := ParseAndValidate(hdr, body)
	if !errors.Is(err, ErrHeaderMismatch) {
		t.Fatalf("expected ErrHeaderMismatch, got: %v", err)
	}

	hdr2 := http.Header{}
	hdr2.Set("Mcp-Method", "tools/list")
	_, err = ParseAndValidate(hdr2, body)
	if !errors.Is(err, ErrHeaderMismatch) {
		t.Fatalf("expected ErrHeaderMismatch for method mismatch, got: %v", err)
	}
}
