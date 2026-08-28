package coap

import "testing"

func TestNewNONPOSTRequestRoundTrip(t *testing.T) {
	raw := NewNONPOSTRequest(42, []byte{0xaa}, ".well-known", "core").Encode()
	got, err := Decode(raw)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if got.Type != TypeNON {
		t.Fatalf("Type = %d, want NON (%d)", got.Type, TypeNON)
	}
	if got.Code != CodePOST {
		t.Fatalf("Code = %#x, want POST (%#x)", got.Code, CodePOST)
	}
	if got.URIPath() != "/.well-known/core" {
		t.Fatalf("URIPath() = %q, want %q", got.URIPath(), "/.well-known/core")
	}
}
