package rngutil

import "testing"

func TestDeriveSeedStableAndStreamSeparated(t *testing.T) {
	if DeriveSeed(42, 7) != DeriveSeed(42, 7) {
		t.Fatal("same base/stream did not produce the same seed")
	}
	if DeriveSeed(42, 7) == DeriveSeed(42, 8) {
		t.Fatal("adjacent streams produced the same seed")
	}
	if DeriveSeed(42, 7) == DeriveSeed(43, 7) {
		t.Fatal("adjacent campaign seeds produced the same stream")
	}
}
