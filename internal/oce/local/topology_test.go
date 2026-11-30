package local

import (
	"errors"
	"testing"
)

func TestLocalTopologyValidation(t *testing.T) {
	top := DefaultTopology("")
	if err := top.Validate(); err != nil {
		t.Fatalf("DefaultTopology should validate: %v", err)
	}

	// Vanilla fallback must fail closed.
	bad := top
	bad.AllowVanillaFallback = true
	if err := bad.Validate(); !errors.Is(err, ErrInvalidLocalTopology) {
		t.Fatalf("expected ErrInvalidLocalTopology for vanilla fallback, got %v", err)
	}

	// Non-loopback bind must fail closed.
	badAddr := top
	badAddr.APIAddr = "0.0.0.0:18791"
	if err := badAddr.Validate(); !errors.Is(err, ErrInvalidLocalTopology) {
		t.Fatalf("expected ErrInvalidLocalTopology for 0.0.0.0 bind, got %v", err)
	}
}
