package execsafe

import (
	"context"
	"testing"
)

func TestRunnerBlocksDisallowedBinaries(t *testing.T) {
	r := NewRunner(true)
	if _, err := r.Run(context.Background(), "/bin/sh", "-c", "id"); err == nil {
		t.Fatal("expected /bin/sh to be blocked by allowlist")
	}
	if _, err := r.Run(context.Background(), "bash", "-c", "whoami"); err == nil {
		t.Fatal("expected bash to be blocked by allowlist")
	}
}

func TestRunnerBlocksNulByteArgument(t *testing.T) {
	r := NewRunner(true)
	if _, err := r.Run(context.Background(), "nginx", "-t", "bad\x00arg"); err == nil {
		t.Fatal("expected NUL byte in argument to be rejected")
	}
}

func TestRunnerAllowsAllowlistedBinaryInDryRun(t *testing.T) {
	r := NewRunner(true)
	res, err := r.Run(context.Background(), "nginx", "-t")
	if err != nil {
		t.Fatalf("unexpected error for allowlisted nginx: %v", err)
	}
	if res.Binary != "nginx" {
		t.Fatalf("expected binary nginx, got %q", res.Binary)
	}
}
