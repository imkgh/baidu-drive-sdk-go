package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCredentialLockCancellationAndCleanup(t *testing.T) {
	const key = "lock-cancellation-test"
	unlock, err := lockCredential(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if release, err := lockCredential(ctx, key); !errors.Is(err, context.DeadlineExceeded) {
		if release != nil {
			release()
		}
		t.Fatalf("waiting for held lock = %v, want deadline exceeded", err)
	}
}

func TestCredentialLockRemovesUnusedEntries(t *testing.T) {
	const key = "lock-cleanup-test"
	unlock, err := lockCredential(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	credentialLocks.Lock()
	defer credentialLocks.Unlock()
	if _, exists := credentialLocks.entries[key]; exists {
		t.Fatal("unused lock retained")
	}
}
