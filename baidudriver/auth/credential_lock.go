package auth

import (
	"context"
	"sync"
)

type credentialLock struct {
	token chan struct{}
	users int
}

// Coordinate Begin calls in this process, including separate SystemStore instances.
var credentialLocks = struct {
	sync.Mutex
	entries map[string]*credentialLock
}{entries: make(map[string]*credentialLock)}

func lockCredential(ctx context.Context, key string) (func(), error) {
	credentialLocks.Lock()
	entry := credentialLocks.entries[key]
	if entry == nil {
		entry = &credentialLock{token: make(chan struct{}, 1)}
		entry.token <- struct{}{}
		credentialLocks.entries[key] = entry
	}
	entry.users++
	credentialLocks.Unlock()
	releaseReference := func() {
		credentialLocks.Lock()
		entry.users--
		if entry.users == 0 {
			delete(credentialLocks.entries, key)
		}
		credentialLocks.Unlock()
	}
	select {
	case <-ctx.Done():
		releaseReference()
		return nil, ctx.Err()
	case <-entry.token:
		return func() { entry.token <- struct{}{}; releaseReference() }, nil
	}
}
