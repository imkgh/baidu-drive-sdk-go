package auth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBeginRefreshesExpiredCredential(t *testing.T) {
	store := NewMemoryStore()
	old := &Credential{AccessToken: "old-access", RefreshToken: "old-refresh", ExpiresAt: time.Now().Add(-time.Hour), RequestedScope: defaultScope}
	if err := store.Save(context.Background(), "test-account", old); err != nil {
		t.Fatal(err)
	}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		q := r.URL.Query()
		if r.Method != "GET" || r.URL.Path != "/xpan/oauth/get" || q.Get("method") != "refresh_token" || q.Get("refresh_token") != old.RefreshToken || q.Get("client_id") != "app-key" || q.Get("client_secret") != "secret-key" || len(q) != 4 {
			t.Errorf("unexpected refresh request")
		}
		io.WriteString(w, `{"errno":0,"data":{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600,"scope":"basic,netdisk"}}`)
	}))
	defer server.Close()
	cfg := baseSessionConfig(unusedRedirectURI(t), store)
	cfg.TokenEndpoint = server.URL + "/xpan/oauth/get"
	session, err := Begin(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if session.callback != nil {
		defer session.callback.close()
	}
	if session.AuthorizationURL != "" {
		t.Fatal("refresh should avoid browser authorization")
	}
	result, err := session.Wait(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	saved, err := store.Load(context.Background(), "test-account")
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || result.Credential.AccessToken != "new-access" || saved.RefreshToken != "new-refresh" {
		t.Fatal("refresh did not replace credential")
	}
}

func TestBeginRefreshFailureHandling(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		status     int
		fallback   bool
	}{
		{"rejected", `{"errno":20024}`, 401, true},
		{"rate limited", `{"errno":429}`, 429, false},
		{"invalid client", `{"errno":20001}`, 401, false},
		{"business failure", `{"errno":20020}`, 200, false},
		{"invalid token on server failure", `{"errno":20024}`, 503, false},
		{"unavailable", `{"error":"server_error"}`, 503, false},
		{"malformed", `{`, 200, false},
		{"missing rotation", `{"access_token":"new","expires_in":3600}`, 200, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := NewMemoryStore()
			ctx := context.Background()
			store.Save(ctx, "test-account", &Credential{AccessToken: "old", RefreshToken: "refresh-secret", ExpiresAt: time.Now().Add(time.Minute), RequestedScope: defaultScope})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tt.status); io.WriteString(w, tt.body) }))
			defer server.Close()
			cfg := baseSessionConfig(unusedRedirectURI(t), store)
			cfg.TokenEndpoint = server.URL + "/xpan/oauth/get"
			session, err := Begin(ctx, cfg)
			if tt.fallback {
				if err != nil {
					t.Fatal(err)
				}
				defer session.callback.close()
				if session.AuthorizationURL == "" {
					t.Fatal("missing authorization fallback")
				}
				if _, err := store.Load(ctx, "test-account"); err != nil {
					t.Fatal("rejected request must not delete shared credentials")
				}
			} else {
				if err == nil {
					if session.callback != nil {
						session.callback.close()
					}
					t.Fatal("expected refresh error")
				}
				saved, err := store.Load(ctx, "test-account")
				if err != nil || saved.RefreshToken != "refresh-secret" {
					t.Fatal("transient failure changed credential")
				}
			}
		})
	}
}

func TestBeginRefreshSaveFailureAndCancellation(t *testing.T) {
	for _, cancelRequest := range []bool{false, true} {
		t.Run(map[bool]string{false: "save failure", true: "cancellation"}[cancelRequest], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := errors.New("store unavailable")
			old := &Credential{AccessToken: "old-access", RefreshToken: "refresh-secret", RequestedScope: defaultScope, ExpiresAt: time.Now().Add(time.Minute)}
			store := &scriptedStore{load: func(context.Context, string) (*Credential, error) { return old, nil }, save: func(context.Context, string, *Credential) error { return want }}
			var logs bytes.Buffer
			cfg := baseSessionConfig("http://127.0.0.1:18800/oauth/callback", store)
			cfg.Debug, cfg.Logger = true, &logs
			cfg.OAuthHTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if cancelRequest {
					cancel()
					return nil, context.Canceled
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"access_token":"new-secret","refresh_token":"rotated-secret","expires_in":3600}`))}, nil
			})}
			_, err := Begin(ctx, cfg)
			if cancelRequest {
				want = context.Canceled
			}
			if !errors.Is(err, want) {
				t.Fatalf("error = %v, want %v", err, want)
			}
			for _, secret := range []string{"refresh-secret", "new-secret", "rotated-secret", "secret-key"} {
				if strings.Contains(logs.String(), secret) {
					t.Fatal("diagnostics contain credential")
				}
			}
		})
	}
}
