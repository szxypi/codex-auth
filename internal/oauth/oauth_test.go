package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNormalizeCodeAndCallbackServer(t *testing.T) {
	code, err := NormalizeCode("http://127.0.0.1:1455/auth/callback?code=abc123&state=st1", "st1")
	if err != nil || code != "abc123" {
		t.Fatalf("unexpected normalize result: code=%q err=%v", code, err)
	}
	if _, err := NormalizeCode("http://127.0.0.1:1455/auth/callback?code=abc&state=wrong", "st1"); err == nil {
		t.Fatal("expected state mismatch error")
	}

	srv, err := StartCallbackServer("127.0.0.1:0", "expected-state")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	resp, err := http.Get(srv.RedirectURI() + "?code=livecode&state=expected-state")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 callback response, got %d", resp.StatusCode)
	}
	select {
	case res := <-srv.Results:
		if res.Err != nil || res.Code != "livecode" {
			t.Fatalf("unexpected callback result: %+v", res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for callback result")
	}
}

func TestExchangeAndRefresh(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if r.Form.Get("code") != "code1" || r.Form.Get("code_verifier") != "ver1" {
				t.Fatalf("unexpected exchange params: %v", r.Form)
			}
			_ = json.NewEncoder(w).Encode(TokenResponse{
				AccessToken:  "at-new",
				RefreshToken: "rt-new",
				IDToken:      "id-new",
			})
		case "refresh_token":
			if r.Form.Get("refresh_token") != "rt-old" {
				t.Fatalf("unexpected refresh_token: %q", r.Form.Get("refresh_token"))
			}
			_ = json.NewEncoder(w).Encode(TokenResponse{
				AccessToken: "at-refreshed",
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	oldEndpoint := TokenEndpoint
	TokenEndpoint = srv.URL
	defer func() { TokenEndpoint = oldEndpoint }()

	ex, err := Exchange(context.Background(), "code1", "ver1", DefaultCallback)
	if err != nil || ex.AccessToken != "at-new" || ex.RefreshToken != "rt-new" {
		t.Fatalf("exchange failed: %+v err=%v", ex, err)
	}

	ref, err := Refresh(context.Background(), "rt-old")
	if err != nil || ref.AccessToken != "at-refreshed" || ref.RefreshToken != "rt-old" {
		t.Fatalf("refresh failed (expected preserved refresh token): %+v err=%v", ref, err)
	}

	u := AuthURL("st", "ver", "")
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(parsed.RawQuery, "codex_cli_simplified_flow=true") {
		t.Fatalf("missing codex_cli_simplified_flow in AuthURL: %s", u)
	}
}
