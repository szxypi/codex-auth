package usage

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/szxypi/codex-auth/internal/codex"
)

func makeUsageToken(t *testing.T, exp time.Time) *codex.AuthFile {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload, _ := json.Marshal(map[string]any{
		"sub":   "sub-1",
		"email": "user@example.com",
		"exp":   exp.Unix(),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "ws-1",
			"chatgpt_plan_type":  "team",
		},
	})
	jwt := header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
	return &codex.AuthFile{
		AuthMode: codex.AuthModeChatGPT,
		Tokens: &codex.TokenPair{
			IDToken:      jwt,
			AccessToken:  jwt,
			RefreshToken: "rt-1",
			AccountID:    "ws-1",
		},
	}
}

func TestFetchFullParsesWindowsGroupsAndRefreshesOn401(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Header.Get("ChatGPT-Account-Id") != "ws-1" {
			t.Fatalf("missing ChatGPT-Account-Id header")
		}
		if n == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"plan_type": "team",
			"rate_limit": map[string]any{
				"allowed":       true,
				"limit_reached": false,
				"primary_window": map[string]any{
					"used_percent":         25,
					"limit_window_seconds": 18000,
					"reset_at":             1797068578,
				},
				"secondary_window": map[string]any{
					"used_percent":         10,
					"limit_window_seconds": 604800,
					"reset_at":             1797655378,
				},
			},
			"additional_rate_limits": []map[string]any{
				{
					"limit_name":      "gpt-reserve",
					"metered_feature": "base_model_inference",
					"rate_limit": map[string]any{
						"allowed": true,
						"secondary_window": map[string]any{
							"used_percent":         40,
							"limit_window_seconds": 604800,
							"reset_at":             1797655378,
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	client := NewClient("0.1.0")
	client.Endpoint = srv.URL
	client.RefreshToken = func(ctx context.Context, rt string) (string, error) {
		return "refreshed-at", nil
	}

	tok := makeUsageToken(t, time.Now().Add(time.Hour))
	full, err := client.FetchFull(context.Background(), "acct_1", tok)
	if err != nil {
		t.Fatalf("FetchFull failed: %v", err)
	}
	if full.Snapshot.Plan != "Team" {
		t.Fatalf("expected Team plan, got %q", full.Snapshot.Plan)
	}
	if full.Snapshot.FiveHour == nil || full.Snapshot.FiveHour.RemainingPercent != 75 {
		t.Fatalf("expected 75%% 5h remaining, got %+v", full.Snapshot.FiveHour)
	}
	if full.Snapshot.Weekly == nil || full.Snapshot.Weekly.RemainingPercent != 60 {
		t.Fatalf("expected lowest weekly 60%% remaining (from gpt-reserve), got %+v", full.Snapshot.Weekly)
	}
	if full.Snapshot.Weekly.Group != "gpt-reserve" {
		t.Fatalf("expected limiting group gpt-reserve, got %q", full.Snapshot.Weekly.Group)
	}
	if len(full.Groups.Groups) != 2 {
		t.Fatalf("expected 2 groups, got %d", len(full.Groups.Groups))
	}
}

func TestCacheStaleFallbackAndAPIKeyUnsupported(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"plan_type": "plus",
			"rate_limit": map[string]any{
				"primary_window": map[string]any{
					"used_percent":         20,
					"limit_window_seconds": 18000,
					"reset_at":             1797068578,
				},
			},
		})
	}))
	defer srv.Close()

	client := NewClient("0.1.0")
	client.Endpoint = srv.URL
	cache := NewCache(client)
	now := time.Now()
	cache.Now = func() time.Time { return now }
	tok := makeUsageToken(t, now.Add(time.Hour))

	snap, err := cache.Fetch(context.Background(), "k1", tok)
	if err != nil || snap.FiveHour.RemainingPercent != 80 {
		t.Fatalf("initial fetch failed: %+v err=%v", snap, err)
	}

	fail.Store(true)
	now = now.Add(2 * time.Minute)
	snap, err = cache.Fetch(context.Background(), "k1", tok)
	if err == nil || !snap.Stale || snap.FiveHour.RemainingPercent != 80 {
		t.Fatalf("expected stale fallback with cached 80%% and error, got %+v err=%v", snap, err)
	}

	apiTok, _ := codex.ParseAuthFile([]byte(`{"auth_mode":"apikey","OPENAI_API_KEY":"sk-123456"}`))
	if _, err := client.FetchFull(context.Background(), "api", apiTok); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported for API key, got %v", err)
	}
}
