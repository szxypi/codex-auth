package registry

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/szxypi/codex-auth/internal/codex"
)

func testTokenJSON(t *testing.T, sub, email, accountID, orgName, plan, refresh string) []byte {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	idPayload, _ := json.Marshal(map[string]any{
		"sub":   sub,
		"email": email,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": accountID,
			"chatgpt_plan_type":  plan,
			"organizations": []map[string]any{
				{"id": accountID, "title": orgName},
			},
		},
	})
	accPayload, _ := json.Marshal(map[string]any{
		"sub": sub,
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	idTok := header + "." + base64.RawURLEncoding.EncodeToString(idPayload) + ".sig"
	accTok := header + "." + base64.RawURLEncoding.EncodeToString(accPayload) + ".sig"
	raw, err := json.Marshal(codex.AuthFile{
		AuthMode: codex.AuthModeChatGPT,
		Tokens: &codex.TokenPair{
			IDToken:      idTok,
			AccessToken:  accTok,
			RefreshToken: refresh,
			AccountID:    accountID,
		},
		LastRefresh: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMultiWorkspaceSameEmailAndResolve(t *testing.T) {
	store := NewStore(t.TempDir())
	rawPersonal := testTokenJSON(t, "sub-1", "dev@example.com", "ws-personal", "Personal", "plus", "rt-1")
	rawTeam := testTokenJSON(t, "sub-1", "dev@example.com", "ws-team", "Acme Team", "team", "rt-2")

	res1, err := store.Upsert(rawPersonal, "personal", true)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := store.Upsert(rawTeam, "work", false)
	if err != nil {
		t.Fatal(err)
	}
	if res1.Account.ID == res2.Account.ID {
		t.Fatalf("same user with different workspaces must have distinct IDs: %s", res1.Account.ID)
	}

	reg, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Accounts) != 2 {
		t.Fatalf("expected 2 accounts, got %d", len(reg.Accounts))
	}
	if got := reg.Resolve("work"); len(got) != 1 || got[0].ID != res2.Account.ID {
		t.Fatalf("resolve alias failed: %+v", got)
	}
	if got := reg.Resolve("ws-team"); len(got) != 1 || got[0].ID != res2.Account.ID {
		t.Fatalf("resolve workspace ID failed: %+v", got)
	}
	if got := reg.Resolve("dev@example.com"); len(got) != 2 {
		t.Fatalf("expected 2 matches for shared email, got %d", len(got))
	}
	if got := reg.Resolve("1"); len(got) != 1 || got[0].ID != res1.Account.ID {
		t.Fatalf("expected row 1 to be active account: %+v", got)
	}
}

func TestCleanPreservesWhenRegistryMissing(t *testing.T) {
	store := NewStore(t.TempDir())
	raw := testTokenJSON(t, "sub-1", "a@example.com", "ws-1", "Org", "plus", "rt-1")
	res, err := store.Upsert(raw, "a", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(store.Registry); err != nil {
		t.Fatal(err)
	}
	rep, err := store.Clean(false)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Preserved {
		t.Fatal("expected Preserved=true when registry.json is missing")
	}
	if _, err := store.LoadToken(res.Account.ID); err != nil {
		t.Fatalf("snapshot should have been preserved: %v", err)
	}
}
