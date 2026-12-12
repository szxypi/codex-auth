package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/szxypi/codex-auth/internal/codex"
)

const (
	DefaultIssuer   = "https://auth.openai.com"
	DefaultClientID = "app_EMoamEEZ73f0CkXaXp7hrann"
	DefaultCallback = "http://127.0.0.1:1455/auth/callback"
	DefaultScopes   = "openid profile email offline_access api.connectors.read api.connectors.invoke"
	CallbackAddr    = "127.0.0.1:1455"
	CallbackPath    = "/auth/callback"
)

var (
	AuthEndpoint  = DefaultIssuer + "/oauth/authorize"
	TokenEndpoint = DefaultIssuer + "/oauth/token"
	ClientID      = defaultClientID()
	HTTPClient    = &http.Client{Timeout: 30 * time.Second}
)

func defaultClientID() string {
	if v := strings.TrimSpace(os.Getenv("CODEX_AUTH_CLIENT_ID")); v != "" {
		return v
	}
	return DefaultClientID
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

func NewState() (string, error) {
	return randomURLSafe(24)
}

func NewVerifier() (string, error) {
	return randomURLSafe(32)
}

func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func AuthURL(state, verifier, redirectURI string) string {
	if redirectURI == "" {
		redirectURI = DefaultCallback
	}
	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", ClientID)
	params.Set("redirect_uri", redirectURI)
	params.Set("code_challenge", Challenge(verifier))
	params.Set("code_challenge_method", "S256")
	params.Set("state", state)
	params.Set("scope", DefaultScopes)
	params.Set("id_token_add_organizations", "true")
	params.Set("codex_cli_simplified_flow", "true")
	params.Set("originator", "codex_cli_rs")
	return AuthEndpoint + "?" + params.Encode()
}

// NormalizeCode accepts a bare authorization code or a callback URL and validates state when present.
func NormalizeCode(input, expectedState string) (string, error) {
	value := strings.TrimSpace(input)
	value = strings.Trim(value, `"'`)
	if value == "" {
		return "", errors.New("authorization code is empty")
	}

	var query url.Values
	if strings.Contains(value, "code=") || strings.Contains(value, "state=") || strings.Contains(value, "error=") {
		if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
			parsed, err := url.Parse(value)
			if err != nil {
				return "", fmt.Errorf("parse callback URL: %w", err)
			}
			query = parsed.Query()
		} else {
			parsed, err := url.ParseQuery(value)
			if err != nil {
				return "", fmt.Errorf("parse authorization code: %w", err)
			}
			query = parsed
		}
	}

	if query != nil {
		if oauthErr := query.Get("error"); oauthErr != "" {
			description := query.Get("error_description")
			if description == "" {
				description = oauthErr
			}
			return "", fmt.Errorf("authorization failed: %s", description)
		}
		if state := query.Get("state"); state != "" && expectedState != "" && state != expectedState {
			return "", errors.New("authorization state mismatch; start the login flow again")
		}
		if code := query.Get("code"); code != "" {
			return code, nil
		}
		return "", errors.New("callback URL does not contain a code parameter")
	}
	return value, nil
}

type CallbackResult struct {
	Code string
	Err  error
}

// CallbackServer listens on 127.0.0.1:1455 for the OAuth redirect callback.
type CallbackServer struct {
	listener net.Listener
	server   *http.Server
	Results  chan CallbackResult
}

func StartCallbackServer(addr, expectedState string) (*CallbackServer, error) {
	if addr == "" {
		addr = CallbackAddr
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	results := make(chan CallbackResult, 1)
	mux := http.NewServeMux()
	mux.HandleFunc(CallbackPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if oauthErr := q.Get("error"); oauthErr != "" {
			desc := q.Get("error_description")
			if desc == "" {
				desc = oauthErr
			}
			select {
			case results <- CallbackResult{Err: fmt.Errorf("authorization failed: %s", desc)}:
			default:
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, "<html><body><h2>Sign-in failed</h2><p>%s</p><p>You may close this tab.</p></body></html>", html.EscapeString(desc))
			return
		}
		code := q.Get("code")
		state := q.Get("state")
		if expectedState != "" && state != expectedState {
			select {
			case results <- CallbackResult{Err: errors.New("authorization state mismatch")}:
			default:
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "<html><body><h2>State mismatch</h2><p>Please retry login from codex-auth.</p></body></html>")
			return
		}
		if code == "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "<html><body><h2>Missing code</h2><p>Callback URL did not contain an authorization code.</p></body></html>")
			return
		}
		select {
		case results <- CallbackResult{Code: code}:
		default:
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><body><h2>Signed in to Codex</h2><p>Authentication succeeded. You can close this window and return to your terminal.</p></body></html>")
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	cs := &CallbackServer{
		listener: ln,
		server:   srv,
		Results:  results,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return cs, nil
}

func (c *CallbackServer) RedirectURI() string {
	if c == nil || c.listener == nil {
		return DefaultCallback
	}
	return "http://" + c.listener.Addr().String() + CallbackPath
}

func (c *CallbackServer) Close() {
	if c == nil || c.server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = c.server.Shutdown(ctx)
}

func Exchange(ctx context.Context, code, verifier, redirectURI string) (*TokenResponse, error) {
	if redirectURI == "" {
		redirectURI = DefaultCallback
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", ClientID)
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	form.Set("redirect_uri", redirectURI)
	return requestToken(ctx, form, "token exchange")
}

func Refresh(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return nil, errors.New("refresh token is empty")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", ClientID)
	form.Set("refresh_token", refreshToken)
	resp, err := requestToken(ctx, form, "token refresh")
	if err != nil {
		return nil, err
	}
	if resp.RefreshToken == "" {
		resp.RefreshToken = refreshToken
	}
	return resp, nil
}

func AuthFileFromResponse(resp *TokenResponse, now time.Time) codex.AuthFile {
	accountID := ""
	if claims, err := codex.ParseJWTClaims(resp.IDToken); err == nil && claims.AccountID != "" {
		accountID = claims.AccountID
	}
	if accountID == "" {
		if claims, err := codex.ParseJWTClaims(resp.AccessToken); err == nil && claims.AccountID != "" {
			accountID = claims.AccountID
		}
	}
	return codex.AuthFile{
		AuthMode: codex.AuthModeChatGPT,
		Tokens: &codex.TokenPair{
			IDToken:      resp.IDToken,
			AccessToken:  resp.AccessToken,
			RefreshToken: resp.RefreshToken,
			AccountID:    accountID,
			OAuthProvenance: &codex.OAuthProvenance{
				Issuer:   DefaultIssuer,
				ClientID: ClientID,
			},
		},
		LastRefresh: now.UTC().Format(time.RFC3339Nano),
	}
}

func MarshalAuthFile(af codex.AuthFile) ([]byte, error) {
	raw, err := json.MarshalIndent(af, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func requestToken(ctx context.Context, form url.Values, action string) (*TokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build %s request: %w", action, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	res, err := HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s request failed: %w", action, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", action, err)
	}

	var parsed TokenResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("%s returned HTTP %d: %s", action, res.StatusCode, strings.TrimSpace(string(body)))
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 || parsed.Error != "" {
		msg := parsed.ErrorDesc
		if msg == "" {
			msg = parsed.Error
		}
		if msg == "" {
			msg = strings.TrimSpace(string(body))
		}
		return nil, fmt.Errorf("%s failed (HTTP %d): %s", action, res.StatusCode, msg)
	}
	if parsed.AccessToken == "" {
		return nil, fmt.Errorf("%s did not return an access_token", action)
	}
	return &parsed, nil
}

func randomURLSafe(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
