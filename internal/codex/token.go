package codex

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	AuthModeChatGPT = "chatgpt"
	AuthModeAPIKey  = "apikey"
)

// AuthFile mirrors $CODEX_HOME/auth.json written by Codex CLI.
type AuthFile struct {
	AuthMode     string     `json:"auth_mode,omitempty"`
	OpenAIAPIKey *string    `json:"OPENAI_API_KEY"`
	Tokens       *TokenPair `json:"tokens,omitempty"`
	LastRefresh  string     `json:"last_refresh,omitempty"`
}

type TokenPair struct {
	IDToken         string           `json:"id_token,omitempty"`
	AccessToken     string           `json:"access_token,omitempty"`
	RefreshToken    string           `json:"refresh_token,omitempty"`
	AccountID       string           `json:"account_id,omitempty"`
	LoginOwnerID    string           `json:"login_owner_id,omitempty"`
	OAuthProvenance *OAuthProvenance `json:"oauth_provenance,omitempty"`
}

type OAuthProvenance struct {
	Issuer   string `json:"issuer,omitempty"`
	ClientID string `json:"client_id,omitempty"`
}

type Organization struct {
	ID        string `json:"id"`
	Title     string `json:"title,omitempty"`
	Role      string `json:"role,omitempty"`
	IsDefault bool   `json:"is_default,omitempty"`
}

// Claims holds non-sensitive identity/session metadata extracted from OpenAI
// id_token or access_token JWT payloads (signatures are not verified locally).
type Claims struct {
	Issuer        string
	Audience      []string
	Email         string
	EmailVerified bool
	Name          string
	Subject       string
	UserID        string
	AccountID     string
	PlanType      string
	Organizations []Organization
	ExpiresAt     int64
	IssuedAt      int64
}

func ParseAuthFile(raw []byte) (*AuthFile, error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, errors.New("empty credential document")
	}
	var af AuthFile
	if err := json.Unmarshal(raw, &af); err != nil {
		return nil, fmt.Errorf("invalid credential JSON: %w", err)
	}
	apiKey := af.APIKey()
	hasTokens := af.Tokens != nil && (strings.TrimSpace(af.Tokens.AccessToken) != "" || strings.TrimSpace(af.Tokens.RefreshToken) != "")
	if apiKey == "" && !hasTokens {
		return nil, errors.New("credential document has neither OPENAI_API_KEY nor ChatGPT tokens")
	}
	if af.AuthMode == "" {
		if hasTokens {
			af.AuthMode = AuthModeChatGPT
		} else if apiKey != "" {
			af.AuthMode = AuthModeAPIKey
		}
	}
	return &af, nil
}

func (a *AuthFile) APIKey() string {
	if a == nil || a.OpenAIAPIKey == nil {
		return ""
	}
	return strings.TrimSpace(*a.OpenAIAPIKey)
}

func (a *AuthFile) IsAPIKey() bool {
	if a == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(a.AuthMode), AuthModeAPIKey) {
		return a.APIKey() != ""
	}
	return a.APIKey() != "" && (a.Tokens == nil || (strings.TrimSpace(a.Tokens.AccessToken) == "" && strings.TrimSpace(a.Tokens.RefreshToken) == ""))
}

func (a *AuthFile) EffectiveAuthMode() string {
	if a == nil {
		return ""
	}
	if a.IsAPIKey() {
		return AuthModeAPIKey
	}
	if mode := strings.TrimSpace(a.AuthMode); mode != "" {
		return strings.ToLower(mode)
	}
	if a.Tokens != nil {
		return AuthModeChatGPT
	}
	return ""
}

func (a *AuthFile) AccessToken() string {
	if a == nil || a.Tokens == nil {
		return ""
	}
	return strings.TrimSpace(a.Tokens.AccessToken)
}

func (a *AuthFile) RefreshToken() string {
	if a == nil || a.Tokens == nil {
		return ""
	}
	return strings.TrimSpace(a.Tokens.RefreshToken)
}

func (a *AuthFile) HasRefreshToken() bool {
	return a.RefreshToken() != ""
}

// Claims merges non-empty metadata from id_token first, then access_token.
// Expiry comes from access_token when available because access_token governs API access.
func (a *AuthFile) Claims() (Claims, error) {
	if a == nil || a.Tokens == nil {
		return Claims{}, errors.New("no OAuth tokens")
	}
	var idClaims, accessClaims Claims
	var idErr, accessErr error
	if strings.TrimSpace(a.Tokens.IDToken) != "" {
		idClaims, idErr = ParseJWTClaims(a.Tokens.IDToken)
	} else {
		idErr = errors.New("missing id_token")
	}
	if strings.TrimSpace(a.Tokens.AccessToken) != "" {
		accessClaims, accessErr = ParseJWTClaims(a.Tokens.AccessToken)
	} else {
		accessErr = errors.New("missing access_token")
	}
	if idErr != nil && accessErr != nil {
		return Claims{}, idErr
	}
	merged := idClaims
	if merged.Issuer == "" {
		merged.Issuer = accessClaims.Issuer
	}
	if len(merged.Audience) == 0 {
		merged.Audience = accessClaims.Audience
	}
	if merged.Email == "" {
		merged.Email = accessClaims.Email
	}
	if !merged.EmailVerified {
		merged.EmailVerified = accessClaims.EmailVerified
	}
	if merged.Name == "" {
		merged.Name = accessClaims.Name
	}
	if merged.Subject == "" {
		merged.Subject = accessClaims.Subject
	}
	if merged.UserID == "" {
		merged.UserID = accessClaims.UserID
	}
	if merged.AccountID == "" {
		merged.AccountID = accessClaims.AccountID
	}
	if strings.TrimSpace(a.Tokens.AccountID) != "" {
		merged.AccountID = strings.TrimSpace(a.Tokens.AccountID)
	}
	if merged.PlanType == "" {
		merged.PlanType = accessClaims.PlanType
	}
	if len(merged.Organizations) == 0 {
		merged.Organizations = accessClaims.Organizations
	}
	if accessClaims.ExpiresAt > 0 {
		merged.ExpiresAt = accessClaims.ExpiresAt
		merged.IssuedAt = accessClaims.IssuedAt
	}
	return merged, nil
}

func (a *AuthFile) Email() string {
	claims, err := a.Claims()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(claims.Email)
}

func (a *AuthFile) Subject() string {
	claims, err := a.Claims()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(claims.Subject)
}

func (a *AuthFile) AccountID() string {
	if a == nil || a.Tokens == nil {
		return ""
	}
	if id := strings.TrimSpace(a.Tokens.AccountID); id != "" {
		return id
	}
	claims, err := a.Claims()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(claims.AccountID)
}

func (a *AuthFile) PlanType() string {
	claims, err := a.Claims()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(claims.PlanType)
}

func (a *AuthFile) OrgTitle() string {
	claims, err := a.Claims()
	if err != nil {
		return ""
	}
	accountID := a.AccountID()
	for _, org := range claims.Organizations {
		if accountID != "" && strings.EqualFold(org.ID, accountID) && strings.TrimSpace(org.Title) != "" {
			return strings.TrimSpace(org.Title)
		}
	}
	for _, org := range claims.Organizations {
		if org.IsDefault && strings.TrimSpace(org.Title) != "" {
			return strings.TrimSpace(org.Title)
		}
	}
	return ""
}

func (a *AuthFile) ExpiryTime() (time.Time, bool) {
	if a == nil || a.IsAPIKey() || a.Tokens == nil {
		return time.Time{}, false
	}
	if strings.TrimSpace(a.Tokens.AccessToken) != "" {
		if claims, err := ParseJWTClaims(a.Tokens.AccessToken); err == nil && claims.ExpiresAt > 0 {
			return time.Unix(claims.ExpiresAt, 0).UTC(), true
		}
	}
	if strings.TrimSpace(a.Tokens.IDToken) != "" {
		if claims, err := ParseJWTClaims(a.Tokens.IDToken); err == nil && claims.ExpiresAt > 0 {
			return time.Unix(claims.ExpiresAt, 0).UTC(), true
		}
	}
	return time.Time{}, false
}

func (a *AuthFile) Expired(now time.Time) bool {
	if a.IsAPIKey() {
		return false
	}
	expiry, ok := a.ExpiryTime()
	return ok && !expiry.After(now)
}

func (a *AuthFile) LastRefreshTime() (time.Time, bool) {
	value := strings.TrimSpace(a.LastRefresh)
	if value == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

// Fingerprint identifies the credential by its long-lived secret (refresh token
// or API key, falling back to access token).
func (a *AuthFile) Fingerprint() string {
	if a == nil {
		return ""
	}
	secret := a.APIKey()
	if secret == "" && a.Tokens != nil {
		secret = strings.TrimSpace(a.Tokens.RefreshToken)
		if secret == "" {
			secret = strings.TrimSpace(a.Tokens.AccessToken)
		}
	}
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:16]
}

// KeyPreview returns a masked display string for API key accounts without
// exposing the full secret.
func (a *AuthFile) KeyPreview() string {
	key := a.APIKey()
	if key == "" {
		return ""
	}
	if len(key) <= 10 {
		return "sk-***"
	}
	return key[:7] + "..." + key[len(key)-4:]
}

func FormatPlanLabel(planType string) string {
	switch strings.ToLower(strings.TrimSpace(planType)) {
	case "":
		return ""
	case "free":
		return "Free"
	case "plus":
		return "Plus"
	case "pro":
		return "Pro"
	case "team":
		return "Team"
	case "enterprise":
		return "Enterprise"
	case "edu":
		return "Edu"
	case "apikey", "api_key":
		return "API Key"
	default:
		trimmed := strings.TrimSpace(planType)
		if len(trimmed) == 1 {
			return strings.ToUpper(trimmed)
		}
		return strings.ToUpper(trimmed[:1]) + trimmed[1:]
	}
}

func NewAPIKeyAuthJSON(apiKey string) ([]byte, error) {
	key := strings.TrimSpace(apiKey)
	if key == "" {
		return nil, errors.New("API key cannot be empty")
	}
	if strings.ContainsAny(key, "\r\n\t ") {
		return nil, errors.New("API key cannot contain whitespace")
	}
	doc := AuthFile{
		AuthMode:     AuthModeAPIKey,
		OpenAIAPIKey: &key,
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode auth JSON: %w", err)
	}
	return append(raw, '\n'), nil
}

func ParseJWTClaims(token string) (Claims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return Claims{}, errors.New("malformed JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("decode JWT payload: %w", err)
	}
	var raw struct {
		Issuer        string          `json:"iss"`
		Audience      json.RawMessage `json:"aud"`
		Email         string          `json:"email"`
		EmailVerified bool            `json:"email_verified"`
		Name          string          `json:"name"`
		Subject       string          `json:"sub"`
		ExpiresAt     int64           `json:"exp"`
		IssuedAt      int64           `json:"iat"`
		OpenAIAuth    *struct {
			UserID        string         `json:"user_id"`
			ChatGPTUserID string         `json:"chatgpt_user_id"`
			AccountID     string         `json:"chatgpt_account_id"`
			PlanType      string         `json:"chatgpt_plan_type"`
			Organizations []Organization `json:"organizations"`
		} `json:"https://api.openai.com/auth"`
		OpenAIProfile *struct {
			Email         string `json:"email"`
			EmailVerified bool   `json:"email_verified"`
			Name          string `json:"name"`
		} `json:"https://api.openai.com/profile"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return Claims{}, fmt.Errorf("parse JWT claims: %w", err)
	}
	audience, err := parseAudience(raw.Audience)
	if err != nil {
		return Claims{}, err
	}
	claims := Claims{
		Issuer:        raw.Issuer,
		Audience:      audience,
		Email:         raw.Email,
		EmailVerified: raw.EmailVerified,
		Name:          raw.Name,
		Subject:       raw.Subject,
		ExpiresAt:     raw.ExpiresAt,
		IssuedAt:      raw.IssuedAt,
	}
	if raw.OpenAIProfile != nil {
		if claims.Email == "" {
			claims.Email = raw.OpenAIProfile.Email
		}
		if !claims.EmailVerified {
			claims.EmailVerified = raw.OpenAIProfile.EmailVerified
		}
		if claims.Name == "" {
			claims.Name = raw.OpenAIProfile.Name
		}
	}
	if raw.OpenAIAuth != nil {
		claims.UserID = raw.OpenAIAuth.ChatGPTUserID
		if claims.UserID == "" {
			claims.UserID = raw.OpenAIAuth.UserID
		}
		claims.AccountID = raw.OpenAIAuth.AccountID
		claims.PlanType = raw.OpenAIAuth.PlanType
		claims.Organizations = raw.OpenAIAuth.Organizations
	}
	return claims, nil
}

func parseAudience(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		if single == "" {
			return nil, nil
		}
		return []string{single}, nil
	}
	var multi []string
	if err := json.Unmarshal(raw, &multi); err != nil {
		return nil, fmt.Errorf("parse JWT audience: %w", err)
	}
	return multi, nil
}
