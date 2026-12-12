package usage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/szxypi/codex-auth/internal/codex"
	"github.com/szxypi/codex-auth/internal/oauth"
)

const (
	DefaultEndpoint    = "https://chatgpt.com/backend-api/wham/usage"
	DefaultTTL         = 60 * time.Second
	defaultHTTPTimeout = 15 * time.Second
	maxResponseBytes   = 1 << 20
)

var (
	ErrMissingAuth     = errors.New("missing credential")
	ErrAuth            = errors.New("authentication failed")
	ErrForbidden       = errors.New("quota access forbidden")
	ErrUnsupported     = errors.New("quota unsupported")
	ErrTimeout         = errors.New("quota request timed out")
	ErrNetwork         = errors.New("quota network failure")
	ErrInvalidResponse = errors.New("invalid quota response")
	ErrRefresh         = errors.New("token refresh failed")
	ErrHTTP            = errors.New("quota HTTP error")
	ErrUnavailable     = errors.New("quota provider unavailable")
)

type Window struct {
	RemainingPercent int        `json:"remaining_percent"`
	ResetsAt         *time.Time `json:"resets_at,omitempty"`
	Group            string     `json:"group,omitempty"`
}

type Snapshot struct {
	Plan      string    `json:"-"`
	FiveHour  *Window   `json:"five_hour,omitempty"`
	Weekly    *Window   `json:"weekly,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	Stale     bool      `json:"stale,omitempty"`
}

func (s Snapshot) LimitGroup() string {
	switch {
	case s.FiveHour == nil && s.Weekly == nil:
		return ""
	case s.FiveHour == nil:
		return s.Weekly.Group
	case s.Weekly == nil:
		return s.FiveHour.Group
	case s.Weekly.RemainingPercent < s.FiveHour.RemainingPercent:
		return s.Weekly.Group
	case s.FiveHour.RemainingPercent < s.Weekly.RemainingPercent:
		return s.FiveHour.Group
	case s.FiveHour.Group != "":
		return s.FiveHour.Group
	default:
		return s.Weekly.Group
	}
}

type Bucket struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	Window           string     `json:"window"`
	RemainingPercent int        `json:"remaining_percent"`
	ResetTime        *time.Time `json:"reset_time,omitempty"`
}

type Group struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Buckets     []Bucket `json:"buckets"`
}

type Credits struct {
	HasCredits          bool     `json:"has_credits"`
	Unlimited           bool     `json:"unlimited"`
	OverageLimitReached bool     `json:"overage_limit_reached"`
	Balance             *float64 `json:"balance,omitempty"`
}

type Groups struct {
	Plan        string    `json:"plan,omitempty"`
	Description string    `json:"description,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
	Groups      []Group   `json:"groups"`
	Credits     *Credits  `json:"credits,omitempty"`
}

type Full struct {
	Snapshot Snapshot
	Groups   Groups
	Err      error
}

type Provider interface {
	Fetch(ctx context.Context, key string, token *codex.AuthFile) (Snapshot, error)
}

type FullProvider interface {
	FetchFull(ctx context.Context, key string, token *codex.AuthFile) (Full, error)
}

type GroupsProvider interface {
	FetchGroups(ctx context.Context, token *codex.AuthFile) (Groups, error)
}

type Client struct {
	Endpoint     string
	UserAgent    string
	HTTPClient   *http.Client
	Now          func() time.Time
	RefreshToken func(ctx context.Context, refreshToken string) (string, error)
}

func NewClient(version string) *Client {
	return &Client{
		Endpoint:   DefaultEndpoint,
		UserAgent:  DefaultUserAgent(version),
		HTTPClient: &http.Client{Timeout: defaultHTTPTimeout},
		Now:        time.Now,
	}
}

func DefaultUserAgent(version string) string {
	client := "codex-auth"
	if version != "" {
		client += "/" + version
	}
	return fmt.Sprintf("codex-cli/0.177.3 (%s; %s; %s)", client, runtime.GOOS, runtime.GOARCH)
}

func (c *Client) Fetch(ctx context.Context, _ string, token *codex.AuthFile) (Snapshot, error) {
	full, err := c.FetchFull(ctx, "", token)
	if err != nil {
		return Snapshot{}, err
	}
	return full.Snapshot, full.Err
}

func (c *Client) FetchGroups(ctx context.Context, token *codex.AuthFile) (Groups, error) {
	full, err := c.FetchFull(ctx, "", token)
	if err != nil {
		return Groups{}, err
	}
	if full.Err != nil {
		return Groups{}, full.Err
	}
	return full.Groups, nil
}

func (c *Client) FetchFull(ctx context.Context, _ string, token *codex.AuthFile) (Full, error) {
	if token == nil {
		return Full{}, ErrMissingAuth
	}
	if token.IsAPIKey() {
		return Full{}, ErrUnsupported
	}
	accessToken, refreshed, err := c.accessToken(ctx, token)
	if err != nil {
		return Full{}, err
	}
	accountID := token.AccountID()

	rawBody, status, err := c.get(ctx, accessToken, accountID)
	if err == nil && status == http.StatusUnauthorized && !refreshed && token.HasRefreshToken() {
		if newTok, rErr := c.refresh(ctx, token.RefreshToken()); rErr == nil {
			rawBody, status, err = c.get(ctx, newTok, accountID)
		}
	}
	if err != nil {
		return Full{}, err
	}
	if status < http.StatusOK || status > 299 {
		return Full{}, statusError(status)
	}

	var resp whamUsageResponse
	if err := json.Unmarshal(rawBody, &resp); err != nil {
		return Full{}, fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}
	now := c.now().UTC()
	return buildFull(resp, token, now), nil
}

func (c *Client) accessToken(ctx context.Context, token *codex.AuthFile) (string, bool, error) {
	access := token.AccessToken()
	if access == "" {
		if !token.HasRefreshToken() {
			return "", false, ErrMissingAuth
		}
		refreshed, err := c.refresh(ctx, token.RefreshToken())
		return refreshed, true, err
	}
	if token.Expired(c.now()) {
		if !token.HasRefreshToken() {
			return "", false, ErrAuth
		}
		refreshed, err := c.refresh(ctx, token.RefreshToken())
		return refreshed, true, err
	}
	return access, false, nil
}

func (c *Client) refresh(ctx context.Context, refreshToken string) (string, error) {
	if c.RefreshToken != nil {
		tok, err := c.RefreshToken(ctx, refreshToken)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrRefresh, err)
		}
		if strings.TrimSpace(tok) == "" {
			return "", fmt.Errorf("%w: empty access token", ErrRefresh)
		}
		return tok, nil
	}
	resp, err := oauth.Refresh(ctx, refreshToken)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrRefresh, err)
	}
	return resp.AccessToken, nil
}

func (c *Client) get(ctx context.Context, accessToken, accountID string) ([]byte, int, error) {
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrNetwork, err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	if strings.TrimSpace(accountID) != "" {
		req.Header.Set("ChatGPT-Account-Id", strings.TrimSpace(accountID))
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, 0, classifyNetErr(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
	if err != nil {
		return nil, res.StatusCode, fmt.Errorf("%w: %v", ErrNetwork, err)
	}
	return body, res.StatusCode, nil
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

type whamRateWindow struct {
	UsedPercent        float64 `json:"used_percent"`
	LimitWindowSeconds int64   `json:"limit_window_seconds"`
	ResetAfterSeconds  int64   `json:"reset_after_seconds"`
	ResetAt            int64   `json:"reset_at"`
}

type whamRateLimit struct {
	Allowed         bool            `json:"allowed"`
	LimitReached    bool            `json:"limit_reached"`
	PrimaryWindow   *whamRateWindow `json:"primary_window"`
	SecondaryWindow *whamRateWindow `json:"secondary_window"`
}

type whamAdditionalRateLimit struct {
	LimitName      string         `json:"limit_name"`
	MeteredFeature string         `json:"metered_feature"`
	RateLimit      *whamRateLimit `json:"rate_limit"`
}

type whamUsageResponse struct {
	PlanType            string                    `json:"plan_type"`
	RateLimit           *whamRateLimit            `json:"rate_limit"`
	CodeReviewRateLimit *whamRateLimit            `json:"code_review_rate_limit"`
	AdditionalLimits    []whamAdditionalRateLimit `json:"additional_rate_limits"`
	Credits             *Credits                  `json:"credits"`
}

func buildFull(resp whamUsageResponse, token *codex.AuthFile, now time.Time) Full {
	planType := strings.TrimSpace(resp.PlanType)
	if planType == "" && token != nil {
		planType = token.PlanType()
	}
	plan := codex.FormatPlanLabel(planType)

	groups := make([]Group, 0, 2+len(resp.AdditionalLimits))
	if g, ok := groupFromRateLimit("Codex", "Primary ChatGPT / Codex rate limit", resp.RateLimit); ok {
		groups = append(groups, g)
	}
	if g, ok := groupFromRateLimit("Code Review", "Codex code review rate limit", resp.CodeReviewRateLimit); ok {
		groups = append(groups, g)
	}
	for _, extra := range resp.AdditionalLimits {
		name := strings.TrimSpace(extra.LimitName)
		if name == "" {
			name = strings.TrimSpace(extra.MeteredFeature)
		}
		if name == "" {
			name = "Additional"
		}
		if g, ok := groupFromRateLimit(name, strings.TrimSpace(extra.MeteredFeature), extra.RateLimit); ok {
			groups = append(groups, g)
		}
	}

	snapshot := Snapshot{
		Plan:      plan,
		UpdatedAt: now,
	}
	// Primary summary columns use the Codex primary group if present, or lowest across groups.
	for _, g := range groups {
		for _, b := range g.Buckets {
			win := &Window{
				RemainingPercent: b.RemainingPercent,
				ResetsAt:         b.ResetTime,
				Group:            g.Name,
			}
			switch b.Window {
			case "5h":
				if snapshot.FiveHour == nil || win.RemainingPercent < snapshot.FiveHour.RemainingPercent {
					snapshot.FiveHour = win
				}
			case "weekly":
				if snapshot.Weekly == nil || win.RemainingPercent < snapshot.Weekly.RemainingPercent {
					snapshot.Weekly = win
				}
			}
		}
	}

	return Full{
		Snapshot: snapshot,
		Groups: Groups{
			Plan:      plan,
			UpdatedAt: now,
			Groups:    groups,
			Credits:   resp.Credits,
		},
	}
}

func groupFromRateLimit(name, desc string, rl *whamRateLimit) (Group, bool) {
	if rl == nil {
		return Group{}, false
	}
	var buckets []Bucket
	if b, ok := bucketFromWindow("5h", "5-hour", rl.PrimaryWindow, rl.LimitReached); ok {
		buckets = append(buckets, b)
	}
	if b, ok := bucketFromWindow("weekly", "Weekly", rl.SecondaryWindow, rl.LimitReached); ok {
		buckets = append(buckets, b)
	}
	if len(buckets) == 0 {
		return Group{}, false
	}
	return Group{
		Name:        name,
		Description: desc,
		Buckets:     buckets,
	}, true
}

func bucketFromWindow(defaultKind, defaultName string, w *whamRateWindow, limitReached bool) (Bucket, bool) {
	if w == nil {
		return Bucket{}, false
	}
	kind := defaultKind
	name := defaultName
	if w.LimitWindowSeconds >= 500000 {
		kind = "weekly"
		name = "Weekly"
	} else if w.LimitWindowSeconds > 0 && w.LimitWindowSeconds <= 21600 {
		kind = "5h"
		name = "5-hour"
	}
	rem := 100 - int(math.Round(w.UsedPercent))
	if rem < 0 {
		rem = 0
	}
	if rem > 100 {
		rem = 100
	}
	if limitReached && rem > 0 && w.UsedPercent >= 100 {
		rem = 0
	}
	var resetAt *time.Time
	if w.ResetAt > 0 {
		t := time.Unix(w.ResetAt, 0).UTC()
		resetAt = &t
	}
	return Bucket{
		ID:               kind,
		Name:             name,
		Window:           kind,
		RemainingPercent: rem,
		ResetTime:        resetAt,
	}, true
}

func classifyNetErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	}
	return fmt.Errorf("%w: %v", ErrNetwork, err)
}

func statusError(status int) error {
	switch status {
	case http.StatusUnauthorized:
		return ErrAuth
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusNotFound:
		return ErrUnsupported
	default:
		return fmt.Errorf("%w: %d", ErrHTTP, status)
	}
}

func ShortError(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrMissingAuth):
		return "missing_auth"
	case errors.Is(err, ErrAuth):
		return "auth"
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	case errors.Is(err, ErrUnsupported):
		return "unsupported"
	case errors.Is(err, ErrTimeout):
		return "timeout"
	case errors.Is(err, ErrNetwork):
		return "network"
	case errors.Is(err, ErrInvalidResponse):
		return "invalid_response"
	case errors.Is(err, ErrRefresh):
		return "refresh_failed"
	case errors.Is(err, ErrUnavailable):
		return "unavailable"
	default:
		msg := err.Error()
		if strings.Contains(msg, "quota HTTP error:") {
			parts := strings.Split(msg, ":")
			code := strings.TrimSpace(parts[len(parts)-1])
			if code != "" {
				return "http_" + code
			}
		}
		return "error"
	}
}

type cachedEntry struct {
	full    Full
	fetched time.Time
}

type Cache struct {
	Inner FullProvider
	TTL   time.Duration
	Now   func() time.Time

	mu      sync.Mutex
	entries map[string]cachedEntry
}

func NewCache(inner FullProvider) *Cache {
	return &Cache{
		Inner:   inner,
		TTL:     DefaultTTL,
		Now:     time.Now,
		entries: make(map[string]cachedEntry),
	}
}

func (c *Cache) SetTTL(ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ttl <= 0 {
		c.TTL = DefaultTTL
	} else {
		c.TTL = ttl
	}
}

func (c *Cache) Fetch(ctx context.Context, key string, token *codex.AuthFile) (Snapshot, error) {
	full, err := c.FetchFull(ctx, key, token)
	if err != nil {
		return Snapshot{}, err
	}
	return full.Snapshot, full.Err
}

func (c *Cache) FetchFull(ctx context.Context, key string, token *codex.AuthFile) (Full, error) {
	if c.Inner == nil {
		return Full{}, ErrUnavailable
	}
	now := c.now()
	c.mu.Lock()
	entry, ok := c.entries[key]
	ttl := c.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ok && key != "" && now.Sub(entry.fetched) < ttl {
		c.mu.Unlock()
		return entry.full, nil
	}
	c.mu.Unlock()

	full, err := c.Inner.FetchFull(ctx, key, token)
	if err != nil {
		if ok && key != "" {
			stale := entry.full
			stale.Snapshot.Stale = true
			stale.Err = err
			return stale, nil
		}
		return Full{}, err
	}
	if key != "" {
		c.mu.Lock()
		c.entries[key] = cachedEntry{full: full, fetched: now}
		c.mu.Unlock()
	}
	return full, nil
}

func (c *Cache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}
