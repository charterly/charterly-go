package charterly

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const APIVersion = "2026-05-25"

type Client struct {
	baseURL    string
	apiKey     string
	accountID  string
	httpClient *http.Client
	resolver   DNSResolver
	cache      *Cache
	failClosed bool
	now        func() time.Time
}

type Option func(*Client)

func WithHTTPClient(client *http.Client) Option {
	return func(c *Client) {
		c.httpClient = client
	}
}

func WithDNSResolver(resolver DNSResolver) Option {
	return func(c *Client) {
		c.resolver = resolver
	}
}

func WithAccountID(accountID string) Option {
	return func(c *Client) {
		c.accountID = accountID
	}
}

func WithFailClosed(enabled bool) Option {
	return func(c *Client) {
		c.failClosed = enabled
	}
}

func NewClient(apiKey string, opts ...Option) *Client {
	c := &Client{
		baseURL:    "https://api.charterly.dev",
		apiKey:     apiKey,
		httpClient: http.DefaultClient,
		resolver:   net.DefaultResolver,
		cache:      NewCache(),
		now:        time.Now,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

type DNSResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type Cache struct {
	mu      sync.RWMutex
	records map[string]cachedRecord
}

type cachedRecord struct {
	value     CheckResult
	expiresAt time.Time
}

func NewCache() *Cache {
	return &Cache{records: make(map[string]cachedRecord)}
}

type CheckParams struct {
	OrgID   string
	Feature string
	UserID  string
}

type CheckResult struct {
	Entitled     bool        `json:"entitled"`
	Value        any         `json:"value"`
	Source       string      `json:"source"`
	Plan         *string     `json:"plan"`
	FlagOverride bool        `json:"flag_override"`
	Usage        *Usage      `json:"usage"`
	Stale        bool        `json:"stale"`
	Trace        []TraceStep `json:"trace"`
}

type Usage struct {
	Current   float64 `json:"current"`
	Limit     float64 `json:"limit"`
	Remaining float64 `json:"remaining"`
	ResetAt   *string `json:"reset_at"`
	PctUsed   float64 `json:"pct_used"`
}

type TraceStep struct {
	Source  string `json:"source"`
	Matched bool   `json:"matched"`
	Value   any    `json:"value,omitempty"`
	Reason  string `json:"reason"`
}

func (c *Client) Check(ctx context.Context, params CheckParams) (CheckResult, error) {
	if params.OrgID == "" || params.Feature == "" {
		return CheckResult{}, errors.New("org id and feature are required")
	}
	result, err := c.checkFast(ctx, params)
	if err == nil {
		c.cache.set(params.OrgID, params.Feature, result, c.now().Add(60*time.Second))
		return result, nil
	}
	if cached, ok := c.cache.get(params.OrgID, params.Feature, c.now()); ok {
		cached.Stale = true
		return cached, nil
	}
	if slow, slowErr := c.checkSlow(ctx, params); slowErr == nil {
		c.cache.set(params.OrgID, params.Feature, slow, c.now().Add(60*time.Second))
		return slow, nil
	}
	if c.failClosed {
		return CheckResult{Entitled: false, Source: "default", Stale: true}, err
	}
	return CheckResult{Entitled: true, Source: "fail_open", Stale: true}, nil
}

func (c *Client) ReportUsage(ctx context.Context, orgID, feature string, delta float64, idempotencyKey string) error {
	body := map[string]any{
		"organization_id": orgID,
		"feature_key":     feature,
		"delta":           delta,
		"idempotency_key": idempotencyKey,
	}
	_, err := c.do(ctx, http.MethodPost, "/v1/usage/events", body)
	return err
}

func (c *Client) checkFast(ctx context.Context, params CheckParams) (CheckResult, error) {
	q := url.Values{}
	q.Set("org_id", params.OrgID)
	q.Set("feature", params.Feature)
	if params.UserID != "" {
		q.Set("user_id", params.UserID)
	}
	body, err := c.do(ctx, http.MethodGet, "/v1/entitlements/check?"+q.Encode(), nil)
	if err != nil {
		return CheckResult{}, err
	}
	var result CheckResult
	if err := json.Unmarshal(body, &result); err != nil {
		return CheckResult{}, err
	}
	return result, nil
}

func (c *Client) checkSlow(ctx context.Context, params CheckParams) (CheckResult, error) {
	if c.accountID == "" {
		return CheckResult{}, errors.New("account id required for DNS slow channel")
	}
	records, err := c.resolver.LookupTXT(ctx, c.orgRecordName(params.OrgID))
	if err != nil {
		return CheckResult{}, err
	}
	plan := ""
	for _, record := range records {
		for _, part := range strings.Split(record, ";") {
			if strings.HasPrefix(part, "p=") {
				plan = strings.TrimPrefix(part, "p=")
			}
		}
	}
	if plan == "" {
		return CheckResult{}, errors.New("dns record missing plan")
	}
	return CheckResult{Entitled: true, Source: "dns", Plan: &plan, Stale: true, Trace: []TraceStep{{Source: "plan", Matched: true, Reason: "resolved from DNS slow channel"}}}, nil
}

func (c *Client) orgRecordName(orgID string) string {
	sum := sha256.Sum256([]byte(c.accountID + "\x00" + orgID + "\x00"))
	return hex.EncodeToString(sum[:])[:32] + ".r.charterly.dev"
}

func (c *Client) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Charterly-Version", APIVersion)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("charterly: %s: %s", resp.Status, string(b))
	}
	return b, nil
}

func (c *Cache) set(orgID, feature string, result CheckResult, expiresAt time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records[orgID+"\x00"+feature] = cachedRecord{value: result, expiresAt: expiresAt}
}

func (c *Cache) get(orgID, feature string, now time.Time) (CheckResult, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	record, ok := c.records[orgID+"\x00"+feature]
	if !ok || record.expiresAt.Before(now) {
		return CheckResult{}, false
	}
	return record.value, true
}

func ConstructWebhookEvent(payload []byte, signature, secret string, tolerance time.Duration) error {
	parts := strings.Split(signature, ",")
	var timestamp, sig string
	for _, part := range parts {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			timestamp = v
		case "v1":
			sig = v
		}
	}
	if timestamp == "" || sig == "" {
		return errors.New("missing webhook signature fields")
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return err
	}
	if tolerance > 0 && time.Since(time.Unix(ts, 0)) > tolerance {
		return errors.New("webhook signature timestamp outside tolerance")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return errors.New("invalid webhook signature")
	}
	return nil
}
