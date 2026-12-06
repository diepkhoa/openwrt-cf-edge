package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxLAPIResponseBytes = 32 << 20 // 32 MiB cap covers 50k+ CAPI decisions safely

// Client communicates with CrowdSec LAPI endpoints.
type Client interface {
	FetchStream(ctx context.Context, startup bool, scopes string) (StreamResponse, error)
	FetchDecisions(ctx context.Context, scopes string) ([]Decision, error)
	PushUsageMetrics(ctx context.Context, payload UsageMetricsPayload) error
}

// HTTPClient is a keep-alive HTTP client for CrowdSec LAPI.
type HTTPClient struct {
	baseURL    string
	apiKey     string
	userAgent  string
	httpClient *http.Client
}

// NewHTTPClient constructs a CrowdSec LAPI client with persistent connection pooling.
func NewHTTPClient(baseURL, apiKey, version string) *HTTPClient {
	ua := "cf-edge/dev"
	if v := strings.TrimSpace(version); v != "" {
		ua = "cf-edge/" + v
	}
	return &HTTPClient{
		baseURL:   strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		apiKey:    strings.TrimSpace(apiKey),
		userAgent: ua,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        8,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

// FetchStream queries GET /v1/decisions/stream.
func (c *HTTPClient) FetchStream(ctx context.Context, startup bool, scopes string) (StreamResponse, error) {
	q := url.Values{}
	if startup {
		q.Set("startup", "true")
	}
	if s := strings.TrimSpace(scopes); s != "" {
		q.Set("scopes", s)
	}
	endpoint := c.baseURL + "/v1/decisions/stream"
	if enc := q.Encode(); enc != "" {
		endpoint += "?" + enc
	}

	var out StreamResponse
	if err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &out); err != nil {
		return StreamResponse{}, err
	}
	return out, nil
}

// FetchDecisions queries GET /v1/decisions with optional comma-separated scopes.
func (c *HTTPClient) FetchDecisions(ctx context.Context, scopes string) ([]Decision, error) {
	endpoint := c.baseURL + "/v1/decisions"
	if s := strings.TrimSpace(scopes); s != "" {
		q := url.Values{}
		q.Set("scopes", s)
		endpoint += "?" + q.Encode()
	}

	var out []Decision
	if err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// PushUsageMetrics posts component metrics to POST /v1/usage-metrics.
func (c *HTTPClient) PushUsageMetrics(ctx context.Context, payload UsageMetricsPayload) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal usage metrics: %w", err)
	}
	return c.doJSON(ctx, http.MethodPost, c.baseURL+"/v1/usage-metrics", body, nil)
}

func (c *HTTPClient) doJSON(ctx context.Context, method, endpoint string, body []byte, dest any) error {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return fmt.Errorf("build lapi request: %w", err)
	}
	req.Header.Set("X-Api-Key", c.apiKey)
	req.Header.Set("User-Agent", c.userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("lapi %s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()

	respData, err := io.ReadAll(io.LimitReader(resp.Body, maxLAPIResponseBytes))
	if err != nil {
		return fmt.Errorf("read lapi response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respData))
		if len(msg) > 256 {
			msg = msg[:256]
		}
		return fmt.Errorf("lapi %s %s returned HTTP %d: %s", method, endpoint, resp.StatusCode, msg)
	}
	if dest == nil || len(bytes.TrimSpace(respData)) == 0 || bytes.Equal(bytes.TrimSpace(respData), []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(respData, dest); err != nil {
		return fmt.Errorf("decode lapi json: %w", err)
	}
	return nil
}
