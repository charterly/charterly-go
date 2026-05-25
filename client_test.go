package charterly

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCheckFastChannel(t *testing.T) {
	var sawVersion bool
	client := NewClient("sk_test_x", WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sawVersion = r.Header.Get("Charterly-Version") == APIVersion
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"entitled":true,"value":true,"source":"plan","trace":[]}`)),
			Request:    r,
		}, nil
	})}))
	client.baseURL = "https://api.test"
	result, err := client.Check(context.Background(), CheckParams{OrgID: "org_1", Feature: "sso"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Entitled || !sawVersion {
		t.Fatalf("unexpected result: %#v sawVersion=%v", result, sawVersion)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestWebhookSignature(t *testing.T) {
	err := ConstructWebhookEvent([]byte(`{}`), "t=1,v1=bad", "secret", 0)
	if err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("expected invalid signature, got %v", err)
	}
}
