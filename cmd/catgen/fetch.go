package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	userAgent      = "cloud-safeguard-catgen"
	requestTimeout = 30 * time.Second
	maxRetries     = 3
	concurrency    = 8
)

// Fetcher performs HTTP GETs with retries against an injectable base.
type Fetcher struct {
	Client  *http.Client
	BaseURL string // optional prefix for relative paths; empty means absolute URLs only
}

func NewFetcher(client *http.Client, baseURL string) *Fetcher {
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	return &Fetcher{Client: client, BaseURL: baseURL}
}

func (f *Fetcher) Get(ctx context.Context, url string) ([]byte, error) {
	if f.BaseURL != "" && !hasScheme(url) {
		url = f.BaseURL + url
	}
	var lastErr error
	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(attempt) * 500 * time.Millisecond
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}
		body, status, err := f.doOnce(ctx, url)
		if err != nil {
			lastErr = err
			continue
		}
		if status >= 500 {
			lastErr = fmt.Errorf("GET %s: status %d", url, status)
			continue
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("GET %s: status %d", url, status)
		}
		return body, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("GET %s: exhausted retries", url)
	}
	return nil, lastErr
}

func (f *Fetcher) doOnce(ctx context.Context, url string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

func hasScheme(url string) bool {
	for i := 0; i < len(url); i++ {
		if url[i] == ':' {
			return true
		}
		if url[i] == '/' {
			return false
		}
	}
	return false
}
