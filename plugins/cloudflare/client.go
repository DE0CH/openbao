// Copyright (c) OpenBao Contributors
// SPDX-License-Identifier: MPL-2.0

package main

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

const defaultCloudflareBaseURL = "https://api.cloudflare.com/client/v4"

// CloudflareClient is a minimal stdlib client for Cloudflare's Account Owned
// API Tokens endpoints.
type CloudflareClient struct {
	baseURL    string
	apiToken   string
	httpClient *http.Client
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
}

type cfEnvelope[T any] struct {
	Success    bool          `json:"success"`
	Errors     []cfError     `json:"errors"`
	Result     T             `json:"result"`
	ResultInfo *cfResultInfo `json:"result_info,omitempty"`
}

type CreateTokenRequest struct {
	Name      string        `json:"name"`
	Policies  []TokenPolicy `json:"policies"`
	ExpiresOn string        `json:"expires_on"`
}

type CreatedToken struct {
	ID        string `json:"id"`
	Value     string `json:"value"`
	ExpiresOn string `json:"expires_on"`
}

func NewCloudflareClient(baseURL, apiToken string, httpClient *http.Client) *CloudflareClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultCloudflareBaseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &CloudflareClient{
		baseURL:    baseURL,
		apiToken:   apiToken,
		httpClient: httpClient,
	}
}

func formatCFErrors(status int, errs []cfError, raw []byte) error {
	if len(errs) > 0 {
		parts := make([]string, 0, len(errs))
		for _, e := range errs {
			parts = append(parts, fmt.Sprintf("%d: %s", e.Code, e.Message))
		}
		return fmt.Errorf("cloudflare API error (HTTP %d): %s", status, strings.Join(parts, "; "))
	}
	snippet := strings.TrimSpace(string(raw))
	if len(snippet) > 256 {
		snippet = snippet[:256]
	}
	return fmt.Errorf("cloudflare API error (HTTP %d): %s", status, snippet)
}

func (c *CloudflareClient) doJSON(ctx context.Context, method, path string, reqBody any) (int, []byte, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("User-Agent", "openbao-plugin-secrets-cloudflare/0.1")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("cloudflare request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read response: %w", err)
	}
	return resp.StatusCode, raw, nil
}

// ListPermissionGroups lists all permission groups available to the account.
func (c *CloudflareClient) ListPermissionGroups(ctx context.Context, accountID string) ([]PermissionGroup, error) {
	var all []PermissionGroup
	for page := 1; page <= 20; page++ {
		path := fmt.Sprintf("/accounts/%s/tokens/permission_groups?per_page=1000&page=%d", url.PathEscape(accountID), page)
		status, raw, err := c.doJSON(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		var env cfEnvelope[[]PermissionGroup]
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, formatCFErrors(status, nil, raw)
		}
		if status >= 400 || !env.Success {
			return nil, formatCFErrors(status, env.Errors, raw)
		}
		all = append(all, env.Result...)
		if env.ResultInfo == nil || env.ResultInfo.TotalPages <= page {
			break
		}
	}
	return all, nil
}

// ListZones lists all zones belonging to accountID.
func (c *CloudflareClient) ListZones(ctx context.Context, accountID string) ([]Zone, error) {
	var all []Zone
	for page := 1; page <= 20; page++ {
		path := fmt.Sprintf("/zones?account.id=%s&per_page=50&page=%d", url.QueryEscape(accountID), page)
		status, raw, err := c.doJSON(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		var env cfEnvelope[[]Zone]
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, formatCFErrors(status, nil, raw)
		}
		if status >= 400 || !env.Success {
			return nil, formatCFErrors(status, env.Errors, raw)
		}
		all = append(all, env.Result...)
		if env.ResultInfo == nil || env.ResultInfo.TotalPages <= page {
			break
		}
	}
	return all, nil
}

// CreateAccountToken creates a scoped Account Owned API Token.
func (c *CloudflareClient) CreateAccountToken(ctx context.Context, accountID string, body CreateTokenRequest) (*CreatedToken, error) {
	path := fmt.Sprintf("/accounts/%s/tokens", url.PathEscape(accountID))
	status, raw, err := c.doJSON(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}
	var env cfEnvelope[CreatedToken]
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, formatCFErrors(status, nil, raw)
	}
	if status >= 400 || !env.Success {
		return nil, formatCFErrors(status, env.Errors, raw)
	}
	if env.Result.ID == "" || env.Result.Value == "" {
		return nil, fmt.Errorf("cloudflare returned incomplete token response (missing id or value)")
	}
	return &env.Result, nil
}

// DeleteAccountToken revokes a previously minted Account Owned API Token.
// A 404 response is treated as success so lease revocation is idempotent.
func (c *CloudflareClient) DeleteAccountToken(ctx context.Context, accountID, tokenID string) error {
	path := fmt.Sprintf("/accounts/%s/tokens/%s", url.PathEscape(accountID), url.PathEscape(tokenID))
	status, raw, err := c.doJSON(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		return nil
	}
	var env cfEnvelope[json.RawMessage]
	if err := json.Unmarshal(raw, &env); err != nil {
		return formatCFErrors(status, nil, raw)
	}
	if status >= 400 || !env.Success {
		for _, e := range env.Errors {
			if e.Code == 7003 || e.Code == 1000 && strings.Contains(strings.ToLower(e.Message), "not found") {
				return nil
			}
		}
		return formatCFErrors(status, env.Errors, raw)
	}
	return nil
}
