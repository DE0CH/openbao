// Copyright (c) OpenBao Contributors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"fmt"
	"net/http"
	"sync"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	pluginVersion   = "v0.1.0"
	secretTypeToken = "cloudflare_token"
)

type cloudflareBackend struct {
	*framework.Backend

	mu         sync.RWMutex
	httpClient *http.Client
}

// Factory constructs and initializes a new Cloudflare secrets engine backend.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend()
	if conf == nil {
		return nil, fmt.Errorf("configuration passed into backend is nil")
	}
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func newBackend() *cloudflareBackend {
	b := &cloudflareBackend{}
	b.Backend = &framework.Backend{
		Help: "OpenBao secrets engine that brokers short-lived, narrowly-scoped Cloudflare Account Owned API Tokens.",
		PathsSpecial: &logical.Paths{
			SealWrapStorage: []string{
				configStoragePath,
			},
		},
		Paths: framework.PathAppend(
			[]*framework.Path{
				b.pathConfig(),
				b.pathPreset(),
				b.pathPresetList(),
				b.pathToken(),
				b.pathTokenPreset(),
			},
		),
		Secrets: []*framework.Secret{
			b.secretToken(),
		},
		BackendType:    logical.TypeLogical,
		RunningVersion: pluginVersion,
	}
	return b
}

func (b *cloudflareBackend) getClient(cfg *cloudflareConfig) *CloudflareClient {
	b.mu.RLock()
	hc := b.httpClient
	b.mu.RUnlock()
	return NewCloudflareClient(cfg.BaseURL, cfg.APIToken, hc)
}

func (b *cloudflareBackend) secretToken() *framework.Secret {
	return &framework.Secret{
		Type: secretTypeToken,
		Fields: map[string]*framework.FieldSchema{
			"token": {
				Type:        framework.TypeString,
				Description: "Short-lived Cloudflare Account Owned API Token value.",
			},
			"token_id": {
				Type:        framework.TypeString,
				Description: "Cloudflare token identifier.",
			},
		},
		Revoke: b.tokenRevoke,
	}
}

func (b *cloudflareBackend) tokenRevoke(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	tokenID, _ := req.Secret.InternalData["token_id"].(string)
	accountID, _ := req.Secret.InternalData["account_id"].(string)
	if tokenID == "" {
		return nil, nil
	}

	cfg, err := b.readConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, fmt.Errorf("cannot revoke Cloudflare token %s: backend config missing", tokenID)
	}
	if accountID == "" {
		accountID = cfg.AccountID
	}

	if err := b.getClient(cfg).DeleteAccountToken(ctx, accountID, tokenID); err != nil {
		return nil, err
	}
	return nil, nil
}
