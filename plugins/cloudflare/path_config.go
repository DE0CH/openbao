// Copyright (c) OpenBao Contributors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const configStoragePath = "config"

type cloudflareConfig struct {
	AccountID  string        `json:"account_id"`
	APIToken   string        `json:"api_token"`
	BaseURL    string        `json:"base_url,omitempty"`
	DefaultTTL time.Duration `json:"default_ttl,omitempty"`
	MaxTTL     time.Duration `json:"max_ttl,omitempty"`
}

func (b *cloudflareBackend) pathConfig() *framework.Path {
	return &framework.Path{
		Pattern: "config",
		Fields: map[string]*framework.FieldSchema{
			"account_id": {
				Type:        framework.TypeString,
				Description: "Cloudflare account ID that this mount is strictly confined to.",
			},
			"api_token": {
				Type:        framework.TypeString,
				Description: "Parent Cloudflare Account API Token (Account API Tokens Write+Read, Zone Read). Write-only; never returned on read.",
				DisplayAttrs: &framework.DisplayAttributes{
					Sensitive: true,
				},
			},
			"base_url": {
				Type:        framework.TypeString,
				Description: "Optional override for Cloudflare API base URL (defaults to https://api.cloudflare.com/client/v4).",
			},
			"default_ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Default minted token TTL (default 1h, max 4h).",
			},
			"max_ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Maximum minted token TTL (default 4h, hard cap 4h).",
			},
		},
		ExistenceCheck: b.configExistenceCheck,
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.pathConfigWrite},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathConfigWrite},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.pathConfigRead},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.pathConfigDelete},
		},
		HelpSynopsis: "Configure the parent Cloudflare Account API Token and account ID for this mount.",
	}
}

func (b *cloudflareBackend) configExistenceCheck(ctx context.Context, req *logical.Request, _ *framework.FieldData) (bool, error) {
	cfg, err := b.readConfig(ctx, req.Storage)
	if err != nil {
		return false, err
	}
	return cfg != nil, nil
}

func (b *cloudflareBackend) readConfig(ctx context.Context, s logical.Storage) (*cloudflareConfig, error) {
	entry, err := s.Get(ctx, configStoragePath)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}
	var cfg cloudflareConfig
	if err := entry.DecodeJSON(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (b *cloudflareBackend) pathConfigRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	cfg, err := b.readConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, nil
	}
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = defaultCloudflareBaseURL
	}
	tokenState := "<unset>"
	if cfg.APIToken != "" {
		tokenState = "<configured>"
	}
	defaultTTL := cfg.DefaultTTL
	if defaultTTL <= 0 {
		defaultTTL = DefaultTTL
	}
	maxTTL := cfg.MaxTTL
	if maxTTL <= 0 {
		maxTTL = MaxTTL
	}
	return &logical.Response{
		Data: map[string]any{
			"account_id":  cfg.AccountID,
			"api_token":   tokenState,
			"base_url":    baseURL,
			"default_ttl": int(defaultTTL.Seconds()),
			"max_ttl":     int(maxTTL.Seconds()),
		},
	}, nil
}

func (b *cloudflareBackend) pathConfigWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, err := b.readConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = &cloudflareConfig{
			DefaultTTL: DefaultTTL,
			MaxTTL:     MaxTTL,
		}
	}

	if v, ok := d.GetOk("account_id"); ok {
		cfg.AccountID = strings.TrimSpace(v.(string))
	}
	if v, ok := d.GetOk("api_token"); ok {
		cfg.APIToken = strings.TrimSpace(v.(string))
	}
	if v, ok := d.GetOk("base_url"); ok {
		cfg.BaseURL = strings.TrimSpace(v.(string))
	}
	if v, ok := d.GetOk("max_ttl"); ok {
		maxTTL := time.Duration(v.(int)) * time.Second
		if maxTTL < MinTTL || maxTTL > MaxTTL {
			return logical.ErrorResponse(fmt.Sprintf("max_ttl must be between %s and %s", MinTTL, MaxTTL)), nil
		}
		cfg.MaxTTL = maxTTL
	}
	if v, ok := d.GetOk("default_ttl"); ok {
		defaultTTL := time.Duration(v.(int)) * time.Second
		if defaultTTL < MinTTL || defaultTTL > MaxTTL {
			return logical.ErrorResponse(fmt.Sprintf("default_ttl must be between %s and %s", MinTTL, MaxTTL)), nil
		}
		cfg.DefaultTTL = defaultTTL
	}

	if cfg.AccountID == "" {
		return logical.ErrorResponse("account_id is required"), nil
	}
	if cfg.APIToken == "" {
		return logical.ErrorResponse("api_token is required"), nil
	}
	if cfg.MaxTTL <= 0 || cfg.MaxTTL > MaxTTL {
		cfg.MaxTTL = MaxTTL
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = DefaultTTL
	}
	if cfg.DefaultTTL > cfg.MaxTTL {
		return logical.ErrorResponse("default_ttl cannot exceed max_ttl"), nil
	}

	entry, err := logical.StorageEntryJSON(configStoragePath, cfg)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *cloudflareBackend) pathConfigDelete(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	if err := req.Storage.Delete(ctx, configStoragePath); err != nil {
		return nil, err
	}
	return nil, nil
}
