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

func (b *cloudflareBackend) pathToken() *framework.Path {
	return &framework.Path{
		Pattern: "token$",
		Fields: map[string]*framework.FieldSchema{
			"permissions": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Cloudflare permission group names or IDs to grant.",
			},
			"zones": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Explicit zone names or IDs (required for zone-scoped permissions unless all_zones=true).",
			},
			"all_zones": {
				Type:        framework.TypeBool,
				Description: "Grant zone-scoped permissions across all zones in this mount's account.",
			},
			"buckets": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Explicit R2 bucket names (required for R2 bucket-scoped permissions; no wildcards).",
			},
			"ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Requested token lifetime (default 1h, max 4h).",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.pathTokenCreate},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathTokenCreate},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.pathTokenCreate},
		},
		HelpSynopsis: "Mint an on-demand, short-lived, narrowly-scoped Cloudflare Account Owned API Token.",
	}
}

func (b *cloudflareBackend) pathTokenPreset() *framework.Path {
	return &framework.Path{
		Pattern: "token/" + framework.GenericNameRegex("preset"),
		Fields: map[string]*framework.FieldSchema{
			"preset": {
				Type:        framework.TypeString,
				Description: "Name of the server-side preset to mint a token for.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.pathTokenPresetCreate},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathTokenPresetCreate},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.pathTokenPresetCreate},
		},
		HelpSynopsis: "Mint a short-lived Cloudflare token using a server-side preset (caller scope overrides are ignored).",
	}
}

func (b *cloudflareBackend) pathTokenCreate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	spec := TokenSpec{
		Permissions: d.Get("permissions").([]string),
		Zones:       d.Get("zones").([]string),
		AllZones:    d.Get("all_zones").(bool),
		Buckets:     d.Get("buckets").([]string),
	}
	var requestedTTL time.Duration
	if v, ok := d.GetOk("ttl"); ok {
		requestedTTL = time.Duration(v.(int)) * time.Second
	}
	return b.mintToken(ctx, req.Storage, "adhoc", spec, requestedTTL)
}

func (b *cloudflareBackend) pathTokenPresetCreate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	presetName := strings.TrimSpace(d.Get("preset").(string))
	if presetName == "" {
		return logical.ErrorResponse("preset name is required"), nil
	}
	preset, err := b.readPreset(ctx, req.Storage, presetName)
	if err != nil {
		return nil, err
	}
	if preset == nil {
		return logical.ErrorResponse(fmt.Sprintf("preset %q not found", presetName)), nil
	}

	// Server-side preset strictly controls permissions, resources, and TTL.
	spec := TokenSpec{
		Permissions: preset.Permissions,
		Zones:       preset.Zones,
		AllZones:    preset.AllZones,
		Buckets:     preset.Buckets,
	}
	return b.mintToken(ctx, req.Storage, presetName, spec, preset.TTL)
}

func (b *cloudflareBackend) mintToken(ctx context.Context, storage logical.Storage, label string, spec TokenSpec, requestedTTL time.Duration) (*logical.Response, error) {
	cfg, err := b.readConfig(ctx, storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse("cloudflare backend is not configured; write to config first"), nil
	}

	ttl, err := ClampTTL(requestedTTL, cfg.DefaultTTL, cfg.MaxTTL)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	client := b.getClient(cfg)
	groups, err := client.ListPermissionGroups(ctx, cfg.AccountID)
	if err != nil {
		return nil, fmt.Errorf("list permission groups: %w", err)
	}

	var accountZones []Zone
	if len(sanitizeList(spec.Zones)) > 0 {
		accountZones, err = client.ListZones(ctx, cfg.AccountID)
		if err != nil {
			return nil, fmt.Errorf("list account zones: %w", err)
		}
	}

	plan, err := BuildTokenPlan(cfg.AccountID, spec, groups, accountZones)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	now := time.Now().UTC()
	expiresAt := now.Add(ttl).Truncate(time.Second)
	tokenName := fmt.Sprintf("openbao-%s-%s", label, now.Format("20060102T150405Z"))
	if len(tokenName) > 120 {
		tokenName = tokenName[:120]
	}

	created, err := client.CreateAccountToken(ctx, cfg.AccountID, CreateTokenRequest{
		Name:      tokenName,
		Policies:  plan.Policies,
		ExpiresOn: expiresAt.Format(time.RFC3339),
	})
	if err != nil {
		return nil, fmt.Errorf("create cloudflare account token: %w", err)
	}

	expiresStr := created.ExpiresOn
	if expiresStr == "" {
		expiresStr = expiresAt.Format(time.RFC3339)
	}

	respData := map[string]any{
		"token":       created.Value,
		"token_id":    created.ID,
		"account_id":  cfg.AccountID,
		"expires_at":  expiresStr,
		"permissions": plan.ResolvedPermissions,
		"resources":   plan.Resources,
	}
	if plan.HasR2 {
		respData["r2_access_key_id"] = created.ID
		respData["r2_secret_access_key"] = DeriveR2SecretKey(created.Value)
	}

	internalData := map[string]any{
		"token_id":   created.ID,
		"account_id": cfg.AccountID,
	}

	resp := b.Secret(secretTypeToken).Response(respData, internalData)
	resp.Secret.TTL = ttl
	resp.Secret.MaxTTL = ttl
	resp.Secret.Renewable = false
	return resp, nil
}
