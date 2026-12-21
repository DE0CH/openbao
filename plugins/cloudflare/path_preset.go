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

const presetStoragePrefix = "preset/"

type cloudflarePreset struct {
	Permissions []string      `json:"permissions"`
	Zones       []string      `json:"zones,omitempty"`
	AllZones    bool          `json:"all_zones,omitempty"`
	Buckets     []string      `json:"buckets,omitempty"`
	TTL         time.Duration `json:"ttl,omitempty"`
}

func (b *cloudflareBackend) pathPreset() *framework.Path {
	return &framework.Path{
		Pattern: "preset/" + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeString,
				Description: "Name of the server-side token preset.",
			},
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
				Description: "Optional preset TTL (capped at backend max_ttl, max 4h).",
			},
		},
		ExistenceCheck: b.presetExistenceCheck,
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.CreateOperation: &framework.PathOperation{Callback: b.pathPresetWrite},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathPresetWrite},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.pathPresetRead},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.pathPresetDelete},
		},
		HelpSynopsis: "Manage server-side scoped Cloudflare token presets.",
	}
}

func (b *cloudflareBackend) pathPresetList() *framework.Path {
	return &framework.Path{
		Pattern: "presets/?$",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: b.pathPresetListHandler},
		},
		HelpSynopsis: "List configured Cloudflare token presets.",
	}
}

func (b *cloudflareBackend) readPreset(ctx context.Context, s logical.Storage, name string) (*cloudflarePreset, error) {
	entry, err := s.Get(ctx, presetStoragePrefix+name)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}
	var p cloudflarePreset
	if err := entry.DecodeJSON(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (b *cloudflareBackend) presetExistenceCheck(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
	name := strings.TrimSpace(d.Get("name").(string))
	p, err := b.readPreset(ctx, req.Storage, name)
	if err != nil {
		return false, err
	}
	return p != nil, nil
}

func (b *cloudflareBackend) pathPresetRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := strings.TrimSpace(d.Get("name").(string))
	p, err := b.readPreset(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, nil
	}
	return &logical.Response{
		Data: map[string]any{
			"permissions": p.Permissions,
			"zones":       p.Zones,
			"all_zones":   p.AllZones,
			"buckets":     p.Buckets,
			"ttl":         int(p.TTL.Seconds()),
		},
	}, nil
}

func (b *cloudflareBackend) pathPresetWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := strings.TrimSpace(d.Get("name").(string))
	if name == "" {
		return logical.ErrorResponse("preset name is required"), nil
	}

	perms := sanitizeList(d.Get("permissions").([]string))
	if len(perms) == 0 {
		return logical.ErrorResponse("permissions is required"), nil
	}
	for _, perm := range perms {
		_, q := parseRequestedPerm(perm)
		if IsBlockedPermissionGroup(q) {
			return logical.ErrorResponse(fmt.Sprintf("permission %q is blocked by broker policy", perm)), nil
		}
	}

	zones := sanitizeList(d.Get("zones").([]string))
	allZones := d.Get("all_zones").(bool)
	if allZones && len(zones) > 0 {
		return logical.ErrorResponse("specify either zones or all_zones=true, not both"), nil
	}

	buckets := sanitizeList(d.Get("buckets").([]string))
	for _, bucket := range buckets {
		if err := ValidateBucketName(bucket); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
	}

	var ttl time.Duration
	if v, ok := d.GetOk("ttl"); ok {
		ttl = time.Duration(v.(int)) * time.Second
		if _, err := ClampTTL(ttl, DefaultTTL, MaxTTL); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
	}

	p := &cloudflarePreset{
		Permissions: perms,
		Zones:       zones,
		AllZones:    allZones,
		Buckets:     buckets,
		TTL:         ttl,
	}
	entry, err := logical.StorageEntryJSON(presetStoragePrefix+name, p)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *cloudflareBackend) pathPresetDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := strings.TrimSpace(d.Get("name").(string))
	if err := req.Storage.Delete(ctx, presetStoragePrefix+name); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *cloudflareBackend) pathPresetListHandler(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	keys, err := req.Storage.List(ctx, presetStoragePrefix)
	if err != nil {
		return nil, err
	}
	return logical.ListResponse(keys), nil
}
