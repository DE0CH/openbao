// Copyright (c) OpenBao Contributors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func boolPtr(v bool) *bool { return &v }

func samplePermissionGroups() []PermissionGroup {
	return []PermissionGroup{
		{ID: "e17beae8b8cb423a99b1730f21238bed", Name: "Cache Purge", Scopes: []string{ScopeZone}, IsSelectable: boolPtr(true)},
		{ID: "c8fed203ed3043cba015a93ad1616f1f", Name: "Zone Read", Scopes: []string{ScopeZone}, IsSelectable: boolPtr(true)},
		{ID: "28f4b596e7d643029c524985477ae49a", Name: "Workers Routes Write", Scopes: []string{ScopeZone}, IsSelectable: boolPtr(true)},
		{ID: "e086da7e2179491d91ee5f35b3ca210a", Name: "Workers Scripts Write", Scopes: []string{ScopeAccount}, IsSelectable: boolPtr(true)},
		{ID: "c1fde68c7bcc44588cbb6ddbc16d6480", Name: "Account Settings Read", Scopes: []string{ScopeAccount}, IsSelectable: boolPtr(true)},
		{ID: "11111111111111111111111111111111", Name: "Account Settings Write", Scopes: []string{ScopeAccount}, IsSelectable: boolPtr(true)},
		{ID: "22222222222222222222222222222222", Name: "Account API Tokens Write", Scopes: []string{ScopeAccount}, IsSelectable: boolPtr(true)},
		{ID: "33333333333333333333333333333333", Name: "Memberships Write", Scopes: []string{ScopeAccount}, IsSelectable: boolPtr(true)},
		{ID: "44444444444444444444444444444444", Name: "Billing Read", Scopes: []string{ScopeAccount}, IsSelectable: boolPtr(true)},
		{ID: "55555555555555555555555555555555", Name: "Audit Logs Read", Scopes: []string{ScopeAccount}, IsSelectable: boolPtr(true)},
		{ID: "6a018a9f2fc74eb6b293b0c548f38b39", Name: "Workers R2 Storage Bucket Item Write", Scopes: []string{ScopeR2Bucket}, IsSelectable: boolPtr(true)},
		{ID: "2efd5506f9c8494dacb1fa10a3e7d5b6", Name: "Workers R2 Storage Bucket Item Read", Scopes: []string{ScopeR2Bucket}, IsSelectable: boolPtr(true)},
		{ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Name: "Access: Apps and Policies Write", Scopes: []string{ScopeAccount}, IsSelectable: boolPtr(true)},
		{ID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Name: "Access: Apps and Policies Write", Scopes: []string{ScopeZone}, IsSelectable: boolPtr(true)},
	}
}

func sampleZones() []Zone {
	return []Zone{
		{ID: "f51ca95ee5e6c664372000f887c96a92", Name: "deyaochen.com"},
		{ID: "0eb1c5345461660e00d4d61bc90f6451", Name: "kamyeegroup.com"},
	}
}

func TestIsBlockedPermissionGroup(t *testing.T) {
	blocked := []string{
		"Account API Tokens Write",
		"Account API Tokens Read",
		"User API Tokens Write",
		"Memberships Write",
		"Memberships Read",
		"Account Settings Write",
		"Billing Read",
		"Audit Logs Read",
		"User Details Read",
		"SSO Connector Read",
		"",
	}
	for _, name := range blocked {
		if !IsBlockedPermissionGroup(name) {
			t.Fatalf("expected %q to be blocked", name)
		}
	}

	allowed := []string{
		"Cache Purge",
		"Zone Read",
		"Workers Scripts Write",
		"Account Settings Read",
		"Workers R2 Storage Bucket Item Write",
		"DNS Write",
	}
	for _, name := range allowed {
		if IsBlockedPermissionGroup(name) {
			t.Fatalf("expected %q to be allowed", name)
		}
	}
}

func TestClampTTL(t *testing.T) {
	ttl, err := ClampTTL(0, DefaultTTL, MaxTTL)
	if err != nil || ttl != DefaultTTL {
		t.Fatalf("default ttl = (%v, %v), want (%v, nil)", ttl, err, DefaultTTL)
	}
	ttl, err = ClampTTL(2*time.Hour, DefaultTTL, MaxTTL)
	if err != nil || ttl != 2*time.Hour {
		t.Fatalf("2h ttl = (%v, %v), want (2h, nil)", ttl, err)
	}
	if _, err := ClampTTL(5*time.Hour, DefaultTTL, MaxTTL); err == nil {
		t.Fatalf("expected error for 5h > 4h cap")
	}
	if _, err := ClampTTL(10*time.Second, DefaultTTL, MaxTTL); err == nil {
		t.Fatalf("expected error for 10s < 1m minimum")
	}
}

func TestBuildTokenPlan(t *testing.T) {
	acctID := "ee3b4deef856baf11e1a67b242438325"
	groups := samplePermissionGroups()
	zones := sampleZones()

	t.Run("mixed account and explicit zone", func(t *testing.T) {
		plan, err := BuildTokenPlan(acctID, TokenSpec{
			Permissions: []string{"Workers Scripts Write", "Workers Routes Write", "Zone Read"},
			Zones:       []string{"deyaochen.com"},
		}, groups, zones)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(plan.Policies) != 2 {
			t.Fatalf("got %d policies, want 2", len(plan.Policies))
		}
		if plan.Policies[0].Resources["com.cloudflare.api.account."+acctID] != "*" {
			t.Fatalf("unexpected account resources: %#v", plan.Policies[0].Resources)
		}
		if plan.Policies[1].Resources["com.cloudflare.api.account.zone.f51ca95ee5e6c664372000f887c96a92"] != "*" {
			t.Fatalf("unexpected zone resources: %#v", plan.Policies[1].Resources)
		}
		if plan.HasR2 {
			t.Fatalf("expected HasR2=false")
		}
	})

	t.Run("all_zones confined to account", func(t *testing.T) {
		plan, err := BuildTokenPlan(acctID, TokenSpec{
			Permissions: []string{"Zone Read"},
			AllZones:    true,
		}, groups, zones)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		nested, ok := plan.Policies[0].Resources["com.cloudflare.api.account."+acctID].(map[string]string)
		if !ok || nested["com.cloudflare.api.account.zone.*"] != "*" {
			t.Fatalf("expected account-confined all_zones resource, got %#v", plan.Policies[0].Resources)
		}
	})

	t.Run("zone perm without zones or all_zones rejected", func(t *testing.T) {
		if _, err := BuildTokenPlan(acctID, TokenSpec{
			Permissions: []string{"Cache Purge"},
		}, groups, zones); err == nil {
			t.Fatalf("expected error when zones omitted for zone-scoped perm")
		}
	})

	t.Run("r2 bucket perm enforces explicit bucket names", func(t *testing.T) {
		if _, err := BuildTokenPlan(acctID, TokenSpec{
			Permissions: []string{"Workers R2 Storage Bucket Item Write"},
		}, groups, zones); err == nil {
			t.Fatalf("expected error when buckets omitted")
		}
		if _, err := BuildTokenPlan(acctID, TokenSpec{
			Permissions: []string{"Workers R2 Storage Bucket Item Write"},
			Buckets:     []string{"*"},
		}, groups, zones); err == nil {
			t.Fatalf("expected error for wildcard bucket")
		}
		plan, err := BuildTokenPlan(acctID, TokenSpec{
			Permissions: []string{"Workers R2 Storage Bucket Item Write", "Workers R2 Storage Bucket Item Read"},
			Buckets:     []string{"my-app-assets"},
		}, groups, zones)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !plan.HasR2 {
			t.Fatalf("expected HasR2=true")
		}
		wantKey := "com.cloudflare.edge.r2.bucket." + acctID + "_default_my-app-assets"
		if plan.Policies[0].Resources[wantKey] != "*" {
			t.Fatalf("unexpected r2 resources: %#v", plan.Policies[0].Resources)
		}
	})

	t.Run("duplicate name disambiguates to zone when zones given", func(t *testing.T) {
		plan, err := BuildTokenPlan(acctID, TokenSpec{
			Permissions: []string{"Access: Apps and Policies Write"},
			Zones:       []string{"deyaochen.com"},
		}, groups, zones)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if plan.Policies[0].PermissionGroups[0].ID != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
			t.Fatalf("expected zone-scoped Access group, got %s", plan.Policies[0].PermissionGroups[0].ID)
		}
	})

	t.Run("blocked perms rejected", func(t *testing.T) {
		for _, p := range []string{"Account API Tokens Write", "Memberships Write", "Account Settings Write", "Billing Read", "Audit Logs Read"} {
			if _, err := BuildTokenPlan(acctID, TokenSpec{Permissions: []string{p}}, groups, zones); err == nil {
				t.Fatalf("expected error for blocked permission %q", p)
			}
		}
	})

	t.Run("buckets rejected when no bucket-scoped perm requested", func(t *testing.T) {
		if _, err := BuildTokenPlan(acctID, TokenSpec{
			Permissions: []string{"Workers Scripts Write"},
			Buckets:     []string{"my-bucket"},
		}, groups, zones); err == nil {
			t.Fatalf("expected error when buckets passed with non-bucket perm")
		}
	})
}

func TestBackendEndToEnd(t *testing.T) {
	const acctID = "ee3b4deef856baf11e1a67b242438325"
	const parentTok = "cf-parent-secret-token"

	var (
		mu             sync.Mutex
		createdBodies  []CreateTokenRequest
		deletedIDs     []string
		nextTokenCount int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+parentTok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"unauthorized"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+acctID+"/tokens/permission_groups":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  samplePermissionGroups(),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("account.id") != acctID {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  sampleZones(),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/accounts/"+acctID+"/tokens":
			var body CreateTokenRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			nextTokenCount++
			id := "tok-id-" + string(rune('0'+nextTokenCount))
			createdBodies = append(createdBodies, body)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": CreatedToken{
					ID:        id,
					Value:     "cf-minted-value-" + id,
					ExpiresOn: body.ExpiresOn,
				},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/accounts/"+acctID+"/tokens/"):
			id := strings.TrimPrefix(r.URL.Path, "/accounts/"+acctID+"/tokens/")
			mu.Lock()
			deletedIDs = append(deletedIDs, id)
			mu.Unlock()
			if id == "already-gone" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":7003,"message":"not found"}]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": id}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	storage := &logical.InmemStorage{}
	b, err := Factory(ctx, &logical.BackendConfig{StorageView: storage})
	if err != nil {
		t.Fatalf("Factory: %v", err)
	}

	// 1. Write & read config (verify api_token is masked).
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data: map[string]any{
			"account_id": acctID,
			"api_token":  parentTok,
			"base_url":   srv.URL,
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("write config failed: resp=%#v err=%v", resp, err)
	}
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
		Storage:   storage,
	})
	if err != nil || resp == nil || resp.Data["api_token"] != "<configured>" {
		t.Fatalf("read config did not mask api_token: resp=%#v err=%v", resp, err)
	}

	// 2. Configure preset and verify caller scope overrides are ignored.
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "preset/cache-purge",
		Storage:   storage,
		Data: map[string]any{
			"permissions": []string{"Cache Purge"},
			"zones":       []string{"deyaochen.com"},
			"ttl":         "30m",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("write preset failed: resp=%#v err=%v", resp, err)
	}

	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "token/cache-purge",
		Storage:   storage,
		Data: map[string]any{
			// Attempted override must be ignored by preset endpoint.
			"permissions": []string{"Workers Scripts Write"},
			"all_zones":   true,
		},
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("mint preset token failed: resp=%#v err=%v", resp, err)
	}
	if resp.Secret == nil || resp.Secret.TTL != 30*time.Minute || resp.Secret.Renewable {
		t.Fatalf("unexpected secret lease metadata: %#v", resp.Secret)
	}
	if _, hasR2 := resp.Data["r2_secret_access_key"]; hasR2 {
		t.Fatalf("non-R2 token should not include r2_secret_access_key")
	}
	presetSecret := resp.Secret

	// 3. Mint on-demand R2 bucket token and verify derived S3 credentials.
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "token",
		Storage:   storage,
		Data: map[string]any{
			"permissions": []string{"Workers R2 Storage Bucket Item Read", "Workers R2 Storage Bucket Item Write"},
			"buckets":     []string{"cantonese-files"},
			"ttl":         "1h",
		},
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("mint R2 token failed: resp=%#v err=%v", resp, err)
	}
	tokVal := resp.Data["token"].(string)
	tokID := resp.Data["token_id"].(string)
	if resp.Data["r2_access_key_id"] != tokID {
		t.Fatalf("r2_access_key_id = %v, want %v", resp.Data["r2_access_key_id"], tokID)
	}
	if resp.Data["r2_secret_access_key"] != DeriveR2SecretKey(tokVal) {
		t.Fatalf("r2_secret_access_key mismatch")
	}

	// 4. Reject blocked permission on-demand.
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "token",
		Storage:   storage,
		Data: map[string]any{
			"permissions": []string{"Account API Tokens Write"},
		},
	})
	if err != nil || resp == nil || !resp.IsError() {
		t.Fatalf("expected error response for blocked permission, got resp=%#v err=%v", resp, err)
	}

	// 5. Revoke preset lease and verify DELETE was sent to Cloudflare.
	_, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation,
		Storage:   storage,
		Secret:    presetSecret,
	})
	if err != nil {
		t.Fatalf("revoke failed: %v", err)
	}

	// Idempotent revoke when token is already deleted on Cloudflare (404).
	_, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation,
		Storage:   storage,
		Secret: &logical.Secret{
			InternalData: map[string]any{
				"secret_type": secretTypeToken,
				"token_id":    "already-gone",
				"account_id":  acctID,
			},
		},
	})
	if err != nil {
		t.Fatalf("idempotent 404 revoke should succeed, got: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(createdBodies) != 2 {
		t.Fatalf("createdBodies count = %d, want 2", len(createdBodies))
	}
	if len(createdBodies[0].Policies) != 1 || createdBodies[0].Policies[0].PermissionGroups[0].Name != "Cache Purge" {
		t.Fatalf("preset token did not enforce preset permissions: %#v", createdBodies[0].Policies)
	}
	if len(deletedIDs) != 2 || deletedIDs[0] != "tok-id-1" || deletedIDs[1] != "already-gone" {
		t.Fatalf("deletedIDs = %v, want [tok-id-1 already-gone]", deletedIDs)
	}
}
