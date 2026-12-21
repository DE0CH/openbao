// Copyright (c) OpenBao Contributors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	DefaultTTL = 1 * time.Hour
	MaxTTL     = 4 * time.Hour
	MinTTL     = 1 * time.Minute

	ScopeAccount  = "com.cloudflare.api.account"
	ScopeZone     = "com.cloudflare.api.account.zone"
	ScopeR2Bucket = "com.cloudflare.edge.r2.bucket"
)

var (
	hex32Re      = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	bucketNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// PermissionGroup represents an entry returned by Cloudflare's
// GET /accounts/{account_id}/tokens/permission_groups endpoint.
type PermissionGroup struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Scopes       []string `json:"scopes"`
	IsSelectable *bool    `json:"is_selectable,omitempty"`
}

// Zone represents an entry returned by Cloudflare's GET /zones endpoint.
type Zone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// PolicyPermissionGroup is the permission group object inside a token policy.
type PolicyPermissionGroup struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// TokenPolicy is a single allow policy sent to POST /accounts/{account_id}/tokens.
type TokenPolicy struct {
	Effect           string                  `json:"effect"`
	Resources        map[string]any          `json:"resources"`
	PermissionGroups []PolicyPermissionGroup `json:"permission_groups"`
}

// TokenSpec holds the caller or preset parameters before resolution.
type TokenSpec struct {
	Permissions []string
	Zones       []string
	AllZones    bool
	Buckets     []string
}

// BuiltTokenPlan is the resolved, validated token creation plan.
type BuiltTokenPlan struct {
	Policies            []TokenPolicy
	ResolvedPermissions []string
	Resources           []string
	HasR2               bool
}

// IsBlockedPermissionGroup rejects privilege-escalation and account-admin
// permission groups so the broker can never mint self-escalating tokens.
func IsBlockedPermissionGroup(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return true
	}
	// Account Settings Read is required by wrangler/OpenTofu and cannot mutate
	// account settings or membership; every other Account Settings permission
	// (e.g. Account Settings Write) is blocked.
	if strings.Contains(lower, "account settings") {
		return lower != "account settings read"
	}
	blockedSubstrings := []string{
		"api token",
		"membership",
		"billing",
		"audit log",
		"user detail",
		"sso",
		"super admin",
	}
	for _, sub := range blockedSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// IsR2Permission reports whether a resolved permission group relates to R2.
func IsR2Permission(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, " r2 ") ||
		strings.HasPrefix(lower, "r2 ") ||
		strings.HasSuffix(lower, " r2")
}

// ValidateBucketName enforces a single concrete Cloudflare R2 bucket name
// (no wildcards or separator characters).
func ValidateBucketName(name string) error {
	trimmed := strings.TrimSpace(name)
	if !bucketNameRe.MatchString(trimmed) {
		return fmt.Errorf("invalid R2 bucket name %q: must match ^[a-z0-9][a-z0-9-]{0,62}$ (no wildcards)", name)
	}
	return nil
}

// ClampTTL enforces plugin TTL bounds (MinTTL <= ttl <= maxTTL <= MaxTTL).
func ClampTTL(requested, defaultTTL, maxTTL time.Duration) (time.Duration, error) {
	if maxTTL <= 0 || maxTTL > MaxTTL {
		maxTTL = MaxTTL
	}
	if defaultTTL <= 0 || defaultTTL > maxTTL {
		defaultTTL = DefaultTTL
		if defaultTTL > maxTTL {
			defaultTTL = maxTTL
		}
	}
	ttl := requested
	if ttl == 0 {
		ttl = defaultTTL
	}
	if ttl < MinTTL {
		return 0, fmt.Errorf("ttl %s is below minimum %s", ttl, MinTTL)
	}
	if ttl > maxTTL {
		return 0, fmt.Errorf("ttl %s exceeds maximum %s", ttl, maxTTL)
	}
	return ttl, nil
}

// DeriveR2SecretKey computes the S3 Secret Access Key for a Cloudflare API token
// (SHA-256 hex digest of the token value).
func DeriveR2SecretKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func primaryScope(scopes []string) string {
	for _, s := range scopes {
		switch s {
		case ScopeR2Bucket, ScopeZone, ScopeAccount:
			return s
		}
	}
	if len(scopes) > 0 {
		return scopes[0]
	}
	return ""
}

func parseRequestedPerm(raw string) (scopeHint string, query string) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "zone:"):
		return ScopeZone, strings.TrimSpace(trimmed[len("zone:"):])
	case strings.HasPrefix(lower, "account:"):
		return ScopeAccount, strings.TrimSpace(trimmed[len("account:"):])
	case strings.HasPrefix(lower, "r2:"):
		return ScopeR2Bucket, strings.TrimSpace(trimmed[len("r2:"):])
	default:
		return "", trimmed
	}
}

func resolvePermissionGroup(raw string, groups []PermissionGroup, preferZone bool) (PermissionGroup, error) {
	scopeHint, query := parseRequestedPerm(raw)
	if query == "" {
		return PermissionGroup{}, fmt.Errorf("empty permission entry")
	}

	var matches []PermissionGroup
	isHexID := hex32Re.MatchString(query)
	for _, g := range groups {
		if g.IsSelectable != nil && !*g.IsSelectable {
			continue
		}
		if isHexID && strings.EqualFold(g.ID, query) {
			matches = append(matches, g)
			continue
		}
		if strings.EqualFold(g.Name, query) {
			matches = append(matches, g)
		}
	}

	if len(matches) == 0 {
		return PermissionGroup{}, fmt.Errorf("unknown Cloudflare permission group %q", raw)
	}

	if scopeHint != "" {
		for _, m := range matches {
			if primaryScope(m.Scopes) == scopeHint {
				return m, nil
			}
		}
		return PermissionGroup{}, fmt.Errorf("permission group %q does not have scope %q", raw, scopeHint)
	}

	if len(matches) == 1 {
		return matches[0], nil
	}

	// Disambiguate groups that exist in both account and zone scopes
	// (e.g. "Access: Apps and Policies Write").
	desired := ScopeAccount
	if preferZone {
		desired = ScopeZone
	}
	for _, m := range matches {
		if primaryScope(m.Scopes) == desired {
			return m, nil
		}
	}
	return matches[0], nil
}

func resolveAccountZones(requested []string, accountZones []Zone) ([]Zone, error) {
	byID := make(map[string]Zone, len(accountZones))
	byName := make(map[string]Zone, len(accountZones))
	for _, z := range accountZones {
		byID[strings.ToLower(z.ID)] = z
		byName[strings.ToLower(z.Name)] = z
	}

	seen := make(map[string]bool, len(requested))
	resolved := make([]Zone, 0, len(requested))
	for _, raw := range requested {
		q := strings.ToLower(strings.TrimSpace(raw))
		if q == "" {
			continue
		}
		if q == "*" {
			return nil, fmt.Errorf("wildcard zone %q is not allowed; specify explicit zone names/IDs or set all_zones=true", raw)
		}
		z, ok := byID[q]
		if !ok {
			z, ok = byName[q]
		}
		if !ok {
			return nil, fmt.Errorf("zone %q not found in configured Cloudflare account", raw)
		}
		if !seen[z.ID] {
			seen[z.ID] = true
			resolved = append(resolved, z)
		}
	}
	sort.Slice(resolved, func(i, j int) bool { return resolved[i].ID < resolved[j].ID })
	return resolved, nil
}

func sanitizeList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, s := range items {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// BuildTokenPlan validates permissions and resource scoping and constructs
// Cloudflare Account Owned API Token policies strictly confined to accountID.
func BuildTokenPlan(accountID string, spec TokenSpec, groups []PermissionGroup, accountZones []Zone) (*BuiltTokenPlan, error) {
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return nil, fmt.Errorf("account_id is required")
	}

	reqPerms := sanitizeList(spec.Permissions)
	if len(reqPerms) == 0 {
		return nil, fmt.Errorf("permissions is required and must be non-empty")
	}

	reqZones := sanitizeList(spec.Zones)
	reqBuckets := sanitizeList(spec.Buckets)
	if spec.AllZones && len(reqZones) > 0 {
		return nil, fmt.Errorf("specify either zones or all_zones=true, not both")
	}

	preferZone := len(reqZones) > 0 || spec.AllZones

	var (
		acctPerms   []PolicyPermissionGroup
		zonePerms   []PolicyPermissionGroup
		bucketPerms []PolicyPermissionGroup
		seenIDs     = make(map[string]bool)
		resolved    []string
		hasR2       bool
	)

	for _, raw := range reqPerms {
		pg, err := resolvePermissionGroup(raw, groups, preferZone)
		if err != nil {
			return nil, err
		}
		if IsBlockedPermissionGroup(pg.Name) {
			return nil, fmt.Errorf("permission group %q is blocked by broker policy", pg.Name)
		}
		if seenIDs[pg.ID] {
			continue
		}
		seenIDs[pg.ID] = true
		resolved = append(resolved, pg.Name)
		if IsR2Permission(pg.Name) {
			hasR2 = true
		}

		entry := PolicyPermissionGroup{ID: pg.ID, Name: pg.Name}
		switch scope := primaryScope(pg.Scopes); scope {
		case ScopeAccount:
			acctPerms = append(acctPerms, entry)
		case ScopeZone:
			zonePerms = append(zonePerms, entry)
		case ScopeR2Bucket:
			bucketPerms = append(bucketPerms, entry)
			hasR2 = true
		default:
			return nil, fmt.Errorf("permission group %q has unsupported scope %q", pg.Name, scope)
		}
	}

	sort.Strings(resolved)
	sortByID := func(s []PolicyPermissionGroup) {
		sort.Slice(s, func(i, j int) bool { return s[i].ID < s[j].ID })
	}
	sortByID(acctPerms)
	sortByID(zonePerms)
	sortByID(bucketPerms)

	var (
		policies  []TokenPolicy
		resources []string
	)

	if len(acctPerms) > 0 {
		policies = append(policies, TokenPolicy{
			Effect:           "allow",
			Resources:        map[string]any{"com.cloudflare.api.account." + accountID: "*"},
			PermissionGroups: acctPerms,
		})
		resources = append(resources, "account:"+accountID)
	}

	if len(zonePerms) > 0 {
		if !spec.AllZones && len(reqZones) == 0 {
			return nil, fmt.Errorf("zone-scoped permissions require explicit zones or all_zones=true")
		}
		zoneResources := make(map[string]any)
		if spec.AllZones {
			zoneResources["com.cloudflare.api.account."+accountID] = map[string]string{
				"com.cloudflare.api.account.zone.*": "*",
			}
			resources = append(resources, "zones:all-in-account:"+accountID)
		} else {
			matched, err := resolveAccountZones(reqZones, accountZones)
			if err != nil {
				return nil, err
			}
			for _, z := range matched {
				zoneResources["com.cloudflare.api.account.zone."+z.ID] = "*"
				resources = append(resources, fmt.Sprintf("zone:%s (%s)", z.Name, z.ID))
			}
		}
		policies = append(policies, TokenPolicy{
			Effect:           "allow",
			Resources:        zoneResources,
			PermissionGroups: zonePerms,
		})
	} else if len(reqZones) > 0 || spec.AllZones {
		return nil, fmt.Errorf("zones/all_zones specified, but none of the requested permissions are zone-scoped")
	}

	if len(bucketPerms) > 0 {
		if len(reqBuckets) == 0 {
			return nil, fmt.Errorf("R2 bucket-scoped permissions require explicit buckets (no wildcards)")
		}
		bucketResources := make(map[string]any, len(reqBuckets))
		seenBuckets := make(map[string]bool, len(reqBuckets))
		sortedBuckets := make([]string, 0, len(reqBuckets))
		for _, b := range reqBuckets {
			if err := ValidateBucketName(b); err != nil {
				return nil, err
			}
			if !seenBuckets[b] {
				seenBuckets[b] = true
				sortedBuckets = append(sortedBuckets, b)
			}
		}
		sort.Strings(sortedBuckets)
		for _, b := range sortedBuckets {
			key := fmt.Sprintf("com.cloudflare.edge.r2.bucket.%s_default_%s", accountID, b)
			bucketResources[key] = "*"
			resources = append(resources, "r2-bucket:"+b)
		}
		policies = append(policies, TokenPolicy{
			Effect:           "allow",
			Resources:        bucketResources,
			PermissionGroups: bucketPerms,
		})
	} else if len(reqBuckets) > 0 {
		return nil, fmt.Errorf("buckets specified, but none of the requested permissions are R2 bucket-scoped (use 'Workers R2 Storage Bucket Item Read' / 'Workers R2 Storage Bucket Item Write')")
	}

	return &BuiltTokenPlan{
		Policies:            policies,
		ResolvedPermissions: resolved,
		Resources:           resources,
		HasR2:               hasR2,
	}, nil
}
