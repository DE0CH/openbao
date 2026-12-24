// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/jsonutil"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/openbao/openbao/v2/internal/vault/barrier"
)

const (
	coreControlGroupDevicesPath = "core/control-group/devices/"
	defaultAPNSTopic            = "dev.de0ch.openbao"
	apnsProdEndpoint            = "https://api.push.apple.com"
	apnsSandboxEndpoint         = "https://api.sandbox.push.apple.com"
	apnsJWTRefreshWindow        = 45 * time.Minute
	apnsHTTPTimeout             = 10 * time.Second
	maxDevicesPerEntity         = 16
	maxDeviceNameRunes          = 64

	controlGroupDevicesHelp = `Registers, lists, or removes iOS APNs device tokens for receiving Control Group approval push notifications for the authenticated entity.`
)

type controlGroupDevice struct {
	DeviceID    string    `json:"device_id"`
	DeviceToken string    `json:"device_token"`
	Environment string    `json:"environment"` // "production" or "sandbox"
	DeviceName  string    `json:"device_name,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type controlGroupAPNSConfig struct {
	KeyID      string
	TeamID     string
	Topic      string
	PrivateKey *ecdsa.PrivateKey
	// Optional overrides used by tests.
	ProdEndpoint    string
	SandboxEndpoint string
	HTTPClient      *http.Client
}

type controlGroupAPNSNotifier struct {
	mu           sync.Mutex
	initialized  bool
	cfg          *controlGroupAPNSConfig
	cachedJWT    string
	cachedJWTAt  time.Time
	httpClient   *http.Client
}

var controlGroupDevicesResponseSchema = map[string]*framework.FieldSchema{
	"apns_enabled": {
		Type:        framework.TypeBool,
		Description: "Whether server-side APNs delivery is configured",
		Required:    true,
	},
	"registered": {
		Type:        framework.TypeBool,
		Description: "Whether the device token was registered",
	},
	"removed": {
		Type:        framework.TypeBool,
		Description: "Whether the device token was removed",
	},
	"device_id": {
		Type:        framework.TypeString,
		Description: "Opaque identifier for the registered device",
	},
	"environment": {
		Type:        framework.TypeString,
		Description: "APNs environment (production or sandbox)",
	},
	"devices": {
		Type:        framework.TypeSlice,
		Description: "Devices registered for the calling entity",
	},
}

func (c *Core) controlGroupDevicesView(ns *namespace.Namespace, entityID string) barrier.View {
	return c.NamespaceView(ns).SubView(coreControlGroupDevicesPath + entityID + "/")
}

func hashDeviceToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:16])
}

func validateAPNSDeviceToken(raw string) (string, error) {
	token := strings.ToLower(strings.TrimSpace(raw))
	if len(token) < 64 || len(token) > 256 || len(token)%2 != 0 {
		return "", &logical.StatusBadRequest{Err: "device_token must be a valid hex APNs token"}
	}
	if _, err := hex.DecodeString(token); err != nil {
		return "", &logical.StatusBadRequest{Err: "device_token must be lowercase hexadecimal"}
	}
	return token, nil
}

func normalizeAPNSEnvironment(raw string) (string, error) {
	env := strings.ToLower(strings.TrimSpace(raw))
	if env == "" {
		return "production", nil
	}
	if env != "production" && env != "sandbox" {
		return "", &logical.StatusBadRequest{Err: "environment must be production or sandbox"}
	}
	return env, nil
}

func truncateDeviceName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxDeviceNameRunes {
		return s
	}
	return string([]rune(s)[:maxDeviceNameRunes])
}

func parseAPNSPrivateKey(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	// Support env vars where newlines were escaped as literal "\n".
	normalized := strings.ReplaceAll(strings.TrimSpace(string(pemBytes)), `\n`, "\n")
	block, _ := pem.Decode([]byte(normalized))
	if block == nil {
		return nil, errors.New("invalid APNs private key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if ecKey, ecErr := x509.ParseECPrivateKey(block.Bytes); ecErr == nil {
			return ecKey, nil
		}
		return nil, fmt.Errorf("parse APNs private key: %w", err)
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("APNs private key is not ECDSA")
	}
	if ecKey.Curve != elliptic.P256() {
		return nil, errors.New("APNs private key must use P-256 curve")
	}
	return ecKey, nil
}

func loadAPNSConfigFromEnv() (*controlGroupAPNSConfig, error) {
	keyID := strings.TrimSpace(os.Getenv("OPENBAO_APNS_KEY_ID"))
	teamID := strings.TrimSpace(os.Getenv("OPENBAO_APNS_TEAM_ID"))
	topic := strings.TrimSpace(os.Getenv("OPENBAO_APNS_TOPIC"))
	if topic == "" {
		topic = defaultAPNSTopic
	}

	var keyBytes []byte
	if keyFile := strings.TrimSpace(os.Getenv("OPENBAO_APNS_PRIVATE_KEY_FILE")); keyFile != "" {
		var err error
		keyBytes, err = os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read OPENBAO_APNS_PRIVATE_KEY_FILE: %w", err)
		}
	} else if keyEnv := strings.TrimSpace(os.Getenv("OPENBAO_APNS_PRIVATE_KEY")); keyEnv != "" {
		keyBytes = []byte(keyEnv)
	}

	if keyID == "" || teamID == "" || len(keyBytes) == 0 {
		return nil, nil
	}

	privKey, err := parseAPNSPrivateKey(keyBytes)
	if err != nil {
		return nil, err
	}
	return &controlGroupAPNSConfig{
		KeyID:           keyID,
		TeamID:          teamID,
		Topic:           topic,
		PrivateKey:      privKey,
		ProdEndpoint:    apnsProdEndpoint,
		SandboxEndpoint: apnsSandboxEndpoint,
	}, nil
}

func (c *Core) getAPNSNotifier() *controlGroupAPNSNotifier {
	c.controlGroupAPNSMu.Lock()
	defer c.controlGroupAPNSMu.Unlock()
	if c.controlGroupAPNS == nil {
		c.controlGroupAPNS = &controlGroupAPNSNotifier{}
	}
	return c.controlGroupAPNS
}

func (c *Core) setAPNSConfigForTest(cfg *controlGroupAPNSConfig) {
	n := c.getAPNSNotifier()
	n.mu.Lock()
	defer n.mu.Unlock()
	n.initialized = true
	n.cfg = cfg
	n.cachedJWT = ""
	n.cachedJWTAt = time.Time{}
	if cfg != nil && cfg.HTTPClient != nil {
		n.httpClient = cfg.HTTPClient
	} else {
		n.httpClient = nil
	}
}

func (n *controlGroupAPNSNotifier) loadConfig(c *Core) *controlGroupAPNSConfig {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.initialized {
		n.initialized = true
		cfg, err := loadAPNSConfigFromEnv()
		if err != nil {
			if c != nil && c.logger != nil {
				c.logger.Warn("failed to initialize APNs control-group notifier", "error", err)
			}
			return nil
		}
		n.cfg = cfg
	}
	return n.cfg
}

func (n *controlGroupAPNSNotifier) bearerToken(cfg *controlGroupAPNSConfig, now time.Time) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cachedJWT != "" && now.Sub(n.cachedJWTAt) < apnsJWTRefreshWindow {
		return n.cachedJWT, nil
	}

	headerJSON, _ := json.Marshal(map[string]string{
		"alg": "ES256",
		"kid": cfg.KeyID,
	})
	claimsJSON, _ := json.Marshal(map[string]any{
		"iss": cfg.TeamID,
		"iat": now.Unix(),
	})

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))

	r, s, err := ecdsa.Sign(rand.Reader, cfg.PrivateKey, digest[:])
	if err != nil {
		return "", err
	}

	// JWS ES256 requires fixed-width 32-byte big-endian R || S.
	sig := make([]byte, 64)
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	copy(sig[32-len(rBytes):32], rBytes)
	copy(sig[64-len(sBytes):64], sBytes)

	token := signingInput + "." + enc.EncodeToString(sig)
	n.cachedJWT = token
	n.cachedJWTAt = now
	return token, nil
}

// verifyAPNSJWTForTest is used in tests to verify ES256 JWT signatures.
func verifyAPNSJWT(pub *ecdsa.PublicKey, token string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("malformed jwt")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return errors.New("invalid jwt signature length")
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return errors.New("jwt signature verification failed")
	}
	return nil
}

func (n *controlGroupAPNSNotifier) client(cfg *controlGroupAPNSConfig) *http.Client {
	if cfg != nil && cfg.HTTPClient != nil {
		return cfg.HTTPClient
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.httpClient == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ForceAttemptHTTP2 = true
		n.httpClient = &http.Client{
			Transport: tr,
			Timeout:   apnsHTTPTimeout,
		}
	}
	return n.httpClient
}

func (c *Core) handleControlGroupDevicesRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	callerAuth, _, err := c.authorizerFromRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	if callerAuth == nil || callerAuth.EntityID == "" {
		return nil, &logical.StatusBadRequest{Err: "device registration requires a token with an identity entity"}
	}

	devices, err := c.listEntityControlGroupDevices(ctx, ns, callerAuth.EntityID)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(devices))
	for _, dev := range devices {
		out = append(out, map[string]any{
			"device_id":   dev.DeviceID,
			"device_name": dev.DeviceName,
			"environment": dev.Environment,
			"updated_at":  dev.UpdatedAt.UTC().Format(time.RFC3339),
		})
	}
	apnsEnabled := c.getAPNSNotifier().loadConfig(c) != nil
	return &logical.Response{
		Data: map[string]any{
			"apns_enabled": apnsEnabled,
			"devices":      out,
		},
	}, nil
}

func (c *Core) handleControlGroupDevicesWrite(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	callerAuth, _, err := c.authorizerFromRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	if callerAuth == nil || callerAuth.EntityID == "" {
		return nil, &logical.StatusBadRequest{Err: "device registration requires a token with an identity entity"}
	}

	token, err := validateAPNSDeviceToken(data.Get("device_token").(string))
	if err != nil {
		return nil, err
	}
	env, err := normalizeAPNSEnvironment(data.Get("environment").(string))
	if err != nil {
		return nil, err
	}
	deviceName := truncateDeviceName(data.Get("device_name").(string))
	deviceID := hashDeviceToken(token)

	view := c.controlGroupDevicesView(ns, callerAuth.EntityID)
	existing, err := c.listEntityControlGroupDevices(ctx, ns, callerAuth.EntityID)
	if err != nil {
		return nil, err
	}

	// Keep the registry bounded per entity by pruning the oldest devices if over cap.
	alreadyPresent := false
	for _, d := range existing {
		if d.DeviceID == deviceID {
			alreadyPresent = true
			break
		}
	}
	if !alreadyPresent && len(existing) >= maxDevicesPerEntity {
		sort.Slice(existing, func(i, j int) bool {
			return existing[i].UpdatedAt.Before(existing[j].UpdatedAt)
		})
		for i := 0; i <= len(existing)-maxDevicesPerEntity; i++ {
			_ = view.Delete(ctx, existing[i].DeviceID)
		}
	}

	rec := controlGroupDevice{
		DeviceID:    deviceID,
		DeviceToken: token,
		Environment: env,
		DeviceName:  deviceName,
		UpdatedAt:   time.Now().UTC(),
	}
	encoded, err := jsonutil.EncodeJSON(rec)
	if err != nil {
		return nil, err
	}
	if err := view.Put(ctx, &logical.StorageEntry{
		Key:   deviceID,
		Value: encoded,
	}); err != nil {
		return nil, err
	}

	apnsEnabled := c.getAPNSNotifier().loadConfig(c) != nil
	return &logical.Response{
		Data: map[string]any{
			"registered":   true,
			"apns_enabled": apnsEnabled,
			"device_id":    deviceID,
			"environment":  env,
		},
	}, nil
}

func (c *Core) handleControlGroupDevicesDelete(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	callerAuth, _, err := c.authorizerFromRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	if callerAuth == nil || callerAuth.EntityID == "" {
		return nil, &logical.StatusBadRequest{Err: "device removal requires a token with an identity entity"}
	}

	deviceID := strings.TrimSpace(data.Get("device_id").(string))
	if rawToken := strings.TrimSpace(data.Get("device_token").(string)); rawToken != "" {
		token, err := validateAPNSDeviceToken(rawToken)
		if err != nil {
			return nil, err
		}
		deviceID = hashDeviceToken(token)
	}
	if deviceID == "" {
		return nil, &logical.StatusBadRequest{Err: "missing device_token or device_id"}
	}

	view := c.controlGroupDevicesView(ns, callerAuth.EntityID)
	if err := view.Delete(ctx, deviceID); err != nil {
		return nil, err
	}

	apnsEnabled := c.getAPNSNotifier().loadConfig(c) != nil
	return &logical.Response{
		Data: map[string]any{
			"removed":      true,
			"apns_enabled": apnsEnabled,
			"device_id":    deviceID,
		},
	}, nil
}

func (c *Core) listEntityControlGroupDevices(ctx context.Context, ns *namespace.Namespace, entityID string) ([]controlGroupDevice, error) {
	if ns == nil || entityID == "" {
		return nil, nil
	}
	view := c.controlGroupDevicesView(ns, entityID)
	keys, err := view.List(ctx, "")
	if err != nil {
		return nil, err
	}
	devices := make([]controlGroupDevice, 0, len(keys))
	for _, k := range keys {
		entry, err := view.Get(ctx, k)
		if err != nil || entry == nil {
			continue
		}
		var dev controlGroupDevice
		if err := jsonutil.DecodeJSON(entry.Value, &dev); err != nil {
			continue
		}
		devices = append(devices, dev)
	}
	sort.Slice(devices, func(i, j int) bool {
		return devices[i].UpdatedAt.After(devices[j].UpdatedAt)
	})
	return devices, nil
}

// resolveControlGroupEligibleEntityIDs collects all identity entity IDs belonging to any
// group listed in the control group's factors (including nested member groups), excluding
// the requester when self-authorization is disallowed.
func (c *Core) resolveControlGroupEligibleEntityIDs(ctx context.Context, cg *logical.ControlGroup, requesterEntityID string) []string {
	if cg == nil || c.identityStore == nil {
		return nil
	}
	visitedGroups := make(map[string]struct{})
	entitySet := make(map[string]struct{})

	var walkGroup func(groupID string)
	walkGroup = func(groupID string) {
		if groupID == "" {
			return
		}
		if _, seen := visitedGroups[groupID]; seen {
			return
		}
		visitedGroups[groupID] = struct{}{}

		group, err := c.identityStore.MemDBGroupByID(ctx, groupID, false)
		if err != nil || group == nil {
			return
		}
		for _, eid := range group.MemberEntityIDs {
			if eid == "" {
				continue
			}
			if !cg.SelfAuthorizationAllowed && requesterEntityID != "" && eid == requesterEntityID {
				continue
			}
			entitySet[eid] = struct{}{}
		}
		memberGroups, err := c.identityStore.MemberGroupIDsByID(ctx, groupID)
		if err == nil {
			for _, mgID := range memberGroups {
				walkGroup(mgID)
			}
		}
	}

	for _, factor := range cg.Factors {
		for _, groupName := range factor.Identity.GroupNames {
			group, err := c.identityStore.MemDBGroupByName(ctx, groupName, false)
			if err != nil || group == nil {
				continue
			}
			walkGroup(group.ID)
		}
	}

	out := make([]string, 0, len(entitySet))
	for eid := range entitySet {
		out = append(out, eid)
	}
	sort.Strings(out)
	return out
}

func formatControlGroupRequesterLabel(entity *logical.Entity) string {
	if entity == nil {
		return "Unknown requester"
	}
	for _, alias := range entity.Aliases {
		if alias == nil {
			continue
		}
		machine := strings.TrimSpace(alias.Metadata["machine"])
		roleName := strings.TrimSpace(alias.Metadata["role_name"])
		if machine != "" && roleName != "" {
			return fmt.Sprintf("%s (%s)", machine, roleName)
		}
		if machine != "" {
			return machine
		}
		if roleName != "" {
			name := alias.Name
			if name == "" {
				name = entity.Name
			}
			if name == "" {
				name = "agent"
			}
			return fmt.Sprintf("%s (%s)", name, roleName)
		}
	}
	if entity.Name != "" {
		return entity.Name
	}
	if entity.ID != "" {
		return entity.ID
	}
	return "Unknown requester"
}

func (c *Core) countPendingControlGroupRequestsForEntity(ctx context.Context, ns *namespace.Namespace, entityID string) int {
	if ns == nil || entityID == "" || c.identityStore == nil {
		return 0
	}
	groups, inheritedGroups, err := c.identityStore.GroupsByEntityID(ctx, entityID)
	if err != nil {
		return 0
	}
	allGroups := append(groups, inheritedGroups...)
	aliases := make([]*logical.Alias, 0, len(allGroups))
	for _, g := range allGroups {
		aliases = append(aliases, &logical.Alias{ID: g.ID})
	}
	caller := &logical.Auth{
		EntityID:     entityID,
		GroupAliases: aliases,
	}

	accessors, err := c.controlGroupIndexView(ns).List(ctx, "")
	if err != nil {
		return 0
	}
	now := time.Now()
	count := 0
	for _, accessor := range accessors {
		aEntry, err := c.tokenStore.lookupByAccessor(ctx, accessor, false, false)
		if err != nil || aEntry == nil || aEntry.NamespaceID != ns.ID {
			continue
		}
		wrappingToken, err := c.tokenStore.lookupInternal(ctx, aEntry.TokenID, false, true)
		if err != nil || wrappingToken == nil || wrappingToken.NamespaceID != ns.ID {
			continue
		}
		if wrappingToken.TTL > 0 && time.Unix(wrappingToken.CreationTime, 0).Add(wrappingToken.TTL).Before(now) {
			continue
		}
		cg, err := c.getControlGroupFromTokenEntry(ctx, wrappingToken)
		if err != nil || cg == nil {
			continue
		}
		matched, err := c.callerMatchesControlGroup(ctx, cg, caller)
		if err != nil || !matched {
			continue
		}
		info, _, err := c.buildControlGroupRequestInfo(ctx, accessor, wrappingToken)
		if err == nil && info["status"] == "pending" {
			count++
		}
	}
	return count
}

type controlGroupPushEvent struct {
	Event       string
	Accessor    string
	Operation   string
	Path        string
	Requester   string
	Reason      string
	ExpireUnix  int64
	IsEmergency bool
}

// notifyControlGroupAPNS dispatches APNs alert or badge-sync notifications asynchronously
// to all registered devices of eligible approver entities.
func (c *Core) notifyControlGroupAPNS(ns *namespace.Namespace, cg *logical.ControlGroup, requesterEntityID string, evt controlGroupPushEvent) {
	if ns == nil || cg == nil {
		return
	}
	notifier := c.getAPNSNotifier()
	cfg := notifier.loadConfig(c)
	if cfg == nil {
		return
	}

	var baseCtx context.Context = context.Background()
	if ac := c.activeContext.Load(); ac != nil {
		baseCtx = ac
	}
	nsCtx := namespace.ContextWithNamespace(baseCtx, ns)

	go func() {
		ctx, cancel := context.WithTimeout(nsCtx, apnsHTTPTimeout)
		defer cancel()
		c.sendControlGroupAPNS(ctx, ns, cfg, notifier, cg, requesterEntityID, evt)
	}()
}

func (c *Core) sendControlGroupAPNS(
	ctx context.Context,
	ns *namespace.Namespace,
	cfg *controlGroupAPNSConfig,
	notifier *controlGroupAPNSNotifier,
	cg *logical.ControlGroup,
	requesterEntityID string,
	evt controlGroupPushEvent,
) {
	entityIDs := c.resolveControlGroupEligibleEntityIDs(ctx, cg, requesterEntityID)
	if len(entityIDs) == 0 {
		return
	}

	jwt, err := notifier.bearerToken(cfg, time.Now())
	if err != nil {
		if c.logger != nil {
			c.logger.Warn("failed to sign APNs JWT", "error", err)
		}
		return
	}

	httpClient := notifier.client(cfg)
	for _, eid := range entityIDs {
		devices, err := c.listEntityControlGroupDevices(ctx, ns, eid)
		if err != nil || len(devices) == 0 {
			continue
		}
		badge := c.countPendingControlGroupRequestsForEntity(ctx, ns, eid)
		payload, pushType, priority := buildControlGroupAPNSPayload(evt, badge)
		bodyBytes, err := json.Marshal(payload)
		if err != nil {
			continue
		}

		for _, dev := range devices {
			endpoint := cfg.ProdEndpoint
			if dev.Environment == "sandbox" {
				endpoint = cfg.SandboxEndpoint
			}
			if endpoint == "" {
				endpoint = apnsProdEndpoint
			}
			url := strings.TrimRight(endpoint, "/") + "/3/device/" + dev.DeviceToken
			httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
			if err != nil {
				continue
			}
			httpReq.Header.Set("authorization", "bearer "+jwt)
			httpReq.Header.Set("apns-topic", cfg.Topic)
			httpReq.Header.Set("apns-push-type", pushType)
			httpReq.Header.Set("apns-priority", priority)
			httpReq.Header.Set("content-type", "application/json")
			if evt.Accessor != "" {
				httpReq.Header.Set("apns-collapse-id", "cg-"+evt.Accessor)
			}
			if evt.ExpireUnix > 0 {
				httpReq.Header.Set("apns-expiration", fmt.Sprintf("%d", evt.ExpireUnix))
			}

			resp, err := httpClient.Do(httpReq)
			if err != nil {
				if c.logger != nil {
					c.logger.Warn("APNs push failed", "device_id", dev.DeviceID, "error", err)
				}
				continue
			}
			respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			if resp.StatusCode == http.StatusGone || (resp.StatusCode == http.StatusBadRequest && strings.Contains(string(respBody), "BadDeviceToken")) {
				// Prune invalid/unregistered device token automatically.
				_ = c.controlGroupDevicesView(ns, eid).Delete(ctx, dev.DeviceID)
				continue
			}
			if resp.StatusCode >= 300 && c.logger != nil {
				c.logger.Warn("APNs push rejected", "device_id", dev.DeviceID, "status", resp.StatusCode, "body", string(respBody))
			}
		}
	}
}

func buildControlGroupAPNSPayload(evt controlGroupPushEvent, badge int) (map[string]any, string, string) {
	if evt.Event == "created" {
		title := "Approval needed"
		if evt.IsEmergency {
			title = "EMERGENCY Approval needed"
		}
		op := strings.ToUpper(strings.TrimSpace(evt.Operation))
		if op == "" {
			op = "REQUEST"
		}
		subtitle := fmt.Sprintf("%s · %s %s", evt.Requester, op, evt.Path)
		body := "Open OpenBao to review and approve or deny."
		if r := strings.TrimSpace(evt.Reason); r != "" {
			body = "Note: " + r
		}
		return map[string]any{
			"aps": map[string]any{
				"alert": map[string]string{
					"title":    title,
					"subtitle": subtitle,
					"body":     body,
				},
				"sound":              "default",
				"badge":              badge,
				"category":           "APPROVAL_REQUEST",
				"thread-id":          "openbao-approvals",
				"interruption-level": "time-sensitive",
			},
			"openbao": map[string]any{
				"event":        evt.Event,
				"accessor":     evt.Accessor,
				"path":         evt.Path,
				"operation":    evt.Operation,
				"requester":    evt.Requester,
				"is_emergency": evt.IsEmergency,
			},
		}, "alert", "10"
	}

	// Resolution (approved / denied / unwrapped): silent badge sync.
	return map[string]any{
		"aps": map[string]any{
			"badge":             badge,
			"content-available": 1,
		},
		"openbao": map[string]any{
			"event":    evt.Event,
			"accessor": evt.Accessor,
		},
	}, "background", "5"
}

func (c *Core) notifyControlGroupCreated(
	ns *namespace.Namespace,
	accessor string,
	cg *logical.ControlGroup,
	extraData map[string]string,
	creationTime time.Time,
	ttl time.Duration,
) {
	if ns == nil || cg == nil || accessor == "" {
		return
	}
	var reqEntity logical.Entity
	if raw := extraData["request_entity"]; raw != "" {
		_ = jsonutil.DecodeJSON([]byte(raw), &reqEntity)
	}
	reqPath := extraData[controlGroupMetaPathKey]
	var expireUnix int64
	if ttl > 0 {
		base := creationTime
		if base.IsZero() {
			base = time.Now().UTC()
		}
		expireUnix = base.Add(ttl).Unix()
	}
	c.notifyControlGroupAPNS(ns, cg, reqEntity.ID, controlGroupPushEvent{
		Event:       "created",
		Accessor:    accessor,
		Operation:   extraData[controlGroupMetaOperationKey],
		Path:        reqPath,
		Requester:   formatControlGroupRequesterLabel(&reqEntity),
		Reason:      extraData[controlGroupMetaReasonKey],
		ExpireUnix:  expireUnix,
		IsEmergency: strings.HasPrefix(reqPath, "github-emergency/"),
	})
}

func (c *Core) notifyControlGroupResolvedByTokenID(ctx context.Context, ns *namespace.Namespace, tokenID, accessor, event string) {
	if ns == nil || tokenID == "" {
		return
	}
	tokenEntry, err := c.tokenStore.lookupInternal(ctx, tokenID, false, true)
	if err != nil || tokenEntry == nil {
		return
	}
	cg, err := c.getControlGroupFromTokenEntry(ctx, tokenEntry)
	if err != nil || cg == nil {
		return
	}
	var reqEntityID string
	if origEntity, eErr := c.getEntityFromTokenEntry(ctx, tokenEntry); eErr == nil && origEntity != nil {
		reqEntityID = origEntity.ID
	}
	c.notifyControlGroupAPNS(ns, cg, reqEntityID, controlGroupPushEvent{
		Event:    event,
		Accessor: accessor,
	})
}

