// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/openbao/openbao/v2/internal/vault/policy"
	"github.com/stretchr/testify/require"
)

func TestControlGroup_APNSKeyParsingAndJWT(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})

	// Also verify escaped newline env-var format works.
	escaped := strings.ReplaceAll(string(pemBytes), "\n", `\n`)
	parsed, err := parseAPNSPrivateKey([]byte(escaped))
	require.NoError(t, err)
	require.True(t, parsed.Equal(priv))

	notifier := &controlGroupAPNSNotifier{}
	cfg := &controlGroupAPNSConfig{
		KeyID:      "RL4PDCA6K5",
		TeamID:     "S64YL394S3",
		Topic:      "dev.de0ch.openbao",
		PrivateKey: parsed,
	}

	jwt1, err := notifier.bearerToken(cfg, time.Now())
	require.NoError(t, err)
	require.NoError(t, verifyAPNSJWT(&priv.PublicKey, jwt1))

	// Cached within refresh window.
	jwt2, err := notifier.bearerToken(cfg, time.Now().Add(10*time.Minute))
	require.NoError(t, err)
	require.Equal(t, jwt1, jwt2)
}

func TestControlGroup_APNSDevicesAndPushFlow(t *testing.T) {
	c, ctx, juniorTok, seniorTok, _ := setupControlGroupInboxFixture(t)

	// Allow approvers to manage their own APNs device registrations.
	approverPol, err := c.policyStore.GetPolicy(ctx, "approver-only", policy.TypeACL)
	require.NoError(t, err)
	updatedPol, err := policy.ParseACLPolicy(namespace.RootNamespace, approverPol.Raw+`
path "sys/control-group/devices" {
  capabilities = ["create", "read", "update", "delete"]
}
`)
	require.NoError(t, err)
	updatedPol.Name = "approver-only"
	require.NoError(t, c.policyStore.SetPolicy(ctx, updatedPol, nil))

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	type capturedPush struct {
		Path     string
		Headers  http.Header
		Payload  map[string]any
		PushType string
	}
	var mu sync.Mutex
	var pushes []capturedPush
	pushCh := make(chan capturedPush, 8)
	returnGoneFor := ""

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)

		authHeader := r.Header.Get("authorization")
		if strings.HasPrefix(authHeader, "bearer ") {
			_ = verifyAPNSJWT(&priv.PublicKey, strings.TrimPrefix(authHeader, "bearer "))
		}

		mu.Lock()
		goneToken := returnGoneFor
		cp := capturedPush{
			Path:     r.URL.Path,
			Headers:  r.Header.Clone(),
			Payload:  payload,
			PushType: r.Header.Get("apns-push-type"),
		}
		pushes = append(pushes, cp)
		mu.Unlock()

		pushCh <- cp
		if goneToken != "" && strings.HasSuffix(r.URL.Path, goneToken) {
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"reason":"Unregistered"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c.setAPNSConfigForTest(&controlGroupAPNSConfig{
		KeyID:           "KEY1234567",
		TeamID:          "S64YL394S3",
		Topic:           "dev.de0ch.openbao",
		PrivateKey:      priv,
		ProdEndpoint:    srv.URL,
		SandboxEndpoint: srv.URL,
		HTTPClient:      srv.Client(),
	})

	deviceToken := strings.Repeat("ab", 32) // 64 hex chars

	// Register device for senior approver.
	regReq := logical.TestRequest(t, logical.UpdateOperation, "sys/control-group/devices")
	regReq.ClientToken = seniorTok
	regReq.Data = map[string]any{
		"device_token": deviceToken,
		"environment":  "production",
		"device_name":  "Deyao iPhone",
	}
	regResp, err := c.HandleRequest(ctx, regReq)
	require.NoError(t, err)
	require.Equal(t, true, regResp.Data["registered"])
	require.Equal(t, true, regResp.Data["apns_enabled"])
	deviceID, _ := regResp.Data["device_id"].(string)
	require.NotEmpty(t, deviceID)

	// Read back registered devices (token itself must not be exposed).
	readReq := logical.TestRequest(t, logical.ReadOperation, "sys/control-group/devices")
	readReq.ClientToken = seniorTok
	readResp, err := c.HandleRequest(ctx, readReq)
	require.NoError(t, err)
	devicesList, ok := readResp.Data["devices"].([]map[string]any)
	require.True(t, ok)
	require.Len(t, devicesList, 1)
	require.Equal(t, "Deyao iPhone", devicesList[0]["device_name"])
	_, hasRawToken := devicesList[0]["device_token"]
	require.False(t, hasRawToken)

	// Junior triggers a control-group wrapped request -> should send alert APNs push to senior.
	cgReq := logical.TestRequest(t, logical.ReadOperation, "secret/sensitive/demo")
	cgReq.ClientToken = juniorTok
	cgReq.Headers = map[string][]string{
		"X-Bao-Control-Group-Reason": {"Need demo PIN for integration test"},
	}
	cgResp, err := c.HandleRequest(ctx, cgReq)
	require.NoError(t, err)
	require.NotNil(t, cgResp.WrapInfo)
	accessor := cgResp.WrapInfo.Accessor

	select {
	case cp := <-pushCh:
		require.Equal(t, "/3/device/"+deviceToken, cp.Path)
		require.Equal(t, "alert", cp.PushType)
		require.Equal(t, "dev.de0ch.openbao", cp.Headers.Get("apns-topic"))
		require.Equal(t, "cg-"+accessor, cp.Headers.Get("apns-collapse-id"))
		authHdr := cp.Headers.Get("authorization")
		require.True(t, strings.HasPrefix(authHdr, "bearer "))
		require.NoError(t, verifyAPNSJWT(&priv.PublicKey, strings.TrimPrefix(authHdr, "bearer ")))

		aps := cp.Payload["aps"].(map[string]any)
		require.Equal(t, float64(1), aps["badge"])
		require.Equal(t, "APPROVAL_REQUEST", aps["category"])
		alert := aps["alert"].(map[string]any)
		require.Equal(t, "Approval needed", alert["title"])
		require.Contains(t, alert["subtitle"].(string), "secret/sensitive/demo")
		require.Contains(t, alert["body"].(string), "Need demo PIN for integration test")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for APNs alert push")
	}

	// Deny triggers silent badge-sync push (badge = 0).
	denyReq := logical.TestRequest(t, logical.UpdateOperation, "sys/control-group/deny")
	denyReq.ClientToken = seniorTok
	denyReq.Data = map[string]any{
		"accessor": accessor,
		"reason":   "Not needed",
	}
	_, err = c.HandleRequest(ctx, denyReq)
	require.NoError(t, err)

	select {
	case cp := <-pushCh:
		require.Equal(t, "background", cp.PushType)
		aps := cp.Payload["aps"].(map[string]any)
		require.Equal(t, float64(0), aps["badge"])
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for APNs badge sync push")
	}

	// Simulate 410 Gone -> device token is pruned automatically.
	mu.Lock()
	returnGoneFor = deviceToken
	mu.Unlock()

	cgReq2 := logical.TestRequest(t, logical.ReadOperation, "secret/sensitive/demo")
	cgReq2.ClientToken = juniorTok
	_, err = c.HandleRequest(ctx, cgReq2)
	require.NoError(t, err)

	select {
	case <-pushCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for second APNs push")
	}

	require.Eventually(t, func() bool {
		r, err := c.HandleRequest(ctx, readReq)
		if err != nil {
			return false
		}
		list, ok := r.Data["devices"].([]map[string]any)
		return ok && len(list) == 0
	}, 3*time.Second, 50*time.Millisecond, "expected 410 Gone device to be pruned")
}
