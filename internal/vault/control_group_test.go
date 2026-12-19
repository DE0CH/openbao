// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-uuid"
	"github.com/openbao/openbao/sdk/v2/helper/jsonutil"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/identity"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/openbao/openbao/v2/internal/vault/policy"
	"github.com/stretchr/testify/require"
)

func TestControlGroup_makeLogicalControlGroup(t *testing.T) {
	input := &policy.ControlGroup{
		TTL: 14440,
		Factors: []policy.ControlGroupFactor{
			{
				Name:                   "tester",
				ControlledCapabilities: []logical.Operation{logical.CreateOperation},
				Identity: policy.ControlGroupIdentity{
					GroupNames: []string{"admin"},
					Approvals:  2,
				},
			},
		},
	}
	output := makeLogicalControlGroup(input)
	require.IsType(t, logical.ControlGroup{}, *output)
	require.Equal(t, time.Duration(14440), output.TTL)
	require.Equal(t, "tester", output.Factors[0].Name)
	require.Equal(t, []logical.Operation{logical.CreateOperation}, output.Factors[0].ControlledCapabilities)
	require.Equal(t, []string{"admin"}, output.Factors[0].Identity.GroupNames)

	output = makeLogicalControlGroup(nil)
	require.Empty(t, output)
}

func TestControlGroup_getControlGroup(t *testing.T) {
	c, _, _ := TestCoreUnsealed(t)

	ctx := namespace.RootContext(context.Background())
	originalCG := logical.ControlGroup{
		TTL: time.Duration(14440),
		Factors: []logical.ControlGroupFactor{
			{
				Name: "test-cg",
				Identity: logical.ControlGroupIdentity{
					GroupNames: []string{"secops"},
					Approvals:  2,
				},
			},
		},
	}

	cg, err := jsonutil.EncodeJSON(originalCG)
	require.Nil(t, err)

	creationTime := time.Now()
	te := logical.TokenEntry{
		Path:           "token/create",
		Policies:       []string{"response-wrapping"},
		CreationTime:   creationTime.Unix(),
		TTL:            time.Hour,
		NumUses:        3,
		ExplicitMaxTTL: time.Hour,
		NamespaceID:    "root",
		InternalMeta: map[string]string{
			"control_group": string(cg),
		},
		Meta: map[string]string{
			"ttl": "600s",
		},
	}

	testMakeTokenDirectly(t, ctx, c.tokenStore, &te)
	require.NotEmpty(t, te.ID)

	// Extract control group from token entry
	fetchedCG, err := c.getControlGroupFromTokenEntry(ctx, &te)
	require.Nil(t, err)
	require.Equal(t, &originalCG, fetchedCG)
}

func TestControlGroup_setControlGroup(t *testing.T) {
	c, _, _ := TestCoreUnsealed(t)

	creationTime := time.Now()
	te := &logical.TokenEntry{
		Path:           "token/create",
		Policies:       []string{"response-wrapping"},
		CreationTime:   creationTime.Unix(),
		TTL:            time.Hour,
		NumUses:        3,
		ExplicitMaxTTL: time.Hour,
		NamespaceID:    "root",
		Meta: map[string]string{
			"ttl": "600s",
		},
	}

	ctx := namespace.RootContext(context.Background())
	testMakeTokenDirectly(t, ctx, c.tokenStore, te)
	require.NotEmpty(t, te.ID)                         // id has been created
	require.Empty(t, te.InternalMeta["control_group"]) // no control group

	cg := logical.ControlGroup{
		TTL: time.Duration(14440),
		Factors: []logical.ControlGroupFactor{
			{
				Name: "test-cg",
				Identity: logical.ControlGroupIdentity{
					GroupNames: []string{"secops"},
					Approvals:  2,
				},
			},
		},
	}

	// Set control group via token
	err := c.setControlGroupInTokenEntry(ctx, te, &cg)
	require.Nil(t, err)

	// Token entry should now have control group
	te, err = c.tokenStore.Lookup(ctx, te.ID)
	require.Nil(t, err)

	require.NotEmpty(t, te)
	require.NotEmpty(t, te.InternalMeta["control_group"])
}

func TestControlGroup_addAuthorization(t *testing.T) {
	c, _, _ := TestCoreUnsealed(t)
	i := c.identityStore

	creationTime := time.Now()
	wrappingTokenEntry := &logical.TokenEntry{
		Path:           "token/create",
		Policies:       []string{"response-wrapping"},
		CreationTime:   creationTime.Unix(),
		TTL:            time.Hour,
		NumUses:        3,
		ExplicitMaxTTL: time.Hour,
		NamespaceID:    "root",
		Meta: map[string]string{
			"ttl": "600s",
		},
	}

	ctx := namespace.RootContext(context.Background())
	testMakeTokenDirectly(t, ctx, c.tokenStore, wrappingTokenEntry)
	require.NotEmpty(t, wrappingTokenEntry.ID)                          // id has been created
	require.Empty(t, wrappingTokenEntry.InternalMeta["control_group"])  // no control group
	require.Empty(t, wrappingTokenEntry.InternalMeta["request_entity"]) // no request data

	// Create group for approver membership
	secOpsGroup := identity.Group{
		ID:          "secops-id",
		Name:        "secops",
		NamespaceID: namespace.RootNamespaceID,
		BucketKey:   i.EntityPacker(ctx).BucketKey("secops-id"),
	}

	txn := i.Txn(ctx, true)
	err := i.MemDBUpsertGroupInTxn(txn, &secOpsGroup)
	require.NoError(t, err)
	txn.Commit()

	cg := logical.ControlGroup{
		TTL: time.Duration(14440),
		Factors: []logical.ControlGroupFactor{
			{
				Name: "test-secops",
				Identity: logical.ControlGroupIdentity{
					GroupNames: []string{"secops"},
					Approvals:  2,
				},
			},
			{
				Name: "test-admin",
				Identity: logical.ControlGroupIdentity{
					GroupNames: []string{"admin"},
					Approvals:  2,
				},
			},
			{
				Name: "test-both",
				Identity: logical.ControlGroupIdentity{
					GroupNames: []string{"admin", "secops"},
					Approvals:  2,
				},
			},
		},
	}

	requestEntity := logical.Entity{
		ID:   "requesting-entity",
		Name: "Joe User",
	}

	// Set control group in token
	err = c.setControlGroupInTokenEntry(ctx, wrappingTokenEntry, &cg)
	require.Nil(t, err)

	// Set request entity in token
	err = c.setEntityInTokenEntry(ctx, wrappingTokenEntry, &requestEntity)
	require.Nil(t, err)

	// addAuthorzation
	var groups []*logical.Alias
	groups = append(groups, &logical.Alias{
		ID: "secops-id",
	})
	auth := logical.Auth{
		EntityID:     "approving-user-id",
		DisplayName:  "user@example.com",
		GroupAliases: groups,
	}
	// addAuthorization converts the control group factor identity group names to IDs.
	err = c.addAuthorization(ctx, wrappingTokenEntry.ID, &auth)
	require.Nil(t, err)

	// Token entry should now have the authorization
	wrappingTokenEntry, err = c.tokenStore.lookupInternal(ctx, wrappingTokenEntry.ID, false, false)
	require.Nil(t, err)
	cgFetched, err := c.getControlGroupFromTokenEntry(ctx, wrappingTokenEntry)
	require.Nil(t, err)

	// expect all matching factors to receive an authorization
	require.NotEmpty(t, cgFetched)
	require.Len(t, cgFetched.Factors[0].Authorizations, 1)
	require.Len(t, cgFetched.Factors[1].Authorizations, 0)
	require.Len(t, cgFetched.Factors[2].Authorizations, 1)

	// Second authorization by same user will result in error
	err = c.addAuthorization(ctx, wrappingTokenEntry.ID, &auth)
	require.NotNil(t, err)

	// Authorization by the original request entity will result in error
	auth.EntityID = requestEntity.ID
	err = c.addAuthorization(ctx, wrappingTokenEntry.ID, &auth)
	require.NotNil(t, err)

	// Authorization by the token owner will NOT result in error
	// if policy permits self authorization
	cg.SelfAuthorizationAllowed = true
	err = c.setControlGroupInTokenEntry(ctx, wrappingTokenEntry, &cg)
	require.Nil(t, err)

	// Self-authorize, no error
	auth.EntityID = requestEntity.ID
	err = c.addAuthorization(ctx, wrappingTokenEntry.ID, &auth)
	require.Nil(t, err)
}

func TestControlGroup_validateControlGroup(t *testing.T) {
	c, _, _ := TestCoreUnsealed(t)
	i := c.identityStore

	creationTime := time.Now()
	te := &logical.TokenEntry{
		Path:           "token/create",
		Policies:       []string{"response-wrapping"},
		CreationTime:   creationTime.Unix(),
		TTL:            time.Hour,
		NumUses:        3,
		ExplicitMaxTTL: time.Hour,
		NamespaceID:    "root",
		Meta: map[string]string{
			"ttl": "600s",
		},
	}

	ctx := namespace.RootContext(context.Background())
	testMakeTokenDirectly(t, ctx, c.tokenStore, te)
	require.NotEmpty(t, te.ID)                 // id has been created
	require.Empty(t, te.Meta["control_group"]) // no control group

	cg := logical.ControlGroup{
		TTL: time.Duration(1 * time.Second),
		Factors: []logical.ControlGroupFactor{
			{
				Name:                   "test-secops",
				ControlledCapabilities: []logical.Operation{logical.ReadOperation},
				Identity: logical.ControlGroupIdentity{
					GroupNames: []string{"secops"},
					Approvals:  2,
				},
			},
			{
				Name:                   "test-admin",
				ControlledCapabilities: []logical.Operation{logical.PatchOperation},
				Identity: logical.ControlGroupIdentity{
					GroupNames: []string{"admin"},
					Approvals:  2,
				},
			},
			{
				Name:                   "test-both",
				ControlledCapabilities: []logical.Operation{logical.ReadOperation},
				Identity: logical.ControlGroupIdentity{
					GroupNames: []string{"admin", "secops"},
					Approvals:  2,
				},
			},
		},
	}

	requestEntity := logical.Entity{
		ID:   "requesting-entity",
		Name: "Joe User",
	}

	// Set control group in token
	err := c.setControlGroupInTokenEntry(ctx, te, &cg)
	require.Nil(t, err)

	// Set request entity in token
	err = c.setEntityInTokenEntry(ctx, te, &requestEntity)
	require.Nil(t, err)

	// Create group for approver membership
	secOpsGroup := identity.Group{
		ID:          "secops-id",
		Name:        "secops",
		NamespaceID: namespace.RootNamespaceID,
		BucketKey:   i.EntityPacker(ctx).BucketKey("secops-id"),
	}

	txn := i.Txn(ctx, true)
	err = i.MemDBUpsertGroupInTxn(txn, &secOpsGroup)
	require.NoError(t, err)
	txn.Commit()

	// addAuthorzation
	var groups []*logical.Alias
	groups = append(groups, &logical.Alias{
		ID: "secops-id",
	})

	entityID, err := uuid.GenerateUUID()
	require.Nil(t, err)
	auth := logical.Auth{
		DisplayName:  "user@example.com",
		GroupAliases: groups,
		EntityID:     entityID,
	}
	err = c.addAuthorization(ctx, te.ID, &auth)
	require.Nil(t, err)

	// Should not yet validate for Read
	validates, err := c.validateControlGroup(ctx, te, logical.ReadOperation)
	require.Nil(t, err)
	require.False(t, validates)

	// but should validate for unprotected operation
	validates, err = c.validateControlGroup(ctx, te, logical.ListOperation)
	require.Nil(t, err)
	require.True(t, validates)

	// Second auth by different user should authorize
	auth.EntityID = auth.EntityID + "_new"
	err = c.addAuthorization(ctx, te.ID, &auth)
	require.Nil(t, err)

	// now validates for Read
	te, err = c.tokenStore.lookupInternal(ctx, te.ID, false, false)
	require.Nil(t, err)
	validates, err = c.validateControlGroup(ctx, te, logical.ReadOperation)
	require.Nil(t, err)
	require.True(t, validates)

	// After TTL, authorizations should expire
	time.Sleep(1 * time.Second)
	te, err = c.tokenStore.lookupInternal(ctx, te.ID, false, false)
	require.Nil(t, err)
	validates, err = c.validateControlGroup(ctx, te, logical.ReadOperation)
	require.Nil(t, err)
	require.False(t, validates)
}

func TestControlGroup_ExtractReason(t *testing.T) {
	require.Equal(t, "", extractControlGroupReason(nil))
	require.Equal(t, "Run monthly audit", extractControlGroupReason(map[string][]string{
		"X-Bao-Control-Group-Reason": {"  Run monthly audit  "},
	}))
	require.Equal(t, "Legacy header", extractControlGroupReason(map[string][]string{
		"x-vault-control-group-reason": {"Legacy header"},
	}))
	// X-Bao takes precedence over X-Vault
	require.Equal(t, "Preferred", extractControlGroupReason(map[string][]string{
		"X-Bao-Control-Group-Reason":   {"Preferred"},
		"X-Vault-Control-Group-Reason": {"Fallback"},
	}))
	// Long UTF-8 reason is truncated safely to controlGroupMaxReasonLen runes
	longReason := strings.Repeat("é", controlGroupMaxReasonLen+25)
	got := extractControlGroupReason(map[string][]string{
		"X-Bao-Control-Group-Reason": {longReason},
	})
	require.Equal(t, controlGroupMaxReasonLen, len([]rune(got)))
}

func setupControlGroupInboxFixture(t *testing.T) (c *Core, ctx context.Context, juniorTok, seniorTok, outsiderTok string) {
	t.Helper()
	var rootTok string
	c, _, rootTok = TestCoreUnsealed(t)
	ctx = namespace.RootContext(context.Background())

	// Seed a protected secret at secret/sensitive/demo (kv v1 mounted at secret/ by default in TestCoreUnsealed)
	writeReq := logical.TestRequest(t, logical.UpdateOperation, "secret/sensitive/demo")
	writeReq.ClientToken = rootTok
	writeReq.Data = map[string]any{"pin": "4242"}
	_, err := c.HandleRequest(ctx, writeReq)
	require.NoError(t, err)

	// Policies: junior-agent gated by control_group; approver-only has ONLY sys/control-group/* (zero sudo/auth/token/*)
	juniorPol, err := policy.ParseACLPolicy(namespace.RootNamespace, `
path "secret/sensitive/*" {
  capabilities = ["read"]
  control_group {
    ttl = "30m"
    factor "senior-approval" {
      identity {
        group_names = ["senior-approvers"]
        approvals   = 1
      }
    }
  }
}
path "sys/control-group/request" {
  capabilities = ["update"]
}
`)
	require.NoError(t, err)
	juniorPol.Name = "junior-agent"
	require.NoError(t, c.policyStore.SetPolicy(ctx, juniorPol, nil))

	approverPol, err := policy.ParseACLPolicy(namespace.RootNamespace, `
path "sys/control-group/requests" {
  capabilities = ["read", "list"]
}
path "sys/control-group/request" {
  capabilities = ["update"]
}
path "sys/control-group/authorize" {
  capabilities = ["update"]
}
path "sys/control-group/deny" {
  capabilities = ["update"]
}
`)
	require.NoError(t, err)
	approverPol.Name = "approver-only"
	require.NoError(t, c.policyStore.SetPolicy(ctx, approverPol, nil))

	is := c.identityStore
	txn := is.Txn(ctx, true)
	for _, ent := range []*identity.Entity{
		{ID: "junior-ent", Name: "junior-box", NamespaceID: namespace.RootNamespaceID, BucketKey: is.EntityPacker(ctx).BucketKey("junior-ent")},
		{ID: "senior-ent", Name: "deyao", NamespaceID: namespace.RootNamespaceID, BucketKey: is.EntityPacker(ctx).BucketKey("senior-ent")},
		{ID: "outsider-ent", Name: "outsider", NamespaceID: namespace.RootNamespaceID, BucketKey: is.EntityPacker(ctx).BucketKey("outsider-ent")},
	} {
		require.NoError(t, is.MemDBUpsertEntityInTxn(txn, ent))
	}
	require.NoError(t, is.MemDBUpsertGroupInTxn(txn, &identity.Group{
		ID:              "senior-approvers-id",
		Name:            "senior-approvers",
		NamespaceID:     namespace.RootNamespaceID,
		MemberEntityIDs: []string{"senior-ent"},
		BucketKey:       is.GroupPacker(ctx).BucketKey("senior-approvers-id"),
	}))
	txn.Commit()

	juniorTE := &logical.TokenEntry{
		ID:          "junior-tok",
		DisplayName: "approle-junior",
		EntityID:    "junior-ent",
		Policies:    []string{"default", "junior-agent"},
		TTL:         time.Hour,
		NamespaceID: namespace.RootNamespaceID,
	}
	testMakeTokenDirectly(t, ctx, c.tokenStore, juniorTE)

	seniorTE := &logical.TokenEntry{
		ID:          "senior-tok",
		DisplayName: "oidc-deyao",
		EntityID:    "senior-ent",
		Policies:    []string{"default", "approver-only"},
		TTL:         time.Hour,
		NamespaceID: namespace.RootNamespaceID,
	}
	testMakeTokenDirectly(t, ctx, c.tokenStore, seniorTE)

	outsiderTE := &logical.TokenEntry{
		ID:          "outsider-tok",
		DisplayName: "oidc-outsider",
		EntityID:    "outsider-ent",
		Policies:    []string{"default", "approver-only"},
		TTL:         time.Hour,
		NamespaceID: namespace.RootNamespaceID,
	}
	testMakeTokenDirectly(t, ctx, c.tokenStore, outsiderTE)

	return c, ctx, juniorTE.ID, seniorTE.ID, outsiderTE.ID
}

func TestControlGroup_InboxListApproveUnwrap(t *testing.T) {
	c, ctx, juniorTok, seniorTok, outsiderTok := setupControlGroupInboxFixture(t)

	// 1. Junior requests protected secret with reason header -> wrapped automatically
	secReq := logical.TestRequest(t, logical.ReadOperation, "secret/sensitive/demo")
	secReq.ClientToken = juniorTok
	secReq.Headers = map[string][]string{
		controlGroupReasonHeader: {"Run monthly audit"},
	}
	resp, err := c.HandleRequest(ctx, secReq)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotNil(t, resp.WrapInfo)
	require.Empty(t, resp.Data)
	accessor := resp.WrapInfo.Accessor
	wrapTok := resp.WrapInfo.Token
	require.NotEmpty(t, accessor)
	require.NotEmpty(t, wrapTok)

	// 2. Outsider cannot see the pending request (group-scoped inbox)
	outList := logical.TestRequest(t, logical.ReadOperation, "sys/control-group/requests")
	outList.ClientToken = outsiderTok
	resp, err = c.HandleRequest(ctx, outList)
	require.NoError(t, err)
	require.Empty(t, resp.Data["keys"])
	require.Empty(t, resp.Data["requests"])

	// 3. Senior sees the pending request via GET (and LIST) with zero auth/token/* permissions
	for _, op := range []logical.Operation{logical.ReadOperation, logical.ListOperation} {
		listReq := logical.TestRequest(t, op, "sys/control-group/requests")
		listReq.ClientToken = seniorTok
		resp, err = c.HandleRequest(ctx, listReq)
		require.NoError(t, err)
		require.Equal(t, []string{accessor}, resp.Data["keys"])
		reqs := resp.Data["requests"].([]map[string]any)
		require.Len(t, reqs, 1)
		require.Equal(t, accessor, reqs[0]["accessor"])
		require.Equal(t, "pending", reqs[0]["status"])
		require.Equal(t, false, reqs[0]["approved"])
		require.Equal(t, false, reqs[0]["denied"])
		require.Equal(t, "secret/sensitive/demo", reqs[0]["request_path"])
		require.Equal(t, "Run monthly audit", reqs[0]["reason"])
	}

	// 4. Senior approves the request
	authReq := logical.TestRequest(t, logical.UpdateOperation, "sys/control-group/authorize")
	authReq.ClientToken = seniorTok
	authReq.Data = map[string]any{"accessor": accessor}
	resp, err = c.HandleRequest(ctx, authReq)
	require.NoError(t, err)
	require.Equal(t, true, resp.Data["approved"])

	// Status filter reflects approved state
	pendReq := logical.TestRequest(t, logical.ReadOperation, "sys/control-group/requests")
	pendReq.ClientToken = seniorTok
	pendReq.Data = map[string]any{"status": "pending"}
	resp, err = c.HandleRequest(ctx, pendReq)
	require.NoError(t, err)
	require.Empty(t, resp.Data["keys"])

	// 5. Junior unwraps once -> gets secret
	unwrapReq := logical.TestRequest(t, logical.UpdateOperation, "sys/wrapping/unwrap")
	unwrapReq.ClientToken = wrapTok
	resp, err = c.HandleRequest(ctx, unwrapReq)
	require.NoError(t, err)
	require.Equal(t, "4242", resp.Data["pin"])

	// 6. After unwrap, index entry is cleaned up automatically
	afterList := logical.TestRequest(t, logical.ReadOperation, "sys/control-group/requests")
	afterList.ClientToken = seniorTok
	resp, err = c.HandleRequest(ctx, afterList)
	require.NoError(t, err)
	require.Empty(t, resp.Data["keys"])
}

func TestControlGroup_DenyWorkflow(t *testing.T) {
	c, ctx, juniorTok, seniorTok, outsiderTok := setupControlGroupInboxFixture(t)

	// 1. Junior requests protected secret
	secReq := logical.TestRequest(t, logical.ReadOperation, "secret/sensitive/demo")
	secReq.ClientToken = juniorTok
	secReq.Headers = map[string][]string{
		controlGroupReasonHeader: {"Suspicious bulk export"},
	}
	resp, err := c.HandleRequest(ctx, secReq)
	require.NoError(t, err)
	require.NotNil(t, resp.WrapInfo)
	accessor := resp.WrapInfo.Accessor
	wrapTok := resp.WrapInfo.Token

	// 2. Outsider cannot deny
	outDeny := logical.TestRequest(t, logical.UpdateOperation, "sys/control-group/deny")
	outDeny.ClientToken = outsiderTok
	outDeny.Data = map[string]any{"accessor": accessor, "reason": "nope"}
	_, err = c.HandleRequest(ctx, outDeny)
	require.ErrorIs(t, err, logical.ErrPermissionDenied)

	// 3. Senior explicitly denies with a reason
	denyReq := logical.TestRequest(t, logical.UpdateOperation, "sys/control-group/deny")
	denyReq.ClientToken = seniorTok
	denyReq.Data = map[string]any{"accessor": accessor, "reason": "Not approved for bulk export"}
	resp, err = c.HandleRequest(ctx, denyReq)
	require.NoError(t, err)
	require.Equal(t, false, resp.Data["approved"])
	require.Equal(t, true, resp.Data["denied"])
	denial := resp.Data["denial"].(map[string]any)
	require.Equal(t, "Not approved for bulk export", denial["reason"])
	require.Equal(t, "oidc-deyao", denial["entity_name"])

	// 4. Subsequent authorize or second deny is rejected
	authReq := logical.TestRequest(t, logical.UpdateOperation, "sys/control-group/authorize")
	authReq.ClientToken = seniorTok
	authReq.Data = map[string]any{"accessor": accessor}
	_, err = c.HandleRequest(ctx, authReq)
	require.Error(t, err)
	require.Contains(t, err.Error(), "denied")

	_, err = c.HandleRequest(ctx, denyReq)
	require.Error(t, err)
	require.Contains(t, err.Error(), "already been denied")

	// 5. Junior polling sys/control-group/request immediately sees denied=true + reason
	pollReq := logical.TestRequest(t, logical.UpdateOperation, "sys/control-group/request")
	pollReq.ClientToken = juniorTok
	pollReq.Data = map[string]any{"accessor": accessor}
	resp, err = c.HandleRequest(ctx, pollReq)
	require.NoError(t, err)
	require.Equal(t, false, resp.Data["approved"])
	require.Equal(t, true, resp.Data["denied"])
	require.Equal(t, "denied", resp.Data["status"])
	require.Equal(t, "secret/sensitive/demo", resp.Data["request_path"])
	require.Equal(t, "Suspicious bulk export", resp.Data["reason"])

	// 6. Unwrap fails immediately with permission denied
	unwrapReq := logical.TestRequest(t, logical.UpdateOperation, "sys/wrapping/unwrap")
	unwrapReq.ClientToken = wrapTok
	_, err = c.HandleRequest(ctx, unwrapReq)
	require.ErrorIs(t, err, logical.ErrPermissionDenied)

	// 7. Inbox status filter reflects denied vs pending
	pendReq := logical.TestRequest(t, logical.ReadOperation, "sys/control-group/requests")
	pendReq.ClientToken = seniorTok
	pendReq.Data = map[string]any{"status": "pending"}
	resp, err = c.HandleRequest(ctx, pendReq)
	require.NoError(t, err)
	require.Empty(t, resp.Data["keys"])

	deniedList := logical.TestRequest(t, logical.ReadOperation, "sys/control-group/requests")
	deniedList.ClientToken = seniorTok
	deniedList.Data = map[string]any{"status": "denied"}
	resp, err = c.HandleRequest(ctx, deniedList)
	require.NoError(t, err)
	require.Equal(t, []string{accessor}, resp.Data["keys"])
}
