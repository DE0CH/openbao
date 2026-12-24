// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/jsonutil"
	"github.com/openbao/openbao/sdk/v2/helper/locksutil"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/plugin/pb"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/openbao/openbao/v2/internal/vault/barrier"
	"github.com/openbao/openbao/v2/internal/vault/policy"
	"google.golang.org/protobuf/proto"
)

const (
	controlGroupRequestHelp   = `This endpoint will provide info about a token associated with the given accessor. Response will not contain the token ID. Only applicable when control-group policy resulted in wrapped response.`
	controlGroupAuthorizeHelp = `This endpoint will authorize a token associated with the given accessor. Response will not contain the token ID. Only applicable when control-group policy resulted in wrapped response.`
	controlGroupDenyHelp      = `This endpoint will deny a control-group request associated with the given accessor, clearing its deferred request so it can never be unwrapped.`
	controlGroupRequestsHelp  = `This endpoint lists active control-group requests in the caller's namespace that the caller is eligible to review.`

	coreControlGroupIndexPath      = "core/control-group/index/"
	controlGroupReasonHeader       = "X-Bao-Control-Group-Reason"
	controlGroupLegacyReasonHeader = "X-Vault-Control-Group-Reason"
	controlGroupMaxReasonLen       = 512

	controlGroupMetaReasonKey    = "control_group_reason"
	controlGroupMetaDeniedKey    = "control_group_denied"
	controlGroupMetaOperationKey = "control_group_operation"
	controlGroupMetaPathKey      = "control_group_path"
)

type controlGroupDenial struct {
	Timestamp  time.Time `json:"timestamp"`
	EntityID   string    `json:"entity_id"`
	EntityName string    `json:"entity_name"`
	Reason     string    `json:"reason,omitempty"`
}

// ErrControlGroupNotFound error indicates that a token entry is not governed by a control group
var ErrControlGroupNotFound = errors.New("token internal meta does not contain control group")

// ErrDeferredRequestNotFound error indicates that a token entry does not contain deferred request
var ErrDeferredRequestNotFound = errors.New("token internal meta does not contain deferred request")

// controlGroupRequestResponseSchema defines the response schema for control group lookup
// This schema is used both for OpenAPI generation and ensures handler consistency
var controlGroupRequestResponseSchema = map[string]*framework.FieldSchema{
	"approved": {
		Type:        framework.TypeBool,
		Description: "Status of the wrapping token",
		Required:    true,
	},
	"request_operation": {
		Type:        framework.TypeString,
		Description: "The original request operation",
		Required:    true,
	},
	"request_path": {
		Type:        framework.TypeString,
		Description: "The original request path",
		Required:    true,
	},
	"request_data": {
		Type:        framework.TypeMap,
		Description: "The original request data",
		Required:    true,
	},
	"request_entity": {
		Type:        framework.TypeMap,
		Description: "The original requesting entity",
		Required:    true,
	},
	"authorizations": {
		Type:        framework.TypeSlice,
		Description: "The authorizations posted to this token",
		Required:    true,
	},
	"denied": {
		Type:        framework.TypeBool,
		Description: "Whether the control group request has been denied",
	},
	"denial": {
		Type:        framework.TypeMap,
		Description: "Details of the denial, if the request has been denied",
	},
	"reason": {
		Type:        framework.TypeString,
		Description: "Optional requester-supplied reason for the request",
	},
	"status": {
		Type:        framework.TypeString,
		Description: "Current status of the control group request (pending, approved, or denied)",
	},
	"creation_time": {
		Type:        framework.TypeString,
		Description: "RFC3339 timestamp when the wrapped request was created",
	},
	"expire_time": {
		Type:        framework.TypeString,
		Description: "RFC3339 timestamp when the wrapped request expires",
	},
	"ttl": {
		Type:        framework.TypeInt64,
		Description: "Remaining TTL in seconds for the wrapped request",
	},
}

// controlGroupAuthorizeResponseSchema defines the response schema for control group authorization.
// This schema is used both for OpenAPI generation and ensures handler consistency
var controlGroupAuthorizeResponseSchema = map[string]*framework.FieldSchema{
	"approved": {
		Type:        framework.TypeBool,
		Description: "Status of the wrapping token",
		Required:    true,
	},
}

var controlGroupDenyResponseSchema = map[string]*framework.FieldSchema{
	"approved": {
		Type:        framework.TypeBool,
		Description: "Status of the wrapping token (always false after denial)",
		Required:    true,
	},
	"denied": {
		Type:        framework.TypeBool,
		Description: "Whether the control group request was denied",
		Required:    true,
	},
	"denial": {
		Type:        framework.TypeMap,
		Description: "Details of the recorded denial",
		Required:    true,
	},
}

var controlGroupRequestsResponseSchema = map[string]*framework.FieldSchema{
	"keys": {
		Type:        framework.TypeStringSlice,
		Description: "Accessors of matching active control-group requests",
		Required:    true,
	},
	"requests": {
		Type:        framework.TypeSlice,
		Description: "Detailed metadata for each matching active control-group request",
		Required:    true,
	},
}

func truncateControlGroupReason(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if utf8.RuneCountInString(s) <= controlGroupMaxReasonLen {
		return s
	}
	return string([]rune(s)[:controlGroupMaxReasonLen])
}

func extractControlGroupReason(headers map[string][]string) string {
	if len(headers) == 0 {
		return ""
	}
	for _, want := range []string{controlGroupReasonHeader, controlGroupLegacyReasonHeader} {
		for k, vals := range headers {
			if strings.EqualFold(k, want) {
				for _, v := range vals {
					if reason := truncateControlGroupReason(v); reason != "" {
						return reason
					}
				}
			}
		}
	}
	return ""
}

func (c *Core) controlGroupIndexView(ns *namespace.Namespace) barrier.View {
	return c.NamespaceView(ns).SubView(coreControlGroupIndexPath)
}

func (c *Core) putControlGroupIndex(ctx context.Context, ns *namespace.Namespace, accessor string) error {
	if ns == nil || accessor == "" {
		return nil
	}
	return c.controlGroupIndexView(ns).Put(ctx, &logical.StorageEntry{
		Key:   accessor,
		Value: []byte("{}"),
	})
}

func (c *Core) deleteControlGroupIndex(ctx context.Context, ns *namespace.Namespace, accessor string) error {
	if ns == nil || accessor == "" {
		return nil
	}
	return c.controlGroupIndexView(ns).Delete(ctx, accessor)
}

func (c *Core) getDenialFromTokenEntry(tokenEntry *logical.TokenEntry) (*controlGroupDenial, error) {
	if tokenEntry == nil || tokenEntry.InternalMeta == nil {
		return nil, nil
	}
	raw, ok := tokenEntry.InternalMeta[controlGroupMetaDeniedKey]
	if !ok || raw == "" {
		return nil, nil
	}
	var denial controlGroupDenial
	if err := jsonutil.DecodeJSON([]byte(raw), &denial); err != nil {
		return nil, err
	}
	return &denial, nil
}

// makeLogicalControlGroup copies a vault.ControlGroup to a logical.ControlGroup
func makeLogicalControlGroup(authResultsControlGroup *policy.ControlGroup) *logical.ControlGroup {
	if authResultsControlGroup == nil {
		return nil
	}

	cg := &logical.ControlGroup{
		TTL:                      authResultsControlGroup.TTL,
		SelfAuthorizationAllowed: authResultsControlGroup.SelfAuthorizationAllowed,
	}
	cg.Factors = make([]logical.ControlGroupFactor, len(authResultsControlGroup.Factors))
	for i, factor := range authResultsControlGroup.Factors {
		cg.Factors[i] = logical.ControlGroupFactor{
			Name:                   factor.Name,
			ControlledCapabilities: factor.ControlledCapabilities,
			Identity: logical.ControlGroupIdentity{
				GroupNames: factor.Identity.GroupNames,
				Approvals:  factor.Identity.Approvals,
			},
		}
	}
	return cg
}

// getRequestFromTokenEntry fetchest original request from tokenEntry
func (c *Core) getRequestFromTokenEntry(ctx context.Context, tokenEntry *logical.TokenEntry) (*logical.Request, error) {
	reqProtoBase64, ok := tokenEntry.InternalMeta["request"]
	if !ok {
		return nil, ErrDeferredRequestNotFound
	}

	reqBytes, err := base64.StdEncoding.DecodeString(reqProtoBase64)
	if err != nil {
		return nil, fmt.Errorf("token internal meta request doesn't decode: %w", err)
	}

	reqPb := pb.Request{}
	var req *logical.Request
	if err := proto.Unmarshal([]byte(reqBytes), &reqPb); err != nil {
		return nil, err
	}

	req, err = pb.ProtoRequestToLogicalRequest(&reqPb)
	if err != nil {
		return nil, err
	}
	return req, nil
}

// getControlGroup fetches control group from a token entry (where present) given a token
func (c *Core) getControlGroup(ctx context.Context, token string) (*logical.ControlGroup, error) {
	tokenEntry, err := c.tokenStore.Lookup(ctx, token)
	if err != nil {
		return nil, err
	}
	return c.getControlGroupFromTokenEntry(ctx, tokenEntry)
}

// getControlGroupFromTokenEntry fetches control group from a token entry where present
func (c *Core) getControlGroupFromTokenEntry(ctx context.Context, tokenEntry *logical.TokenEntry) (*logical.ControlGroup, error) {
	controlGroup, ok := tokenEntry.InternalMeta["control_group"]
	if !ok {
		return nil, ErrControlGroupNotFound
	}

	cg := logical.ControlGroup{}
	if err := jsonutil.DecodeJSON([]byte(controlGroup), &cg); err != nil {
		return nil, err
	}

	return &cg, nil
}

// getEnitityFromTokenEntry fetches entity from a token entry where present
func (c *Core) getEntityFromTokenEntry(ctx context.Context, tokenEntry *logical.TokenEntry) (*logical.Entity, error) {
	entityJson, ok := tokenEntry.InternalMeta["request_entity"]
	if !ok {
		return nil, errors.New("token internal meta does not contain request entity")
	}

	entity := logical.Entity{}
	if err := jsonutil.DecodeJSON([]byte(entityJson), &entity); err != nil {
		return nil, err
	}

	return &entity, nil
}

// setEntityInTokenEntry replaces the original request logical  entity in the given token entry
func (c *Core) setEntityInTokenEntry(ctx context.Context, tokenEntry *logical.TokenEntry, requestEntity *logical.Entity) error {
	entity, err := jsonutil.EncodeJSON(requestEntity)
	if err != nil {
		return err
	}
	if tokenEntry.InternalMeta == nil {
		tokenEntry.InternalMeta = map[string]string{}
	}
	tokenEntry.InternalMeta["request_entity"] = string(entity)
	return c.tokenStore.store(ctx, tokenEntry)
}

// setControlGroupInTokenEntry replaces the control group meta data on a given token entry
func (c *Core) setControlGroupInTokenEntry(ctx context.Context, tokenEntry *logical.TokenEntry, cg *logical.ControlGroup) error {
	cgJson, err := jsonutil.EncodeJSON(cg)
	if err != nil {
		return err
	}
	if tokenEntry.InternalMeta == nil {
		tokenEntry.InternalMeta = map[string]string{}
	}
	tokenEntry.InternalMeta["control_group"] = string(cgJson)
	return c.tokenStore.store(ctx, tokenEntry)
}

// validateControlGroup checks for a passing control group factor; passes if there is no control group config
func (c *Core) validateControlGroup(ctx context.Context, tokenEntry *logical.TokenEntry, requestCapability logical.Operation) (bool, error) {
	denial, err := c.getDenialFromTokenEntry(tokenEntry)
	if err != nil {
		return false, err
	}
	if denial != nil {
		return false, nil
	}

	cg, err := c.getControlGroupFromTokenEntry(ctx, tokenEntry)
	// when no control group policy found, we pass the validation check
	if errors.Is(err, ErrControlGroupNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}

	applicableControlGroups := 0
	passingControlGroups := 0
	for _, factor := range cg.Factors {

		// Does factor apply? Yes when ControlledCapabilities is empty or
		// request operation matches.
		if len(factor.ControlledCapabilities) == 0 ||
			slices.Contains(factor.ControlledCapabilities, requestCapability) {
			applicableControlGroups++
		} else {
			continue
		}

		// count authorizations which have not expired
		approvalCount := 0
		for _, auth := range factor.Authorizations {
			if auth.Timestamp.Add(cg.TTL).After(time.Now()) {
				approvalCount++
			}
		}

		// any factor having approvalCount >= required approvals
		// will validate the token
		if approvalCount >= factor.Identity.Approvals {
			passingControlGroups++
		}
	}
	if applicableControlGroups == passingControlGroups {
		return true, nil
	}

	return false, nil
}

// addAuthorization updates the control group metadata on the token with the given approval if applicable.
// rw lock is obtained and released during the operation.
func (c *Core) addAuthorization(ctx context.Context, token string, approver *logical.Auth) error {
	// obtain rw lock for the token
	lock := locksutil.LockForKey(c.tokenStore.tokenLocks, token)
	lock.Lock()
	defer lock.Unlock()

	tokenEntry, err := c.tokenStore.lookupInternal(ctx, token, false, false)
	if err != nil {
		return err
	}

	denial, err := c.getDenialFromTokenEntry(tokenEntry)
	if err != nil {
		return err
	}
	if denial != nil {
		return &logical.StatusBadRequest{Err: "control group request has been denied"}
	}

	cg, err := c.getControlGroupFromTokenEntry(ctx, tokenEntry)
	if err != nil {
		return err
	}

	// if there's no control group, no action taken but not an error
	if cg == nil {
		return nil
	}

	originalEntity, err := c.getEntityFromTokenEntry(ctx, tokenEntry)
	if err != nil {
		return err
	}

	addingAuthorization := false
	for i, factor := range cg.Factors {
		// For each group listed in the control group factor identity, get its ID
		identityGroupIDs := []string{}
		for _, name := range factor.Identity.GroupNames {
			group, err := c.identityStore.MemDBGroupByName(ctx, name, false)
			if err != nil {
				return err
			}
			if group != nil {
				identityGroupIDs = append(identityGroupIDs, group.ID)
			}
		}

		for _, group := range approver.GroupAliases {
			if slices.Contains(identityGroupIDs, group.ID) {
				// make sure token doesn't have same identity as approver
				if !cg.SelfAuthorizationAllowed && originalEntity.ID == approver.EntityID {
					return fmt.Errorf("token owner cannot be approver")
				}

				// make sure approver hasn't already approved
				for _, auth := range factor.Authorizations {
					if auth.EntityID == approver.EntityID {
						return fmt.Errorf("approver has already authorized")
					}
				}

				addingAuthorization = true
				cg.Factors[i].Authorizations = append(factor.Authorizations, logical.ControlGroupAuthorization{
					Timestamp:  time.Now(),
					EntityName: approver.DisplayName,
					EntityID:   approver.EntityID,
				})
			}
		}
	}

	if addingAuthorization {
		err = c.setControlGroupInTokenEntry(ctx, tokenEntry, cg)
		if err != nil {
			return err
		}
	}

	return nil
}

func (c *Core) authorizerFromRequest(ctx context.Context, req *logical.Request) (*logical.Auth, bool, error) {
	_, authorizerToken, authorizerIdentity, _, err := c.fetchACLTokenEntryAndEntity(ctx, req)
	if err != nil {
		return nil, false, err
	}
	if authorizerToken == nil {
		return nil, false, &logical.StatusBadRequest{Err: "missing auth"}
	}

	var authorizerGroupAliases []*logical.Alias
	if authorizerToken.EntityID != "" {
		groups, inheritedGroups, err := c.identityStore.GroupsByEntityID(ctx, authorizerToken.EntityID)
		if err != nil {
			return nil, false, err
		}
		authorizerGroups := append(groups, inheritedGroups...)
		authorizerGroupAliases = make([]*logical.Alias, 0, len(authorizerGroups))
		for _, group := range authorizerGroups {
			authorizerGroupAliases = append(authorizerGroupAliases, &logical.Alias{
				ID: group.ID,
			})
		}
	}

	isRoot := slices.Contains(authorizerToken.Policies, "root")
	return &logical.Auth{
		EntityID:     authorizerIdentity.GetID(),
		DisplayName:  authorizerToken.DisplayName,
		GroupAliases: authorizerGroupAliases,
	}, isRoot, nil
}

func (c *Core) callerMatchesControlGroup(ctx context.Context, cg *logical.ControlGroup, caller *logical.Auth) (bool, error) {
	if cg == nil || caller == nil {
		return false, nil
	}
	callerGroups := make(map[string]struct{}, len(caller.GroupAliases))
	for _, g := range caller.GroupAliases {
		callerGroups[g.ID] = struct{}{}
	}
	if len(callerGroups) == 0 {
		return false, nil
	}

	for _, factor := range cg.Factors {
		for _, name := range factor.Identity.GroupNames {
			group, err := c.identityStore.MemDBGroupByName(ctx, name, false)
			if err != nil {
				return false, err
			}
			if group != nil {
				if _, ok := callerGroups[group.ID]; ok {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// denyControlGroup marks a control-group wrapping token as denied and wipes its deferred request
// so it can never be unwrapped or executed.
func (c *Core) denyControlGroup(ctx context.Context, token string, approver *logical.Auth, reason string) (*controlGroupDenial, error) {
	lock := locksutil.LockForKey(c.tokenStore.tokenLocks, token)
	lock.Lock()
	defer lock.Unlock()

	tokenEntry, err := c.tokenStore.lookupInternal(ctx, token, false, false)
	if err != nil {
		return nil, err
	}
	if tokenEntry == nil {
		return nil, &logical.StatusBadRequest{Err: "invalid wrapping token"}
	}

	cg, err := c.getControlGroupFromTokenEntry(ctx, tokenEntry)
	if err != nil {
		return nil, err
	}
	if cg == nil {
		return nil, &logical.StatusBadRequest{Err: "token is not governed by a control group"}
	}

	existingDenial, err := c.getDenialFromTokenEntry(tokenEntry)
	if err != nil {
		return nil, err
	}
	if existingDenial != nil {
		return nil, &logical.StatusBadRequest{Err: "control group request has already been denied"}
	}

	originalEntity, err := c.getEntityFromTokenEntry(ctx, tokenEntry)
	if err != nil {
		return nil, err
	}

	matched, err := c.callerMatchesControlGroup(ctx, cg, approver)
	if err != nil {
		return nil, err
	}
	if !matched {
		return nil, logical.ErrPermissionDenied
	}

	if !cg.SelfAuthorizationAllowed && originalEntity.ID == approver.EntityID {
		return nil, fmt.Errorf("token owner cannot be approver")
	}

	// Preserve operation and path metadata before wiping the executable deferred request.
	if tokenEntry.InternalMeta == nil {
		tokenEntry.InternalMeta = map[string]string{}
	}
	if tokenEntry.InternalMeta[controlGroupMetaOperationKey] == "" || tokenEntry.InternalMeta[controlGroupMetaPathKey] == "" {
		if origReq, reqErr := c.getRequestFromTokenEntry(ctx, tokenEntry); reqErr == nil && origReq != nil {
			if tokenEntry.InternalMeta[controlGroupMetaOperationKey] == "" {
				tokenEntry.InternalMeta[controlGroupMetaOperationKey] = string(origReq.Operation)
			}
			if tokenEntry.InternalMeta[controlGroupMetaPathKey] == "" {
				tokenEntry.InternalMeta[controlGroupMetaPathKey] = origReq.Path
			}
		}
	}

	// Permanently remove the deferred request payload so unwrap can never execute it.
	delete(tokenEntry.InternalMeta, "request")

	denial := &controlGroupDenial{
		Timestamp:  time.Now().UTC(),
		EntityID:   approver.EntityID,
		EntityName: approver.DisplayName,
		Reason:     truncateControlGroupReason(reason),
	}
	denialJSON, err := jsonutil.EncodeJSON(denial)
	if err != nil {
		return nil, err
	}
	tokenEntry.InternalMeta[controlGroupMetaDeniedKey] = string(denialJSON)

	if err := c.tokenStore.store(ctx, tokenEntry); err != nil {
		return nil, err
	}
	return denial, nil
}

func (c *Core) buildControlGroupRequestInfo(ctx context.Context, accessor string, wrappingToken *logical.TokenEntry) (map[string]any, time.Time, error) {
	denial, err := c.getDenialFromTokenEntry(wrappingToken)
	if err != nil {
		return nil, time.Time{}, err
	}

	var (
		reqOp   logical.Operation
		reqPath string
		reqData map[string]any
	)
	originalRequest, reqErr := c.getRequestFromTokenEntry(ctx, wrappingToken)
	if reqErr == nil && originalRequest != nil {
		reqOp = originalRequest.Operation
		reqPath = originalRequest.Path
		reqData = originalRequest.Data
	} else if denial != nil {
		reqOp = logical.Operation(wrappingToken.InternalMeta[controlGroupMetaOperationKey])
		reqPath = wrappingToken.InternalMeta[controlGroupMetaPathKey]
		if reqPath == "" {
			reqPath = wrappingToken.Path
		}
		reqData = map[string]any{}
	} else {
		return nil, time.Time{}, &logical.StatusBadRequest{Err: "invalid wrapping token"}
	}
	if reqData == nil {
		reqData = map[string]any{}
	}

	approved := false
	if denial == nil {
		approved, err = c.validateControlGroup(ctx, wrappingToken, reqOp)
		if err != nil {
			return nil, time.Time{}, err
		}
	}

	cg, err := c.getControlGroupFromTokenEntry(ctx, wrappingToken)
	if err != nil {
		return nil, time.Time{}, err
	}

	originalEntity, err := c.getEntityFromTokenEntry(ctx, wrappingToken)
	if err != nil {
		return nil, time.Time{}, err
	}

	auths := []map[string]any{}
	if cg != nil {
		for _, approval := range cg.Authorizations() {
			auths = append(auths, map[string]any{
				"entity_id":   approval.EntityID,
				"entity_name": approval.EntityName,
			})
		}
	}

	status := "pending"
	if denial != nil {
		status = "denied"
	} else if approved {
		status = "approved"
	}

	creationTime := time.Unix(wrappingToken.CreationTime, 0).UTC()
	var expireTimeStr string
	var ttlSeconds int64
	if wrappingToken.TTL > 0 {
		expireTime := creationTime.Add(wrappingToken.TTL)
		expireTimeStr = expireTime.Format(time.RFC3339)
		if rem := time.Until(expireTime); rem > 0 {
			ttlSeconds = int64(rem.Seconds())
		}
	}

	var denialMap map[string]any
	if denial != nil {
		denialMap = map[string]any{
			"timestamp":   denial.Timestamp.Format(time.RFC3339),
			"entity_id":   denial.EntityID,
			"entity_name": denial.EntityName,
			"reason":      denial.Reason,
		}
	}

	data := map[string]any{
		"accessor":          accessor,
		"status":            status,
		"approved":          approved,
		"denied":            denial != nil,
		"denial":            denialMap,
		"request_operation": reqOp,
		"request_path":      reqPath,
		"request_data":      reqData,
		"request_entity":    originalEntity,
		"reason":            wrappingToken.InternalMeta[controlGroupMetaReasonKey],
		"authorizations":    auths,
		"creation_time":     creationTime.Format(time.RFC3339),
		"expire_time":       expireTimeStr,
		"ttl":               ttlSeconds,
	}
	return data, creationTime, nil
}

// handleControlGroupRequest handles the sys/control-group/request path for querying information about
// a particular token. This can be used to see which policies are applicable.
func (c *Core) handleControlGroupRequest(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	accessor := data.Get("accessor").(string)
	if accessor == "" {
		return nil, &logical.StatusBadRequest{Err: "missing accessor"}
	}

	aEntry, err := c.tokenStore.lookupByAccessor(ctx, accessor, false, false)
	if err != nil {
		return nil, err
	}
	if aEntry == nil {
		return nil, &logical.StatusBadRequest{Err: "invalid accessor"}
	}

	wrappingToken, err := c.tokenStore.lookupInternal(ctx, aEntry.TokenID, false, true)
	if err != nil {
		return logical.ErrorResponse(err.Error()), logical.ErrInvalidRequest
	}
	if wrappingToken == nil {
		return nil, &logical.StatusBadRequest{Err: "invalid wrapping token"}
	}

	info, _, err := c.buildControlGroupRequestInfo(ctx, accessor, wrappingToken)
	if err != nil {
		if _, ok := errors.AsType[*logical.StatusBadRequest](err); ok {
			return nil, err
		}
		return logical.ErrorResponse(err.Error()), logical.ErrInvalidRequest
	}

	return &logical.Response{
		Data: info,
	}, nil
}

// handleControlGroupAuthorize handles the sys/control-group/authorize path for authorizing
// a wrapped response token governed by a control-group policy.
func (c *Core) handleControlGroupAuthorize(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	accessor := data.Get("accessor").(string)
	if accessor == "" {
		return nil, &logical.StatusBadRequest{Err: "missing accessor"}
	}

	aEntry, err := c.tokenStore.lookupByAccessor(ctx, accessor, false, false)
	if err != nil {
		return nil, err
	}
	if aEntry == nil {
		return nil, &logical.StatusBadRequest{Err: "invalid accessor"}
	}

	authorizerAuth, _, err := c.authorizerFromRequest(ctx, req)
	if err != nil {
		return nil, err
	}

	// Add authorization record to the token entry if applicable
	err = c.addAuthorization(ctx, aEntry.TokenID, authorizerAuth)
	if err != nil {
		return nil, err
	}

	// Prepare the field data required for a lookup call
	d := &framework.FieldData{
		Raw: map[string]any{
			"accessor": accessor,
		},
		Schema: map[string]*framework.FieldSchema{
			"accessor": {
				Type:        framework.TypeString,
				Description: "Accessor to lookup control group state",
			},
		},
	}

	lookupResponse, err := c.handleControlGroupRequest(ctx, req, d)
	if err != nil {
		return nil, err
	}
	if lookupResponse == nil {
		return nil, errors.New("failed to lookup the token")
	}
	if lookupResponse.IsError() {
		return lookupResponse, nil
	}

	if ns, nsErr := namespace.FromContext(ctx); nsErr == nil {
		c.notifyControlGroupResolvedByTokenID(ctx, ns, aEntry.TokenID, accessor, "authorized")
	}

	// Only return the "approved" information
	resp := logical.Response{
		Data: map[string]any{
			"approved": lookupResponse.Data["approved"],
		},
	}

	return &resp, nil
}

// handleControlGroupDeny handles the sys/control-group/deny path for explicitly denying
// a control-group wrapped response token so it can never be unwrapped.
func (c *Core) handleControlGroupDeny(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	accessor := data.Get("accessor").(string)
	if accessor == "" {
		return nil, &logical.StatusBadRequest{Err: "missing accessor"}
	}
	reason, _ := data.Get("reason").(string)

	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	aEntry, err := c.tokenStore.lookupByAccessor(ctx, accessor, false, false)
	if err != nil {
		return nil, err
	}
	if aEntry == nil || aEntry.NamespaceID != ns.ID {
		return nil, &logical.StatusBadRequest{Err: "invalid accessor"}
	}

	authorizerAuth, _, err := c.authorizerFromRequest(ctx, req)
	if err != nil {
		return nil, err
	}

	denial, err := c.denyControlGroup(ctx, aEntry.TokenID, authorizerAuth, reason)
	if err != nil {
		return nil, err
	}

	c.notifyControlGroupResolvedByTokenID(ctx, ns, aEntry.TokenID, accessor, "denied")

	return &logical.Response{
		Data: map[string]any{
			"approved": false,
			"denied":   true,
			"denial": map[string]any{
				"timestamp":   denial.Timestamp.Format(time.RFC3339),
				"entity_id":   denial.EntityID,
				"entity_name": denial.EntityName,
				"reason":      denial.Reason,
			},
		},
	}, nil
}

// handleControlGroupRequests lists active control-group requests in the caller's namespace
// that the caller is eligible to review (or all active requests for root tokens).
func (c *Core) handleControlGroupRequests(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	callerAuth, isRoot, err := c.authorizerFromRequest(ctx, req)
	if err != nil {
		return nil, err
	}

	statusFilter := strings.ToLower(strings.TrimSpace(data.Get("status").(string)))
	if statusFilter == "" {
		statusFilter = "all"
	}
	switch statusFilter {
	case "all", "pending", "approved", "denied":
	default:
		return nil, &logical.StatusBadRequest{Err: fmt.Sprintf("invalid status filter %q (expected all, pending, approved, or denied)", statusFilter)}
	}

	accessors, err := c.controlGroupIndexView(ns).List(ctx, "")
	if err != nil {
		return nil, err
	}

	type indexedReq struct {
		accessor     string
		creationTime time.Time
		info         map[string]any
	}
	now := time.Now()
	items := make([]indexedReq, 0, len(accessors))

	for _, accessor := range accessors {
		aEntry, err := c.tokenStore.lookupByAccessor(ctx, accessor, false, false)
		if err != nil || aEntry == nil || aEntry.NamespaceID != ns.ID {
			if err == nil && (aEntry == nil || aEntry.NamespaceID != ns.ID) {
				_ = c.deleteControlGroupIndex(ctx, ns, accessor)
			}
			continue
		}

		wrappingToken, err := c.tokenStore.lookupInternal(ctx, aEntry.TokenID, false, true)
		if err != nil || wrappingToken == nil || wrappingToken.NamespaceID != ns.ID {
			if err == nil {
				_ = c.deleteControlGroupIndex(ctx, ns, accessor)
			}
			continue
		}

		// Lazily prune expired wrapping tokens that haven't been swept yet.
		if wrappingToken.TTL > 0 && time.Unix(wrappingToken.CreationTime, 0).Add(wrappingToken.TTL).Before(now) {
			_ = c.deleteControlGroupIndex(ctx, ns, accessor)
			continue
		}

		cg, err := c.getControlGroupFromTokenEntry(ctx, wrappingToken)
		if err != nil || cg == nil {
			if errors.Is(err, ErrControlGroupNotFound) || cg == nil {
				_ = c.deleteControlGroupIndex(ctx, ns, accessor)
			}
			continue
		}

		if !isRoot {
			matched, err := c.callerMatchesControlGroup(ctx, cg, callerAuth)
			if err != nil {
				return nil, err
			}
			if !matched {
				continue
			}
		}

		info, createdAt, err := c.buildControlGroupRequestInfo(ctx, accessor, wrappingToken)
		if err != nil {
			continue
		}

		if statusFilter != "all" && info["status"] != statusFilter {
			continue
		}

		items = append(items, indexedReq{
			accessor:     accessor,
			creationTime: createdAt,
			info:         info,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if !items[i].creationTime.Equal(items[j].creationTime) {
			return items[i].creationTime.After(items[j].creationTime)
		}
		return items[i].accessor < items[j].accessor
	})

	keys := make([]string, 0, len(items))
	requests := make([]map[string]any, 0, len(items))
	for _, it := range items {
		keys = append(keys, it.accessor)
		requests = append(requests, it.info)
	}

	return &logical.Response{
		Data: map[string]any{
			"keys":     keys,
			"requests": requests,
		},
	}, nil
}
