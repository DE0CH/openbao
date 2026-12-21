/**
 * Copyright (c) OpenBao a Series of LF Projects, LLC
 * SPDX-License-Identifier: MPL-2.0
 */

import Controller from '@ember/controller';
import { action } from '@ember/object';
import { inject as service } from '@ember/service';
import { tracked } from '@glimmer/tracking';

function formatRequester(entity) {
  if (!entity) {
    return 'Unknown requester';
  }
  const aliases = Array.isArray(entity.aliases) ? entity.aliases : [];
  for (const alias of aliases) {
    const meta = alias && alias.metadata ? alias.metadata : {};
    if (meta.machine && meta.role_name) {
      return `${meta.machine} (${meta.role_name})`;
    }
    if (meta.machine) {
      return meta.machine;
    }
    if (meta.role_name) {
      return `${alias.name || entity.name || 'agent'} (${meta.role_name})`;
    }
  }
  return entity.name || entity.ID || entity.id || 'Unknown requester';
}

function formatTtl(seconds) {
  if (!seconds || seconds <= 0) {
    return 'Expired';
  }
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  if (mins >= 60) {
    const hrs = Math.floor(mins / 60);
    const remMins = mins % 60;
    return `${hrs}h ${remMins}m`;
  }
  if (mins > 0) {
    return `${mins}m ${secs}s`;
  }
  return `${secs}s`;
}

function formatPermissionMap(perms) {
  if (!perms) {
    return null;
  }
  if (typeof perms === 'string') {
    const trimmed = perms.trim();
    return trimmed || null;
  }
  if (typeof perms === 'object' && !Array.isArray(perms)) {
    const entries = Object.entries(perms)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`);
    return entries.length > 0 ? entries.join(', ') : null;
  }
  return null;
}

function formatStringList(val) {
  if (!val) {
    return null;
  }
  if (Array.isArray(val)) {
    const items = val.map((x) => String(x).trim()).filter(Boolean);
    return items.length > 0 ? items.join(', ') : null;
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    return trimmed || null;
  }
  return null;
}

function formatGithubScope(reqPath, reqData) {
  if (!reqPath || !/^github[\w-]*\/token(\/|$)/.test(reqPath)) {
    return null;
  }
  const data = reqData && typeof reqData === 'object' ? reqData : {};
  const isPresetPath = /^github[\w-]*\/token\/[^/]+/.test(reqPath);
  const repositories = formatStringList(data.repositories);
  const repositoryIds = formatStringList(data.repository_ids);
  const permissions = formatPermissionMap(data.permissions);
  const installation =
    data.installation_id !== undefined && data.installation_id !== null && data.installation_id !== ''
      ? String(data.installation_id)
      : data.org_name || null;
  return {
    isPresetPath,
    repositories,
    repositoryIds,
    permissions,
    installation,
    allReposWarning: !isPresetPath && !repositories && !repositoryIds,
    allPermsWarning: !isPresetPath && !permissions,
  };
}

function formatCloudflareScope(reqPath, reqData) {
  if (!reqPath || !/^cloudflare[\w-]*\/token(\/|$)/.test(reqPath)) {
    return null;
  }
  const data = reqData && typeof reqData === 'object' ? reqData : {};
  const isPresetPath = /^cloudflare[\w-]*\/token\/[^/]+/.test(reqPath);
  const permissions = formatStringList(data.permissions);
  const zones = formatStringList(data.zones);
  const buckets = formatStringList(data.buckets);
  const allZones = data.all_zones === true || data.all_zones === 'true';
  const ttl =
    data.ttl !== undefined && data.ttl !== null && data.ttl !== '' ? String(data.ttl).trim() : null;
  return {
    isPresetPath,
    permissions,
    zones,
    allZones,
    buckets,
    ttl,
  };
}

function extractErrorMessage(err, fallback) {
  if (err && err.errors && err.errors.length > 0) {
    return err.errors.join('; ');
  }
  if (err && err.message) {
    return err.message;
  }
  return fallback;
}

export default class VaultClusterApprovalsController extends Controller {
  @service store;
  @service flashMessages;

  @tracked rawRequests = [];
  @tracked isLoading = false;
  @tracked error = null;
  @tracked statusFilter = 'pending';
  @tracked busyAccessor = null;
  @tracked denyAccessor = null;
  @tracked denyReason = '';

  get isPendingFilter() {
    return this.statusFilter === 'pending';
  }

  get isAllFilter() {
    return this.statusFilter === 'all';
  }

  get pendingCount() {
    return this.rawRequests.filter((r) => r.status === 'pending').length;
  }

  get totalCount() {
    return this.rawRequests.length;
  }

  get visibleRequests() {
    const filtered =
      this.statusFilter === 'pending'
        ? this.rawRequests.filter((r) => r.status === 'pending')
        : this.rawRequests;

    return filtered.map((req) => {
      const auths = Array.isArray(req.authorizations) ? req.authorizations : [];
      const approverNames = auths.map((a) => a.entity_name || a.entity_id).join(', ');
      const status = req.status || 'pending';
      const reqPath = req.request_path || '';
      const githubScope = formatGithubScope(reqPath, req.request_data);
      const cloudflareScope = formatCloudflareScope(reqPath, req.request_data);
      const isEmergencyGithub = reqPath.startsWith('github-emergency/');
      return {
        ...req,
        operationUpper: (req.request_operation || 'request').toUpperCase(),
        requesterLabel: formatRequester(req.request_entity),
        ttlDisplay: formatTtl(req.ttl),
        approverNames,
        githubScope,
        cloudflareScope,
        isEmergencyGithub,
        isPending: status === 'pending',
        isApproved: status === 'approved',
        isDenied: status === 'denied',
        canDeny: status !== 'denied',
        isBusy: this.busyAccessor === req.accessor,
        isDenying: this.denyAccessor === req.accessor,
      };
    });
  }

  @action
  setStatusFilter(filter) {
    this.statusFilter = filter;
  }

  @action
  async loadRequests() {
    this.isLoading = true;
    this.error = null;
    try {
      const adapter = this.store.adapterFor('application');
      const resp = await adapter.ajax('/v1/sys/control-group/requests', 'GET');
      const list = resp && resp.data && Array.isArray(resp.data.requests) ? resp.data.requests : [];
      this.rawRequests = list;
    } catch (err) {
      this.error = extractErrorMessage(
        err,
        'Unable to load control-group requests. Check that your token has read access to sys/control-group/requests.'
      );
      this.rawRequests = [];
    } finally {
      this.isLoading = false;
    }
  }

  @action
  async approveRequest(accessor) {
    this.busyAccessor = accessor;
    this.error = null;
    try {
      const adapter = this.store.adapterFor('application');
      const resp = await adapter.ajax('/v1/sys/control-group/authorize', 'POST', {
        data: { accessor },
      });
      const approved = resp && resp.data && resp.data.approved;
      if (approved) {
        this.flashMessages.success(`Approved control-group request ${accessor}.`);
      } else {
        this.flashMessages.info(
          `Recorded your authorization for ${accessor} (additional approvals required).`
        );
      }
      if (this.denyAccessor === accessor) {
        this.denyAccessor = null;
        this.denyReason = '';
      }
      await this.loadRequests();
    } catch (err) {
      this.error = extractErrorMessage(err, `Failed to approve request ${accessor}.`);
    } finally {
      this.busyAccessor = null;
    }
  }

  @action
  openDeny(accessor) {
    this.denyAccessor = accessor;
    this.denyReason = '';
    this.error = null;
  }

  @action
  cancelDeny() {
    this.denyAccessor = null;
    this.denyReason = '';
  }

  @action
  updateDenyReason(event) {
    this.denyReason = event.target.value;
  }

  @action
  async confirmDeny(accessor) {
    this.busyAccessor = accessor;
    this.error = null;
    try {
      const adapter = this.store.adapterFor('application');
      await adapter.ajax('/v1/sys/control-group/deny', 'POST', {
        data: {
          accessor,
          reason: this.denyReason.trim(),
        },
      });
      this.flashMessages.info(`Denied control-group request ${accessor}.`);
      this.denyAccessor = null;
      this.denyReason = '';
      await this.loadRequests();
    } catch (err) {
      this.error = extractErrorMessage(err, `Failed to deny request ${accessor}.`);
    } finally {
      this.busyAccessor = null;
    }
  }
}
