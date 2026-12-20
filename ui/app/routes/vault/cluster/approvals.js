/**
 * Copyright (c) OpenBao a Series of LF Projects, LLC
 * SPDX-License-Identifier: MPL-2.0
 */

import Route from '@ember/routing/route';

export default class VaultClusterApprovalsRoute extends Route {
  model() {
    return this.modelFor('vault.cluster');
  }

  setupController(controller, model) {
    super.setupController(controller, model);
    controller.loadRequests();
  }
}
