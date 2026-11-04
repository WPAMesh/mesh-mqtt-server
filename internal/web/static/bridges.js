/**
 * Bridge credentials: the user's Bridges section on My Nodes and the admin
 * Bridges page. Rows are built with DOM APIs and actions use data attributes,
 * so user-supplied names and notes never end up in HTML or inline JS.
 */
(function () {
  const kinds = window.bridgeKinds || [];

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (key === 'text') node.textContent = value;
      else if (key === 'className') node.className = value;
      else node.setAttribute(key, value);
    }
    for (const child of children || []) {
      if (child) node.append(child);
    }
    return node;
  }

  function cell(label, children) {
    return el('td', { 'data-label': label }, children);
  }

  function kindBadges(bridge, field) {
    const badges = kinds
      .filter(([key]) => bridge[field + '_' + key])
      .map(([, label]) => el('span', { className: 'badge bridge-badge', text: label }));
    return badges.length ? badges : [el('em', { className: 'text-tertiary', text: 'None' })];
  }

  function statusBadge(bridge) {
    const approved = kinds.some(([key]) => bridge['allow_' + key]);
    return approved
      ? el('span', { className: 'badge bridge-badge-approved', text: 'Approved' })
      : el('span', { className: 'badge bridge-badge-pending', text: 'Pending approval' });
  }

  function connectionsText(bridge) {
    if (!bridge.connections) return 'Offline';
    let text = bridge.connections + (bridge.connections === 1 ? ' session' : ' sessions');
    if (bridge.origins) text += ', ' + bridge.origins + ' forwarded sources';
    return text;
  }

  function actionButton(action, bridge, label, extraClass) {
    return el('button', {
      className: 'btn btn-sm ' + (extraClass || ''),
      'data-bridge-action': action,
      'data-bridge-id': String(bridge.id),
      'data-bridge-name': bridge.name,
      text: label,
    });
  }

  function renderRows(tbody, rows, colspan, emptyText) {
    tbody.replaceChildren();
    if (rows.length === 0) {
      tbody.append(el('tr', {}, [el('td', { colspan: String(colspan), className: 'text-tertiary', text: emptyText })]));
      return;
    }
    tbody.append(...rows);
  }

  async function fetchBridges(allUsers) {
    const response = await fetch('/api/bridges' + (allUsers ? '?all_users=true' : ''));
    if (!response.ok) throw new Error(await response.text());
    return (await response.json()).bridges;
  }

  async function request(method, url, body) {
    const response = await fetch(url, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!response.ok) throw new Error((await response.text()) || response.statusText);
    return response.json();
  }

  // ---- My connections: the user's own bridges ----

  // The user's bridges are rendered into the connections list by the server.
  function myBridgesChanged() {
    if (window.refreshConnections) window.refreshConnections();
    loadMyBridges();
  }

  async function loadMyBridges() {
    const tbody = document.getElementById('my-bridges-tbody');
    if (!tbody) return;
    try {
      const bridges = await fetchBridges(false);
      renderRows(tbody, bridges.map(b => el('tr', {}, [
        cell('Name', [b.name]),
        cell('Username', [el('code', { text: b.username })]),
        cell('Requested', kindBadges(b, 'request')),
        cell('Status', [statusBadge(b)]),
        cell('Connections', [connectionsText(b)]),
        cell('Actions', [
          actionButton('reset-password', b, 'New Password', 'btn-primary'),
          actionButton('delete', b, 'Delete', 'btn-danger'),
        ]),
      ])), 6, 'No bridges yet');
    } catch (error) {
      console.error('Error loading bridges:', error);
      renderRows(tbody, [], 6, 'Error loading bridges');
    }
  }

  function showCredentials(username, password) {
    const section = document.getElementById('my-bridges-section');
    document.getElementById('bridge-cred-server').textContent = (section.dataset.server || '') + ':1883';
    document.getElementById('bridge-cred-username').textContent = username;
    document.getElementById('bridge-cred-password').textContent = password;
    document.getElementById('bridge-credentials-modal').classList.add('opened');
  }

  async function submitRequest() {
    const name = document.getElementById('bridge-name').value.trim();
    const notes = document.getElementById('bridge-notes').value.trim();
    const checked = [...document.querySelectorAll('input[name="bridge-request-kind"]:checked')].map(i => i.value);
    if (!name) {
      alert('Name is required');
      return;
    }
    if (checked.length === 0) {
      alert('Select at least one kind of traffic to forward');
      return;
    }
    const body = { name, notes };
    for (const [key] of kinds) body['request_' + key] = checked.includes(key);

    try {
      const data = await request('POST', '/api/bridges', body);
      document.getElementById('bridge-request-modal').classList.remove('opened');
      document.getElementById('bridge-request-form').reset();
      showCredentials(data.bridge.username, data.password);
      myBridgesChanged();
    } catch (error) {
      alert('Failed to request bridge: ' + error.message);
    }
  }

  async function resetPassword(id, name) {
    if (!confirm('Generate a new password for "' + name + '"? The old one stops working immediately.')) return;
    try {
      const data = await request('POST', '/api/bridges/' + id + '/password');
      showCredentials(data.bridge.username, data.password);
      myBridgesChanged();
    } catch (error) {
      alert('Failed to reset password: ' + error.message);
    }
  }

  // ---- Admin: review and grant ----

  function grantToggles(bridge) {
    return kinds.map(([key, label]) => {
      const input = el('input', { type: 'checkbox', className: 'toggle-checkbox', 'data-grant': key });
      input.checked = !!bridge['allow_' + key];
      return el('label', { className: 'toggle-label text-sm bridge-kind-toggle' }, [
        input, el('span', { className: 'toggle-switch' }), label,
      ]);
    });
  }

  function adminStatus(bridge) {
    const parts = [statusBadge(bridge), el('div', { className: 'text-sm', text: connectionsText(bridge) })];
    if (bridge.reviewed_by) {
      parts.push(el('div', { className: 'text-sm text-tertiary', text: 'Reviewed by ' + bridge.reviewed_by + ' ' + (bridge.reviewed_at || '') }));
    }
    return parts;
  }

  async function loadAllBridges() {
    const tbody = document.getElementById('admin-bridges-tbody');
    if (!tbody) return;
    try {
      const bridges = await fetchBridges(true);
      renderRows(tbody, bridges.map(b => el('tr', { 'data-bridge-row': String(b.id) }, [
        cell('Name', [
          el('div', { text: b.name }),
          b.notes ? el('div', { className: 'text-sm text-tertiary bridge-notes', text: b.notes }) : null,
        ]),
        cell('Owner', [b.owner || '']),
        cell('Username', [el('code', { text: b.username })]),
        cell('Requested', kindBadges(b, 'request')),
        cell('Granted', grantToggles(b)),
        cell('Status', adminStatus(b)),
        cell('Actions', [
          actionButton('save-grants', b, 'Save', 'btn-primary'),
          actionButton('delete', b, 'Delete', 'btn-danger'),
        ]),
      ])), 7, 'No bridges');
    } catch (error) {
      console.error('Error loading bridges:', error);
      renderRows(tbody, [], 7, 'Error loading bridges');
    }
  }

  async function saveGrants(id, name) {
    const row = document.querySelector('[data-bridge-row="' + id + '"]');
    const body = {};
    for (const [key] of kinds) body['allow_' + key] = row.querySelector('[data-grant="' + key + '"]').checked;
    if (body.allow_meshtastic && !confirm('Meshtastic traffic from "' + name + '" will be trusted like a validated gateway and sent to RF. Continue?')) return;
    try {
      await request('PUT', '/api/bridges/' + id, body);
      loadAllBridges();
    } catch (error) {
      alert('Failed to update bridge: ' + error.message);
    }
  }

  // ---- Admin: observer claims ----

  async function loadObserverClaims() {
    const tbody = document.getElementById('admin-claims-tbody');
    if (!tbody) return;
    try {
      const response = await fetch('/api/observer-claims');
      if (!response.ok) throw new Error(await response.text());
      const claims = (await response.json()).claims;
      renderRows(tbody, claims.map(c => {
        const approve = el('button', {
          className: 'btn btn-sm btn-primary', 'data-claim-admin': 'confirm', 'data-claim-id': String(c.id), text: 'Approve',
        });
        if (c.linked_to) approve.disabled = true;
        return el('tr', {}, [
          cell('Observer', [
            el('div', { text: c.observer_name || 'Unnamed observer' }),
            el('code', { className: 'text-sm', text: c.pub_key }),
            c.linked_to ? el('div', { className: 'text-sm text-tertiary', text: 'Already linked to ' + c.linked_to }) : null,
          ]),
          cell('Claimed by', [c.owner]),
          cell('Claimed from', [el('code', { text: c.claim_ip || 'unknown' })]),
          cell('Observer IPs', c.observer_ips.length
            ? c.observer_ips.map(ip => el('div', {}, [el('code', { text: ip })]))
            : [el('em', { className: 'text-tertiary', text: 'Not connected' })]),
          cell('Claimed', [c.created]),
          cell('Actions', [
            approve,
            el('button', { className: 'btn btn-sm btn-danger', 'data-claim-admin': 'reject', 'data-claim-id': String(c.id), text: 'Reject' }),
          ]),
        ]);
      }), 6, 'No pending claims');
    } catch (error) {
      console.error('Error loading observer claims:', error);
      renderRows(tbody, [], 6, 'Error loading observer claims');
    }
  }

  async function reviewClaim(action, id) {
    if (action === 'reject' && !confirm('Reject this observer claim?')) return;
    try {
      if (action === 'confirm') await request('POST', '/api/observer-claims/' + id + '/confirm');
      else await request('DELETE', '/api/observer-claims/' + id);
      loadObserverClaims();
    } catch (error) {
      alert('Failed to update claim: ' + error.message);
    }
  }

  // ---- Shared ----

  async function deleteBridge(id, name) {
    if (!confirm('Delete bridge "' + name + '"? Its connections will be dropped.')) return;
    try {
      await request('DELETE', '/api/bridges/' + id);
      myBridgesChanged();
      loadAllBridges();
    } catch (error) {
      alert('Failed to delete bridge: ' + error.message);
    }
  }

  document.addEventListener('click', function (event) {
    const claim = event.target.closest('[data-claim-admin]');
    if (claim) {
      reviewClaim(claim.dataset.claimAdmin, claim.dataset.claimId);
      return;
    }
    const target = event.target.closest('[data-bridge-action]');
    if (!target) return;
    const { bridgeAction, bridgeId, bridgeName } = target.dataset;
    switch (bridgeAction) {
      case 'open-request':
        document.getElementById('bridge-request-modal').classList.add('opened');
        break;
      case 'close-modal':
        target.closest('.modal-overlay').classList.remove('opened');
        break;
      case 'submit-request':
        submitRequest();
        break;
      case 'copy':
        navigator.clipboard.writeText(document.getElementById(target.dataset.copyFrom).textContent);
        break;
      case 'reset-password':
        resetPassword(bridgeId, bridgeName);
        break;
      case 'save-grants':
        saveGrants(bridgeId, bridgeName);
        break;
      case 'delete':
        deleteBridge(bridgeId, bridgeName);
        break;
    }
  });

  document.addEventListener('DOMContentLoaded', function () {
    loadMyBridges();
    loadAllBridges();
    loadObserverClaims();
  });
})();
