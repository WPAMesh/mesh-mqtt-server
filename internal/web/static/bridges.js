/**
 * Broker bridges: the request and credentials dialogs on My connections, and
 * the admin Bridge requests page (bridges plus observer claims). Rows are built
 * with DOM APIs and actions use data attributes, so user-supplied names and
 * notes never end up in HTML or inline JS.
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

  function isApproved(bridge) {
    return kinds.some(([key]) => bridge['allow_' + key]);
  }

  function requestedTags(bridge) {
    const tags = kinds
      .filter(([key]) => bridge['request_' + key])
      .map(([, label]) => el('span', { className: 'tag', text: label }));
    return tags.length ? [el('div', { className: 'tags' }, tags)] : [el('span', { className: 'text-tertiary', text: 'None' })];
  }

  // Status always has a text label, so tone color is never the only cue.
  function statusLine(tone, icon, text) {
    return el('span', { className: 'tone-' + tone }, [el('span', { 'aria-hidden': 'true', text: icon + ' ' }), text]);
  }

  function bridgeStatus(bridge) {
    if (!isApproved(bridge)) return statusLine('warn', '▲', 'Awaiting review');
    if (!bridge.connections) return statusLine('off', '○', 'Approved · not connected');
    let text = bridge.connections + (bridge.connections === 1 ? ' session' : ' sessions');
    if (bridge.origins) text += ' · ' + bridge.origins + ' sources';
    return statusLine('ok', '●', text);
  }

  function button(label, variant, data) {
    const attrs = { type: 'button', className: 'button button--small' + (variant ? ' button--' + variant : ''), text: label };
    for (const [key, value] of Object.entries(data)) attrs['data-' + key] = String(value);
    return el('button', attrs);
  }

  function bridgeButton(action, bridge, label, variant) {
    return button(label, variant, { 'bridge-action': action, 'bridge-id': bridge.id, 'bridge-name': bridge.name });
  }

  function renderRows(tbody, rows, colspan, emptyText) {
    tbody.replaceChildren();
    if (rows.length === 0) {
      tbody.append(el('tr', {}, [el('td', { colspan: String(colspan), className: 'dtable__empty', text: emptyText })]));
      return;
    }
    tbody.append(...rows);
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

  // ---- My connections: request, credentials, reset ----

  // The user's bridges are rendered into the connections list by the server.
  function myBridgesChanged() {
    if (window.refreshConnections) window.refreshConnections();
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

  // ---- Admin: Bridge requests page ----

  const counts = { pendingBridges: 0, claims: 0 };

  function updateSummary() {
    const summary = document.getElementById('bridges-summary');
    if (!summary) return;
    const parts = [];
    if (counts.pendingBridges) parts.push(counts.pendingBridges + (counts.pendingBridges === 1 ? ' bridge' : ' bridges') + ' awaiting review');
    if (counts.claims) parts.push(counts.claims + (counts.claims === 1 ? ' observer claim' : ' observer claims') + ' awaiting review');
    summary.textContent = parts.length ? parts.join(' · ') : 'Nothing waiting for review';
    summary.className = 'page-head__summary' + (parts.length ? ' tone-warn' : '');
  }

  function grantToggles(bridge) {
    return [el('div', { className: 'grant-toggles' }, kinds.map(([key, label]) => {
      const input = el('input', { type: 'checkbox', className: 'toggle-checkbox', 'data-grant': key });
      input.checked = !!bridge['allow_' + key];
      return el('label', { className: 'toggle-label text-sm' }, [input, el('span', { className: 'toggle-switch' }), label]);
    }))];
  }

  function bridgeStatusCell(bridge) {
    const parts = [bridgeStatus(bridge)];
    if (bridge.reviewed_by) {
      parts.push(el('span', { className: 'dtable__sub', text: 'Reviewed by ' + bridge.reviewed_by + (bridge.reviewed_at ? ', ' + bridge.reviewed_at : '') }));
    }
    return parts;
  }

  // All connections links to a bridge as /bridges#bridge-<id>. The rows load
  // after the browser has already looked for the anchor, so scroll and
  // highlight by hand.
  function revealLinkedBridge() {
    const row = location.hash.startsWith('#bridge-') && document.getElementById(location.hash.slice(1));
    if (!row) return;
    row.classList.add('is-linked');
    row.scrollIntoView({ block: 'center' });
  }

  async function loadAllBridges() {
    const tbody = document.getElementById('admin-bridges-tbody');
    if (!tbody) return;
    try {
      const response = await fetch('/api/bridges?all_users=true');
      if (!response.ok) throw new Error(await response.text());
      const bridges = (await response.json()).bridges;
      // Requests waiting for review first, otherwise oldest first as listed.
      bridges.sort((a, b) => isApproved(a) - isApproved(b));
      counts.pendingBridges = bridges.filter(b => !isApproved(b)).length;

      renderRows(tbody, bridges.map(b => el('tr', { id: 'bridge-' + b.id, 'data-bridge-row': String(b.id) }, [
        cell('Bridge', [
          el('span', { className: 'dtable__name', text: b.name }),
          el('span', { className: 'dtable__ident', text: b.username }),
          b.notes ? el('span', { className: 'dtable__sub dtable__notes', text: b.notes }) : null,
        ]),
        cell('Owner', [b.owner || '—']),
        cell('Requested', requestedTags(b)),
        cell('Granted', grantToggles(b)),
        cell('Status', bridgeStatusCell(b)),
        el('td', { className: 'dtable__actions' }, [
          bridgeButton('save-grants', b, 'Save', 'gold'),
          bridgeButton('delete', b, 'Delete', 'danger'),
        ]),
      ])), 6, 'No bridges yet');
      revealLinkedBridge();
    } catch (error) {
      console.error('Error loading bridges:', error);
      renderRows(tbody, [], 6, 'Error loading bridges');
    }
    updateSummary();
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

  async function loadObserverClaims() {
    const tbody = document.getElementById('admin-claims-tbody');
    if (!tbody) return;
    try {
      const response = await fetch('/api/observer-claims');
      if (!response.ok) throw new Error(await response.text());
      const claims = (await response.json()).claims;
      counts.claims = claims.length;

      renderRows(tbody, claims.map(c => {
        const approve = button('Approve', 'gold', { 'claim-admin': 'confirm', 'claim-id': c.id });
        if (c.linked_to) approve.disabled = true;
        const sameIP = c.observer_ips.includes(c.claim_ip);
        return el('tr', {}, [
          cell('Observer', [
            el('span', { className: 'dtable__name', text: c.observer_name || 'Unnamed observer' }),
            el('span', { className: 'dtable__ident', text: c.pub_key }),
            c.linked_to ? el('span', { className: 'dtable__sub tone-warn', text: 'Already linked to ' + c.linked_to }) : null,
          ]),
          cell('Claimed by', [
            el('span', { text: c.owner }),
            el('span', { className: 'dtable__sub', text: c.created }),
          ]),
          cell('Claimed from', [el('code', { text: c.claim_ip || 'unknown' })]),
          cell('Observer IPs', c.observer_ips.length
            ? c.observer_ips.map(ip => el('div', {}, [el('code', { text: ip })]))
              .concat(sameIP ? [el('span', { className: 'dtable__sub tone-ok', text: 'Matches the claim' })] : [])
            : [el('span', { className: 'text-tertiary', text: 'Not connected' })]),
          el('td', { className: 'dtable__actions' }, [
            approve,
            button('Reject', 'danger', { 'claim-admin': 'reject', 'claim-id': c.id }),
          ]),
        ]);
      }), 5, 'No observer claims waiting');
    } catch (error) {
      console.error('Error loading observer claims:', error);
      renderRows(tbody, [], 5, 'Error loading observer claims');
    }
    updateSummary();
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
    loadAllBridges();
    loadObserverClaims();
  });
})();
