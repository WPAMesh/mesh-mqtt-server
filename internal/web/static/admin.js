/**
 * Admin pages: All connections row actions, Users and Blocked nodes.
 * Actions use data attributes so names never end up in inline JS.
 */
(function () {
  const $ = id => document.getElementById(id);

  async function request(method, url, body) {
    const response = await fetch(url, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!response.ok) throw new Error((await response.text()) || response.statusText);
    return response.json();
  }

  function showMsg(id, text, tone) {
    const msg = $(id);
    msg.textContent = text;
    msg.dataset.tone = tone || '';
  }

  function openModal(id) {
    $(id).classList.add('opened');
  }

  function closeModals() {
    document.querySelectorAll('.modal-overlay.opened').forEach(m => m.classList.remove('opened'));
  }

  async function loadFragment(tbodyId, url, colspan) {
    const tbody = $(tbodyId);
    if (!tbody) return false;
    try {
      const response = await fetch(url);
      if (!response.ok) throw new Error(await response.text());
      tbody.innerHTML = await response.text();
      return true;
    } catch (error) {
      console.error('Error loading ' + url + ':', error);
      tbody.innerHTML = '<tr><td colspan="' + colspan + '" class="dtable__empty">Couldn\'t load this list</td></tr>';
      return false;
    }
  }

  // ---- Blocking (Blocked nodes page and All connections rows) ----

  function openBlockDialog(nodeId) {
    $('block-node-id').value = nodeId || '';
    $('block-reason').value = '';
    showMsg('block-msg', '');
    openModal('block-node-modal');
    (nodeId ? $('block-reason') : $('block-node-id')).focus();
  }

  async function submitBlock() {
    const nodeId = $('block-node-id').value.trim();
    const reason = $('block-reason').value.trim();
    if (!/^![0-9a-f]{8}$/i.test(nodeId)) {
      showMsg('block-msg', 'Enter a node ID like !aabbccdd.', 'bad');
      return;
    }
    try {
      await request('POST', '/api/blocked-nodes', { node_id: nodeId, reason });
      showMsg('block-msg', 'Blocked.', 'ok');
      loadBlockedNodes();
      setTimeout(closeModals, 700);
    } catch (error) {
      showMsg('block-msg', "Couldn't block the node: " + error.message, 'bad');
    }
  }

  async function unblock(nodeId, name) {
    if (!confirm('Unblock ' + (name ? name + ' (' + nodeId + ')' : nodeId) + '?')) return;
    try {
      await request('DELETE', '/api/blocked-nodes/' + encodeURIComponent(nodeId));
      loadBlockedNodes();
    } catch (error) {
      alert("Couldn't unblock the node: " + error.message);
    }
  }

  async function loadBlockedNodes() {
    if (!(await loadFragment('blocked-nodes-tbody', '/api/blocked-nodes-html', 4))) return;
    const n = $('blocked-nodes-tbody').querySelectorAll('[data-admin-action="unblock"]').length;
    $('blocked-summary').textContent = n === 0 ? 'No nodes are blocked' : n + (n === 1 ? ' node is blocked' : ' nodes are blocked');
  }

  // ---- Users ----

  function applyUserSearch() {
    const tbody = $('users-tbody');
    const input = $('user-search');
    if (!tbody || !input) return;
    const q = input.value.trim().toLowerCase();
    const rows = [...tbody.querySelectorAll('tr[data-search]')];
    let shown = 0;
    rows.forEach(row => {
      row.hidden = q !== '' && !row.dataset.search.includes(q);
      if (!row.hidden) shown++;
    });
    const noMatch = tbody.querySelector('.dtable__no-match');
    if (noMatch) noMatch.hidden = rows.length === 0 || shown > 0;
    $('users-summary').textContent = q
      ? shown + ' of ' + rows.length + ' members'
      : rows.length + (rows.length === 1 ? ' member' : ' members');
  }

  async function loadUsers() {
    if (await loadFragment('users-tbody', '/api/users-html', 5)) applyUserSearch();
  }

  function openUserDialog(data) {
    $('edit-user-id').value = data.userId;
    $('edit-username').value = data.username;
    $('edit-display-name').value = data.displayName || '';
    $('edit-gateway-allowed').checked = data.gatewayAllowed === 'true';
    showMsg('edit-user-msg', '');
    openModal('edit-user-modal');
    $('edit-display-name').focus();
  }

  async function saveUser() {
    const username = $('edit-username').value.trim();
    if (!username) {
      showMsg('edit-user-msg', 'Username is required.', 'bad');
      return;
    }
    try {
      await request('PUT', '/api/users/' + $('edit-user-id').value, {
        username,
        display_name: $('edit-display-name').value.trim() || null,
        is_gateway_allowed: $('edit-gateway-allowed').checked,
      });
      closeModals();
      loadUsers();
    } catch (error) {
      showMsg('edit-user-msg', "Couldn't save: " + error.message, 'bad');
    }
  }

  async function deleteUser(id, username) {
    if (!confirm('Delete user "' + username + '"? This can\'t be undone.')) return;
    try {
      await request('DELETE', '/api/users/' + id);
      loadUsers();
    } catch (error) {
      alert("Couldn't delete the user: " + error.message);
    }
  }

  // ---- All connections ----

  async function unlinkOwner(id, name) {
    if (!confirm('Remove the owner link from "' + name + '"? The observer keeps working, but stops showing on its owner\'s My connections.')) return;
    try {
      await request('DELETE', '/api/observer-claims/' + id);
      if (window.refreshConnections) window.refreshConnections();
    } catch (error) {
      alert("Couldn't unlink the observer: " + error.message);
    }
  }

  // ---- Wiring ----

  document.addEventListener('click', function (event) {
    const unlink = event.target.closest('[data-claim-action="unlink"]');
    if (unlink) {
      unlinkOwner(unlink.dataset.claimId, unlink.dataset.claimName);
      return;
    }
    const target = event.target.closest('[data-admin-action]');
    if (!target) return;
    const data = target.dataset;
    switch (data.adminAction) {
      case 'close-modal': closeModals(); break;
      case 'block': openBlockDialog(data.nodeId); break;
      case 'submit-block': submitBlock(); break;
      case 'unblock': unblock(data.nodeId, data.nodeName); break;
      case 'edit-user': openUserDialog(data); break;
      case 'save-user': saveUser(); break;
      case 'delete-user': deleteUser(data.userId, data.username); break;
    }
  });

  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') closeModals();
    if (event.key === 'Enter' && event.target.closest('#block-node-form')) submitBlock();
    if (event.key === 'Enter' && event.target.closest('#edit-user-form')) saveUser();
  });

  $('user-search')?.addEventListener('input', applyUserSearch);

  loadUsers();
  loadBlockedNodes();
})();
