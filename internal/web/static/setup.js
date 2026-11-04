/**
 * My connections: the "Add a connection" setup flow, the change-password
 * dialog, and unlinking claimed observers.
 */
(function () {
  const modal = document.getElementById('setup-modal');
  if (!modal) return;

  // Steps per connection type. Missing steps (a feature turned off on this
  // server) and the password step, once a password is set, are skipped.
  const FLOWS = {
    observer: ['type', 'observer-settings', 'observer-link'],
    'mc-bridge': ['type', 'password', 'mc-settings', 'mc-wait'],
    mt: ['type', 'password', 'mt-mqtt', 'mt-role', 'mt-radio'],
  };

  let flow = ['type'];
  let index = 0;
  let linkedKey = '';
  let bridgesBefore = null;

  const $ = id => document.getElementById(id);
  const hasStep = name => !!modal.querySelector('.setup__step[data-step="' + name + '"]');
  const hasPassword = () => modal.dataset.hasPassword === 'true';

  function stepsFor(type) {
    return (FLOWS[type] || ['type']).filter(s => hasStep(s) && (s !== 'password' || !hasPassword()));
  }

  function render() {
    const current = flow[index];
    const last = index === flow.length - 1 && current !== 'type';
    modal.querySelectorAll('.setup__step').forEach(s => { s.hidden = s.dataset.step !== current; });

    $('setup-progress').textContent = flow.length > 1
      ? 'Step ' + (index + 1) + ' of ' + flow.length
      : 'Step 1';
    $('setup-bar').style.width = flow.length > 1 ? ((index + 1) / flow.length * 100) + '%' : '0';

    $('setup-back').hidden = index === 0;
    $('setup-next').hidden = current === 'type' || last;
    $('setup-done').hidden = !last;
    $('setup-nav').hidden = current === 'type' && index === 0;

    const heading = modal.querySelector('.setup__step[data-step="' + current + '"] h3');
    if (heading) {
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    }
    updateWaits();
  }

  function chooseType(type) {
    if (type === 'broker') {
      closeSetup();
      document.getElementById('bridge-request-modal').classList.add('opened');
      return;
    }
    flow = stepsFor(type);
    index = 1;
    bridgesBefore = type === 'mc-bridge' ? connectedBridgeIds() : null;
    render();
  }

  window.openSetup = function (type) {
    const menu = $('add-connection-menu');
    if (menu) menu.open = false;
    modal.classList.add('opened');
    if (type) {
      chooseType(type);
    } else {
      flow = ['type'];
      index = 0;
      render();
    }
  };

  window.closeSetup = function () {
    modal.classList.remove('opened');
  };

  window.setupBack = function () {
    if (index > 0) index--;
    render();
  };

  window.setupNext = async function () {
    if (flow[index] === 'password') {
      const btn = $('setup-next');
      btn.disabled = true;
      const ok = await submitPassword('setup');
      btn.disabled = false;
      if (!ok) return;
    }
    if (index < flow.length - 1) index++;
    render();
  };

  // ---- Passwords ----

  function showMsg(id, text, tone) {
    const msg = $(id);
    msg.textContent = text;
    msg.dataset.tone = tone || '';
  }

  // Validates and saves the password in the "<prefix>-password" fields.
  async function submitPassword(prefix) {
    const password = $(prefix + '-password').value;
    const confirmation = $(prefix + '-password-confirm').value;
    const msgId = prefix + '-password-msg';
    const fail = text => { showMsg(msgId, text, 'bad'); return false; };

    if (!password || !confirmation) return fail('Fill in both fields.');
    if (password !== confirmation) return fail("The passwords don't match.");
    if (password.length < 8) return fail('Use at least 8 characters.');

    try {
      const response = await fetch('/api/set-mqtt-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
      });
      const data = response.ok ? await response.json() : { success: false, message: await response.text() };
      if (!data.success) return fail(data.message || "Couldn't save the password.");
    } catch (err) {
      console.error('Error setting password:', err);
      return fail("Couldn't reach the server.");
    }

    modal.dataset.hasPassword = 'true';
    $(prefix + '-password').value = '';
    $(prefix + '-password-confirm').value = '';
    showMsg(msgId, 'Password saved.', 'ok');
    return true;
  }

  const passwordModal = $('password-modal');

  window.openPasswordDialog = function () {
    showMsg('change-password-msg', '');
    passwordModal.classList.add('opened');
    $('change-password').focus();
  };

  window.closePasswordDialog = function () {
    passwordModal.classList.remove('opened');
  };

  window.saveNewPassword = async function () {
    const btn = $('change-password-save');
    btn.disabled = true;
    const ok = await submitPassword('change');
    btn.disabled = false;
    if (ok) setTimeout(window.closePasswordDialog, 800);
  };

  // ---- Meshtastic root topic ----

  window.updateTopicSelection = function (role) {
    if (window.mqttTopics) $('selected-topic').textContent = window.mqttTopics[role] || window.mqttTopics.standard;
  };

  window.copySelectedTopic = function () {
    copyToClipboard($('selected-topic').textContent);
  };

  // ---- Waiting for a device to show up ----

  function setWait(id, state, text) {
    const line = $(id);
    if (!line) return;
    line.dataset.state = state;
    line.querySelector('.setup__wait-text').textContent = text;
  }

  function connectionRows() {
    const list = $('connection-list');
    return list ? [...list.querySelectorAll('details.conn')] : [];
  }

  function connectedBridgeIds() {
    return new Set(connectionRows()
      .filter(r => r.dataset.connId.startsWith('mc-') && r.dataset.tone !== 'off')
      .map(r => r.dataset.connId));
  }

  function updateBridgeWait() {
    if (!bridgesBefore) return;
    const row = connectionRows().find(r =>
      r.dataset.connId.startsWith('mc-') && r.dataset.tone !== 'off' && !bridgesBefore.has(r.dataset.connId));
    if (!row) {
      setWait('mc-wait', 'waiting', 'Waiting for your bridge to connect…');
    } else if (row.dataset.tone === 'warn') {
      setWait('mc-wait', 'ok', 'Connected. Send an advert so it shows its node name.');
    } else {
      setWait('mc-wait', 'ok', 'Connected: ' + row.querySelector('.conn__name').textContent);
    }
  }

  function updateObserverWait() {
    if (!linkedKey) return;
    const row = connectionRows().find(r => r.dataset.connId === 'obs-' + linkedKey);
    if (!row) return;
    if (row.dataset.tone === 'ok') {
      setWait('observer-wait', 'ok', 'Connected and linked to your account.');
    } else if (row.dataset.tone === 'off') {
      setWait('observer-wait', 'waiting', 'Linked. Waiting for your observer to connect…');
    } else if (row.hasAttribute('data-online')) {
      setWait('observer-wait', 'warn', 'Your observer is online from a different connection than this browser. An admin will check it.');
    } else {
      setWait('observer-wait', 'waiting', 'Waiting for your observer to connect…');
    }
  }

  function updateWaits() {
    updateBridgeWait();
    updateObserverWait();
  }

  document.addEventListener('connections-updated', updateWaits);

  window.linkObserver = async function () {
    const btn = $('observer-link-btn');
    btn.disabled = true;
    try {
      const response = await fetch('/api/observer-claims', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pub_key: $('observer-key').value }),
      });
      if (!response.ok) {
        showMsg('observer-key-msg', await response.text(), 'bad');
        return;
      }
      const data = await response.json();
      linkedKey = data.pub_key;
      showMsg('observer-key-msg', data.confirmed ? 'Linked.' : 'Claimed.', 'ok');
      $('observer-wait-wrap').hidden = false;
      if (data.confirmed) setWait('observer-wait', 'ok', 'Connected and linked to your account.');
      if (window.refreshConnections) window.refreshConnections();
    } catch (err) {
      console.error('Error linking observer:', err);
      showMsg('observer-key-msg', "Couldn't reach the server.", 'bad');
    } finally {
      btn.disabled = false;
    }
  };

  // ---- Unlinking a claimed observer from its row ----

  async function unlinkObserver(id, name) {
    if (!confirm('Unlink "' + name + '" from your account? The observer keeps working, it just stops showing up here.')) return;
    try {
      const response = await fetch('/api/observer-claims/' + id, { method: 'DELETE' });
      if (!response.ok) throw new Error(await response.text());
      if (window.refreshConnections) window.refreshConnections();
    } catch (err) {
      alert("Couldn't unlink the observer: " + err.message);
    }
  }

  document.addEventListener('click', function (event) {
    const card = event.target.closest('[data-setup-type]');
    if (card) {
      chooseType(card.dataset.setupType);
      return;
    }
    const unlink = event.target.closest('[data-claim-action="unlink"]');
    if (unlink) unlinkObserver(unlink.dataset.claimId, unlink.dataset.claimName);
  });

  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') return;
    if (passwordModal.classList.contains('opened')) window.closePasswordDialog();
    else if (modal.classList.contains('opened')) window.closeSetup();
  });

  $('observer-key')?.addEventListener('keydown', function (event) {
    if (event.key === 'Enter') window.linkObserver();
  });

  if (modal.classList.contains('opened')) render();
})();
