package com.example.server

object WebRemoteHtml {
    fun render(authenticated: Boolean, controllerLabel: String): String {
        val safeLabel = escapeJs(controllerLabel)
        val authFlag = if (authenticated) "true" else "false"
        return """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<title>SimpleRemoteHost</title>
<style>
:root{--bg:#0D0F12;--surf:#161920;--surf2:#1D222B;--bdr:#262B36;--txt:#F1F5F9;--mut:#94A3B8;--acc:#34D399;--warn:#F59E0B;--err:#F87171;--dot:rgba(148,163,184,.22)}
html[data-theme="light"]{--bg:#F4F6F9;--surf:#FFFFFF;--surf2:#EAEFF5;--bdr:#CBD5E1;--txt:#0F172A;--mut:#475569;--acc:#059669;--warn:#D97706;--err:#DC2626;--dot:rgba(71,85,105,.22)}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent;user-select:none}
html,body{margin:0;padding:0;height:100dvh;overflow:hidden;background:var(--bg);color:var(--txt);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{display:flex;flex-direction:column;height:100dvh;max-width:520px;margin:0 auto;padding:env(safe-area-inset-top) 12px calc(12px + env(safe-area-inset-bottom)) 12px;gap:10px}
.bar{display:flex;align-items:center;justify-content:space-between;background:var(--surf);border:1px solid var(--bdr);border-radius:12px;padding:8px 12px;font-size:13px;gap:8px}
.bar-l{display:flex;align-items:center;gap:8px;min-width:0}
.dot{width:9px;height:9px;border-radius:50%;background:var(--mut);flex-shrink:0}
.dot.ok{background:var(--acc)}.dot.fb{background:var(--warn)}.dot.err{background:var(--err)}
.lbl{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.badge{font-size:11px;padding:2px 7px;border-radius:999px;background:var(--surf2);color:var(--mut);border:1px solid var(--bdr)}
.bar-r{display:flex;align-items:center;gap:6px;flex-shrink:0}
.mini{background:var(--surf2);color:var(--txt);border:1px solid var(--bdr);border-radius:8px;padding:5px 9px;font-size:12px;cursor:pointer}
.card{background:var(--surf);border:1px solid var(--bdr);border-radius:16px;padding:20px;margin:auto 0}
.pin-title{margin:0 0 6px;font-size:18px;font-weight:700}
.pin-sub{margin:0 0 16px;font-size:13px;color:var(--mut);line-height:1.4}
.pin-row{display:flex;gap:10px}
.pin-in{flex:1;min-width:0;background:var(--bg);color:var(--txt);border:1px solid var(--bdr);border-radius:12px;padding:12px 14px;font-size:24px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:8px;text-align:center;user-select:text}
.btn-p{background:var(--acc);color:#041E14;border:0;border-radius:12px;padding:0 20px;font-size:15px;font-weight:700;cursor:pointer;min-height:48px}
.btn-p:disabled{opacity:.5;cursor:not-allowed}
.msg{margin-top:12px;min-height:20px;font-size:13px;color:var(--mut)}
.msg.err{color:var(--err)}.msg.warn{color:var(--warn)}.msg.ok{color:var(--acc)}
.pad{flex:1;min-height:180px;background-color:var(--surf);background-image:radial-gradient(var(--dot) 1.3px,transparent 1.3px);background-size:18px 18px;border:2px solid var(--bdr);border-radius:18px;position:relative;touch-action:none;transition:border-color .15s,box-shadow .15s;display:flex;align-items:flex-end;justify-content:space-between;padding:10px 14px}
.pad.drag{border-color:var(--warn);box-shadow:0 0 0 2px rgba(245,158,11,.22) inset}
.pad-hint{font-size:11px;color:var(--mut);pointer-events:none}
.ctrl-grid{display:flex;flex-direction:column;gap:8px}
.dpad{display:grid;grid-template-columns:1fr 1.15fr 1fr;grid-template-rows:repeat(3,48px);gap:8px}
.k{background:var(--surf);color:var(--txt);border:1px solid var(--bdr);border-radius:12px;font-size:15px;font-weight:600;display:flex;align-items:center;justify-content:center;cursor:pointer;touch-action:none}
.k:active,.k.on{background:var(--surf2);border-color:var(--acc)}
.k.center{background:var(--surf2);border-color:var(--bdr);font-size:12px;flex-direction:column;line-height:1.15}
.k.center small{font-size:9px;color:var(--mut);font-weight:500}
.vol-row{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.vol-row .k{height:48px;font-size:14px}
.hide{display:none!important}
</style>
</head>
<body>
<div class="wrap">
  <div class="bar">
    <div class="bar-l">
      <span id="dot" class="dot"></span>
      <span id="clbl" class="lbl">Not Paired</span>
      <span id="stateBadge" class="badge">Locked</span>
    </div>
    <div class="bar-r">
      <button id="themeBtn" class="mini" type="button">Light</button>
      <button id="logoutBtn" class="mini hide" type="button">Exit</button>
    </div>
  </div>

  <div id="pairView" class="card">
    <h1 class="pin-title">Enter 3-Digit PIN</h1>
    <p class="pin-sub">Check the PIN displayed on your phone, then tap Allow on the phone prompt.</p>
    <form id="pairForm" class="pin-row" autocomplete="off">
      <input id="pinInput" class="pin-in" type="tel" inputmode="numeric" pattern="[0-9]*" maxlength="3" placeholder="000" required>
      <button id="pairBtn" class="btn-p" type="submit">Pair</button>
    </form>
    <div id="pairMsg" class="msg"></div>
  </div>

  <div id="remoteView" class="hide" style="display:flex;flex-direction:column;flex:1;gap:10px;min-height:0">
    <div id="trackpad" class="pad">
      <span class="pad-hint">Swipe: move · Tap: click · Hold: drag lock</span>
      <span id="dragBadge" class="pad-hint"></span>
    </div>

    <div class="ctrl-grid">
      <div class="dpad">
        <div></div>
        <button class="k" data-scroll="up" type="button" aria-label="Scroll Up">&#9650;</button>
        <div></div>
        <button class="k" data-scroll="left" type="button" aria-label="Scroll Left">&#9664;</button>
        <button id="centerBtn" class="k center" type="button" aria-label="Back or Play Pause">
          <span>BACK</span>
          <small>Hold/2x: Play/Pause</small>
        </button>
        <button class="k" data-scroll="right" type="button" aria-label="Scroll Right">&#9654;</button>
        <div></div>
        <button class="k" data-scroll="down" type="button" aria-label="Scroll Down">&#9660;</button>
        <div></div>
      </div>

      <div class="vol-row">
        <button class="k" data-act="vol_down" data-rep="1" type="button">Vol &minus;</button>
        <button class="k" data-act="vol_up" data-rep="1" type="button">Vol +</button>
      </div>
    </div>
  </div>
</div>

<script>
(() => {
  let authed = $authFlag;
  let ctrlLabel = "$safeLabel";
  let ws = null;
  let useFallback = false;
  let wsEverOpened = false;
  let reconnectTimer = null;

  const dot = document.getElementById('dot');
  const clbl = document.getElementById('clbl');
  const badge = document.getElementById('stateBadge');
  const pairView = document.getElementById('pairView');
  const remoteView = document.getElementById('remoteView');
  const logoutBtn = document.getElementById('logoutBtn');
  const themeBtn = document.getElementById('themeBtn');
  const pairForm = document.getElementById('pairForm');
  const pinInput = document.getElementById('pinInput');
  const pairBtn = document.getElementById('pairBtn');
  const pairMsg = document.getElementById('pairMsg');
  const pad = document.getElementById('trackpad');
  const dragBadge = document.getElementById('dragBadge');
  const centerBtn = document.getElementById('centerBtn');

  themeBtn.onclick = () => {
    const html = document.documentElement;
    const next = html.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    html.setAttribute('data-theme', next);
    themeBtn.textContent = next === 'dark' ? 'Light' : 'Dark';
  };

  function setStatus(mode, text) {
    dot.className = 'dot ' + (mode || '');
    badge.textContent = text;
  }

  function showRemote() {
    pairView.classList.add('hide');
    remoteView.classList.remove('hide');
    logoutBtn.classList.remove('hide');
    clbl.textContent = ctrlLabel || 'Paired';
    connectTransport();
  }

  function showPair(msg, cls) {
    authed = false;
    if (ws) { try { ws.close(); } catch(_){} ws = null; }
    if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
    remoteView.classList.add('hide');
    logoutBtn.classList.add('hide');
    pairView.classList.remove('hide');
    clbl.textContent = 'Not Paired';
    setStatus('', 'Locked');
    pairMsg.textContent = msg || '';
    pairMsg.className = 'msg ' + (cls || '');
  }

  function connectTransport() {
    if (!authed) return;
    if (useFallback) {
      setStatus('fb', 'HTTPS');
      return;
    }
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    try {
      ws = new WebSocket(proto + '//' + location.host + '/ws');
    } catch (e) {
      enableFallback();
      return;
    }
    const openTimeout = setTimeout(() => {
      if (!wsEverOpened && authed) {
        try { ws.close(); } catch(_){}
        enableFallback();
      }
    }, 2200);

    ws.onopen = () => {
      clearTimeout(openTimeout);
      wsEverOpened = true;
      useFallback = false;
      setStatus('ok', 'Active');
    };
    ws.onmessage = (ev) => {
      try {
        const d = JSON.parse(ev.data);
        if (d.type === 'busy') setStatus('fb', 'Paused');
        else if (d.type === 'ack') setStatus(useFallback ? 'fb' : 'ok', 'Active');
      } catch (_) {}
    };
    ws.onclose = async (ev) => {
      clearTimeout(openTimeout);
      if (!authed) return;
      if (ev.code === 1008) {
        showPair('Session revoked or server stopped.', 'err');
        return;
      }
      if (!wsEverOpened) {
        enableFallback();
      } else {
        try {
          const st = await fetch('/api/status', { credentials: 'same-origin' });
          if (st.status === 401) {
            showPair('Session revoked or server stopped.', 'err');
            return;
          }
        } catch (_) {
          showPair('Disconnected from phone.', 'err');
          return;
        }
        setStatus('err', 'Reconnecting');
        reconnectTimer = setTimeout(connectTransport, 1200);
      }
    };
    ws.onerror = () => {
      if (!wsEverOpened && authed) enableFallback();
    };
  }

  function enableFallback() {
    useFallback = true;
    setStatus('fb', 'HTTPS');
  }

  let postQueue = [];
  let postBusy = false;

  async function flushPostQueue() {
    if (postBusy || postQueue.length === 0) return;
    postBusy = true;
    const item = postQueue.shift();
    try {
      const r = await fetch('/api/input', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(item)
      });
      if (r.status === 401) {
        postQueue = [];
        showPair('Session revoked or server stopped.', 'err');
      } else if (r.status === 423) {
        setStatus('fb', 'Paused');
      } else if (r.ok) {
        setStatus('fb', 'HTTPS');
      }
    } catch (_) {
      setStatus('err', 'Offline');
    } finally {
      postBusy = false;
      if (postQueue.length > 0) flushPostQueue();
    }
  }

  function sendCmd(obj) {
    if (!authed) return;
    if (!useFallback && ws && ws.readyState === 1) {
      ws.send(JSON.stringify(obj));
    } else {
      // Coalesce consecutive move/drag_move events in fallback mode
      if ((obj.type === 'move' || obj.type === 'drag_move') && postQueue.length > 0) {
        const last = postQueue[postQueue.length - 1];
        if (last.type === obj.type) {
          last.dx += obj.dx;
          last.dy += obj.dy;
          return;
        }
      }
      postQueue.push(obj);
      flushPostQueue();
    }
  }

  pairForm.onsubmit = async (e) => {
    e.preventDefault();
    const pin = pinInput.value.trim();
    if (!/^\d{3}$/.test(pin)) {
      pairMsg.textContent = 'Enter a 3-digit PIN.';
      pairMsg.className = 'msg err';
      return;
    }
    pairBtn.disabled = true;
    pairMsg.textContent = 'Verifying PIN... Waiting for Allow on phone.';
    pairMsg.className = 'msg warn';
    try {
      const res = await fetch('/api/pair', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok) {
        authed = true;
        ctrlLabel = data.controller || 'Controller';
        pinInput.value = '';
        pairMsg.textContent = '';
        showRemote();
      } else if (res.status === 429) {
        pairMsg.textContent = 'Too many attempts. Locked for ' + (data.retryAfter || 60) + 's.';
        pairMsg.className = 'msg err';
      } else if (res.status === 401) {
        pairMsg.textContent = 'Invalid PIN (' + (data.remaining ?? '?') + ' tries left).';
        pairMsg.className = 'msg err';
      } else {
        pairMsg.textContent = 'Pairing denied or timed out on phone.';
        pairMsg.className = 'msg err';
      }
    } catch (_) {
      pairMsg.textContent = 'Connection error. Check Wi-Fi and server.';
      pairMsg.className = 'msg err';
    } finally {
      pairBtn.disabled = false;
    }
  };

  logoutBtn.onclick = async () => {
    try { await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }); } catch(_) {}
    showPair('Disconnected.', '');
  };

  // Trackpad pointer logic (smooth deltas, tap, long-press drag lock)
  let ptrId = null;
  let lastX = 0, lastY = 0, totalDist = 0, downTime = 0;
  let dragLocked = false, holdTimer = null;
  let accDx = 0, accDy = 0, rafPending = false;
  const SENS = 1.65;

  function flushMove() {
    rafPending = false;
    if (accDx !== 0 || accDy !== 0) {
      sendCmd({ type: dragLocked ? 'drag_move' : 'move', dx: accDx, dy: accDy });
      accDx = 0; accDy = 0;
    }
  }

  pad.addEventListener('pointerdown', (e) => {
    if (ptrId !== null) return;
    ptrId = e.pointerId;
    pad.setPointerCapture(ptrId);
    lastX = e.clientX;
    lastY = e.clientY;
    totalDist = 0;
    downTime = Date.now();
    dragLocked = false;
    holdTimer = setTimeout(() => {
      if (ptrId !== null && totalDist < 10) {
        dragLocked = true;
        pad.classList.add('drag');
        dragBadge.textContent = 'DRAG LOCKED';
        sendCmd({ type: 'drag_start' });
      }
    }, 420);
  });

  pad.addEventListener('pointermove', (e) => {
    if (e.pointerId !== ptrId) return;
    const dx = (e.clientX - lastX) * SENS;
    const dy = (e.clientY - lastY) * SENS;
    lastX = e.clientX;
    lastY = e.clientY;
    totalDist += Math.hypot(dx, dy);
    if (totalDist >= 10 && holdTimer) {
      clearTimeout(holdTimer);
      holdTimer = null;
    }
    accDx += dx;
    accDy += dy;
    if (!rafPending) {
      rafPending = true;
      requestAnimationFrame(flushMove);
    }
  });

  function endTrackpad(e, cancelled) {
    if (e.pointerId !== ptrId) return;
    if (holdTimer) { clearTimeout(holdTimer); holdTimer = null; }
    if (accDx !== 0 || accDy !== 0) flushMove();
    if (dragLocked) {
      dragLocked = false;
      pad.classList.remove('drag');
      dragBadge.textContent = '';
      sendCmd({ type: 'drag_end' });
    } else if (!cancelled && totalDist < 12 && (Date.now() - downTime) < 280) {
      sendCmd({ type: 'tap' });
    }
    ptrId = null;
  }

  pad.addEventListener('pointerup', (e) => endTrackpad(e, false));
  pad.addEventListener('pointercancel', (e) => endTrackpad(e, true));

  // Scroll arrows + repeat buttons (tap = 1 step, hold = smooth repeat)
  document.querySelectorAll('[data-scroll],[data-rep]').forEach((btn) => {
    let repDelay = null, repInt = null, activePtr = null;
    const fire = () => {
      const s = btn.getAttribute('data-scroll');
      if (s) sendCmd({ type: 'scroll', dir: s, scale: 1 });
      else sendCmd({ type: btn.getAttribute('data-act') });
    };
    const stop = (e) => {
      if (e && activePtr !== null && e.pointerId !== activePtr) return;
      activePtr = null;
      btn.classList.remove('on');
      if (repDelay) { clearTimeout(repDelay); repDelay = null; }
      if (repInt) { clearInterval(repInt); repInt = null; }
    };
    btn.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      activePtr = e.pointerId;
      btn.setPointerCapture(activePtr);
      btn.classList.add('on');
      fire();
      repDelay = setTimeout(() => {
        repInt = setInterval(fire, 165);
      }, 280);
    });
    btn.addEventListener('pointerup', stop);
    btn.addEventListener('pointercancel', stop);
  });

  // Center Action Button: press = Back, long press = Play/Pause, double tap = Play/Pause without Back
  let cPtr = null, cLongTimer = null, cSingleTimer = null, cLongFired = false, cLastTap = 0;
  centerBtn.addEventListener('pointerdown', (e) => {
    e.preventDefault();
    cPtr = e.pointerId;
    centerBtn.setPointerCapture(cPtr);
    centerBtn.classList.add('on');
    cLongFired = false;
    cLongTimer = setTimeout(() => {
      cLongFired = true;
      if (cSingleTimer) { clearTimeout(cSingleTimer); cSingleTimer = null; }
      sendCmd({ type: 'media_toggle' });
    }, 450);
  });
  centerBtn.addEventListener('pointerup', (e) => {
    if (e.pointerId !== cPtr) return;
    cPtr = null;
    centerBtn.classList.remove('on');
    if (cLongTimer) { clearTimeout(cLongTimer); cLongTimer = null; }
    if (cLongFired) return;
    const now = Date.now();
    if (now - cLastTap < 260) {
      cLastTap = 0;
      if (cSingleTimer) { clearTimeout(cSingleTimer); cSingleTimer = null; }
      sendCmd({ type: 'media_toggle' });
    } else {
      cLastTap = now;
      cSingleTimer = setTimeout(() => {
        cSingleTimer = null;
        sendCmd({ type: 'back' });
      }, 260);
    }
  });
  centerBtn.addEventListener('pointercancel', (e) => {
    if (e.pointerId !== cPtr) return;
    cPtr = null;
    centerBtn.classList.remove('on');
    if (cLongTimer) { clearTimeout(cLongTimer); cLongTimer = null; }
  });

  if (authed) showRemote();
})();
</script>
</body>
</html>"""
    }

    private fun escapeJs(value: String): String {
        return value
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("<", "\\u003C")
            .replace(">", "\\u003E")
    }
}
