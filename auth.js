/*
 * auth.js — shared Google sign-in and token refresh for every InstaEats page.
 *
 * Load it after the Google Identity Services script:
 *   <script src="https://accounts.google.com/gsi/client" async defer></script>
 *   <script src="auth.js"></script>
 *
 * Why it works this way
 * ─────────────────────
 * Google's browser token model has no refresh token. Every new access token
 * comes from requestAccessToken(), and that always opens a popup. Browsers
 * block popups that are not started by a click, so the old timer-driven
 * "silent" refresh never got a token, and sessions dropped after an hour.
 * The old code also listened on tokenClient._callback, which Google's library
 * never calls, so the refresh promise could hang and stall saves behind it.
 *
 * What this file does instead:
 *  1. One token, shared through localStorage ('ie_auth') by every tab and by
 *     the pages the portal shows in iframes. When one page gets a new token,
 *     the others pick it up through the 'storage' event.
 *  2. When the token has under 15 minutes left, the next click anywhere asks
 *     Google for a new one. A click is allowed to open the popup, and with
 *     prompt 'none' and the account's email as a hint it closes by itself.
 *  3. If the token runs out anyway, nobody is signed out. A small banner asks
 *     to reconnect, and any request that hit the expired token waits for the
 *     reconnect and then retries, so no save is lost.
 */
(function () {
  'use strict';

  const CLIENT_ID = '684218850568-21bastqd5tngccqokntoi99skhcgs9te.apps.googleusercontent.com';
  const SCOPES = [
    'https://www.googleapis.com/auth/drive.readonly',
    'https://www.googleapis.com/auth/drive.file',
    'https://www.googleapis.com/auth/spreadsheets',
    'https://www.googleapis.com/auth/documents'
  ].join(' ');
  const LS_AUTH = 'ie_auth';

  const REFRESH_ON_CLICK_MS = 15 * 60 * 1000; // refresh on the next click once this close to expiry
  const VALID_MARGIN_MS = 30 * 1000;          // treat a token this close to expiry as expired
  const REQUEST_TIMEOUT_MS = 2 * 60 * 1000;   // give up on a popup that never answers

  let tag = 'Auth';
  let hooks = {};
  let client = null;
  let token = null;
  let expiresAt = 0;
  let user = null;
  let pending = null;   // the one requestAccessToken call in flight
  let waiters = [];     // requests waiting for a reconnect
  let expiryTimer = null;
  let banner = null;

  const log = (...a) => console.info('[' + tag + ']', ...a);
  const warn = (...a) => console.warn('[' + tag + ']', ...a);

  // ── Storage ────────────────────────────────────────────────
  function loadSaved() {
    try { return JSON.parse(localStorage.getItem(LS_AUTH) || 'null'); } catch (e) { return null; }
  }
  function save() {
    try {
      localStorage.setItem(LS_AUTH, JSON.stringify({ access_token: token, expires_at: expiresAt, user: user }));
    } catch (e) { /* storage full or blocked: the in-memory token still works */ }
  }
  function clearSaved() { try { localStorage.removeItem(LS_AUTH); } catch (e) {} }

  function isValid(marginMs) { return !!token && expiresAt > Date.now() + (marginMs || 0); }

  // Take a token another tab or frame saved, if it is newer than ours and still valid.
  function adoptSaved() {
    const s = loadSaved();
    if (!s || !s.access_token || s.access_token === token) return false;
    if (!(s.expires_at > Date.now() + VALID_MARGIN_MS)) return false;
    const first = !token;
    token = s.access_token;
    expiresAt = s.expires_at;
    if (s.user) user = s.user;
    gotToken(first);
    return true;
  }

  // ── Token arrived (from Google or from another tab) ──────────
  function gotToken(first) {
    armExpiryTimer();
    hideBanner();
    const w = waiters; waiters = [];
    w.forEach(r => r(true));
    if (hooks.onToken) {
      try { hooks.onToken(token, user, { first: first }); } catch (e) { warn('onToken hook failed', e); }
    }
  }

  function armExpiryTimer() {
    clearTimeout(expiryTimer);
    if (!token) return;
    // Browsers delay timers in background tabs, so visibilitychange checks again too.
    expiryTimer = setTimeout(() => {
      if (token && !isValid(VALID_MARGIN_MS) && !adoptSaved()) showBanner();
    }, Math.max(0, expiresAt - Date.now() - VALID_MARGIN_MS));
  }

  // ── Talking to Google ───────────────────────────────────────
  function whenGisReady(timeoutMs) {
    return new Promise(resolve => {
      const start = Date.now();
      (function poll() {
        if (window.google && google.accounts && google.accounts.oauth2) return resolve(true);
        if (Date.now() - start > timeoutMs) return resolve(false);
        setTimeout(poll, 100);
      })();
    });
  }

  function makeClient() {
    if (client) return client;
    client = google.accounts.oauth2.initTokenClient({
      client_id: CLIENT_ID,
      scope: SCOPES,
      callback: onGoogleResponse,
      error_callback: (e) => {
        // popup_closed, popup_failed_to_open, unknown: no token this time.
        warn('Token request did not finish:', e && e.type);
        finishRequest(null);
      }
    });
    return client;
  }

  async function onGoogleResponse(resp) {
    if (!resp || resp.error || !resp.access_token) {
      warn('Token request refused:', resp && resp.error);
      finishRequest(null);
      return;
    }
    const first = !token;
    token = resp.access_token;
    expiresAt = Date.now() + ((Number(resp.expires_in) || 3600) - 60) * 1000;
    if (!user || !user.name) {
      try {
        const r = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', { headers: { Authorization: 'Bearer ' + token } });
        if (r.ok) user = await r.json();
      } catch (e) { /* the avatar is optional */ }
    }
    save();
    log(first ? 'Signed in' : 'Token refreshed');
    gotToken(first);
    finishRequest(resp);
  }

  // Ask Google for a token. Only one request runs at a time; callers share it.
  // Must be called from a click (or similar) or the browser blocks the popup.
  function requestToken(prompt) {
    if (pending) return pending.promise;
    if (!client) return Promise.resolve(null);
    let resolve;
    const promise = new Promise(r => { resolve = r; });
    pending = { promise: promise, resolve: resolve, timer: setTimeout(() => finishRequest(null), REQUEST_TIMEOUT_MS) };
    const opts = { prompt: prompt };
    if (user && user.email) opts.login_hint = user.email;
    try { client.requestAccessToken(opts); } catch (e) { warn('requestAccessToken threw', e); finishRequest(null); }
    return promise;
  }

  function finishRequest(resp) {
    if (!pending) return;
    const p = pending; pending = null;
    clearTimeout(p.timer);
    p.resolve(resp);
  }

  // ── Reconnect banner ────────────────────────────────────────
  function showBanner() {
    if (!token) return; // signed out: the page shows its own sign-in screen
    if (!banner) {
      banner = document.createElement('div');
      banner.id = 'ieAuthBanner';
      banner.setAttribute('role', 'alert');
      banner.style.cssText = [
        'position:fixed', 'left:50%', 'bottom:24px', 'transform:translateX(-50%)', 'z-index:100000',
        'display:flex', 'align-items:center', 'gap:14px', 'padding:12px 14px 12px 20px',
        'background:rgba(28,8,14,.96)', 'border:1px solid rgba(232,121,106,.45)', 'border-radius:999px',
        'box-shadow:0 10px 40px rgba(0,0,0,.5)', 'color:#f5e8e4',
        "font:500 13px 'Outfit',system-ui,sans-serif", 'letter-spacing:.01em'
      ].join(';');
      const msg = document.createElement('span');
      msg.textContent = 'Your Google session has expired. Unsaved changes are kept.';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = 'Reconnect';
      btn.style.cssText = "cursor:pointer;border:none;border-radius:999px;padding:8px 16px;background:#e8796a;color:#1a0912;font:600 13px 'Outfit',system-ui,sans-serif";
      btn.addEventListener('click', async () => {
        btn.disabled = true; btn.textContent = 'Connecting…';
        const ok = await requestToken('');
        btn.disabled = false; btn.textContent = 'Reconnect';
        if (!ok && !isValid()) msg.textContent = 'Could not reconnect. Allow pop-ups for this site and try again.';
      });
      banner.appendChild(msg);
      banner.appendChild(btn);
    }
    if (!banner.isConnected) (document.body || document.documentElement).appendChild(banner);
  }
  function hideBanner() { if (banner && banner.isConnected) banner.remove(); }

  // Wait until a valid token exists. Shows the banner and resolves on reconnect,
  // or resolves false if the person signs out.
  function waitForToken() {
    if (adoptSaved()) return Promise.resolve(true);
    showBanner();
    return new Promise(r => waiters.push(r));
  }

  // ── Event wiring ────────────────────────────────────────────
  // Refresh on a real click shortly before expiry, while a popup is still allowed.
  document.addEventListener('click', (e) => {
    if (!e.isTrusted || !token || pending || !client) return;
    if (expiresAt - Date.now() > REFRESH_ON_CLICK_MS) return;
    if (adoptSaved()) return;
    if (!(user && user.email)) { if (!isValid(VALID_MARGIN_MS)) showBanner(); return; }
    requestToken('none');
  }, true);

  window.addEventListener('storage', (e) => {
    if (e.key !== LS_AUTH) return;
    const s = loadSaved();
    if (!s) {
      if (token) { // signed out in another tab
        resetState();
        if (hooks.onSignOut) hooks.onSignOut();
      }
      return;
    }
    adoptSaved();
  });

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState !== 'visible' || !token) return;
    if (adoptSaved()) return;
    armExpiryTimer();
    if (!isValid(VALID_MARGIN_MS)) showBanner();
  });

  function resetState() {
    token = null; expiresAt = 0;
    clearTimeout(expiryTimer);
    hideBanner();
    finishRequest(null);
    const w = waiters; waiters = [];
    w.forEach(r => r(false));
  }

  // ── Public API ──────────────────────────────────────────────
  const IEAuth = {
    CLIENT_ID: CLIENT_ID,
    SCOPES: SCOPES,
    get token() { return token; },
    get user() { return user; },
    isSignedIn() { return !!token; },

    /**
     * Start auth for a page. Resolves { signedIn, user } straight away from the
     * saved session, without waiting for Google's script.
     *   tag        name used in console logs
     *   onToken    (token, user, { first }) after every new token; first is true when
     *              the page goes from signed out to signed in
     *   onSignOut  () when another tab signs out
     */
    init(opts) {
      opts = opts || {};
      tag = opts.tag || tag;
      hooks = { onToken: opts.onToken, onSignOut: opts.onSignOut };
      const s = loadSaved();
      if (s && s.user) user = s.user;
      if (s && s.access_token && s.expires_at > Date.now() + VALID_MARGIN_MS) {
        token = s.access_token;
        expiresAt = s.expires_at;
        armExpiryTimer();
      }
      whenGisReady(10000).then(ok => { if (ok) makeClient(); else warn('Google Sign-In script did not load'); });
      return Promise.resolve({ signedIn: !!token, user: user });
    },

    // Interactive sign-in. Call it from a click. Resolves true when signed in.
    async signIn() {
      if (!client) {
        const ok = await whenGisReady(8000);
        if (!ok) return false;
        makeClient();
      }
      const resp = await requestToken('');
      return !!resp || isValid();
    },

    signOut() {
      const t = token;
      resetState();
      user = null;
      clearSaved();
      if (t && window.google && google.accounts && google.accounts.oauth2) {
        try { google.accounts.oauth2.revoke(t, () => {}); } catch (e) {}
      }
    },

    // Resolves true when a valid token is ready. If it has expired, waits for
    // the person to reconnect. Resolves false when signed out.
    async ensureFresh() {
      if (isValid(VALID_MARGIN_MS)) return true;
      if (adoptSaved()) return true;
      if (!token) return false;
      return waitForToken();
    },

    // fetch() with the bearer token. On 401 it waits for a fresh token and
    // retries once, so a save made just after expiry still lands.
    async fetch(url, opts) {
      opts = opts || {};
      const send = () => fetch(url, Object.assign({}, opts, {
        headers: Object.assign({ Authorization: 'Bearer ' + token }, opts.headers || {})
      }));
      if (token && !isValid(VALID_MARGIN_MS)) await IEAuth.ensureFresh();
      let resp = await send();
      if (resp.status === 401 && token) {
        const sentWith = token;
        if (!adoptSaved()) {
          if (token === sentWith) expiresAt = 0; // Google says it's dead, whatever the clock says
          const ok = await waitForToken();
          if (!ok) return resp;
        }
        resp = await send();
      }
      return resp;
    }
  };

  window.IEAuth = IEAuth;
})();
