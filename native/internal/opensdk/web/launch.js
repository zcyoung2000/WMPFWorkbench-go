(function (root, factory) {
  const api = factory(root);
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.WMPFOpenSDKHandoff = api;
})(typeof globalThis === 'object' ? globalThis : this, function (root) {
  'use strict';

  const prefix = '#wmpf_launch=';
  const appIDPattern = /^wx[0-9a-f]{16}$/;
  const originalIDPattern = /^gh_[A-Za-z0-9_-]{1,128}$/;

  function makeError(stage, message) {
    const error = new Error(message);
    error.stage = stage;
    return error;
  }

  function fail(stage, message) {
    throw makeError(stage, message);
  }

  function sdkDiagnostics(reply, ticket, csrf) {
    const diagnostics = {};
    if (!reply || typeof reply !== 'object') return diagnostics;
    if (Number.isSafeInteger(reply.errcode)) diagnostics.sdk_result = String(reply.errcode);
    const actionID = reply.actionId;
    // The documented correlation ID is optional. Never forward the raw reply,
    // errmsg, one-use ticket, or a CSRF value as diagnostic output.
    if (typeof actionID === 'string' && /^[\x21-\x7e]{1,256}$/.test(actionID) &&
        !actionID.includes(ticket) &&
        !Object.values(csrf).some(value => actionID.includes(value))) {
      diagnostics.sdk_action_id = actionID;
    }
    return diagnostics;
  }

  function decodePayload(encoded) {
    try {
      const binary = atob(encoded.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(encoded.length / 4) * 4, '='));
      const bytes = Uint8Array.from(binary, ch => ch.charCodeAt(0));
      return JSON.parse(new TextDecoder().decode(bytes));
    } catch (_) {
      fail('invalid_handoff', '启动交接数据无效');
    }
  }

  function validateEndpoint(raw, origin) {
    if (typeof raw !== 'string' || !raw.startsWith('/') || raw.startsWith('//') ||
        raw.includes('\\') || raw.includes('?') || raw.includes('#') || /(?:^|\/)(?:\.|\.\.)(?:\/|$)/.test(raw)) {
      fail('invalid_handoff', 'ticket endpoint 必须是无查询、无片段、无穿越的同源绝对路径');
    }
    let decoded;
    try { decoded = decodeURIComponent(raw); }
    catch (_) { fail('invalid_handoff', 'ticket endpoint 路径编码无效'); }
    if (decoded.includes('\\') || decoded.includes('\x00') || /(?:^|\/)(?:\.|\.\.)(?:\/|$)/.test(decoded)) {
      fail('invalid_handoff', 'ticket endpoint 路径无效');
    }
    const endpoint = new URL(raw, origin);
    if (endpoint.origin !== origin || endpoint.hash || endpoint.search) {
      fail('invalid_handoff', 'ticket endpoint 超出当前 HTTPS origin 或包含查询参数');
    }
    return endpoint.href;
  }

  async function csrfHeaders(options, doc) {
    let token = null;
    try {
      if (typeof options.csrfTokenProvider === 'function') {
        token = await options.csrfTokenProvider();
      } else if (doc && typeof doc.querySelector === 'function') {
        const meta = doc.querySelector('meta[name="csrf-token"]');
        token = meta && meta.content;
      }
    } catch (_) {
      fail('ticket_request_failed', '业务页面无法读取 CSRF token');
    }
    if (token == null || token === '') return {};
    const name = options.csrfHeaderName || 'X-CSRF-Token';
    if (typeof token !== 'string' || token.length > 4096 || /[\r\n\x00]/.test(token) ||
        !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) {
      fail('invalid_csrf_token', 'CSRF token 或 header 名称无效');
    }
    return { [name]: token };
  }

  function waitForSDKReady(options) {
    const timeoutMs = options.sdkTimeoutMs == null ? 15000 : options.sdkTimeoutMs;
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30000) {
      return Promise.reject(makeError('invalid_arguments', 'SDK 等待时间须为 1–30000ms'));
    }
    return new Promise((resolve, reject) => {
      let observedSDK = null;
      let previousOnReady = null;
      let readyHandler = null;
      let pollTimer = null;
      let timeoutTimer = null;
      let settled = false;

      function cleanup() {
        if (pollTimer !== null) root.clearTimeout(pollTimer);
        if (timeoutTimer !== null) root.clearTimeout(timeoutTimer);
        if (observedSDK && readyHandler && observedSDK.onReady === readyHandler) {
          observedSDK.onReady = previousOnReady;
        }
      }
      function finish(error, sdk) {
        if (settled) return;
        settled = true;
        cleanup();
        if (error) reject(error);
        else resolve(sdk);
      }
      function check() {
        const sdk = options.sdk || root.wxopensdk;
        if (sdk && sdk.ready) {
          finish(null, sdk);
          return;
        }
        if (sdk && sdk !== observedSDK) {
          observedSDK = sdk;
          previousOnReady = sdk.onReady;
          readyHandler = function () {
            if (typeof previousOnReady === 'function') {
              try { previousOnReady.apply(sdk, arguments); } catch (_) { /* preserve SDK readiness */ }
            }
            finish(null, sdk);
          };
          try { sdk.onReady = readyHandler; }
          catch (_) { finish(makeError('sdk_unavailable', '无法等待官方 wxopensdk 就绪')); return; }
          if (sdk.ready) {
            finish(null, sdk);
            return;
          }
        }
        pollTimer = root.setTimeout(check, 25);
      }

      timeoutTimer = root.setTimeout(() => {
        finish(makeError('sdk_unavailable', '官方 wxopensdk 未在等待期限内就绪'));
      }, timeoutMs);
      check();
    });
  }

  async function consumeLaunch(options) {
    options = options || {};
    const location = options.location || root.location;
    const history = options.history || root.history;
    const doc = options.document || root.document;
    const fetchImpl = options.fetch || root.fetch;
    const onState = options.onState || function () {};
    if (!location || !history) fail('invalid_environment', '缺少页面 URL 或 history API');
    if (location.protocol !== 'https:' || location.origin === 'null') {
      fail('insecure_origin', 'PC OpenSDK 交接页必须使用真实 HTTPS 业务 origin');
    }
    const hash = location.hash || '';
    if (!hash.startsWith(prefix)) return { stage: 'idle' };

    // Erase the non-secret routing descriptor before parsing, waiting, network
    // requests, or SDK calls. Preserve the hosted page's existing history state.
    history.replaceState(history.state, doc ? doc.title : '', location.pathname + location.search);
    let request = decodePayload(hash.slice(prefix.length));
    if (!request || request.version !== 1 || !appIDPattern.test(request.appid || '') ||
        !originalIDPattern.test(request.userName || '') || typeof request.path !== 'string' && request.path !== undefined) {
      fail('invalid_handoff', '网站 AppID、目标原始 ID 或启动路径无效');
    }
    if ((request.path || '').length > 2048 || /[\r\n\x00]/.test(request.path || '')) {
      fail('invalid_handoff', '启动路径无效');
    }
    const endpoint = validateEndpoint(request.ticket_endpoint, location.origin);
    if (!fetchImpl) fail('ticket_unavailable', '页面未提供 fetch');

    // Official PC OpenSDK exposes `ready` and `onReady`; wait before requesting
    // the short-lived, one-use ticket so loading latency cannot consume it.
    const sdk = await waitForSDKReady(options);
    const csrf = await csrfHeaders(options, doc);
    onState({ stage: 'requesting_ticket' });
    let response;
    try {
      response = await fetchImpl(endpoint, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        headers: Object.assign({ Accept: 'application/json', 'Content-Type': 'application/json' }, csrf),
        body: JSON.stringify({ appid: request.appid, userName: request.userName, path: request.path || '' })
      });
    } catch (_) {
      fail('ticket_request_failed', '同源服务端 ticket 请求失败');
    }
    if (!response || !response.ok) fail('ticket_request_failed', '同源服务端未接受 ticket 请求');
    let ticketReply;
    try { ticketReply = await response.json(); }
    catch (_) { fail('invalid_ticket_response', 'ticket 服务未返回有效 JSON'); }
    const ticket = ticketReply && ticketReply.ticket;
    if (typeof ticket !== 'string' || !ticket.length || ticket.length > 4096 || /[\x00-\x20\x7f]/.test(ticket)) {
      fail('invalid_ticket_response', 'ticket 服务返回的票据无效');
    }
    if (ticketReply.expires_in != null && (!Number.isInteger(ticketReply.expires_in) || ticketReply.expires_in < 1 || ticketReply.expires_in > 300)) {
      fail('invalid_ticket_response', 'ticket 超过允许的有效期范围');
    }

    onState({ stage: 'launching_sdk' });
    let sdkReply;
    try {
      sdkReply = await sdk.launchMiniProgram({
        appid: request.appid, userName: request.userName, path: request.path || '', ticket
      });
    } catch (reply) {
      const error = makeError('sdk_rejected', '官方 SDK 未完成启动调用');
      Object.assign(error, sdkDiagnostics(reply, ticket, csrf));
      throw error;
    }
    const result = Object.assign({
      stage: 'sdk_resolved',
      sdk_result: 'resolved',
      target_original_id: request.userName,
      first_screen: 'not_observed'
    }, sdkDiagnostics(sdkReply, ticket, csrf));
    onState(result);
    request = null;
    ticketReply = null;
    return result;
  }

  return { consumeLaunch };
});
