const test = require('node:test');
const assert = require('node:assert/strict');
const { consumeLaunch } = require('./launch.js');

const base = {
  version: 1,
  appid: 'wx0123456789abcdef',
  userName: 'gh_0123456789abcdef',
  path: 'pages/index/index?from=fixture',
  ticket_endpoint: '/api/pc-opensdk/ticket'
};
function locationFor(payload, origin = 'https://mini.example.test') {
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return { protocol: new URL(origin).protocol, origin, pathname: '/tools/launch', search: '?mode=fixture', hash: '#wmpf_launch=' + encoded };
}

 test('HTTPS fixture performs same-origin ticket request, SDK call, and reports only SDK stage', async () => {
  const location = locationFor(base);
  let replaced = '';
  let fetchArgs;
  let sdkArgs;
  const states = [];
  const result = await consumeLaunch({
    location,
    history: { replaceState(_state, _title, url) { replaced = url; location.hash = ''; } },
    document: { title: 'fixture' },
    fetch: async (url, options) => {
      fetchArgs = { url, options };
      assert.equal(replaced, '/tools/launch?mode=fixture', 'fragment removed before ticket request');
      return { ok: true, json: async () => ({ ticket: 'one-time-fixture-ticket', expires_in: 300 }) };
    },
    sdk: { ready: true, async launchMiniProgram(args) { sdkArgs = args; return { errcode: 0, actionId: 'owned-fixture-action.1' }; } },
    onState: state => states.push(state.stage)
  });
  assert.equal(fetchArgs.url, 'https://mini.example.test/api/pc-opensdk/ticket');
  assert.equal(new URL(replaced, location.origin).searchParams.has('ticket'), false);
  assert.equal(location.hash, '', 'launch descriptor removed from the current history entry');
  assert.equal(fetchArgs.options.credentials, 'same-origin');
  assert.equal(fetchArgs.options.redirect, 'error');
  assert.deepEqual(JSON.parse(fetchArgs.options.body), {
    appid: base.appid, userName: base.userName, path: base.path
  });
  assert.deepEqual(sdkArgs, { appid: base.appid, userName: base.userName, path: base.path, ticket: 'one-time-fixture-ticket' });
  assert.equal(result.stage, 'sdk_resolved');
  assert.equal(result.sdk_result, '0');
  assert.equal(result.sdk_action_id, 'owned-fixture-action.1');
  assert.equal(result.first_screen, 'not_observed');
  assert.deepEqual(states, ['requesting_ticket', 'launching_sdk', 'sdk_resolved']);
});

test('waits for official SDK onReady before requesting the one-use ticket', async () => {
  const location = locationFor(base);
  const sdk = { ready: false, async launchMiniProgram() { return { errcode: 0 }; } };
  let ticketRequested = false;
  const pending = consumeLaunch({
    location,
    history: { replaceState() { location.hash = ''; } },
    sdk,
    sdkTimeoutMs: 1000,
    fetch: async () => {
      ticketRequested = true;
      return { ok: true, json: async () => ({ ticket: 'one-time-fixture-ticket', expires_in: 300 }) };
    }
  });
  await new Promise(resolve => setTimeout(resolve, 5));
  assert.equal(ticketRequested, false);
  sdk.ready = true;
  sdk.onReady();
  const result = await pending;
  assert.equal(ticketRequested, true);
  assert.equal(result.first_screen, 'not_observed');
});

test('keeps the business CSRF token in a request header only', async () => {
  const location = locationFor(base);
  let fetched;
  const states = [];
  await consumeLaunch({
    location,
    history: { replaceState() { location.hash = ''; } },
    csrfTokenProvider: async () => 'csrf-fixture-secret',
    sdk: { ready: true, launchMiniProgram: async () => ({ errcode: 0 }) },
    fetch: async (url, options) => {
      fetched = { url, options };
      return { ok: true, json: async () => ({ ticket: 'one-time-fixture-ticket', expires_in: 300 }) };
    },
    onState: state => states.push(state)
  });
  assert.equal(fetched.options.headers['X-CSRF-Token'], 'csrf-fixture-secret');
  assert.equal(fetched.url.includes('csrf-fixture-secret'), false);
  assert.equal(fetched.url.includes('one-time-fixture-ticket'), false);
  assert.equal(fetched.options.body.includes('csrf-fixture-secret'), false);
  assert.equal(JSON.stringify(states).includes('csrf-fixture-secret'), false);
  assert.equal(location.hash, '');
});

test('rejects query-bearing ticket endpoints to keep credentials out of URLs', async () => {
  const location = locationFor({ ...base, ticket_endpoint: '/api/ticket?access_token=secret' });
  let called = false;
  await assert.rejects(consumeLaunch({
    location,
    history: { replaceState() {} },
    sdk: { ready: true, launchMiniProgram: async () => ({}) },
    fetch: async () => { called = true; return {}; }
  }), error => error.stage === 'invalid_handoff');
  assert.equal(called, false);
});

test('does not call ticket endpoint on insecure origin', async () => {
  const location = locationFor(base, 'http://mini.example.test');
  let replaced = false;
  await assert.rejects(consumeLaunch({
    location,
    history: { replaceState() { replaced = true; } },
    fetch: async () => assert.fail('ticket must not be requested'),
    sdk: { ready: true, launchMiniProgram: async () => assert.fail('SDK must not be called') }
  }), error => error.stage === 'insecure_origin');
  assert.equal(replaced, false);
});

test('rejects cross-origin ticket endpoint before any fetch', async () => {
  const location = locationFor({ ...base, ticket_endpoint: 'https://attacker.example/ticket' });
  let called = false;
  await assert.rejects(consumeLaunch({
    location,
    history: { replaceState() {} },
    fetch: async () => { called = true; return {}; },
    sdk: { ready: true, launchMiniProgram: async () => ({}) }
  }), error => error.stage === 'invalid_handoff');
  assert.equal(called, false);
});

test('rejects invalid ticket response and does not call SDK', async () => {
  const location = locationFor(base);
  let called = false;
  await assert.rejects(consumeLaunch({
    location,
    history: { replaceState() {} },
    fetch: async () => ({ ok: true, json: async () => ({ ticket: '' }) }),
    sdk: { ready: true, launchMiniProgram: async () => { called = true; } }
  }), error => error.stage === 'invalid_ticket_response');
  assert.equal(called, false);
});

function diagnosticFixture(reply, rejected = false) {
  const location = locationFor(base);
  return consumeLaunch({
    location,
    history: { replaceState() { location.hash = ''; } },
    csrfTokenProvider: async () => 'owned-csrf-secret',
    fetch: async () => ({ ok: true, json: async () => ({ ticket: 'owned-ticket-secret', expires_in: 300 }) }),
    sdk: { ready: true, async launchMiniProgram() {
      if (rejected) throw reply;
      return reply;
    } }
  });
}

test('retains documented actionId and numeric errcode on SDK rejection without raw error text', async () => {
  await assert.rejects(diagnosticFixture({
    errcode: 6, actionId: 'owned-action-timeout', errmsg: 'owned-ticket-secret',
    ticket: 'owned-ticket-secret', details: { csrf: 'owned-csrf-secret' }
  }, true), error => {
    assert.equal(error.stage, 'sdk_rejected');
    assert.equal(error.sdk_result, '6');
    assert.equal(error.sdk_action_id, 'owned-action-timeout');
    assert.deepEqual(Object.keys(error).sort(), ['sdk_action_id', 'sdk_result', 'stage']);
    assert.equal(String(error).includes('owned-ticket-secret'), false);
    assert.equal(JSON.stringify(error).includes('owned-csrf-secret'), false);
    return true;
  });
});

test('SDK nonzero result stays observable without claiming first screen', async () => {
  const result = await diagnosticFixture({ errcode: -11034, actionId: 'owned-permission-action' });
  assert.equal(result.stage, 'sdk_resolved');
  assert.equal(result.sdk_result, '-11034');
  assert.equal(result.sdk_action_id, 'owned-permission-action');
  assert.equal(result.first_screen, 'not_observed');
});

test('omits unbounded or credential-bearing SDK diagnostic fields', async () => {
  for (const actionId of ['', 'a'.repeat(257), 'line\nbreak', 'prefix-owned-ticket-secret', 'owned-csrf-secret-suffix', {}, 7]) {
    const result = await diagnosticFixture({ errcode: 'owned-ticket-secret', actionId, errmsg: 'owned-csrf-secret' });
    assert.equal(result.sdk_result, 'resolved');
    assert.equal(Object.hasOwn(result, 'sdk_action_id'), false);
    assert.equal(JSON.stringify(result).includes('owned-ticket-secret'), false);
    assert.equal(JSON.stringify(result).includes('owned-csrf-secret'), false);
  }
  const result = await diagnosticFixture({ errcode: NaN, actionId: 'a'.repeat(256) });
  assert.equal(result.sdk_action_id.length, 256);
  assert.equal(result.sdk_result, 'resolved');
});
