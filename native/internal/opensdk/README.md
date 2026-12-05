# PC OpenSDK HTTPS handoff

This package implements a native-app-to-owned-website handoff. It does **not** call PC OpenSDK from Wails' local origin, issue a ticket, or confer website permissions. The website application must already be approved, use its registered HTTPS business domain, have the PC mini-program launch permission, and load the official SDK. The approved domain, account rights and target policy cannot be verified by this client. Keep AppSecret and long-lived access tokens exclusively on the website backend.

## Contract

1. Configure the approved HTTPS origin, same-origin absolute `ticket_endpoint` and `launch_page`, the **website AppID**, a verified mini-program **original ID** (`gh_…`), and optional path in the macOS UI. The workbench only validates syntax and same-origin routing; it cannot verify registration or permission.
2. The workbench invokes the macOS default browser to open the configured HTTPS launch page. It places only a routing descriptor (website AppID, original ID, path and endpoint path) in the URL fragment. The browser does not send the fragment in the initial HTTP request; `web/launch.js` replaces the current history URL with the fragment-free address before reading or using the descriptor. No ticket or access token is stored in the workbench configuration, handoff URL, page query, or logs.
3. The hosted page loads the official SDK and helper, then calls the helper:

   ```html
   <script src="https://res.wx.qq.com/connect/zh_CN/htmledition/js/wxopensdk.js"></script>
   <script src="/assets/wmpf-launch.js"></script>
   <script>
     WMPFOpenSDKHandoff.consumeLaunch({
       onState: state => renderLaunchStatus(state)
     }).catch(error => renderLaunchError(error.stage, error.message));
   </script>
   ```

   The helper waits for the documented SDK `ready` / `onReady` signal before requesting a ticket. If the site uses a CSRF meta tag, it reads `<meta name="csrf-token" content="…">` and sends that value only in the configurable `X-CSRF-Token` (or `csrfHeaderName`) request header; custom frameworks can supply `csrfTokenProvider`. The value is never put in a URL, request body, status callback or log. The site's CSP must permit the SDK's `open.weixin.qq.com` iframe (`frame-src`). Browser proxy/security policy and a supported, normally signed desktop client can affect success. Official PC OpenSDK support includes WeChat for Mac 4.0.0 and later; the client's actual version and permission must be checked by the site owner.
4. `web/launch.js` posts `{appid, userName, path}` to the configured ticket endpoint with same-origin browser credentials. The endpoint must authenticate the user, enforce CSRF protection and target policy, then request a fresh ticket server-to-server. The official upstream request is `POST https://api.weixin.qq.com/cgi-bin/pcopensdk/ticket?access_token=…` with JSON body `{ "ticket_type": "pcopensdk" }`. The backend must keep its access token out of browser-visible responses and redact it from upstream URLs/logs. Return only the one-use ticket to the page as JSON, for example `{ "ticket": "…", "expires_in": 300 }`. It is valid for five minutes and can be used once; do not cache or reuse it.
5. The helper calls `wxopensdk.launchMiniProgram({appid, userName, path, ticket})`. It reports a safe integer `errcode` as `sdk_result` when available and sets `first_screen: "not_observed"`. The documented `actionId` is preserved as optional `sdk_action_id` for support correlation, on both resolved replies and rejected objects. It is limited to 1–256 printable ASCII characters and omitted if it contains this call's ticket or CSRF value. Rejections retain `stage: "sdk_rejected"` and the generic message; raw `errmsg`, nested reply data and credentials are never forwarded. Callers may read `error.sdk_result` / `error.sdk_action_id` in their catch handler. This SDK ID does not expose the standalone engine's internal `bootstrap_check_in` return code.

   The workbench itself only knows that it requested the browser open; it cannot receive the separate page's SDK outcome or confirm the target identity or first screen. SDK success means the action was triggered, not that application rendering succeeded.

The desktop and browser launch URLs never contain a ticket or CSRF token. The page ticket route rejects query strings to reduce accidental credential exposure. The business backend may need the official server-to-server access-token query shown above; that credential must stay server-side and be redacted. Avoid putting sensitive values in the mini-program path because it is sent in the ticket request body and SDK call.

## Safety and testing

`opensdk.ValidateConfig` accepts a syntactically valid HTTPS DNS origin and same-origin absolute paths without query strings; it refuses `wails://`, local/IP origins, credentials, malformed host labels, cross-origin routes, fragments and path traversal. This is syntax validation only, not proof that the origin is registered or the website application is authorized. No website credentials are persisted by the workbench.

The fixture suite uses a reserved `.test` hostname, stubs `fetch` and `wxopensdk`, and does not contact WeChat or a business service:

```bash
cd native
go test ./internal/opensdk
node --test internal/opensdk/web/launch.test.js
```

Fixture success is not real website permission, server ticket issuance, official SDK acceptance, WeChat-client behavior, or a real mini-program launch.

The helper source to deploy is `native/internal/opensdk/web/launch.js`; adapt its UI callbacks and static asset path as needed, but preserve fragment removal, server-side ticket issuance, same-origin checks, and the official SDK readiness flow.
```