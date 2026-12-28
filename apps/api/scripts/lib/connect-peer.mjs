// A synthetic Agit8or Connect peer for e2e-connect.mjs (0.271, §274): both
// roles of agit8or-connect/1 and Quick Connect 1.1, built only from the
// vendored upstream SDK as compiled into dist/ (so it exercises the same
// bytes the API runs). It stands in for a ClientSt0r installation on
// loopback: an HTTPS server with a certificate from a throwaway test CA,
// reached by the API through the NODE_ENV=test resolver/dialer seams, and a
// client that calls the API over plain HTTP on loopback with the peer's
// declared egress address in X-Forwarded-For (the API trusts loopback
// proxies in the suite). It never talks to anything but the scratch API.
//
// It is deliberately simple: in-memory state, one connection per peer
// object, and test hooks for the administrator's decisions on its side.
import https from 'node:https';
import { createRequire } from 'node:module';
import { randomUUID } from 'node:crypto';

const { URL, URLSearchParams } = globalThis;

const require = createRequire(import.meta.url);

export function loadSdk(dist) {
  return require(`${dist}/connect/vendor/agit8or-connect/src/index.js`);
}

export class SyntheticPeer {
  /**
   * @param o.sdk        the SDK module (loadSdk)
   * @param o.host       e.g. peer-a.test
   * @param o.cert/key/ca PEM strings for the HTTPS server
   * @param o.egress     this peer's declared egress, e.g. 203.0.113.10/32 (its X-Forwarded-For toward the API)
   * @param o.apiOrigin  http://127.0.0.1:<port> (where the API really listens)
   * @param o.apiPublic  https://rem0te.test (the API's public origin, used in every htu and URL)
   * @param o.quickConnect advertise qc-bootstrap / qc-source-binding / qc-diagnostics
   * @param o.appType    default 'clientst0r'
   * @param o.directory  0.273 (§276): advertise customer-directory/1 and customers:discover, and serve
   *                     GET /connect/v1/customer-directory from `this.offered` (the SDK's customerDirectory)
   * @param o.clientst0r 0.274 (§277): advertise rem0te-clientst0r/1 (alerts and device health in, ticket status out)
   */
  constructor(o) {
    Object.assign(this, { appType: 'clientst0r', quickConnect: true, ...o });
    this.installationId = randomUUID();
    this.base = `https://${this.host}`;
    this.replay = new this.sdk.MemoryReplayStore();
    this.codes = new Map(); // v1 codes issued by this peer (responder)
    this.conns = new Map(); // our connection id → state
    this.received = [];     // events received from the API
    this.envelopes = [];    // 0.274: the verified envelopes themselves, in order
    this.requested = ['connection:read']; // what this peer asks the API for
    this.grantToApi = ['connection:read']; // what this peer grants the API
    this.offered = []; // customer-directory rows this peer offers the API ({id, label})
    this.directoryCalls = 0;
    this.directoryBody = null; // a raw answer instead of the SDK's (to break the contract on purpose)
  }

  app() { return { type: this.appType, version: '9.9.9-test', display_name: `Synthetic ${this.host}`, installation_id: this.installationId }; }

  endpoints() {
    const b = this.base;
    const e = { pairing: `${b}/connect/v1/pairing/requests`, pairing_status: `${b}/connect/v1/pairing/requests/{request_id}/status`, token: `${b}/connect/v1/token`,
      jwks: `${b}/connect/v1/connections/{connection_id}/jwks`, health: `${b}/connect/v1/health`, capabilities: `${b}/connect/v1/capabilities`,
      events: `${b}/connect/v1/events`, test: `${b}/connect/v1/test`, api_base: `${b}/connect/v1` };
    if (this.quickConnect) Object.assign(e, { qc_authorize: `${b}/agit8or-connect/qc-authorize`, qc_exchange: `${b}/connect/v1/qc/exchange`, qc_probe: `${b}/connect/v1/qc/probe` });
    return e;
  }

  discovery() {
    const d = { protocol: 'agit8or-connect', versions: ['1'], app: this.app(), endpoints: this.endpoints(),
      capabilities: [{ scope: 'connection:read', risk: 'read', description: 'read', available: true }, { scope: 'customers:read', risk: 'read', description: 'read', available: true },
        { scope: 'events:publish', risk: 'write', description: 'events', available: true }, { scope: 'remote_actions:execute', risk: 'high_risk', description: 'never', available: true },
        ...(this.directory ? [{ scope: 'customers:discover', risk: 'read', description: 'directory', available: true }] : [])],
      events: ['connect.test', 'connect.connection.revoked'], security: { token_auth: ['private_key_jwt'], token_type: 'DPoP', alg: ['EdDSA'] } };
    if (this.revision !== null) d.revision = this.revision ?? '1.1';
    if (this.quickConnect) d.extensions = { 'qc-bootstrap': 1, 'qc-source-binding': 1, 'qc-diagnostics': 1 };
    if (this.directory) d.extensions = { ...(d.extensions ?? {}), 'customer-directory': 1 };
    if (this.clientst0r) d.extensions = { ...(d.extensions ?? {}), 'rem0te-clientst0r': 1 };
    return d;
  }

  // ── HTTPS server (the API calls these) ───────────────────────────────────

  async listen() {
    this.server = https.createServer({ cert: this.cert, key: this.key }, (req, res) => this.handle(req, res).catch((e) => this.send(res, e.status ?? 500, { error: { code: e.code ?? 'server_error', message: '' } })));
    await new Promise((r) => this.server.listen(0, '127.0.0.1', r));
    this.port = this.server.address().port;
    return this.port;
  }
  close() { return new Promise((r) => (this.server ? this.server.close(() => r()) : r())); }

  send(res, status, body) { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); }

  async handle(req, res) {
    const chunks = []; for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks);
    const url = new URL(req.url, this.base);
    const p = url.pathname;
    const S = this.sdk;
    if (req.method === 'GET' && p === '/.well-known/agit8or-connect') return this.send(res, 200, this.discovery());
    // 0.314 (§322): GET {health} (PROTOCOL.md §10), unauthenticated. `healthAnswer` lets a suite answer wrongly, slowly or not at all.
    if (req.method === 'GET' && p === '/connect/v1/health') {
      this.healthHits = (this.healthHits ?? 0) + 1;
      if (this.healthAnswer) return this.healthAnswer(res);
      return this.send(res, 200, { status: 'ok', protocol: 'agit8or-connect/1', installation_id: this.installationId, time: Math.floor(Date.now() / 1000) });
    }
    if (p === '/connect/v1/pairing/requests' && req.method === 'POST') return this.onPairing(res, JSON.parse(raw.toString()));
    let m;
    if ((m = /^\/connect\/v1\/pairing\/requests\/([^/]+)\/status$/.exec(p))) return this.onStatus(res, m[1], JSON.parse(raw.toString()));
    if (p === '/connect/v1/qc/exchange') return this.onExchange(res, JSON.parse(raw.toString()), String(req.headers.dpop ?? ''));
    if (p === '/connect/v1/token') {
      const form = Object.fromEntries(new URLSearchParams(raw.toString()));
      const c = this.conns.get(form.client_id);
      // An unknown kid: re-read the API's endorsed JWKS once (rotation), as PROTOCOL.md §6.4 says.
      try { const kid = S.unverifiedHeader(form.client_assertion).kid; if (c && kid && !c.remoteKeys.has(kid)) await this.refreshApiKeys(c); } catch { /* verify refuses it */ }
      return this.onToken(res, form, String(req.headers.dpop ?? ''));
    }
    if ((m = /^\/connect\/v1\/connections\/([^/]+)\/jwks$/.exec(p))) {
      const c = this.conns.get(m[1]); if (!c) return this.send(res, 404, { error: { code: 'not_found' } });
      return this.send(res, 200, S.endorsedJwks(c.key, [c.key, ...(c.staged ? [c.staged] : [])], this.installationId, c.id));
    }
    if (p === '/connect/v1/test' || p === '/connect/v1/capabilities' || p === '/connect/v1/qc/probe') return this.onResource(res, req, p, raw);
    if (p === '/connect/v1/events') return this.onEvent(res, req.headers, raw);
    if (p === '/connect/v1/customer-directory' && req.method === 'GET' && this.directory) return this.onDirectory(res, req, p);
    return this.send(res, 404, { error: { code: 'not_found' } });
  }

  // v1 responder
  createCode() { const code = this.sdk.generateCode(); this.codes.set(this.sdk.normalizeCode(code), { used: false }); return code; }

  onPairing(res, body) {
    const S = this.sdk;
    try {
      const { claims, jwk } = S.verifyPairingRequest(body.request, { responderInstallation: this.installationId, replay: this.replay });
      this.apiInstallation = claims.iss;
      const entry = this.codes.get(S.normalizeCode(String(claims.pairing_code)));
      if (!entry || entry.used) return this.send(res, 400, { error: { code: 'invalid_pairing_code' } });
      entry.used = true;
      const key = S.generatePrivateKey(); const id = randomUUID(); const requestId = randomUUID();
      const c = { id, key, role: 'responder', remoteId: String(claims.connection_id), remoteKeys: S.keyring([jwk]), requestId, requestJti: claims.jti, status: 'pending', requestedOfUs: claims.requested_scopes };
      c.sas = S.shortAuthenticationString(S.transcriptHash({ requestJws: body.request, requestJti: claims.jti, initiatorInstallation: claims.iss, initiatorJkt: S.thumbprint(S.publicKeyFromJwk(jwk)), responderInstallation: this.installationId, responderJkt: S.thumbprint(key) }));
      this.conns.set(id, c); this.current = c;
      const ack = S.buildPairingAck(key, { responderApp: this.app(), initiatorInstallation: claims.iss, requestId, requestJti: claims.jti, connectionId: id });
      return this.send(res, 202, { status: 'pending_approval', request_id: requestId, ack });
    } catch (e) { return this.send(res, e.status ?? 400, { error: { code: e.code ?? 'invalid_request' } }); }
  }

  /** The peer administrator approves (responder role): grant, and ask the API for `requested`. */
  approveAsResponder(c = this.current) {
    const S = this.sdk;
    c.status = 'approved';
    c.result = S.buildPairingResult(c.key, { responderInstallation: this.installationId, initiatorInstallation: this.apiInstallation, requestId: c.requestId, requestJti: c.requestJti, status: 'approved', connectionId: c.id, grantedScopes: this.grantToApi, requestedScopes: this.requested, endpoints: this.endpoints() });
    c.granted = this.grantToApi;
  }

  onStatus(res, requestId, body) {
    const S = this.sdk;
    const c = [...this.conns.values()].find((x) => x.requestId === requestId);
    if (!c) return this.send(res, 404, { error: { code: 'not_found' } });
    try {
      S.verifyPairingPoll(body.proof, [...c.remoteKeys.values()][0], { initiatorInstallation: this.apiInstallation, responderInstallation: this.installationId, requestId, replay: this.replay });
      if (c.status === 'pending') return this.send(res, 200, { status: 'pending' });
      return this.send(res, 200, { status: c.status, result: c.result });
    } catch (e) { return this.send(res, 401, { error: { code: e.code ?? 'invalid_signature' } }); }
  }

  // QC responder (B): the administrator authorises in this peer's own UI.
  authorize(authorizeUrl) {
    const S = this.sdk;
    const q = S.parseQuery(authorizeUrl);
    const { claims, jwk } = S.verifyInvitation(q.invitation, { responderOrigin: this.base, replay: this.replay, responderInstallation: this.installationId });
    this.apiInstallation = claims.iss;
    const key = S.generatePrivateKey(); const id = randomUUID(); const code = S.qcGenerateCode();
    const accept = S.buildAccept(key, { responderApp: this.app(), invitation: claims, invitationJws: q.invitation, connectionId: id, base: this.base, egress: [this.egress], code });
    const c = { id, key, role: 'responder', qc: true, invitation: q.invitation, invClaims: claims, invJwk: jwk, accept, codeSha: S.sha256Hex(code), codeExp: Math.floor(Date.now() / 1000) + 120, status: 'pending', remoteKeys: S.keyring([jwk]), remoteId: claims.attempt };
    this.conns.set(id, c); this.current = c;
    return S.authorizationResponseUrl(claims.redirect_uri, { state: q.state, code, accept });
  }

  onExchange(res, body, dpop) {
    const S = this.sdk;
    const c = [...this.conns.values()].find((x) => x.qc && x.codeSha === S.exchangeCodeSha256(body.exchange));
    if (!c) return this.send(res, 403, { error: { code: 'source_not_authorised' } });
    try {
      const claims = S.verifyExchange(body.exchange, { dpop, url: this.endpoints().qc_exchange, invitation: c.invClaims, invitationJwk: c.invJwk, acceptJws: c.accept, codeSha256: c.codeSha, codeExpiresAt: c.codeExp, responderInstallation: this.installationId, replay: this.replay });
      c.requestId = randomUUID(); c.requestJti = claims.jti; c.requestedOfUs = claims.requested_scopes;
      c.sas = S.qcSas(S.qcTranscriptFromMessages(c.invitation, c.accept, body.exchange));
      const ack = S.buildPairingAck(c.key, { responderApp: this.app(), initiatorInstallation: claims.iss, requestId: c.requestId, requestJti: claims.jti, connectionId: c.id });
      return this.send(res, 202, { status: 'pending_approval', request_id: c.requestId, ack });
    } catch (e) { return this.send(res, e.status ?? 400, { error: { code: e.code ?? 'invalid_request' } }); }
  }

  onToken(res, form, dpop) {
    const S = this.sdk;
    const c = this.conns.get(form.client_id);
    if (!c || !c.active) return this.send(res, 401, { error: 'invalid_client' });
    try {
      const a = S.verifyClientAssertion(form.client_assertion, (kid) => c.remoteKeys.get(kid) ?? this.refreshRemote(c, kid), { clientId: c.id, tokenEndpoint: this.endpoints().token, replay: this.replay });
      const proof = S.verifyDpopProof(dpop, { method: 'POST', url: this.endpoints().token, replay: this.replay, expectedJkt: a.kid });
      const scopes = form.scope ? form.scope.split(' ') : (c.granted ?? []);
      const { token } = S.issueAccessToken(c.key, { issuer: this.installationId, clientId: c.id, scopes, jkt: proof.jkt });
      this.tokensIssued = (this.tokensIssued ?? 0) + 1;
      return this.send(res, 200, { access_token: token, token_type: 'DPoP', expires_in: 300, scope: scopes.join(' ') });
    } catch (e) { return this.send(res, 401, { error: e.code === 'replayed' ? 'replayed' : 'invalid_client' }); }
  }

  /** Synchronous JWKS refresh is not possible in a key callback; rotation pre-fetches through refreshApiKeys(). */
  refreshRemote() { return undefined; }

  async refreshApiKeys(c = this.current) {
    const S = this.sdk;
    if (!this.apiEndpoints) await this.readApiDiscovery();
    const r = await this.api('GET', this.apiEndpoints.jwks.replace('{connection_id}', c.remoteId));
    c.remoteKeys = S.verifyEndorsedJwks(r.body, c.remoteKeys, this.apiInstallation, c.remoteId);
    return c.remoteKeys.size;
  }

  onResource(res, req, p, raw) {
    const S = this.sdk;
    try {
      const url = `${this.base}${p}`;
      const { claims, clientId } = S.authenticateResourceRequest({ authorization: String(req.headers.authorization ?? ''), dpop: String(req.headers.dpop ?? ''), method: req.method, url, issuer: this.installationId,
        tokenKeysFor: (cid) => { const c = this.conns.get(cid); return c ? S.keyring([S.publicJwk(c.key)]) : undefined; }, replay: this.replay });
      const c = this.conns.get(clientId);
      if (!c?.active) return this.send(res, 401, { error: { code: 'invalid_token' } });
      if (p.endsWith('/test')) return this.send(res, 200, { ok: true, connection_id: c.id, scopes: String(claims.scope).split(' '), protocol: 'agit8or-connect/1', time: Math.floor(Date.now() / 1000) });
      if (p.endsWith('/capabilities')) return this.send(res, 200, { scopes: c.granted ?? [], events: ['connect.test'], tenant_grants: [] });
      const body = raw.length ? JSON.parse(raw.toString()) : {};
      return this.send(res, 200, S.buildProbeResponse({ observedSource: this.apiEgressSeen ?? '198.51.100.5', serverTime: Math.floor(Date.now() / 1000), connectionState: 'active', sourceCheck: 'not_enforced', peerReachedAt: null, nonce: body.nonce }));
    } catch (e) { return this.send(res, 401, { error: { code: e.code ?? 'invalid_token' } }); }
  }

  /** customer-directory/1, exporter side of this stand-in: DPoP-bound, customers:discover, only `this.offered`. */
  onDirectory(res, req, p) {
    const S = this.sdk;
    this.directoryCalls++;
    try {
      const { claims, clientId } = S.authenticateResourceRequest({ authorization: String(req.headers.authorization ?? ''), dpop: String(req.headers.dpop ?? ''), method: 'GET', url: `${this.base}${p}`, issuer: this.installationId,
        tokenKeysFor: (cid) => { const c = this.conns.get(cid); return c ? S.keyring([S.publicJwk(c.key)]) : undefined; }, replay: this.replay });
      const c = this.conns.get(clientId);
      if (!c?.active) return this.send(res, 401, { error: { code: 'invalid_token' } });
      if (this.directoryBody) return this.send(res, 200, this.directoryBody);
      const scopes = String(claims.scope ?? '').split(' ').filter((x) => (c.granted ?? []).includes(x));
      return this.send(res, 200, S.customerDirectory({ 'customer-directory': 1 }, scopes, this.offered));
    } catch (e) { return this.send(res, e.status ?? 401, { error: { code: e.code ?? 'invalid_token' } }); }
  }

  onEvent(res, headers, raw) {
    const S = this.sdk;
    const c = this.conns.get(String(headers['agit8or-connection'] ?? ''));
    if (!c) return this.send(res, 401, { error: { code: 'invalid_client' } });
    try {
      const flat = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, String(v)]));
      S.verifyEvent(flat, raw, c.remoteKeys, { sender: this.apiInstallation, receiver: this.installationId, connectionId: c.id });
      const env = JSON.parse(raw.toString());
      this.received.push(env.type);
      this.envelopes.push(env);
      if (env.type === 'connect.connection.revoked') c.active = false;
      return this.send(res, 200, { status: 'accepted' });
    } catch (e) { return this.send(res, 401, { error: { code: e.code ?? 'invalid_signature' } }); }
  }

  // ── client side (the peer calls the API) ──────────────────────────────────

  async api(method, publicUrl, { headers = {}, body, form, egress } = {}) {
    const u = new URL(publicUrl);
    const h = { 'x-forwarded-for': (egress ?? this.egress).replace(/\/\d+$/, ''), ...headers };
    let payload;
    if (form) { h['content-type'] = 'application/x-www-form-urlencoded'; payload = new URLSearchParams(form).toString(); }
    else if (body !== undefined) { if (!h['Content-Type']) h['content-type'] = 'application/json'; payload = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body); }
    const r = await fetch(`${this.apiOrigin}${u.pathname}${u.search}`, { method, headers: h, body: payload, redirect: 'manual' });
    const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
    return { status: r.status, body: j, headers: r.headers };
  }

  async readApiDiscovery() {
    const r = await this.api('GET', `${this.apiPublicBase}/.well-known/agit8or-connect`);
    if (r.status !== 200) throw new Error(`api discovery ${r.status}`);
    this.apiDoc = r.body; this.apiInstallation = r.body.app.installation_id; this.apiEndpoints = r.body.endpoints;
    return r.body;
  }

  /** v1 initiator: enter a code the API's administrator created. */
  async pairWithCode(code) {
    const S = this.sdk;
    await this.readApiDiscovery();
    const key = S.generatePrivateKey(); const id = randomUUID();
    const { jws, claims } = S.buildPairingRequest(key, { initiatorApp: this.app(), responderInstallation: this.apiInstallation, pairingCode: code, connectionId: id, discoveryUrl: `${this.base}/.well-known/agit8or-connect`, requestedScopes: this.requested });
    const r = await this.api('POST', this.apiEndpoints.pairing, { body: { request: jws } });
    if (r.status !== 202) return { status: r.status, code: r.body?.error?.code, request: jws };
    const ack = S.verifyPairingAck(r.body.ack, { initiatorInstallation: this.installationId, responderInstallation: this.apiInstallation, requestJti: claims.jti });
    const c = { id, key, role: 'initiator', remoteId: ack.claims.connection_id, remoteKeys: S.keyring([ack.jwk]), requestId: r.body.request_id, requestJti: claims.jti };
    c.sas = S.shortAuthenticationString(S.transcriptHash({ requestJws: jws, requestJti: claims.jti, initiatorInstallation: this.installationId, initiatorJkt: S.thumbprint(key), responderInstallation: this.apiInstallation, responderJkt: S.thumbprint(S.publicKeyFromJwk(ack.jwk)) }));
    this.conns.set(id, c); this.current = c;
    return { status: 202, c, request: jws };
  }

  /** v1/QC initiator: poll the API's pairing status with a signed proof. */
  async poll(c = this.current) {
    const S = this.sdk;
    const proof = S.buildPairingPoll(c.key, { initiatorInstallation: this.installationId, responderInstallation: this.apiInstallation, requestId: c.requestId });
    const r = await this.api('POST', this.apiEndpoints.pairing_status.replace('{request_id}', c.requestId), { body: { proof } });
    if (r.status === 200 && r.body.result) {
      const res = S.verifyPairingResult(r.body.result, [...c.remoteKeys.values()][0], { initiatorInstallation: this.installationId, responderInstallation: this.apiInstallation, requestJti: c.requestJti });
      c.grantedByApi = res.granted_scopes; c.apiRequested = res.requested_scopes; c.resultStatus = res.status;
    }
    return r;
  }

  /** QC initiator (A): build the invitation for the API's review page. */
  async startQuickConnect() {
    const S = this.sdk;
    await this.readApiDiscovery();
    const key = S.generatePrivateKey(); const id = randomUUID();
    const verifier = S.generatePkceVerifier(); const state = S.qcGenerateState();
    const inv = S.buildInvitation(key, { initiatorApp: this.app(), responderOrigin: new URL(this.apiPublicBase).origin, attempt: id, base: this.base, redirectUri: `${this.base}/qc/callback`, egress: [this.egress], requestedScopes: this.requested, codeChallenge: S.pkceChallenge(verifier), nonce: S.qcGenerateNonce(), responderInstallation: this.apiInstallation });
    const c = { id, key, role: 'initiator', qc: true, verifier, state, invitation: inv.jws, invClaims: inv.claims };
    this.conns.set(id, c); this.current = c;
    return { invitation: inv.jws, state, authorizeUrl: S.authorizationUrl(this.apiEndpoints.qc_authorize, inv.jws, state), c };
  }

  /** QC initiator (A): the browser came back with the API's accept and code. */
  async quickConnectCallback(redirectUrl, c = this.current) {
    const S = this.sdk;
    const resp = S.parseAuthorizationResponse(redirectUrl, c.state);
    const accept = S.verifyAccept(resp.accept, { invitation: c.invClaims, invitationJws: c.invitation, code: resp.code });
    S.checkDiscoveredIdentity(accept.claims, await this.readApiDiscovery(), `${this.apiPublicBase}/.well-known/agit8or-connect`);
    const ex = S.buildExchange(c.key, { invitation: c.invClaims, accept: accept.claims, acceptJws: resp.accept, code: resp.code, codeVerifier: c.verifier, initiatorApp: this.app(), discoveryUrl: `${this.base}/.well-known/agit8or-connect`, requestedScopes: this.requested });
    const r = await this.api('POST', this.apiEndpoints.qc_exchange, { headers: { DPoP: S.buildDpopProof(c.key, 'POST', this.apiEndpoints.qc_exchange) }, body: { exchange: ex.jws } });
    if (r.status !== 202) return { status: r.status, code: r.body?.error?.code, exchange: ex.jws, accept: resp.accept };
    const ack = S.verifyPairingAck(r.body.ack, { initiatorInstallation: this.installationId, responderInstallation: accept.claims.iss, requestJti: ex.claims.jti });
    S.checkAckKey(ack.jwk, accept.jwk);
    Object.assign(c, { remoteId: accept.claims.connection_id, remoteKeys: S.keyring([accept.jwk]), requestId: r.body.request_id, requestJti: ex.claims.jti, sas: S.qcSas(S.qcTranscriptFromMessages(c.invitation, resp.accept, ex.jws)) });
    return { status: 202, c, exchange: ex.jws };
  }

  /** The peer administrator's own approval of its side; the connection becomes usable here. */
  activate(c = this.current) { c.active = true; if (!c.granted) c.granted = this.grantToApi; }

  async token(c = this.current, { scope, key, now } = {}) {
    const S = this.sdk;
    const k = key ?? c.key;
    const ep = this.apiEndpoints.token;
    const form = { grant_type: 'client_credentials', client_id: c.remoteId, client_assertion_type: S.CLIENT_ASSERTION_TYPE, client_assertion: S.buildClientAssertion(k, c.remoteId, ep, now) };
    if (scope) form.scope = scope;
    return this.api('POST', ep, { headers: { DPoP: S.buildDpopProof(k, 'POST', ep) }, form });
  }

  async call(method, url, token, c = this.current, { body, key, bearer, proof } = {}) {
    const S = this.sdk;
    const k = key ?? c.key;
    const headers = { authorization: `${bearer ? 'Bearer' : 'DPoP'} ${token}`, dpop: proof ?? S.buildDpopProof(k, method, url, { accessToken: token }) };
    return this.api(method, url, { headers, body });
  }

  envelope(type, { tenant = '', id = randomUUID(), origin } = {}) {
    return { id, type, version: 1, tenant, data: {}, sender: this.installationId, origin: origin ?? this.installationId, correlation_id: id, causation_id: '', hops: 0, idempotency_key: id, occurred_at: Math.floor(Date.now() / 1000) };
  }

  async event(env, c = this.current, { key, timestamp, tamper, forgeKid } = {}) {
    const S = this.sdk;
    const body = Buffer.from(S.canonicalJson(env));
    const headers = S.signEvent(key ?? c.key, { connectionId: c.remoteId, eventId: env.id, sender: this.installationId, receiver: this.apiInstallation, body, timestamp });
    // Signed by another key but naming this connection's key id: the signature, not the key id, must fail.
    if (forgeKid) headers['Agit8or-Key-Id'] = S.thumbprint(c.key);
    const sent = tamper ? Buffer.from(S.canonicalJson({ ...env, data: { tampered: true } })) : body;
    return this.api('POST', this.apiEndpoints.events, { headers, body: sent });
  }

  /** Rotate this peer's key: stage, publish in the endorsed JWKS, then use it. */
  rotateOwnKey(c = this.current) {
    const S = this.sdk;
    c.staged = S.generatePrivateKey();
    return c.staged;
  }
  promoteStaged(c = this.current) { c.key = c.staged; c.staged = null; }
}
