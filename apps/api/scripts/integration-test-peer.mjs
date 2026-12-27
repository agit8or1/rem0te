// Loopback fixture. Only the registered method and exact path may be signed.
// Authenticate the raw body before parsing and keep event and inference inputs separate.
export function testPeer(verify, onEvent, onInference) {
  const routes = new Map([
    ['/api/integration/v1/events', onEvent],
    ['/api/integration/v1/inference', onInference],
  ]);
  return async (req, res) => {
    if (req.method !== 'POST') return res.writeHead(405).end();
    const handler = routes.get(req.url);
    if (!handler) return res.writeHead(404).end();
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    if (!verify(req, body)) return res.writeHead(401).end('bad sig');
    let msg;
    try { msg = JSON.parse(body.toString()); } catch { return res.writeHead(400).end(); }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return res.writeHead(400).end();
    const kinds = ['event', 'alert_event', 'input'].filter((k) => Object.hasOwn(msg, k));
    if (kinds.length !== 1 || (kinds[0] === 'input') !== (handler === onInference)) return res.writeHead(400).end();
    if (handler === onInference && !Array.isArray(msg.input?.evidence_refs)) return res.writeHead(400).end();
    if (handler === onEvent && (!msg[kinds[0]]?.event_id || !msg.signature?.sig)) return res.writeHead(400).end();
    return handler(req, res, msg);
  };
}
