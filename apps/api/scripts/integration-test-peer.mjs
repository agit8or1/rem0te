// Loopback fixture. Only the registered method and exact path may be signed.
// Authenticate the raw body before parsing and keep event and inference inputs separate.
export function testPeer(verify, onEvent, onInference) {
  return async (req, res) => {
    if (req.method !== 'POST') return res.writeHead(405).end();
    const inference = req.url === '/api/integration/v1/inference';
    if (!inference && req.url !== '/api/integration/v1/events') return res.writeHead(404).end();
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    if (!verify(req, body)) return res.writeHead(401).end('bad sig');
    let msg;
    try { msg = JSON.parse(body.toString()); } catch { return res.writeHead(400).end(); }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return res.writeHead(400).end();
    const event = Object.hasOwn(msg, 'event');
    const alert = Object.hasOwn(msg, 'alert_event');
    const input = Object.hasOwn(msg, 'input');
    if (inference) {
      if (!input || event || alert || !Array.isArray(msg.input?.evidence_refs)) return res.writeHead(400).end();
      return onInference(req, res, msg);
    }
    if (input || event === alert) return res.writeHead(400).end();
    const id = event ? msg.event?.event_id : msg.alert_event?.event_id;
    const sig = msg.signature?.sig;
    if (typeof id !== 'string' || !id || typeof sig !== 'string' || !sig) return res.writeHead(400).end();
    return onEvent(req, res, msg);
  };
}
