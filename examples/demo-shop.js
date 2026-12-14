// Demo shop: a tiny pretend online shop that takes payment with Spamia (no packages needed, Node 18+).
//
//   SPAMIA_KEY=sk_... node examples/demo-shop.js
//
// Settings (all optional except the key):
//   SPAMIA_API  where the bank server is        (default http://localhost:3000)
//   SHOP_URL    the public address of THIS shop (default http://localhost:3001)
//   PORT        port for this shop              (default 3001)
const http = require('http');
const crypto = require('crypto');

const API = (process.env.SPAMIA_API || 'http://localhost:3000').replace(/\/+$/, '');
const SHOP = (process.env.SHOP_URL || 'http://localhost:3001').replace(/\/+$/, '');
const KEY = process.env.SPAMIA_KEY;
const PORT = process.env.PORT || 3001;
if (!KEY) { console.error('Set SPAMIA_KEY to your secret key (sk_...). Create one in the bank under "Accept payments from your website".'); process.exit(1); }

const ITEMS = { pizza: { title: 'Large pepperoni pizza', price: '12.50' }, hat: { title: 'Cowboy hat', price: '30.00' }, yacht: { title: 'Small yacht', price: '123456789.99' } };
const orders = new Map(); // orderId -> { item, paymentId, paid }

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const page = (body) => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Demo shop</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:560px;margin:40px auto;padding:0 16px}
li{margin:12px 0}button{font:inherit;padding:8px 14px;cursor:pointer}.ok{color:#17704A}.bad{color:#A9332C}</style>${body}`;

async function bank(path, options = {}) {
  const r = await fetch(API + '/api/v1' + path, { ...options, headers: { Authorization: 'Bearer ' + KEY, 'Content-Type': 'application/json' } });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || 'The bank said no (' + r.status + ')');
  return data;
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, SHOP);
  const send = (code, html) => { res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8' }); res.end(page(html)); };
  try {
    if (req.method === 'GET' && url.pathname === '/') {
      const note = url.searchParams.get('cancelled') ? '<p class="bad">Payment cancelled. Nothing was charged.</p>' : '';
      return send(200, `<h1>Demo shop</h1>${note}<ul>${Object.entries(ITEMS).map(([id, i]) =>
        `<li>${esc(i.title)}, ${esc(i.price)} Buckaroos <form method="post" action="/buy" style="display:inline"><input type="hidden" name="item" value="${esc(id)}"><button>Pay with Spamia</button></form></li>`).join('')}</ul>`);
    }

    // 1. The customer clicks Buy: start a payment at the bank, then send them to its payUrl.
    if (req.method === 'POST' && url.pathname === '/buy') {
      let raw = ''; for await (const c of req) raw += c;
      const id = new URLSearchParams(raw).get('item');
      const item = ITEMS[id]; if (!item) return send(400, '<p>Unknown item.</p>');
      const orderId = 'ORD-' + crypto.randomBytes(4).toString('hex');
      const payment = await bank('/payments', { method: 'POST', body: JSON.stringify({
        amount: item.price, description: item.title, reference: orderId,
        returnUrl: `${SHOP}/return?order=${orderId}`, cancelUrl: `${SHOP}/?cancelled=1`,
      }) });
      orders.set(orderId, { item, paymentId: payment.id, paid: false });
      res.writeHead(303, { Location: payment.payUrl }); return res.end();
    }

    // 2. The customer comes back. Do NOT trust the address: ask the bank.
    if (req.method === 'GET' && url.pathname === '/return') {
      const order = orders.get(url.searchParams.get('order') || '');
      if (!order) return send(404, '<p>We have no record of that order.</p>');
      const p = await bank('/payments/' + order.paymentId);
      const good = p.status === 'paid' && p.amount === order.item.price && p.reference === url.searchParams.get('order');
      if (good) order.paid = true;
      return send(200, good
        ? `<h1 class="ok">Thank you!</h1><p>We received ${esc(p.amount)} Buckaroos for the ${esc(order.item.title)}. Order ${esc(p.reference)} is on its way.</p><p><a href="/">Back to the shop</a></p>`
        : `<h1 class="bad">Not paid yet</h1><p>The bank says this payment is <b>${esc(p.status)}</b>, so we have not shipped anything.</p><p><a href="/">Back to the shop</a></p>`);
    }
    send(404, '<p>Not found.</p>');
  } catch (e) { send(500, `<p class="bad">${esc(e.message)}</p><p><a href="/">Back to the shop</a></p>`); }
}).listen(PORT, () => console.log(`Demo shop on ${SHOP} (bank at ${API})`));
