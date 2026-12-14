# Spamia National Bank

Spamia National Bank is the bank for **Buckaroos**, the money of Spamia. You can open an account, send Buckaroos to other people, and pay for things online. Businesses can open a business account and take payments from their own websites.

Buckaroos are a virtual currency. No real money is held or moved.

| If you are... | Read |
| --- | --- |
| A customer | [For customers](#for-customers) |
| A store owner or business | [For store owners](#for-store-owners) |
| A developer who wants every detail | `docs/developers.html` on the bank site |

---

## For customers

**Open an account.** On the bank site press **Create an account**, choose a username and a password of 10 characters or more. You get a checking account with a number like `SP0123456789`. You can open a savings account too.

**Send Buckaroos.** Type the other person's account number (or a business's `SBBN` number), the amount and an optional note. You can only send what you have.

**Pay a store.** When a store says **Pay with Spamia**:
1. You are taken to a Spamia payment page that shows the store's name, what you are buying and the amount.
2. Sign in, choose which account to pay from, and press **Pay**.
3. You are sent back to the store.

Nothing is taken until you press **Pay**. If you change your mind, press **Cancel**.

**Stay safe.**
- Only enter your Spamia password on the Spamia bank site and its payment page. A store never needs your password.
- Check the page shows the right store name and amount before you press **Pay**.
- Forgot your password? Ask the bank admin for a one-time reset code, then use **Forgot your password?** on the sign-in page.
- You can change your password any time under **Change your password**.

---

## For store owners

You can let customers pay your store in Buckaroos. A customer presses **Pay with Spamia**, signs in on the bank's own page and approves the payment, and the Buckaroos go straight into your business account. You never see their password.

You need:
- A Spamia account with a **business account** (it has an `SBBN` number).
- A place on your server where you can run a little code. This guide shows **Node.js**, **Python** and plain **curl**.

### Step 1. Open a business account

1. Sign in to the bank.
2. Press **Open a business account**, type your business name and press the button.
3. You now have a gold banknote with your SBBN (Spamia Business Banking Number), for example `SBBN4036668901`. Customers' payments land here.

### Step 2. Create your secret key

1. In the bank, open **Accept payments from your website**.
2. Pick your business account and press **Create a secret key**.
3. Copy the key. It starts with `sk_` and **you can see it only once**.
4. Save it on your server as a setting called `SPAMIA_KEY`. Do not paste it into a web page, an app that customers install, or a public GitHub repo.

The same panel shows your **payments address**. It ends in `/api/v1/payments`. Use the first part, without that ending, as `SPAMIA_API` below.

If a key ever leaks, press **Revoke** next to it and make a new one. Websites using the old key stop working straight away.

### Step 3. Try the demo shop (5 minutes)

The demo shop is a tiny pretend store. Run it first, so you can see the whole trip before you change your own store.

```bash
SPAMIA_KEY=sk_your_key SPAMIA_API=https://your-bank-address node examples/demo-shop.js
```

Open http://localhost:3001, press **Pay with Spamia** on the pizza, sign in as a customer who has some Buckaroos, and pay. You land back in the shop with a thank-you, and the money appears in your business account.

Read `examples/demo-shop.js`. It is short and shows every step below.

### Step 4. Add it to your store

You do two things on your server.

#### A. When the customer presses "Pay": start a payment, then send them to the bank

**Node.js** (version 18 or newer, no packages needed):

```js
const API = process.env.SPAMIA_API;      // your bank address
const KEY = process.env.SPAMIA_KEY;      // your secret key

async function startPayment(order) {
  const r = await fetch(`${API}/api/v1/payments`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      amount: order.total,                // text, like "30.50"
      description: order.title,           // shown to the customer
      reference: order.id,                // your own order number
      returnUrl: `https://yourshop.example/thanks?order=${order.id}`,
      cancelUrl: 'https://yourshop.example/cart',
    }),
  });
  const payment = await r.json();
  if (!r.ok) throw new Error(payment.error);
  // Save payment.id with your order, then send the customer's browser to payment.payUrl
  return payment;
}
```

**Python** (`pip install requests`):

```python
import os, requests

API = os.environ["SPAMIA_API"]
KEY = os.environ["SPAMIA_KEY"]

def start_payment(order):
    r = requests.post(
        f"{API}/api/v1/payments",
        headers={"Authorization": f"Bearer {KEY}"},
        json={
            "amount": order["total"],          # text, like "30.50"
            "description": order["title"],
            "reference": order["id"],
            "returnUrl": f"https://yourshop.example/thanks?order={order['id']}",
            "cancelUrl": "https://yourshop.example/cart",
        },
    )
    data = r.json()
    if not r.ok:
        raise Exception(data["error"])
    return data   # save data["id"] with your order, then redirect to data["payUrl"]
```

**curl** (to test from a terminal):

```bash
curl https://your-bank-address/api/v1/payments \
  -H "Authorization: Bearer sk_your_key" \
  -H "Content-Type: application/json" \
  -d '{"amount":"30.50","description":"Large pepperoni pizza","reference":"ORDER-1001","returnUrl":"https://yourshop.example/thanks"}'
```

The answer includes a `payUrl`. **Redirect the customer's browser to it.** The payment link works for 30 minutes and can be paid once.

#### B. When the customer comes back: ask the bank if it was paid

The customer returns to your `returnUrl`. **Do not trust the web address.** Anyone can type `status=paid` into a browser. Ask the bank instead:

```js
async function isPaid(paymentId, order) {
  const r = await fetch(`${API}/api/v1/payments/${paymentId}`, { headers: { Authorization: `Bearer ${KEY}` } });
  const p = await r.json();
  return p.status === 'paid' && p.amount === order.total && p.reference === order.id;
}
```

```python
def is_paid(payment_id, order):
    p = requests.get(f"{API}/api/v1/payments/{payment_id}", headers={"Authorization": f"Bearer {KEY}"}).json()
    return p.get("status") == "paid" and p.get("amount") == order["total"] and p.get("reference") == order["id"]
```

Only when this is `true` should you ship the goods or unlock the order. Mark the order as paid in your own records so you never ship it twice if the customer reloads the page.

### What the customer sees

1. The bank's payment page shows your business name, what they are buying and the amount.
2. They sign in with their Spamia username and password.
3. They pick which account to pay from and press **Pay**.
4. They are sent back to your `returnUrl`.

If they press **Cancel**, they go to your `cancelUrl` (or your `returnUrl` if you did not set one).

### Payment statuses

| Status | Meaning |
| --- | --- |
| `pending` | Waiting for the customer to pay. |
| `paid` | Done. The Buckaroos are in your business account. |
| `expired` | The customer did not pay within 30 minutes. Start a new payment. |

### Before you go live

- [ ] The secret key is stored on your server only, not in web pages or public code.
- [ ] You check the payment with the bank (step B) before shipping anything.
- [ ] You compare the **amount** and **reference** with your own order.
- [ ] Your `returnUrl` and `cancelUrl` start with `https://`. (Plain `http://` is allowed only for `localhost`, for testing.)
- [ ] You handle a payment that expires or is cancelled, for example by showing "Try again".
- [ ] Amounts are written as **text** such as `"30.50"`, with at most 2 decimal places.

### If something goes wrong

| What you see | What it means |
| --- | --- |
| `Send your secret key as: Authorization: Bearer sk_...` | The key is missing. Add the `Authorization` header. |
| `That secret key is not valid` | The key is mistyped or has been revoked. Create a new one. |
| `amount must be text like "25.00"` | Send the amount in quotes, with at most 2 decimals. |
| `returnUrl must be an https address` | Use an `https://` address. |
| `No payment with that id` | The id is wrong, or it belongs to another business. |
| `This payment link has expired` (customer sees this) | Start a new payment and send them to the new link. |
| `That account does not have enough Buckaroos` (customer sees this) | They need to pick another account or get more Buckaroos. |
| `Can't reach the bank server` | The bank server is switched off or the address is wrong. Check `SPAMIA_API`. |

### Questions

**Does it cost anything?** No. The full amount goes to your business account.

**Can I refund a customer?** There is no refund button yet. Send the Buckaroos back from your business account with **Send Buckaroos**, using the customer's account number from your activity list.

**Will the bank tell my server when a payment is paid?** Not yet. Your server checks when the customer returns (step B). If the customer closes the browser before returning, call `GET /api/v1/payments` to see your latest payments and their statuses.

**Where can I see who paid me?** In the bank, open **Accept payments from your website**, or look at your business account's activity list.

The full technical reference is the `developers.html` page on the bank site.
