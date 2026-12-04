# Data Privacy Project — Broken Authentication & IDOR

**Student:** Seif El-Deen Elattar · **ID:** 247563 · **Group:** 22
**Course:** Data Privacy — The British University in Egypt (Faculty of Informatics & Computer Science)
**Target:** OWASP Juice Shop v20.3.0 (local, http://localhost:3000)

My assigned part: **Broken Authentication (3★)** and **Insecure Direct Object Reference / IDOR (4★)**.
For each issue: the threat → a working attack (from the browser) → the exact code fix → proof the attack fails after the fix.

Deliverables:
- `Seif-BrokenAuth-IDOR-Report.pdf`
- `Seif-BrokenAuth-IDOR-Report.docx`

---

## 1. Broken Authentication — GDPR Data Erasure (`ghostLogin`, 3★)

**Risk:** a GDPR-erased (soft-deleted) account can still be logged into, so the server issues a valid JWT for an account that must no longer exist.

**Vulnerability:** the login query appends `AND deletedAt IS NULL`, but it is built by string concatenation (injectable), and once a row is returned the code issues a token without re-checking `deletedAt`.

**Attack:** email `chris.pike@juice-sh.op'--` + any password → the `--` comments out the rest of the `WHERE` clause and the erased account logs in.

![attack payload](screenshots/ba-attack-payload.png)
![valid token returned](screenshots/ba-attack-token.png)

**Fix — `routes/login.ts`:**
```ts
const user = utils.queryResultToJson(authenticatedUser)
// deleted accounts must not be able to log in
if (user.data?.id && (user.data as any).deletedAt) {
  res.status(401).send(res.__('Invalid email or password.'))
} else if (user.data?.id && user.data.totpSecret !== '') {
```
![code before](screenshots/code-login-before.png)
![code after](screenshots/code-login-after.png)

**Result:** same payload now → `401 Invalid email or password.`
![fixed](screenshots/ba-fixed.png)

---

## 2. IDOR — View Basket (`basketAccess`, 2★)

**Risk:** any logged-in user can read another user's basket by changing the id in the request.

**Vulnerability:** `GET /rest/basket/:id` loads by id only, with no check that the basket belongs to the caller.

**Attack:** request `/rest/basket/1` → returns the admin's basket (UserId 1).
![attack](screenshots/idor-view-attack.png)

**Fix — `routes/basket.ts`:**
```ts
const id = req.params.id
// only allow a user to open their own basket
const user = security.authenticatedUsers.from(req)
if (!user || String(user.bid) !== String(id)) {
  res.status(401).send('{\'error\' : \'Unauthorized access to basket\'}')
  return
}
```
![code before](screenshots/code-basket-before.png)
![code after](screenshots/code-basket-after.png)

**Result:** `/rest/basket/1` → `401 Unauthorized access to basket` (own basket still works).
![fixed](screenshots/idor-view-fixed.png)

---

## 3. IDOR — Manipulate Basket (`basketManipulate`, 3★)

**Risk:** inserting a product into another user's basket by duplicating a JSON key.

**Vulnerability:** the body is parsed for every `BasketId` key; the check uses `basketIds[0]` (first) while the insert uses the last one. Sending `BasketId` twice (yours, then the victim's) passes the check but writes to the victim's basket.

**Attack:** `POST /api/BasketItems` with `BasketId` duplicated.
![attack payload](screenshots/idor-manip-attack-payload.png)
![attack success](screenshots/idor-manip-attack-success.png)

**Fix — `routes/basketItems.ts`:**
```ts
const user = security.authenticatedUsers.from(req)
// check the basket id that is actually used (the last one, not the first)
const usedBasketId = basketIds[basketIds.length - 1]
if (user && usedBasketId && usedBasketId !== 'undefined' && Number(user.bid) != Number(usedBasketId)) {
  res.status(401).send('{\'error\' : \'Invalid BasketId\'}')
```
![code before](screenshots/code-basketitems-before.png)
![code after](screenshots/code-basketitems-after.png)

**Result:** duplicated-key request now → `401 Invalid BasketId`.
![fixed](screenshots/idor-manip-fixed.png)

---

## Summary

| File | Challenge | Fix |
|---|---|---|
| `routes/login.ts` | GDPR Data Erasure (Broken Auth) | Reject login for soft-deleted (`deletedAt`) accounts |
| `routes/basket.ts` | View Basket (IDOR) | Check requested basket id against the session `bid` |
| `routes/basketItems.ts` | Manipulate Basket (IDOR) | Validate the `BasketId` actually used (the last one) |

All three attacks return **HTTP 401** after the fixes, while legitimate requests still succeed.
