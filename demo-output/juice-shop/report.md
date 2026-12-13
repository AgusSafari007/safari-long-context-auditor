# Safari Long-Context Auditor — candidate report

> These are **candidates for human verification**, not confirmed findings. Each one needs a manual check with your own test accounts before it is treated as a real vulnerability.

## Run

- **target**: /tmp/juice-shop
- **model**: subq-savant-latest
- **files_audited**: 864
- **lines_audited**: 80896
- **est_context_tokens**: 784371
- **api_calls**: 1
- **prompt_tokens**: 1078431
- **completion_tokens**: 29153

## Candidates (20)

### 1. Admin role accepted during user registration

- **Pattern**: `mass_assignment`  |  **Severity guess**: critical  |  **Confidence**: 0.95
- **Locations**: `server.ts:438` (route), `server.ts:521` (model), `server.ts:537` (handler), `routes/verify.ts:52` (auth), `models/user.ts:76` (model)

**Evidence chain.** POST /api/Users (server.ts:438) -> verify.registerAdminChallenge (server.ts:450 -> routes/verify.ts:52) only records a solved challenge and calls next() -> finale User resource (server.ts:521, server.ts:537-544) persists request-body fields, excluding only password and totpSecret -> User.role remains a writable attribute (models/user.ts:76-95); test/api/user.test.ts:62-78 expects role:'admin' to be accepted.

**Why it matters.** A self-registered customer can send role:'admin' (or deluxe/accounting) in the registration JSON. The legitimate frontend does not need that field. The attacker's own account then has administrative privileges.

**Verify manually:**
1. On a disposable local instance, register account A normally and account B with an extra JSON field role:'admin' using the same /api/Users request.
1. Log in as B and inspect the JWT role and access to /#/administration or an admin-only API; repeat as A and confirm access is denied.

**Could be a false positive if:** Would be wrong if a deployment-level middleware or finale configuration stripped role before create. The provided server.ts excludes only password and totpSecret, and the API test explicitly expects role admin in the response.

### 2. Unauthenticated PUT on /api/Products/:id

- **Pattern**: `missing_authentication`  |  **Severity guess**: high  |  **Confidence**: 0.95
- **Locations**: `server.ts:399` (route), `server.ts:400` (route), `server.ts:401` (route), `server.ts:522` (model), `server.ts:537` (handler)

**Evidence chain.** The product PUT guard is commented out at server.ts:400; only POST (server.ts:399) and DELETE (server.ts:401) are covered. finale still exposes the Product resource (server.ts:522, server.ts:537-544), so PUT /api/Products/:id reaches the generated update handler. test/api/product.test.ts:99-108 confirms an unauthenticated PUT updates a product.

**Why it matters.** Anyone who can reach the shop can change product names, descriptions, prices or images. This affects every customer and can also feed stored XSS via product descriptions.

**Verify manually:**
1. On a disposable instance, send PUT /api/Products/1 with JSON {"description":"review-test"} and no Authorization header.
1. Fetch /api/Products/1 and confirm the description changed; restore the original value afterwards.

**Could be a false positive if:** Would be wrong if a global middleware before finale blocked product PUT. The commented-out line is direct code evidence, and the repository's own API test exercises the unauthenticated update.

### 3. Passkey login issues a session even when signature verification fails

- **Pattern**: `missing_authentication`  |  **Severity guess**: critical  |  **Confidence**: 0.95
- **Locations**: `server.ts:510` (route), `routes/passkey.ts:196` (service), `routes/passkey.ts:210` (query), `routes/passkey.ts:218` (auth), `routes/passkey.ts:222` (handler)

**Evidence chain.** POST /rest/passkey/login-verify is public by design (server.ts:510) -> loginVerify calls verifyAuthenticationResponse (routes/passkey.ts:196-208) -> it loads the user by passkey.UserId (routes/passkey.ts:210) -> it updates the counter only if verification.verified (routes/passkey.ts:218-221) -> but it always calls issuePasskeySession(user, res) (routes/passkey.ts:222). There is no rejection on !verification.verified.

**Why it matters.** An attacker who knows a victim's credentialID can submit an assertion with an invalid or tampered signature. The WebAuthn library reports verified:false, but the route still returns a valid JWT session for the victim.

**Verify manually:**
1. On a disposable local instance, use the passkey test helper to sign an assertion for the victim's credentialID, then flip one byte of the signature.
1. POST the tampered assertion and authToken to /rest/passkey/login-verify; confirm the response contains a session token for the victim despite invalid signature verification.

**Could be a false positive if:** Would be wrong if verifyAuthenticationResponse threw on an invalid signature instead of returning verified:false. The repository's API tests show a tampered signature still returns 200 with a session, so the bypass is real for this code.

### 4. Any authenticated user can read any shopping basket by id

- **Pattern**: `idor`  |  **Severity guess**: high  |  **Confidence**: 0.90
- **Locations**: `server.ts:386` (auth), `server.ts:429` (auth), `server.ts:640` (route), `routes/basket.ts:19` (query), `routes/basket.ts:32` (handler)

**Evidence chain.** GET /rest/basket/:id -> isAuthorized + appendUserId (server.ts:386, server.ts:429) -> retrieveBasket (server.ts:640) -> BasketModel.findOne({where:{id}}) (routes/basket.ts:19) with no UserId or bid predicate -> res.json (routes/basket.ts:32). test/api/basket.test.ts:111-123 confirms one user can read another user's basket.

**Why it matters.** The middleware proves only that the caller is logged in and appends their id to the body, but the handler reads the basket id from the URL and ignores that ownership. Any customer can enumerate basket ids and see another customer's products and quantities.

**Verify manually:**
1. Create two test accounts A and B. Log in as each and record their sessionStorage bid values from the login response.
1. As A, GET /rest/basket/{B's bid} with A's token and compare the returned Products with B's basket.

**Could be a false positive if:** Would be wrong if a later middleware rewrote :id to the caller's bid. No such middleware is shown; appendUserId only writes req.body.UserId.

### 5. Basket item mutations are not bound to the caller's basket

- **Pattern**: `idor`  |  **Severity guess**: high  |  **Confidence**: 0.90
- **Locations**: `server.ts:456` (route), `server.ts:457` (route), `routes/basketItems.ts:37` (auth), `routes/basketItems.ts:42` (query), `routes/basketItems.ts:68` (query), `routes/basketItems.ts:70` (auth)

**Evidence chain.** POST /api/BasketItems -> appendUserId (server.ts:457) -> addBasketItem parses raw JSON (routes/basketItems.ts:21) -> validates basketIds[0] against user.bid (routes/basketItems.ts:37) -> persists BasketId from basketIds[last] (routes/basketItems.ts:42-43,47-49). With duplicate BasketId keys, the first value can be the caller's basket and the last the victim's. For PUT /api/BasketItems/:id (server.ts:456), quantityCheckBeforeBasketItemUpdate finds the item by id (routes/basketItems.ts:68) and only compares req.body.BasketId if supplied (routes/basketItems.ts:70), so the caller's bid is never checked against item.BasketId before quantity is updated.

**Why it matters.** An authenticated attacker can insert a product into another user's basket via duplicate-key parameter pollution, or change the quantity of another user's basket item. The noUpdate hook prevents moving BasketId/ProductId but not changing quantity.

**Verify manually:**
1. Use a disposable local instance with accounts A and B. Note B's bid and a BasketItem id belonging to B.
1. As A, PUT /api/BasketItems/{B's item id} with {"quantity":2} and observe B's basket quantity change. Separately send raw JSON with two BasketId keys, first A's bid and last B's bid, to POST /api/BasketItems.

**Could be a false positive if:** Would be wrong if finale's update handler also constrained BasketId to the session, but the custom quantityCheck runs before finale and does not do that. The duplicate-key behavior depends on the supplied JSON parser keeping both keys, which clarinet does in this codebase.

### 6. Any authenticated user can edit any product review by id

- **Pattern**: `idor`  |  **Severity guess**: high  |  **Confidence**: 0.90
- **Locations**: `server.ts:672` (route), `routes/updateProductReviews.ts:16` (auth), `routes/updateProductReviews.ts:18` (query), `routes/updateProductReviews.ts:20` (query)

**Evidence chain.** PATCH /rest/products/reviews -> isAuthorized (server.ts:672) -> updateProductReviews -> user is retrieved (routes/updateProductReviews.ts:16) but the update query is only {_id: req.body.id} (routes/updateProductReviews.ts:18), sets message (routes/updateProductReviews.ts:19), and uses multi:true (routes/updateProductReviews.ts:20). The retrieved user is never used to constrain the update.

**Why it matters.** Any logged-in user can edit any other user's review by supplying its _id. Review ids are publicly returned by GET /rest/products/:id/reviews, so no guessing is required.

**Verify manually:**
1. Create two accounts A and B. As B, read a product's reviews and note the _id of a review authored by A.
1. As B, PATCH /rest/products/reviews with {"id":"<A's review id>","message":"changed"} and confirm A's review changed.

**Could be a false positive if:** Would be wrong if a database hook or finale layer injected the author into the selector. The update is called directly on reviewsCollection with the body id.

### 7. Passkey registration overwrites another user's credential by credentialID

- **Pattern**: `broken_object_level_authorization`  |  **Severity guess**: high  |  **Confidence**: 0.90
- **Locations**: `server.ts:508` (route), `routes/passkey.ts:140` (query), `routes/passkey.ts:142` (query), `routes/passkey.ts:146` (query), `routes/passkey.ts:148` (service)

**Evidence chain.** POST /rest/passkey/register-verify -> isAuthorized (server.ts:508) -> registerVerify -> PasskeyModel.findOne({where:{credentialID}}) (routes/passkey.ts:140) -> if any row exists, it overwrites publicKey, counter, transports and aaguid (routes/passkey.ts:142-146) -> otherwise creates a row for the caller (routes/passkey.ts:148). It never checks existing.UserId === user.id.

**Why it matters.** An attacker with any account can submit a registration attestation that reuses the victim's credentialID. The server replaces the victim's public key with the attacker's key, so the attacker can then sign in as the victim.

**Verify manually:**
1. Use the repository's passkey test helpers on a disposable local instance: register a passkey for victim V, then as attacker A register an attestation with V's credentialID and A's key.
1. Observe the Passkeys row for V's credentialID now contains A's public key, then sign a login assertion with A's private key and confirm it authenticates as V.

**Could be a false positive if:** Would be wrong if the attestation credentialID could not be chosen by the client. A malicious authenticator or the provided test helper can choose it, and the server trusts the verified attestation's credential id.

### 8. Any authenticated user can check out another user's basket

- **Pattern**: `idor`  |  **Severity guess**: high  |  **Confidence**: 0.85
- **Locations**: `server.ts:430` (auth), `server.ts:641` (route), `routes/order.ts:35` (query), `routes/order.ts:51` (query), `routes/order.ts:164` (service)

**Evidence chain.** POST /rest/basket/:id/checkout -> isAuthorized (server.ts:430) -> placeOrder (server.ts:641) -> BasketModel.findOne where id only (routes/order.ts:35) -> BasketItemModel.destroy({where:{BasketId:id}}) (routes/order.ts:51) and order insertion (routes/order.ts:164-176). There is no comparison of :id to the caller's bid.

**Why it matters.** An authenticated attacker can check out someone else's basket id. This destroys the victim's basket items, creates an order, and can charge or credit wallets depending on the request body. It is destructive as well as an object-access flaw.

**Verify manually:**
1. Use a disposable local instance with two accounts A and B. Add a harmless item to B's basket and note B's bid.
1. As A, POST /rest/basket/{B's bid}/checkout with A's token and observe the order confirmation while B's basket items disappear.

**Could be a false positive if:** Would be wrong if checkout middleware compared :id to the caller's bid. The provided route only calls isAuthorized, and placeOrder never checks the session user against the basket.

### 9. Data export matches orders by vowel-masked email instead of user id

- **Pattern**: `cross_tenant_leakage`  |  **Severity guess**: high  |  **Confidence**: 0.85
- **Locations**: `server.ts:657` (route), `server.ts:658` (route), `routes/dataExport.ts:18` (auth), `routes/dataExport.ts:22` (handler), `routes/dataExport.ts:33` (query), `routes/order.ts:170` (query)

**Evidence chain.** POST /rest/user/data-export -> appendUserId (server.ts:657-658) -> dataExport gets the authenticated user (routes/dataExport.ts:18) -> it computes updatedEmail by replacing vowels with '*' (routes/dataExport.ts:22) -> ordersCollection.find({email: updatedEmail}) (routes/dataExport.ts:33). Orders are stored with the same masked email format (routes/order.ts:170).

**Why it matters.** Two different email addresses can have the same vowel-masked representation, e.g. admun@juice-sh.op and admin@juice-sh.op. An attacker can register the colliding address and receive the victim's orders in their own export.

**Verify manually:**
1. On a disposable local instance, create two users whose emails differ only in vowels and give one an order.
1. Log in as the other colliding user, request /rest/user/data-export, and check whether the first user's order appears in the downloaded JSON.

**Could be a false positive if:** Would be wrong if order emails were stored unmasked or the query joined on user id. The order insertion explicitly masks vowels, and dataExport queries that masked value.

### 10. Coupon can be applied to another user's basket

- **Pattern**: `idor`  |  **Severity guess**: medium  |  **Confidence**: 0.80
- **Locations**: `server.ts:429` (auth), `server.ts:642` (route), `routes/coupon.ts:18` (query), `routes/coupon.ts:24` (query)

**Evidence chain.** PUT /rest/basket/:id/coupon/:coupon -> isAuthorized (server.ts:429) -> applyCoupon (server.ts:642) -> BasketModel.findByPk(id) (routes/coupon.ts:18) -> basket.update({coupon}) (routes/coupon.ts:24) without checking the basket belongs to the caller.

**Why it matters.** A logged-in user can mutate the coupon field of any other user's basket by changing the basket id in the URL.

**Verify manually:**
1. Create two test accounts and note both bid values.
1. As A, PUT /rest/basket/{B's bid}/coupon/{a valid coupon} and then inspect B's basket as B to see the changed coupon.

**Could be a false positive if:** Would be wrong if the basket id were bound to the session elsewhere. The handler uses the path id directly and ignores req.body.UserId.

### 11. Product review creation is unauthenticated and trusts the supplied author

- **Pattern**: `missing_authentication`  |  **Severity guess**: medium  |  **Confidence**: 0.80
- **Locations**: `server.ts:671` (route), `routes/createProductReviews.ts:16` (auth), `routes/createProductReviews.ts:19` (handler), `routes/createProductReviews.ts:23` (query), `routes/createProductReviews.ts:25` (query)

**Evidence chain.** PUT /rest/products/:id/reviews has no isAuthorized middleware (server.ts:671) -> createProductReviews reads an optional session user (routes/createProductReviews.ts:16) -> it only solves a challenge when body author differs from the session user (routes/createProductReviews.ts:17-20) -> it inserts a review with author from req.body.author (routes/createProductReviews.ts:23-26).

**Why it matters.** An unauthenticated caller can post a review under any email address. This forges another user's identity and pollutes review data; the challenge check records the forgery but does not block it.

**Verify manually:**
1. On a disposable instance, PUT /rest/products/1/reviews with {"message":"test","author":"victim@example.test"} and no token.
1. GET /rest/products/1/reviews and confirm the review exists with the victim's author value.

**Could be a false positive if:** Anonymous product reviews may be intentional, but accepting an arbitrary author is still identity spoofing. Would be less severe if the frontend never displayed author as identity, but it does.

### 12. Unauthenticated /rest/memories exposes user records including sensitive fields

- **Pattern**: `cross_tenant_leakage`  |  **Severity guess**: high  |  **Confidence**: 0.80
- **Locations**: `server.ts:668` (route), `routes/memory.ts:24` (query), `models/relations.ts:78` (model), `models/user.ts:20` (model)

**Evidence chain.** GET /rest/memories is registered without authentication (server.ts:668) -> getMemories calls MemoryModel.findAll({include:[UserModel]}) (routes/memory.ts:24) -> the Memory-to-User association is defined at models/relations.ts:78-84 -> UserModel contains password, role, totpSecret, lastLoginIp and profileImage fields (models/user.ts:20-33).

**Why it matters.** The response can include every memory plus the associated User object. If Sequelize serializes all User attributes by default, this leaks password hashes, roles, TOTP secrets and other account data to anonymous callers.

**Verify manually:**
1. On a disposable instance, register two users with distinctive emails, then GET /rest/memories without a token.
1. Inspect the JSON for embedded User objects and their fields; do not use real credentials or production data.

**Could be a false positive if:** A Sequelize default scope or attribute exclusion not shown in the provided code could hide sensitive User fields. The model itself defines no such scope, so this is a candidate for verification rather than a proven leak.

### 13. Admin user-list endpoint is accessible to any authenticated user

- **Pattern**: `other`  |  **Severity guess**: high  |  **Confidence**: 0.80
- **Locations**: `server.ts:428` (auth), `server.ts:638` (route), `routes/authenticatedUsers.ts:10` (handler), `routes/authenticatedUsers.ts:12` (query), `routes/authenticatedUsers.ts:16` (handler)

**Evidence chain.** GET /rest/user/authentication-details -> only isAuthorized (server.ts:428) -> retrieveUserList (server.ts:638) -> UserModel.findAll() (routes/authenticatedUsers.ts:12) -> it maps every user and returns email, role, lastLoginTime, masked password and masked totpSecret (routes/authenticatedUsers.ts:16-30). There is no admin role check.

**Why it matters.** A normal customer can enumerate all accounts, their roles and which users have active sessions. This is a vertical privilege escalation in a route that the admin UI relies on.

**Verify manually:**
1. Log in as an ordinary customer and GET /rest/user/authentication-details.
1. Confirm the response contains other users' emails, roles and lastLoginTime; compare with an admin login.

### 14. Unauthenticated lookup of a user's security question by email

- **Pattern**: `missing_authentication`  |  **Severity guess**: medium  |  **Confidence**: 0.80
- **Locations**: `server.ts:636` (route), `routes/securityQuestion.ts:13` (handler), `routes/securityQuestion.ts:15` (query), `routes/securityQuestion.ts:23` (handler)

**Evidence chain.** GET /rest/user/security-question (server.ts:636) -> securityQuestion reads email from the query string (routes/securityQuestion.ts:13) -> SecurityAnswerModel.findOne includes UserModel where email matches (routes/securityQuestion.ts:15-20) -> it returns the associated question (routes/securityQuestion.ts:23). No session or authorization check exists.

**Why it matters.** Anyone can submit an email address and learn which security question protects that account. This supports targeted password-reset attacks and email enumeration.

**Verify manually:**
1. With two test accounts, GET /rest/user/security-question?email=testA@example.test without a token.
1. Confirm the response reveals A's question; repeat with an unknown email to observe the difference.

**Could be a false positive if:** This may be intentional for the forgot-password flow, but it still lacks authentication or rate limiting and exposes account metadata.

### 15. Order tracking fetches arbitrary orders by URL id without ownership checks

- **Pattern**: `idor`  |  **Severity guess**: high  |  **Confidence**: 0.80
- **Locations**: `server.ts:654` (route), `routes/trackOrder.ts:15` (handler), `routes/trackOrder.ts:18` (query), `routes/trackOrder.ts:24` (handler)

**Evidence chain.** GET /rest/track-order/:id is public (server.ts:654) -> trackOrder takes the id from the path (routes/trackOrder.ts:15) -> ordersCollection.find({$where: "this.orderId === '" + id + "'"}) (routes/trackOrder.ts:18) -> returns the matching order document (routes/trackOrder.ts:24). There is no authentication or ownership check, and the id is interpolated into $where.

**Why it matters.** Anyone with an order id can read that order's email, total price and products. Because the id is interpolated, an attacker can also inject `' || true || '` and dump all orders. This is both broken object access and NoSQL injection.

**Verify manually:**
1. On a disposable instance, place an order as A and note its orderId; as B or anonymously GET /rest/track-order/{orderId} and inspect the returned email/products.
1. Only on a disposable instance, try the encoded injection `' || true || '` and observe multiple orders returned.

**Could be a false positive if:** Order ids are random, which limits blind guessing, but they appear in order confirmation PDFs and the injection makes secrecy irrelevant. Would be less severe if the endpoint returned only delivery status, but it returns full order data.

### 16. Unauthenticated recycle detail endpoint exposes arbitrary recycle records

- **Pattern**: `idor`  |  **Severity guess**: medium  |  **Confidence**: 0.80
- **Locations**: `server.ts:418` (route), `routes/recycles.ts:11` (handler), `routes/recycles.ts:12` (query), `routes/recycles.ts:17` (handler)

**Evidence chain.** GET /api/Recycles/:id is registered without an auth middleware (server.ts:418) -> getRecycleItem (routes/recycles.ts:11) -> RecycleModel.findAll({where:{id: JSON.parse(req.params.id)}}) (routes/recycles.ts:12-15) -> returns the records (routes/recycles.ts:17). There is no owner or role check.

**Why it matters.** Anyone can enumerate recycle ids and read the associated UserId, AddressId, quantity and dates. test/api/recycle.test.ts:47-75 confirms this endpoint responds without authentication.

**Verify manually:**
1. On a disposable instance, create a recycle request as A and note its id.
1. Without a token, GET /api/Recycles/{id} and confirm A's recycle fields are returned.

**Could be a false positive if:** Would be less severe if recycle ids were unguessable, but they are sequential integers and the endpoint returns full records.

### 17. Security answers can be created for an arbitrary UserId

- **Pattern**: `mass_assignment`  |  **Severity guess**: medium  |  **Confidence**: 0.75
- **Locations**: `server.ts:425` (route), `server.ts:426` (route), `server.ts:529` (model), `server.ts:537` (handler)

**Evidence chain.** Only GET /api/SecurityAnswers and /api/SecurityAnswers/:id are denied (server.ts:425-426). finale exposes the SecurityAnswer resource (server.ts:529, server.ts:537-544), so POST /api/SecurityAnswers is handled by the generated create endpoint with UserId taken from the request body. test/api/security-answer.test.ts:55-80 posts an answer for a newly created user's UserId.

**Why it matters.** An attacker can set a security answer for any user who does not already have one, then use the forgot-password flow with the answer they chose. The unique UserId constraint limits this to users without an existing answer, but OAuth-created or newly registered users may qualify.

**Verify manually:**
1. On a disposable instance, create victim account V without a security answer and attacker account A.
1. As A (or unauthenticated if finale allows it), POST /api/SecurityAnswers with UserId:V.id and a chosen answer; then try the forgot-password flow for V using that answer.

**Could be a false positive if:** Would be wrong if finale's create hook forced UserId to the session user. No such hook is shown; the API test successfully creates an answer for another user's id.

### 18. Authenticated customers can list all complaints

- **Pattern**: `cross_tenant_leakage`  |  **Severity guess**: medium  |  **Confidence**: 0.75
- **Locations**: `server.ts:411` (route), `server.ts:526` (model), `server.ts:537` (handler)

**Evidence chain.** GET /api/Complaints -> isAuthorized only (server.ts:411) -> finale Complaint resource (server.ts:526, server.ts:537-544) lists all complaint rows. There is no per-user WHERE clause and no admin role check in the route.

**Why it matters.** Any logged-in customer can read every other customer's complaint messages and UserId values. This is cross-user data exposure, and the endpoint is also writable with an arbitrary UserId on POST because it lacks appendUserId.

**Verify manually:**
1. Create two test accounts A and B. As A, POST a complaint with a distinctive message.
1. As B, GET /api/Complaints and confirm A's complaint message is present.

**Could be a false positive if:** Would be wrong if finale's list handler applied a session-based scope. No such scope is configured in server.ts; only isAuthorized is applied.

### 19. Any authenticated user can delete any customer feedback

- **Pattern**: `broken_object_level_authorization`  |  **Severity guess**: medium  |  **Confidence**: 0.70
- **Locations**: `server.ts:391` (auth), `server.ts:463` (route), `server.ts:523` (model), `server.ts:537` (handler)

**Evidence chain.** GET/DELETE /api/Feedbacks/:id require only isAuthorized (server.ts:391); PUT is explicitly denied (server.ts:463) but DELETE is not. finale exposes the Feedback resource (server.ts:523, server.ts:537-544), and test/api/feedback.test.ts:281-303 deletes an existing feedback with an authenticated token.

**Why it matters.** A normal logged-in customer can delete other users' feedback by id. Feedback ids are returned by the public feedback list. There is no owner or admin check.

**Verify manually:**
1. Create two test accounts A and B. As A, submit feedback and note its id.
1. As B, DELETE /api/Feedbacks/{A's feedback id} and confirm it disappears from GET /api/Feedbacks.

**Could be a false positive if:** Would be wrong if a finale before-delete hook checked the feedback owner. None is shown; the only route-level control is isAuthorized.

### 20. Address PUT lacks the ownership filter used by GET and DELETE

- **Pattern**: `idor`  |  **Severity guess**: medium  |  **Confidence**: 0.50
- **Locations**: `server.ts:480` (route), `server.ts:530` (model), `routes/address.ts:18` (query), `routes/address.ts:29` (query)

**Evidence chain.** PUT /api/Addresss/:id -> appendUserId (server.ts:480) -> finale Address resource handles the update (server.ts:530, server.ts:537-544). In contrast, the custom GET-by-id and DELETE handlers explicitly query {id, UserId: req.body.UserId} (routes/address.ts:18 and routes/address.ts:29). appendUserId only sets body.UserId; it does not bind the URL :id to the caller.

**Why it matters.** If finale's update handler selects by primary key alone, as is typical, any authenticated user can modify any address id. The parallel GET and DELETE paths show the intended ownership model, but PUT lacks that check.

**Verify manually:**
1. Use two test accounts A and B. Create an address for B and note its id.
1. As A, PUT /api/Addresss/{B's address id} with a changed city, then GET the address as B and see whether it changed.

**Could be a false positive if:** finale-rest source is not in the provided code, so I could not confirm its update WHERE clause. If finale automatically adds body.UserId to the update predicate, this candidate is wrong; the missing custom handler is still the signal to verify.

## Paths checked and found protected (12)

- `routes/address.ts:18` — getAddressById queries {id, UserId: req.body.UserId} after appendUserId, so it enforces address ownership (unlike the PUT path).
- `routes/address.ts:29` — delAddressById destroys with {id, UserId: req.body.UserId}, so one user cannot delete another user's address through this handler.
- `routes/payment.ts:21` — getPaymentMethods filters CardModel by UserId from appendUserId.
- `routes/payment.ts:41` — getPaymentMethodById queries {id, UserId}, so a card id alone is not enough.
- `routes/payment.ts:70` — delPaymentMethodById destroys with {id, UserId}, preventing deletion of another user's card.
- `routes/passkey.ts:247` — listCredentials filters PasskeyModel by the authenticated user's id.
- `routes/passkey.ts:268` — deleteCredential destroys with {id, UserId}, so another user's passkey id cannot be deleted.
- `routes/2fa.ts:99` — 2FA setup uses the session user from authenticatedUsers and rechecks the current password; disable at line 144 does the same. The public verify route only accepts a signed password-valid tmp token.
- `routes/wallet.ts:24` — addWalletBalance looks up the supplied card with {id, UserId} and increments the wallet with where UserId, both from appendUserId.
- `routes/profileImageFileUpload.ts:34` — The upload path and profile update use loggedInUser.data.id, not a client-supplied user id.
- `routes/updateUserProfile.ts:17` — The profile update resolves the session user and updates only that UserModel instance.
- `server.ts:461` — The /api/Quantitys/:id route is gated by isAccounting and an IpFilter, so ordinary customers and admins are blocked (the IP allowlist itself is unusual and should be reviewed separately).

## Coverage notes

finale-rest and the old express-jwt/jsonwebtoken implementations are not included in the provided source, so generated CRUD authorization defaults and JWT algorithm handling could not be fully confirmed; findings that depend on finale's default WHERE clause are marked with lower confidence. This application is intentionally vulnerable and has a global data model rather than real tenants, so cross-tenant leakage here means cross-user data exposure. Frontend guards such as AdminGuard are client-side only and were not treated as server authorization. Several routes are challenge- or configuration-gated, so behavior can differ between Docker, test and CTF configurations.

