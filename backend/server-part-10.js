// ---- Private accounts, follow requests, boosting a post, suggestions and privacy settings ----
const privacyLimit = rateLimit({ windowMs: 60 * 60000, max: 60, keyGenerator: (req) => String(req.uid) });
const boostLimit = rateLimit({ windowMs: 60 * 60000, max: 20, keyGenerator: (req) => String(req.uid) });

// Everything the Me and Dashboard screens need that is not in the basic profile.
app.get("/api/me/extras", need, wrap(async (req, res) => {
  const u = (await db.query("SELECT locked, no_suggest FROM users WHERE id=$1", [req.uid])).rows[0];
  const reqs = await db.query(
    `SELECT u.id, COALESCE(NULLIF(c.alias,''), u.name) AS name, fr.created_at FROM follow_requests fr
     JOIN users u ON u.id=fr.follower LEFT JOIN contacts c ON c.owner=$1 AND c.contact=u.id
     WHERE fr.followee=$1 ORDER BY fr.created_at DESC LIMIT 50`, [req.uid]);
  res.json({ locked: !!(u && u.locked), suggest: !(u && u.no_suggest), requests: reqs.rows });
}));

// The set-up step after sign-up: about, public or private, country and county (the photo is added separately).
app.put("/api/me/setup", need, wrap(async (req, res) => {
  const about = String(req.body.about || "").trim().slice(0, 200);
  const county = String(req.body.county || "").trim().slice(0, 40) || null;
  const country = String(req.body.country || "").toUpperCase().slice(0, 2) || null;
  const locked = req.body.private === true;
  await db.query("UPDATE users SET about=$2, county=$3, country=COALESCE($4, country), locked=$5 WHERE id=$1", [req.uid, about, county, country, locked]);
  res.json({ ok: true });
}));
app.put("/api/me/privacy", need, privacyLimit, wrap(async (req, res) => {
  const b = req.body || {};
  if (typeof b.locked === "boolean") {
    await db.query("UPDATE users SET locked=$2 WHERE id=$1", [req.uid, b.locked]);
    if (b.locked) await db.query("UPDATE post_boosts SET until=now() WHERE user_id=$1 AND until > now()", [req.uid]); // a private account stops boosting at once
    else await db.query("DELETE FROM follow_requests WHERE followee=$1", [req.uid]); // turning the lock off clears waiting requests
  }
  if (typeof b.suggest === "boolean") await db.query("UPDATE users SET no_suggest=$2 WHERE id=$1", [req.uid, !b.suggest]);
  res.json({ ok: true });
}));

app.post("/api/follow-requests/:uid/approve", need, wrap(async (req, res) => {
  if (!isId(req.params.uid)) return bad(res, "Invalid id.");
  const f = req.params.uid.toLowerCase();
  const r = await db.query("DELETE FROM follow_requests WHERE follower=$1 AND followee=$2 RETURNING follower", [f, req.uid]);
  if (!r.rowCount) return bad(res, "This request is no longer there.", 404);
  await db.query("INSERT INTO follows(follower,followee) VALUES($1,$2) ON CONFLICT DO NOTHING", [f, req.uid]);
  res.json({ ok: true });
}));
app.delete("/api/follow-requests/:uid", need, wrap(async (req, res) => {
  if (!isId(req.params.uid)) return bad(res, "Invalid id.");
  await db.query("DELETE FROM follow_requests WHERE follower=$1 AND followee=$2", [req.params.uid.toLowerCase(), req.uid]);
  res.json({ ok: true });
}));

// ---- Paid boosts (Paystack). Money first, then reach. Reach counts people who do not follow the author. ----
const BOOST_DEFAULT = { 1: { price: 50, reach: 200, repeat: 24 }, 2: { price: 90, reach: 300, repeat: 12 }, 3: { price: 120, reach: 400, repeat: 8 }, 4: { price: 150, reach: 500, repeat: 6 }, 5: { price: 180, reach: 600, repeat: 3 } };
// Plans can be changed by the admin (admin.html). They are kept in the database.
async function boostPlans() {
  const r = await db.query("SELECT value FROM app_settings WHERE key='boost_plans'");
  return r.rows[0] ? r.rows[0].value : BOOST_DEFAULT;
}
const APP_URL = process.env.APP_URL || "https://orivoclass.onrender.com/";
const paystack = async (method, path, body) => {
  const r = await fetch("https://api.paystack.co" + path, { method, headers: { Authorization: "Bearer " + process.env.PAYSTACK_SECRET_KEY, "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  return { ok: r.ok, json: await r.json().catch(() => ({})) };
};
app.get("/api/boosts/plans", need, wrap(async (req, res) => { const P = await boostPlans(); res.json({ paid: !!process.env.PAYSTACK_SECRET_KEY, plans: Object.entries(P).map(([d, p]) => ({ days: +d, ...p })) }); }));
app.post("/api/boosts/checkout", need, boostLimit, wrap(async (req, res) => {
  if (!process.env.PAYSTACK_SECRET_KEY) return bad(res, "Payments are not set up yet.", 503);
  const plan = (await boostPlans())[String(Number(req.body.days))];
  if (!plan) return bad(res, "Choose 1 to 5 days.");
  if (!numId(req.body.post_id)) return bad(res, "Invalid id.");
  if (await isRestricted(req.uid)) return bad(res, "Your account is restricted, so you cannot boost posts for now.", 403);
  const me = (await db.query("SELECT locked FROM users WHERE id=$1", [req.uid])).rows[0];
  if (me && me.locked) return bad(res, "Private accounts cannot boost. Turn off Private account in Privacy to boost posts.", 403);
  const p = (await db.query("SELECT id FROM posts WHERE id=$1 AND user_id=$2 AND NOT removed", [req.body.post_id, req.uid])).rows[0];
  if (!p) return bad(res, "Post not found.", 404);
  if ((await db.query("SELECT 1 FROM boost_campaigns WHERE post_id=$1 AND ends_at > now()", [p.id])).rowCount) return bad(res, "This post is already boosted.", 409);
  const ref = "ORB" + crypto.randomBytes(9).toString("hex");
  await db.query("INSERT INTO boost_orders(reference,user_id,post_id,days,amount,status,reach,repeat_hours) VALUES($1,$2,$3,$4,$5,'pending',$6,$7)", [ref, req.uid, p.id, Number(req.body.days), plan.price, plan.reach, plan.repeat]);
  const email = "u" + req.uid.replace(/-/g, "").slice(0, 16) + "@orivoclass.app"; // Paystack needs an email; replace with the real one if you collect it
  const r = await paystack("POST", "/transaction/initialize", { email, amount: plan.price * 100, currency: "KES", reference: ref, callback_url: APP_URL, metadata: { kind: "boost", post_id: p.id, days: Number(req.body.days) } });
  if (!r.ok || !r.json.status) { await db.query("UPDATE boost_orders SET status='failed' WHERE reference=$1", [ref]); return bad(res, "Could not start the payment. Try again.", 502); }
  res.json({ reference: ref, authorization_url: r.json.data.authorization_url });
}));
// Called when the person comes back from Paystack: checks the payment with Paystack itself before turning the boost on.
app.post("/api/boosts/verify", need, wrap(async (req, res) => {
  const ref = String(req.body.reference || "").replace(/[^A-Za-z0-9]/g, "").slice(0, 40);
  const o = (await db.query("SELECT * FROM boost_orders WHERE reference=$1 AND user_id=$2", [ref, req.uid])).rows[0];
  if (!o) return bad(res, "Payment not found.", 404);
  if (o.status === "paid") return res.json({ ok: true, status: "paid" });
  const r = await paystack("GET", "/transaction/verify/" + ref);
  const d = (r.json && r.json.data) || {};
  if (!r.ok || d.status !== "success") return res.json({ ok: false, status: d.status || "pending" });
  if (Number(d.amount) !== o.amount * 100 || d.currency !== "KES") { await db.query("UPDATE boost_orders SET status='mismatch' WHERE reference=$1", [ref]); return bad(res, "The payment does not match this plan.", 400); }
  const done = await db.query("UPDATE boost_orders SET status='paid', paid_at=now() WHERE reference=$1 AND status<>'paid' RETURNING reference", [ref]);
  if (done.rowCount) { // turn the boost on exactly once
    await db.query("INSERT INTO boost_campaigns(post_id,user_id,days,reach_max,repeat_hours,starts_at,ends_at,reference) VALUES($1,$2,$3,$4,$5,now(), now() + make_interval(days => $3), $6)", [o.post_id, o.user_id, o.days, o.reach, o.repeat_hours, ref]);
    await db.query("INSERT INTO post_boosts(post_id,user_id,until) VALUES($1,$2,now() + make_interval(days => $3)) ON CONFLICT (post_id) DO UPDATE SET until=EXCLUDED.until, user_id=EXCLUDED.user_id", [o.post_id, o.user_id, o.days]);
  }
  res.json({ ok: true, status: "paid" });
}));
// Your boosts: how many people outside your followers they reached, and until when.
app.get("/api/boosts/mine", need, wrap(async (req, res) => {
  const r = await db.query(
    `SELECT c.id, c.post_id, c.days, c.reach_max, c.ends_at, p.body,
       (SELECT count(DISTINCT bv.viewer) FROM boost_views bv WHERE bv.campaign_id=c.id)::int AS reach_used
     FROM boost_campaigns c JOIN posts p ON p.id=c.post_id WHERE c.user_id=$1 ORDER BY c.id DESC LIMIT 20`, [req.uid]);
  res.json({ campaigns: r.rows });
}));
// Which paid boosts should this person see right now (at most 2 boosted posts; each person sees a boost at most twice).
async function boostsFor(uid) {
  const r = await db.query(
    `SELECT ${POST_COLS}, c.id AS cid FROM boost_campaigns c JOIN posts p ON p.id=c.post_id JOIN users u ON u.id=p.user_id
     WHERE ${POST_OK} AND p.audience='public' AND c.starts_at <= now() AND c.ends_at > now() AND c.user_id<>$1
       AND NOT EXISTS (SELECT 1 FROM follows f WHERE f.follower=$1 AND f.followee=p.user_id)
       AND (SELECT count(DISTINCT bv.viewer) FROM boost_views bv WHERE bv.campaign_id=c.id) < c.reach_max
       AND (SELECT count(*) FROM boost_views bv WHERE bv.campaign_id=c.id AND bv.viewer=$1) < 2
       AND NOT EXISTS (SELECT 1 FROM boost_views bv WHERE bv.campaign_id=c.id AND bv.viewer=$1 AND bv.shown_at > now() - make_interval(hours => c.repeat_hours))
     ORDER BY c.starts_at DESC LIMIT 2`, [uid]);
  return r.rows;
}

// Search for accounts by name (shown in the Feed search bar).
app.get("/api/search", need, wrap(async (req, res) => {
  const q = String(req.query.q || "").trim().slice(0, 40);
  if (q.length < 2) return res.json({ people: [] });
  const like = "%" + q.replace(/[\\%_]/g, (m) => "\\" + m) + "%";
  const r = await db.query(
    `SELECT u.id, u.name, u.locked, (SELECT count(*)::int FROM follows f WHERE f.followee=u.id) AS followers,
       EXISTS (SELECT 1 FROM follows f WHERE f.follower=$1 AND f.followee=u.id) AS am_following
     FROM users u WHERE u.id<>$1 AND NOT u.banned AND u.name ILIKE $2
       AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker=$1 AND b.blocked=u.id) OR (b.blocker=u.id AND b.blocked=$1))
     ORDER BY followers DESC, u.name LIMIT 20`, [req.uid, like]);
  res.json({ people: r.rows });
}));
// "Suggested for you": people with public accounts who posted in the last week, who you do not follow yet.
// Nobody is suggested to a person they have blocked or who blocked them, and nobody with suggestions turned off or a private account.
app.get("/api/suggestions", need, wrap(async (req, res) => {
  const r = await db.query(
    `SELECT u.id, u.name, (SELECT count(*)::int FROM follows f WHERE f.followee=u.id) AS followers
     FROM users u
     WHERE u.id<>$1 AND NOT u.banned AND NOT u.locked AND NOT u.no_suggest
       AND (u.rest_until IS NULL OR u.rest_until < now())
       AND EXISTS (SELECT 1 FROM posts p WHERE p.user_id=u.id AND NOT p.removed AND p.created_at > now() - interval '7 days')
       AND NOT EXISTS (SELECT 1 FROM follows f WHERE f.follower=$1 AND f.followee=u.id)
       AND NOT EXISTS (SELECT 1 FROM follow_requests fr WHERE fr.follower=$1 AND fr.followee=u.id)
       AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker=$1 AND b.blocked=u.id) OR (b.blocker=u.id AND b.blocked=$1))
     ORDER BY followers DESC, random() LIMIT 8`, [req.uid]);
  res.json({ people: r.rows });
}));
// Admin: read and change the boost plans (price in KSh, reach = people outside followers, repeat = hours before a person sees the same boost again).
app.get("/api/admin/boost-plans", adminLimit, adminOnly, wrap(async (req, res) => res.json({ plans: await boostPlans() })));
app.put("/api/admin/boost-plans", adminLimit, adminOnly, wrap(async (req, res) => {
  const out = {};
  for (let d = 1; d <= 5; d++) {
    const p = (req.body.plans || {})[String(d)] || {};
    const price = Math.round(Number(p.price)), reach = Math.round(Number(p.reach)), repeat = Math.round(Number(p.repeat));
    if (!(price >= 10 && price <= 100000) || !(reach >= 10 && reach <= 100000) || !(repeat >= 1 && repeat <= 168)) return bad(res, "Day " + d + ": check the price (10 to 100000), reach (10 to 100000) and repeat hours (1 to 168).");
    out[String(d)] = { price, reach, repeat };
  }
  await db.query("INSERT INTO app_settings(key,value,updated_at) VALUES('boost_plans',$1,now()) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()", [JSON.stringify(out)]);
  res.json({ ok: true, plans: out });
}));
// ---- Push notifications: the server makes its own keys once and keeps them in the database. Nothing has to be typed into Render. ----
let VAPID_PUB = process.env.VAPID_PUBLIC || "";
async function setupPush() {
  let wp;
  try { wp = require("web-push"); } catch (e) { console.warn("web-push is not installed yet (add it to package.json and redeploy)."); return; }
  try {
    let pub = process.env.VAPID_PUBLIC, priv = process.env.VAPID_PRIVATE;
    if (!pub || !priv) {
      let row = (await db.query("SELECT value FROM app_settings WHERE key='vapid'")).rows[0];
      if (!row) {
        const k = wp.generateVAPIDKeys();
        await db.query("INSERT INTO app_settings(key,value) VALUES('vapid',$1) ON CONFLICT (key) DO NOTHING", [JSON.stringify({ pub: k.publicKey, priv: k.privateKey })]);
        row = (await db.query("SELECT value FROM app_settings WHERE key='vapid'")).rows[0];
      }
      pub = row.value.pub; priv = row.value.priv;
    }
    wp.setVapidDetails(process.env.VAPID_SUBJECT || "mailto:admin@orivoclass.app", pub, priv);
    webpush = wp; VAPID_PUB = pub;
    console.log("Push notifications are on.");
  } catch (e) { console.error("Push setup failed:", e.message); }
}
(async function waitForDatabase(tries) { // the database tables are created at start-up, so wait until they exist
  try { await db.query("SELECT 1 FROM app_settings LIMIT 1"); await db.query("ALTER TABLE sessions ADD COLUMN IF NOT EXISTS device_id text"); await setupPush(); }
  catch (e) { if (tries < 40) setTimeout(() => waitForDatabase(tries + 1), 2000); }
})(0);
// Like a comment (only on posts you are allowed to see).
app.post("/api/comments/:id/like", need, socialLimit, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const c = (await db.query(`SELECT c.id FROM post_comments c JOIN posts p ON p.id=c.post_id JOIN users u ON u.id=p.user_id
    WHERE c.id=$2 AND NOT c.removed AND ${POST_OK}`, [req.uid, req.params.id])).rows[0];
  if (!c) return bad(res, "This comment is not available.", 404);
  const on = req.body.like !== false;
  if (on) await db.query("INSERT INTO post_comment_likes(comment_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING", [c.id, req.uid]);
  else await db.query("DELETE FROM post_comment_likes WHERE comment_id=$1 AND user_id=$2", [c.id, req.uid]);
  const n = (await db.query("SELECT count(*)::int AS n FROM post_comment_likes WHERE comment_id=$1", [c.id])).rows[0].n;
  res.json({ liked: on, likes: n });
}));
// The photo of a comment (fetched when the comment is on screen).
app.get("/api/comments/:id/image", need, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const r = (await db.query(`SELECT c.image FROM post_comments c JOIN posts p ON p.id=c.post_id JOIN users u ON u.id=p.user_id
    WHERE c.id=$2 AND c.image IS NOT NULL AND NOT c.removed AND ${POST_OK}`, [req.uid, req.params.id])).rows[0];
  if (!r) return bad(res, "Not found.", 404);
  res.json({ image: r.image });
}));
// Test: sends one notification to every device this person turned notifications on for, and says what happened.
app.post("/api/push/test", need, wrap(async (req, res) => {
  if (!webpush) return bad(res, "Notifications are not set up on the server yet. Check the Render logs for 'Push notifications are on.'", 503);
  const subs = (await db.query("SELECT endpoint, p256dh, auth FROM push_subs WHERE user_id=$1", [req.uid])).rows;
  if (!subs.length) return res.json({ subscriptions: 0, sent: 0, failed: [], message: "This device is not subscribed. Turn notifications on first." });
  let sent = 0; const failed = [];
  for (const x of subs) {
    try {
      await webpush.sendNotification({ endpoint: x.endpoint, keys: { p256dh: x.p256dh, auth: x.auth } }, JSON.stringify({ title: "Orivoclass", body: "Test notification. It works!", tag: "test" }), { TTL: 300 });
      sent++;
    } catch (e) {
      failed.push(String(e.statusCode || e.message));
      if (e.statusCode === 404 || e.statusCode === 410) await db.query("DELETE FROM push_subs WHERE endpoint=$1", [x.endpoint]);
    }
  }
  res.json({ subscriptions: subs.length, sent, failed });
}));
// Mark a chat as unread: the last message from that person counts as unread again.
app.post("/api/chats/:peer/unread", need, wrap(async (req, res) => {
  if (!isId(req.params.peer)) return bad(res, "Invalid id.");
  await db.query("UPDATE messages SET read_at=NULL WHERE id=(SELECT id FROM messages WHERE from_id=$2 AND to_id=$1 ORDER BY id DESC LIMIT 1)", [req.uid, req.params.peer.toLowerCase()]);
  res.json({ ok: true });
}));
// Delete a message for me only (the other person still has it).
app.post("/api/messages/:id/hide", need, wrap(async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) return bad(res, "Invalid id.");
  await db.query("INSERT INTO message_hidden(message_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING", [req.params.id, req.uid]);
  res.json({ ok: true });
}));
// ---- Admin: help someone who forgot their password or recovery code ----
// Finds an account by phone number. Never shows the password or the recovery code; a new code is shown once.
// Admin: lift a ban (the account can post and chat again).
app.post("/api/admin/accounts/unban", adminLimit, adminOnly, wrap(async (req, res) => {
  const ph = phoneOf(req.body.phone);
  const u = (await db.query("SELECT id FROM users WHERE phone=$1", [ph])).rows[0];
  if (!u) return bad(res, "No account uses this number.", 404);
  await db.query("UPDATE sanctions SET appeal_status='accepted' WHERE user_id=$1 AND kind='ban' AND appeal_status IS DISTINCT FROM 'accepted'", [u.id]);
  await db.query("UPDATE users SET banned=false WHERE id=$1", [u.id]);
  res.json({ ok: true });
}));
// Admin: remove the current restriction and rest (the account can post again now).
app.post("/api/admin/accounts/unrestrict", adminLimit, adminOnly, wrap(async (req, res) => {
  const ph = phoneOf(req.body.phone);
  const u = (await db.query("SELECT id FROM users WHERE phone=$1", [ph])).rows[0];
  if (!u) return bad(res, "No account uses this number.", 404);
  await db.query("UPDATE sanctions SET appeal_status='accepted' WHERE user_id=$1 AND kind IN ('restriction','rest') AND until > now() AND appeal_status IS DISTINCT FROM 'accepted'", [u.id]);
  await db.query("UPDATE users SET rest_until=NULL, restricted_until=NULL WHERE id=$1", [u.id]);
  res.json({ ok: true });
}));
app.get("/api/admin/accounts", adminLimit, adminOnly, wrap(async (req, res) => {
  const ph = phoneOf(req.query.phone);
  if (ph.length < 10) return bad(res, "Enter the full phone number, with the country code.");
  const u = (await db.query("SELECT id, name, phone, trust_score, banned, rest_until, restricted_until, created_at FROM users WHERE phone=$1", [ph])).rows[0];
  if (!u) return bad(res, "No account uses this number.", 404);
  const s = (await db.query("SELECT count(*)::int AS n FROM sessions WHERE user_id=$1", [u.id])).rows[0].n;
  res.json({ account: { id: u.id, name: u.name, phone: u.phone, trust: u.trust_score, banned: u.banned, created_at: u.created_at, devices: s } });
}));
// New recovery code for this account. Every device is signed out, so the old code and any old login stop working.
app.post("/api/admin/accounts/recovery-code", adminLimit, adminOnly, wrap(async (req, res) => {
  const u = (await db.query("SELECT id FROM users WHERE phone=$1", [phoneOf(req.body.phone)])).rows[0];
  if (!u) return bad(res, "No account uses this number.", 404);
  const code = makeCode();
  await db.query("UPDATE users SET recovery_hash=$2 WHERE id=$1", [u.id, hashCode(code)]);
  await db.query("DELETE FROM sessions WHERE user_id=$1", [u.id]);
  res.json({ recovery_code: code });
}));
// A new password set by the admin. The person should change it after logging in. All devices are signed out.
app.post("/api/admin/accounts/password", adminLimit, adminOnly, wrap(async (req, res) => {
  const password = String(req.body.password || "");
  if (password.length < 8) return bad(res, "The new password needs at least 8 characters.");
  const u = (await db.query("SELECT id FROM users WHERE phone=$1", [phoneOf(req.body.phone)])).rows[0];
  if (!u) return bad(res, "No account uses this number.", 404);
  await db.query("UPDATE users SET pass_hash=$2 WHERE id=$1", [u.id, await bcrypt.hash(password, 10)]);
  await db.query("DELETE FROM sessions WHERE user_id=$1", [u.id]);
  res.json({ ok: true });
}));
// Link a new device: the phone that opened the account types the 8-digit code shown on the new device.
app.post("/api/login-requests/approve-code", need, wrap(async (req, res) => {
  const code = String(req.body.code || "").replace(/\D/g, "");
  if (code.length !== 8) return bad(res, "Enter the 8-digit code.");
  if (!(await canApprove(req.uid, req.sid))) return bad(res, "Only the phone that opened this account can link a new device.", 403);
  const r = await db.query("UPDATE login_requests SET status='approved' WHERE user_id=$1 AND code=$2 AND status='pending' AND expires_at > now() RETURNING id", [req.uid, code]);
  if (!r.rowCount) return bad(res, "This code is wrong or has expired. Ask for a new one on the new device.", 404);
  res.json({ ok: true });
}));
// ---- Link a computer with a code (like WhatsApp Web) ----
// The computer asks for a code and shows it. The person types that code in the app on their phone (Me > Linked devices).
const LINK_ALPHA = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const makeLinkCode = () => { const b = crypto.randomBytes(8); let s = ""; for (let i = 0; i < 8; i++) s += LINK_ALPHA[b[i] % LINK_ALPHA.length]; return s; };
const normLink = (c) => String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
const linkStart = rateLimit({ windowMs: 15 * 60000, max: 200, keyGenerator: (req) => req.ip || "x" });
const linkPoll = rateLimit({ windowMs: 15 * 60000, max: 3000, keyGenerator: (req) => String(req.body && req.body.id || req.ip) });
const linkApprove = rateLimit({ windowMs: 10 * 60000, max: 30, keyGenerator: (req) => String(req.uid) });
app.post("/api/link/start", linkStart, wrap(async (req, res) => {
  const code = makeLinkCode(), secret = crypto.randomBytes(24).toString("hex");
  const r = await db.query("INSERT INTO link_codes(code_hash,secret_hash,device,expires_at) VALUES($1,$2,$3, now() + interval '3 minutes') RETURNING id",
    [sha(code), sha(secret), deviceName(req)]);
  res.json({ id: r.rows[0].id, secret, code: code.slice(0, 4) + "-" + code.slice(4) });
}));
app.post("/api/link/status", linkPoll, wrap(async (req, res) => {
  if (!isId(req.body.id)) return bad(res, "Code not found.", 404);
  const r = (await db.query("SELECT * FROM link_codes WHERE id=$1", [req.body.id])).rows[0];
  if (!r || r.secret_hash !== sha(req.body.secret)) return bad(res, "Code not found.", 404);
  if (r.status === "pending" && new Date(r.expires_at) < new Date()) return res.json({ status: "expired" });
  if (r.status === "approved") {
    const used = await db.query("UPDATE link_codes SET status='used' WHERE id=$1 AND status='approved' RETURNING user_id", [r.id]);
    if (!used.rowCount) return res.json({ status: "used" });
    const u = (await db.query("SELECT * FROM users WHERE id=$1", [used.rows[0].user_id])).rows[0];
    if (!u) return res.json({ status: "expired" });
    return res.json({ status: "approved", ...(await newSession(u, req)) });
  }
  res.json({ status: r.status === "pending" ? "pending" : "expired" });
}));
// On the phone: type the code shown on the computer.
app.post("/api/link/approve", need, linkApprove, wrap(async (req, res) => {
  const code = normLink(req.body.code);
  if (code.length !== 8) return bad(res, "Enter the 8-character code shown on the computer.");
  const me = (await db.query("SELECT * FROM users WHERE id=$1", [req.uid])).rows[0];
  const lm = me ? await lockMsg(me) : null;
  if (lm) return bad(res, lm, 403);
  const r = await db.query("UPDATE link_codes SET status='approved', user_id=$2 WHERE code_hash=$1 AND status='pending' AND expires_at > now() RETURNING id", [sha(code), req.uid]);
  if (!r.rowCount) return bad(res, "This code is wrong or has expired. Refresh the code on the computer and try again.", 404);
  res.json({ ok: true });
}));
setInterval(() => db.query("DELETE FROM link_codes WHERE created_at < now() - interval '1 day'").catch(() => {}), 3600000);
// Admin: reset an account (number and password are removed, everything else stays). The person can restore it when they register again.
app.post("/api/admin/users/reset", adminLimit, adminOnly, wrap(async (req, res) => {
  const phone = phoneOf(req.body.phone);
  const u = (await db.query("SELECT id FROM users WHERE phone=$1", [phone])).rows[0];
  if (!u) return bad(res, "No account with this number.", 404);
  await db.query("DELETE FROM sessions WHERE user_id=$1", [u.id]);
  await db.query("DELETE FROM login_requests WHERE user_id=$1", [u.id]);
  await db.query("DELETE FROM account_resets WHERE user_id=$1", [u.id]);
  await db.query("INSERT INTO account_resets(user_id,phone,expires_at) VALUES($1,$2, now() + interval '30 days')", [u.id, phone]);
  const junk = await bcrypt.hash(crypto.randomBytes(24).toString("hex"), 10);
  await db.query("UPDATE users SET phone=$2, pass_hash=$3, recovery_hash=NULL WHERE id=$1", [u.id, "reset:" + u.id, junk]);
  res.json({ ok: true });
}));
// Repost: shares someone's public post to your own profile (one repost per post).
app.post("/api/posts/:id/repost", need, postLimit, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  if (await isRestricted(req.uid)) return bad(res, "Your account is restricted, so you cannot repost for now.", 403);
  const p = await visiblePost(req.uid, req.params.id);
  if (!p) return bad(res, "This post is not available.", 404);
  const o = (await db.query("SELECT audience FROM posts WHERE id=$1", [p.id])).rows[0];
  if (!o || o.audience !== "public") return bad(res, "Only public posts can be reposted.", 403);
  if ((await db.query("SELECT 1 FROM posts WHERE user_id=$1 AND repost_of=$2 AND NOT removed", [req.uid, p.id])).rowCount) return res.json({ ok: true, already: true });
  const note = String(req.body.body || "").trim().slice(0, 500); // an optional note the reposter writes
  await db.query("INSERT INTO posts(user_id,body,audience,repost_of) VALUES($1,$2,'public',$3)", [req.uid, note, p.id]);
  res.json({ ok: true });
}));
// ---- Status: who can see my status (everyone who saved me, all except some, or only some) ----
// Visibility rule for viewer $1 and status s (owner su):
const STATUS_VIS = `(s.user_id=$1 OR (NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker=s.user_id AND b.blocked=$1) OR (b.blocker=$1 AND b.blocked=s.user_id))
  AND ((su.status_mode='contacts' AND EXISTS (SELECT 1 FROM contacts c WHERE c.owner=s.user_id AND c.contact=$1))
    OR (su.status_mode='except' AND EXISTS (SELECT 1 FROM contacts c WHERE c.owner=s.user_id AND c.contact=$1)
        AND NOT EXISTS (SELECT 1 FROM status_list l WHERE l.owner=s.user_id AND l.person=$1 AND l.kind='hide'))
    OR (su.status_mode='only' AND EXISTS (SELECT 1 FROM status_list l WHERE l.owner=s.user_id AND l.person=$1 AND l.kind='only')))))`;
// All statuses from the last 24 hours that this person may see, oldest first (so each person's stories play in order).
app.get("/api/status/feed", need, wrap(async (req, res) => {
  const r = await db.query(
    `SELECT s.id, s.user_id, s.body, s.color, s.created_at, (s.image IS NOT NULL) AS has_image,
       COALESCE(NULLIF(k.alias,''), su.name) AS name,
       EXISTS (SELECT 1 FROM status_views v WHERE v.status_id=s.id AND v.viewer_id=$1) AS seen,
       (SELECT count(*)::int FROM status_views v WHERE v.status_id=s.id) AS views
     FROM statuses s JOIN users su ON su.id=s.user_id LEFT JOIN contacts k ON k.owner=$1 AND k.contact=s.user_id
     WHERE s.created_at > now() - interval '24 hours' AND ${STATUS_VIS}
     ORDER BY s.created_at ASC`, [req.uid]);
  res.json({ status: r.rows });
}));
// The picture of one status (only if this person may see it).
app.get("/api/status/:id/photo", need, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const r = (await db.query(
    `SELECT s.image FROM statuses s JOIN users su ON su.id=s.user_id
     WHERE s.id=$2 AND s.image IS NOT NULL AND s.created_at > now() - interval '24 hours' AND ${STATUS_VIS}`, [req.uid, req.params.id])).rows[0];
  if (!r) return bad(res, "Not found.", 404);
  res.json({ image: r.image });
}));
app.get("/api/me/status-privacy", need, wrap(async (req, res) => {
  const u = (await db.query("SELECT status_mode FROM users WHERE id=$1", [req.uid])).rows[0];
  const mode = u ? u.status_mode : "contacts";
  const kind = mode === "except" ? "hide" : mode === "only" ? "only" : null;
  const l = kind ? (await db.query("SELECT person FROM status_list WHERE owner=$1 AND kind=$2", [req.uid, kind])).rows.map((x) => x.person) : [];
  res.json({ mode, list: l });
}));
app.put("/api/me/status-privacy", need, wrap(async (req, res) => {
  const mode = ["contacts", "except", "only"].includes(req.body.mode) ? req.body.mode : "contacts";
  const kind = mode === "except" ? "hide" : mode === "only" ? "only" : null;
  await db.query("UPDATE users SET status_mode=$2 WHERE id=$1", [req.uid, mode]);
  await db.query("DELETE FROM status_list WHERE owner=$1", [req.uid]);
  if (kind) {
    const ids = (Array.isArray(req.body.list) ? req.body.list : []).filter(isId).map((x) => x.toLowerCase()).slice(0, 500);
    for (const id of ids) if (id !== req.uid) await db.query("INSERT INTO status_list(owner,person,kind) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", [req.uid, id, kind]);
  }
  res.json({ ok: true, mode });
}));
// Countries: a country is on unless the admin turns it off.
async function countryOff(iso) {
  const c = String(iso || "").toUpperCase(); if (!c) return false;
  try { const r = await db.query("SELECT value FROM app_settings WHERE key='countries'"); return !!(r.rows[0] && r.rows[0].value[c] === false); }
  catch (e) { return false; }
}
// Admin: list countries with their status and how many accounts each has.
app.get("/api/admin/countries", adminLimit, adminOnly, wrap(async (req, res) => {
  const s = (await db.query("SELECT value FROM app_settings WHERE key='countries'")).rows[0];
  const app = (await db.query("SELECT value FROM app_settings WHERE key='app'")).rows[0];
  const counts = (await db.query("SELECT country, count(*)::int AS n FROM users WHERE country IS NOT NULL GROUP BY country")).rows;
  res.json({ app_on: !app || app.value.on !== false, off: s ? Object.keys(s.value).filter((k) => s.value[k] === false) : [], counts });
}));
app.put("/api/admin/countries", adminLimit, adminOnly, wrap(async (req, res) => {
  const c = String(req.body.code || "").toUpperCase().slice(0, 2);
  if (!/^[A-Z]{2}$/.test(c)) return bad(res, "Invalid country.");
  const cur = (await db.query("SELECT value FROM app_settings WHERE key='countries'")).rows[0];
  const val = cur ? cur.value : {};
  if (req.body.enabled === false) val[c] = false; else delete val[c];
  await db.query("INSERT INTO app_settings(key,value,updated_at) VALUES('countries',$1,now()) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()", [JSON.stringify(val)]);
  res.json({ ok: true });
}));
app.put("/api/admin/app", adminLimit, adminOnly, wrap(async (req, res) => {
  const on = req.body.on !== false;
  await db.query("INSERT INTO app_settings(key,value,updated_at) VALUES('app',$1,now()) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()", [JSON.stringify({ on })]);
  APPFLAG.at = 0;
  res.json({ ok: true, on });
}));
// ---- End-to-end encryption, step 1: each device publishes ONLY its public key. The private key never leaves the device. ----
app.put("/api/keys/device", need, wrap(async (req, res) => {
  const dev = String(req.body.device_id || "").slice(0, 64);
  const pub = req.body.pub || {};
  if (!dev || pub.kty !== "EC" || pub.crv !== "P-256" || typeof pub.x !== "string" || typeof pub.y !== "string" || pub.x.length > 100 || pub.y.length > 100) return bad(res, "Invalid key.");
  await db.query("INSERT INTO device_keys(user_id,device_id,pub) VALUES($1,$2,$3) ON CONFLICT (user_id,device_id) DO UPDATE SET pub=EXCLUDED.pub",
    [req.uid, dev, JSON.stringify({ kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y })]);
  res.json({ ok: true });
}));
app.get("/api/keys/:uid", need, wrap(async (req, res) => {
  if (!isId(req.params.uid)) return bad(res, "Invalid id.");
  const who = req.params.uid.toLowerCase();
  if (await sgBlocked(req.uid, who)) return bad(res, "Not available.", 403);
  const r = await db.query("SELECT device_id, pub FROM device_keys WHERE user_id=$1", [who]);
  res.json({ devices: r.rows });
}));
// Message-key backup: a blob that only the person's PIN can open. The server never sees the PIN or the key.
app.put("/api/keys/backup", need, wrap(async (req, res) => {
  const b = String(req.body.blob || "");
  if (!b || b.length > 20000) return bad(res, "Backup is empty or too large.");
  await db.query("INSERT INTO key_backups(user_id,blob) VALUES($1,$2) ON CONFLICT (user_id) DO UPDATE SET blob=EXCLUDED.blob, updated_at=now()", [req.uid, b]);
  res.json({ ok: true });
}));
app.get("/api/keys/backup", need, wrap(async (req, res) => {
  const r = (await db.query("SELECT blob FROM key_backups WHERE user_id=$1", [req.uid])).rows[0];
  res.json({ blob: r ? r.blob : null });
}));
// ---- Singles lists: Nearby (same town, as the profile says), and who liked me / who I liked. No photos here until a match. ----
const SG_CARD = `s.user_id, s.nick, s.gender, s.town, s.bio, s.photo, date_part('year', age(s.birth_date))::int AS age, to_char(u.created_at, 'Mon YYYY') AS joined, u.last_seen`;
const NOT_MATCHED = (me) => `NOT EXISTS (SELECT 1 FROM singles_matches mt WHERE (mt.a=${me} AND mt.b=s.user_id) OR (mt.a=s.user_id AND mt.b=${me}))`;
app.get("/api/singles/nearby", need, wrap(async (req, res) => {
  const me = (await db.query("SELECT town FROM singles WHERE user_id=$1", [req.uid])).rows[0];
  if (!me || !me.town) return res.json({ profiles: [], note: "Add your town in your Singles profile to see people near you." });
  const r = await db.query(
    `SELECT ${SG_CARD} FROM singles s JOIN users u ON u.id=s.user_id
     WHERE s.user_id<>$1 AND s.active AND NOT u.banned AND lower(s.town)=lower($2)
       AND NOT EXISTS (SELECT 1 FROM singles_likes l WHERE l.liker=$1 AND l.liked=s.user_id)
       AND NOT EXISTS (SELECT 1 FROM singles_passes p WHERE p.user_id=$1 AND p.profile=s.user_id)
       AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker=$1 AND b.blocked=s.user_id) OR (b.blocker=s.user_id AND b.blocked=$1))
       AND ${NOT_MATCHED("$1")}
     ORDER BY random() LIMIT 30`, [req.uid, me.town]);
  res.json({ profiles: r.rows });
}));
app.get("/api/singles/likes", need, wrap(async (req, res) => {
  const liked_you = await db.query(
    `SELECT ${SG_CARD}, l.created_at FROM singles_likes l JOIN singles s ON s.user_id=l.liker JOIN users u ON u.id=s.user_id
     WHERE l.liked=$1 AND NOT u.banned AND s.active AND ${NOT_MATCHED("$1")}
       AND NOT EXISTS (SELECT 1 FROM singles_passes p WHERE p.user_id=$1 AND p.profile=s.user_id)
     ORDER BY l.created_at DESC LIMIT 100`, [req.uid]);
  const you_liked = await db.query(
    `SELECT ${SG_CARD}, l.created_at FROM singles_likes l JOIN singles s ON s.user_id=l.liked JOIN users u ON u.id=s.user_id
     WHERE l.liker=$1 AND NOT u.banned AND ${NOT_MATCHED("$1")}
     ORDER BY l.created_at DESC LIMIT 100`, [req.uid]);
  res.json({ liked_you: liked_you.rows, you_liked: you_liked.rows });
}));
// Edit my own post (its text), and edit my own message.
app.put("/api/posts/:id/edit", need, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const body = String(req.body.body || "").trim().slice(0, 500);
  if (!body) return bad(res, "Write something first.");
  const r = await db.query("UPDATE posts SET body=$3, edited=true WHERE id=$1 AND user_id=$2 AND NOT removed RETURNING id", [req.params.id, req.uid, body]);
  if (!r.rowCount) return bad(res, "You can only edit your own posts.", 403);
  res.json({ ok: true });
}));
app.put("/api/messages/:id/edit", need, wrap(async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) return bad(res, "Invalid id.");
  const raw = String(req.body.body || "").trim();
  const body = raw.startsWith("e2e1:") ? raw.slice(0, 40000) : raw.slice(0, 4000);
  if (!body) return bad(res, "Write something first.");
  const r = await db.query("UPDATE messages SET body=$2, edited=true WHERE id=$1 AND from_id=$3 RETURNING id", [req.params.id, body, req.uid]);
  if (!r.rowCount) return bad(res, "You can only edit your own messages.", 403);
  res.json({ ok: true });
}));
// ---- Verified badge (subscription) ----
const VERIFY_DEFAULT = { price: 300, days: 30 };
async function verifyPlan() {
  const r = await db.query("SELECT value FROM app_settings WHERE key='verify_plan'");
  return r.rows[0] ? r.rows[0].value : VERIFY_DEFAULT;
}
const VPLANS = { trialDays: 30, cardWaitMin: 30, applyFee: 3, recurring: { price: 80, days: 45 }, prepaid: [{ id: "7m", label: "7 months", price: 200, days: 210 }, { id: "1y", label: "1 year", price: 700, days: 365 }] };
app.get("/api/verify/plan", need, wrap(async (req, res) => {
  const me = (await db.query("SELECT verified_until, verified_from, trial_used, verify_renew FROM users WHERE id=$1", [req.uid])).rows[0] || {};
  const last = (await db.query("SELECT kind, plan FROM verify_orders WHERE user_id=$1 AND status='paid' ORDER BY created_at DESC LIMIT 1", [req.uid])).rows[0] || {};
  res.json({ paid: !!process.env.PAYSTACK_SECRET_KEY, plans: VPLANS, until: me.verified_until, from: me.verified_from, trial_used: !!me.trial_used, auto: !!me.verify_renew, last_kind: last.kind || null, last_plan: last.plan || null });
}));
// Free trial: fill in the application form and pay KSh 3 to send it. Approved automatically 30 minutes later.
app.post("/api/verify/trial", need, boostLimit, wrap(async (req, res) => {
  if (!process.env.PAYSTACK_SECRET_KEY) return bad(res, "Payments are not set up yet.", 503);
  const me = (await db.query("SELECT trial_used FROM users WHERE id=$1", [req.uid])).rows[0];
  if (me && me.trial_used) return bad(res, "You have already used the free trial.", 403);
  const name = String(req.body.name || "").trim().slice(0, 80);
  const reason = String(req.body.reason || "").trim().slice(0, 400);
  const contact = String(req.body.contact || "").trim().slice(0, 120);
  if (name.length < 3) return bad(res, "Write your full name.");
  if (reason.length < 10) return bad(res, "Write why you want the badge (at least 10 letters).");
  const ref = "APP" + crypto.randomBytes(9).toString("hex");
  await db.query("INSERT INTO verify_orders(reference,user_id,amount,days,status,kind,plan) VALUES($1,$2,$3,$4,'pending','apply','trial')", [ref, req.uid, VPLANS.applyFee, VPLANS.trialDays]);
  await db.query("INSERT INTO verify_apps(reference,user_id,full_name,reason,contact) VALUES($1,$2,$3,$4,$5)", [ref, req.uid, name, reason, contact]);
  const email = "u" + req.uid.replace(/-/g, "").slice(0, 16) + "@orivoclass.app";
  const r = await paystack("POST", "/transaction/initialize", { email, amount: VPLANS.applyFee * 100, currency: "KES", reference: ref, callback_url: APP_URL, metadata: { kind: "verify_apply" } });
  if (!r.ok || !r.json.status) return bad(res, "Could not send your application. Try again.", 502);
  res.json({ reference: ref, authorization_url: r.json.data.authorization_url });
}));
// Paid plans: recurring (KSh 80 every 45 days, renews automatically), or prepaid 7 months / 1 year.
app.post("/api/verify/buy", need, boostLimit, wrap(async (req, res) => {
  if (!process.env.PAYSTACK_SECRET_KEY) return bad(res, "Payments are not set up yet.", 503);
  const plan = String(req.body.plan || "");
  let amount, days;
  if (plan === "recurring") { amount = VPLANS.recurring.price; days = VPLANS.recurring.days; }
  else { const p = VPLANS.prepaid.find((x) => x.id === plan); if (!p) return bad(res, "Choose a plan."); amount = p.price; days = p.days; }
  const ref = "VER" + crypto.randomBytes(9).toString("hex");
  await db.query("INSERT INTO verify_orders(reference,user_id,amount,days,status,kind,plan) VALUES($1,$2,$3,$4,'pending','plan',$5)", [ref, req.uid, amount, days, plan]);
  const email = "u" + req.uid.replace(/-/g, "").slice(0, 16) + "@orivoclass.app";
  const r = await paystack("POST", "/transaction/initialize", { email, amount: amount * 100, currency: "KES", reference: ref, callback_url: APP_URL, metadata: { kind: "verify", plan } });
  if (!r.ok || !r.json.status) return bad(res, "Could not start the payment. Try again.", 502);
  res.json({ reference: ref, authorization_url: r.json.data.authorization_url });
}));
// After Paystack confirms the money, the badge is switched on (once per payment).
app.post("/api/verify/confirm", need, wrap(async (req, res) => {
  const ref = String(req.body.reference || "").replace(/[^A-Za-z0-9]/g, "").slice(0, 40);
  const o = (await db.query("SELECT * FROM verify_orders WHERE reference=$1 AND user_id=$2", [ref, req.uid])).rows[0];
  if (!o) return bad(res, "Payment not found.", 404);
  if (o.status === "paid") return res.json({ ok: true, status: "paid" });
  const r = await paystack("GET", "/transaction/verify/" + ref);
  const d = (r.json && r.json.data) || {};
  if (!r.ok || d.status !== "success") return res.json({ ok: false, status: d.status || "pending" });
  if (Number(d.amount) !== o.amount * 100 || d.currency !== "KES") { await db.query("UPDATE verify_orders SET status='mismatch' WHERE reference=$1", [ref]); return bad(res, "The payment does not match.", 400); }
  const done = await db.query("UPDATE verify_orders SET status='paid' WHERE reference=$1 AND status<>'paid' RETURNING reference", [ref]);
  if (!done.rowCount) return res.json({ ok: true, status: "paid" });
  const auth = d.authorization && d.authorization.reusable ? d.authorization.authorization_code : null;
  if (o.kind === "apply") {
    await db.query(`UPDATE users SET trial_used=true, verify_renew=false, verified_from = now() + make_interval(mins => $2),
      verified_until = now() + make_interval(mins => $2) + make_interval(days => $3) WHERE id=$1`,
      [req.uid, VPLANS.cardWaitMin, o.days]);
  } else if (o.plan === "recurring") {
    // paid by hand each time, no card is kept
    await db.query("UPDATE users SET verified_until = GREATEST(COALESCE(verified_until, now()), now()) + make_interval(days => $2), verified_from = COALESCE(verified_from, now()), verify_renew = false WHERE id=$1", [req.uid, o.days]);
  } else {
    await db.query("UPDATE users SET verified_until = GREATEST(COALESCE(verified_until, now()), now()) + make_interval(days => $2), verified_from = COALESCE(verified_from, now()) WHERE id=$1", [req.uid, o.days]);
  }
  res.json({ ok: true, status: "paid", trial: o.kind === "apply" });
}));
// Renewal every 10 minutes: the recurring plan is charged on the saved card when it is due.
async function renewVerified() {
  const due = (await db.query("SELECT id, verify_auth FROM users WHERE verify_renew AND verify_auth IS NOT NULL AND verify_next IS NOT NULL AND verify_next <= now() LIMIT 50")).rows;
  for (const u of due) {
    const r = await paystack("POST", "/transaction/charge_authorization", { authorization_code: u.verify_auth, email: "u" + u.id.replace(/-/g, "").slice(0, 16) + "@orivoclass.app", amount: VPLANS.recurring.price * 100, currency: "KES", reference: "VRN" + crypto.randomBytes(9).toString("hex") });
    if (r.ok && r.json.data && r.json.data.status === "success") {
      await db.query("UPDATE users SET verified_until = GREATEST(COALESCE(verified_until, now()), now()) + make_interval(days => $2) WHERE id=$1", [u.id, VPLANS.recurring.days]);
      await db.query("UPDATE users SET verify_next = verified_until WHERE id=$1", [u.id]);
    } else {
      await db.query("UPDATE users SET verify_renew=false WHERE id=$1", [u.id]);
    }
  }
}
setInterval(() => renewVerified().catch(() => {}), 600000);
app.put("/api/admin/verify", adminLimit, adminOnly, wrap(async (req, res) => {
  const phone = phoneOf(req.body.phone);
  const days = Math.round(Number(req.body.days));
  if (days !== 0) return bad(res, "A badge is given only when a person pays. Admin can only remove a badge (0 days).");
  const u = (await db.query("SELECT id FROM users WHERE phone=$1", [phone])).rows[0];
  if (!u) return bad(res, "No account with this number.", 404);
  await db.query("UPDATE users SET verified_until = CASE WHEN $2::int = 0 THEN NULL ELSE GREATEST(COALESCE(verified_until, now()), now()) + make_interval(days => $2::int) END WHERE id=$1", [u.id, days]);
  res.json({ ok: true });
}));
app.put("/api/admin/verify-plan", adminLimit, adminOnly, wrap(async (req, res) => {
  const price = Math.round(Number(req.body.price)), days = Math.round(Number(req.body.days));
  if (!(price >= 10 && price <= 100000) || !(days >= 1 && days <= 365)) return bad(res, "Check the price (10 to 100000) and the days (1 to 365).");
  await db.query("INSERT INTO app_settings(key,value,updated_at) VALUES('verify_plan',$1,now()) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()", [JSON.stringify({ price, days })]);
  res.json({ ok: true });
}));
// Counts for a Singles profile: likes the person received, and matches.
app.get("/api/singles/stats/:uid", need, wrap(async (req, res) => {
  if (!isId(req.params.uid)) return bad(res, "Invalid id.");
  const who = req.params.uid.toLowerCase();
  if (await sgBlocked(req.uid, who)) return bad(res, "Not available.", 403);
  const likes = (await db.query("SELECT count(*)::int AS n FROM singles_likes WHERE liked=$1", [who])).rows[0].n;
  const matches = (await db.query("SELECT count(*)::int AS n FROM singles_matches WHERE a=$1 OR b=$1", [who])).rows[0].n;
  res.json({ likes_received: likes, matches });
}));
// ---- Message requests: people who are not saved in each other's contacts ("Public" chats) ----
async function savedBetween(a, b) {
  return (await db.query("SELECT 1 FROM contacts WHERE (owner=$1 AND contact=$2) OR (owner=$2 AND contact=$1) LIMIT 1", [a, b])).rowCount > 0;
}
async function requestRow(a, b) {
  return (await db.query("SELECT from_id, to_id, status, sent FROM chat_requests WHERE (from_id=$1 AND to_id=$2) OR (from_id=$2 AND to_id=$1) LIMIT 1", [a, b])).rows[0] || null;
}
// Can I read this chat? Saved people can; others only after the request is accepted.
async function requestAccess(me, peer) {
  if (await savedBetween(me, peer)) return { ok: true };
  const r = await requestRow(me, peer);
  if (r && r.status === "accepted") return { ok: true };
  if (!r) return { ok: false, state: "none" };
  if (r.status === "declined") return { ok: false, state: "declined" };
  return { ok: false, state: r.from_id === me ? "outgoing" : "incoming" };
}
// Can I send to this person? A stranger gets up to 3 messages while the request waits.
async function requestGate(me, to) {
  if (await savedBetween(me, to)) return null;
  const r = await requestRow(me, to);
  if (r && r.status === "accepted") return null;
  if (r && r.status === "declined") return "Message not delivered.";
  if (r && r.from_id !== me) { await db.query("UPDATE chat_requests SET status='accepted', updated_at=now() WHERE from_id=$1 AND to_id=$2", [r.from_id, r.to_id]); return null; }
  if (r) {
    if (r.sent >= 3) return "Wait for them to accept your request. You can send up to 3 messages.";
    await db.query("UPDATE chat_requests SET sent=sent+1, updated_at=now() WHERE from_id=$1 AND to_id=$2", [r.from_id, r.to_id]);
    return null;
  }
  const fresh = await db.query("INSERT INTO chat_requests(from_id,to_id,status,sent) VALUES($1,$2,'pending',1) ON CONFLICT (from_id,to_id) DO NOTHING RETURNING from_id", [me, to]);
  if (fresh.rowCount) await notifyPlain(to, me, "msgreq");
  return null;
}
app.get("/api/requests", need, wrap(async (req, res) => {
  const incoming = (await db.query("SELECT r.from_id AS id, u.name, r.created_at FROM chat_requests r JOIN users u ON u.id=r.from_id WHERE r.to_id=$1 AND r.status='pending' ORDER BY r.created_at DESC LIMIT 100", [req.uid])).rows;
  const outgoing = (await db.query("SELECT r.to_id AS id, u.name, r.created_at FROM chat_requests r JOIN users u ON u.id=r.to_id WHERE r.from_id=$1 AND r.status='pending' ORDER BY r.created_at DESC LIMIT 100", [req.uid])).rows;
  res.json({ incoming, outgoing });
}));
app.post("/api/requests/:uid/accept", need, wrap(async (req, res) => {
  if (!isId(req.params.uid)) return bad(res, "Invalid id.");
  await db.query("UPDATE chat_requests SET status='accepted', updated_at=now() WHERE from_id=$2 AND to_id=$1 AND status='pending'", [req.uid, req.params.uid.toLowerCase()]);
  res.json({ ok: true });
}));
app.post("/api/requests/:uid/decline", need, wrap(async (req, res) => {
  if (!isId(req.params.uid)) return bad(res, "Invalid id.");
  await db.query("UPDATE chat_requests SET status='declined', updated_at=now() WHERE from_id=$2 AND to_id=$1 AND status='pending'", [req.uid, req.params.uid.toLowerCase()]);
  res.json({ ok: true });
}));
// Edit my own comment.
app.put("/api/comments/:id/edit", need, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const body = String(req.body.body || "").trim().slice(0, 300);
  if (!body) return bad(res, "Write something first.");
  const r = await db.query("UPDATE post_comments SET body=$3, edited=true WHERE id=$1 AND user_id=$2 AND NOT removed RETURNING id", [req.params.id, req.uid, body]);
  if (!r.rowCount) return bad(res, "You can only edit your own comments.", 403);
  res.json({ ok: true });
}));
// Report a comment (the person who wrote it is the one reported).
app.post("/api/comments/:id/report", need, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const c = (await db.query(`SELECT c.id, c.user_id FROM post_comments c JOIN posts p ON p.id=c.post_id JOIN users u ON u.id=p.user_id
    WHERE c.id=$2 AND NOT c.removed AND ${POST_OK}`, [req.uid, req.params.id])).rows[0];
  if (!c) return bad(res, "This comment is not available.", 404);
  if (c.user_id === req.uid) return bad(res, "You cannot report your own comment.");
  const reason = REASONS.includes(req.body.reason) ? req.body.reason : "Other";
  await db.query("INSERT INTO reports(reporter,reported,reason,note) VALUES($1,$2,$3,$4)", [req.uid, c.user_id, reason, "Comment: " + String(req.body.note || "").slice(0, 200)]);
  res.json({ ok: true });
}));
// ---- Notifications: likes, comments, replies, tags, follows, requests and message requests ----
const PUSH_KIND = { like: "like", comment: "comment", reply: "comment", tag: "tag", follow: "follow", request: "follow" };
const PUSH_TEXT = { like: "liked your post", comment: "commented on your post", reply: "replied to your comment", tag: "tagged you in a comment", follow: "started following you", request: "asked to follow you" };
async function notifyRow(user, actor, kind, postId, commentId) {
  if (!user || !actor || user === actor) return;
  await db.query("INSERT INTO notifications(user_id,actor_id,kind,post_id,comment_id) VALUES($1,$2,$3,$4,$5)", [user, actor, kind, postId || null, commentId || null]);
  const pk = PUSH_KIND[kind];
  if (pk && webpush) {
    const who = (await db.query("SELECT name FROM users WHERE id=$1", [actor])).rows[0];
    notify(user, pk, { title: (who && who.name) || "Orivoclass", body: PUSH_TEXT[kind], tag: pk + actor, type: pk, peer: actor }).catch(() => {});
  }
}
async function notifyPlain(user, actor, kind) {
  const dup = await db.query("SELECT 1 FROM notifications WHERE user_id=$1 AND actor_id=$2 AND kind=$3 AND NOT read LIMIT 1", [user, actor, kind]);
  if (!dup.rowCount) await notifyRow(user, actor, kind, null, null);
}
async function notifyLike(postId, actor) {
  const owner = (await db.query("SELECT user_id FROM posts WHERE id=$1", [postId])).rows[0];
  if (!owner) return;
  const dup = await db.query("SELECT 1 FROM notifications WHERE user_id=$1 AND actor_id=$2 AND kind='like' AND post_id=$3 LIMIT 1", [owner.user_id, actor, postId]);
  if (!dup.rowCount) await notifyRow(owner.user_id, actor, "like", postId, null);
}
// Group tags: @followers (2 a day) and @friends (1 a day). Tagging notifies the tagger's followers or friends.
const GROUP_TAG_LIMIT = { followers: 2, friends: 1 };
const FOLLOW_DAILY_LIMIT = 356; // follow requests a person can send in 24 hours
async function groupTagsLeft(uid) {
  const rows = (await db.query("SELECT kind, uses FROM mention_uses WHERE user_id=$1 AND day=CURRENT_DATE", [uid])).rows;
  const used = { followers: 0, friends: 0 };
  rows.forEach((r) => { used[r.kind] = r.uses; });
  return { followers: Math.max(0, GROUP_TAG_LIMIT.followers - used.followers), friends: Math.max(0, GROUP_TAG_LIMIT.friends - used.friends) };
}
async function useGroupTag(uid, kind) {
  if (!(await groupTagsLeft(uid))[kind]) return false;
  await db.query("INSERT INTO mention_uses(user_id,kind,day,uses) VALUES($1,$2,CURRENT_DATE,1) ON CONFLICT (user_id,kind,day) DO UPDATE SET uses=mention_uses.uses+1", [uid, kind]);
  return true;
}
async function notifyGroupTag(uid, kind, postId) {
  const sql = kind === "friends"
    ? "SELECT a.followee AS id FROM follows a JOIN follows b ON b.follower=a.followee AND b.followee=a.follower WHERE a.follower=$1 LIMIT 2000"
    : "SELECT follower AS id FROM follows WHERE followee=$1 LIMIT 2000";
  const people = (await db.query(sql, [uid])).rows;
  for (const p of people) await db.query("INSERT INTO notifications(user_id,actor_id,kind,post_id) VALUES($1,$2,'tag',$3)", [p.id, uid, postId]).catch(() => {});
}
// Finds @followers / @friends in a text. Each one is used only while the daily limit allows it.
async function groupTagsIn(uid, text, postId) {
  const t = String(text || "").toLowerCase();
  const kinds = [];
  if (/@followers\b/.test(t)) kinds.push("followers");
  if (/@friends\b/.test(t)) kinds.push("friends");
  for (const k of kinds) { if (await useGroupTag(uid, k)) await notifyGroupTag(uid, k, postId); }
}
app.get("/api/me/mention-quota", need, wrap(async (req, res) => { res.json(await groupTagsLeft(req.uid)); }));
async function notifyComment(postId, actor, commentId, parentId, mentions) {
  const owner = (await db.query("SELECT user_id FROM posts WHERE id=$1", [postId])).rows[0];
  if (owner) await notifyRow(owner.user_id, actor, "comment", postId, commentId);
  if (parentId) {
    const pa = (await db.query("SELECT user_id FROM post_comments WHERE id=$1", [parentId])).rows[0];
    if (pa) await notifyRow(pa.user_id, actor, "reply", postId, commentId);
  }
  // tags: only people who follow the one writing the comment
  for (const m of [...new Set(mentions.filter(isId))].slice(0, 10)) {
    const f = await db.query("SELECT 1 FROM follows WHERE follower=$1 AND followee=$2", [m.toLowerCase(), actor]);
    if (f.rowCount) await notifyRow(m.toLowerCase(), actor, "tag", postId, commentId);
  }
}
app.get("/api/inbox", need, wrap(async (req, res) => {
  const rows = (await db.query(`SELECT n.id, n.kind, n.post_id, n.comment_id, n.read, n.created_at, u.id AS actor_id, u.name AS actor_name
    FROM notifications n JOIN users u ON u.id=n.actor_id WHERE n.user_id=$1 ORDER BY n.id DESC LIMIT 60`, [req.uid])).rows;
  const unread = (await db.query("SELECT count(*)::int AS n FROM notifications WHERE user_id=$1 AND NOT read", [req.uid])).rows[0].n;
  res.json({ notifications: rows, unread });
}));
app.post("/api/inbox/read", need, wrap(async (req, res) => {
  await db.query("UPDATE notifications SET read=true WHERE user_id=$1 AND NOT read", [req.uid]);
  res.json({ ok: true });
}));
// The people who follow me: used to tag them in comments.
app.get("/api/followers/mine", need, wrap(async (req, res) => {
  const r = await db.query("SELECT u.id, u.name FROM follows f JOIN users u ON u.id=f.follower WHERE f.followee=$1 AND NOT u.banned ORDER BY u.name LIMIT 500", [req.uid]);
  res.json({ people: r.rows });
}));
// ---- Find friends from contacts ----
// The phone sends SHA-256 hashes of the numbers in its contacts (never the numbers). We compare them with the hashes of
// people who allow being found by phone. Nothing from the contacts is stored.
let PHONE_IDX = { at: 0, map: new Map() };
async function phoneIndex() {
  if (Date.now() - PHONE_IDX.at < 600000 && PHONE_IDX.map.size) return PHONE_IDX.map;
  const rows = (await db.query("SELECT id, name, phone FROM users WHERE find_by_phone AND NOT banned AND phone IS NOT NULL")).rows;
  const map = new Map();
  for (const r of rows) map.set(crypto.createHash("sha256").update(r.phone).digest("hex"), { id: r.id, name: r.name });
  PHONE_IDX = { at: Date.now(), map };
  return map;
}
app.post("/api/contacts/match", need, wrap(async (req, res) => {
  const hs = Array.isArray(req.body.hashes) ? req.body.hashes.filter((h) => /^[a-f0-9]{64}$/.test(h)).slice(0, 1000) : [];
  if (!hs.length) return res.json({ people: [] });
  const idx = await phoneIndex();
  const seen = new Set(), people = [];
  for (const h of hs) {
    const p = idx.get(h);
    if (p && p.id !== req.uid && !seen.has(p.id)) { seen.add(p.id); people.push({ id: p.id, name: p.name }); }
  }
  res.json({ people: people.slice(0, 200) });
}));
// ---- Saved posts: kept for later, only posts this person is allowed to see ----
app.post("/api/posts/:id/save", need, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const on = req.body.on !== false;
  if (on) await db.query("INSERT INTO saved_posts(user_id,post_id) SELECT $1, p.id FROM posts p WHERE p.id=$2 AND NOT p.removed ON CONFLICT DO NOTHING", [req.uid, req.params.id]);
  else await db.query("DELETE FROM saved_posts WHERE user_id=$1 AND post_id=$2", [req.uid, req.params.id]);
  res.json({ saved: on });
}));
app.get("/api/saved", need, wrap(async (req, res) => {
  const r = await db.query(`SELECT ${POST_COLS} FROM posts p JOIN users u ON u.id=p.user_id JOIN saved_posts sp ON sp.post_id=p.id AND sp.user_id=$1
    WHERE ${POST_OK} ORDER BY sp.created_at DESC LIMIT 100`, [req.uid]);
  res.json({ posts: r.rows });
}));
// ---- Voice notes: the audio is encrypted on the phone; the server keeps only the encrypted bytes ----
app.post("/api/voice", need, express.raw({ type: "application/octet-stream", limit: "400kb" }), wrap(async (req, res) => {
  const to = String(req.query.to || "").toLowerCase();
  if (!isId(to)) return bad(res, "Invalid id.");
  if (!Buffer.isBuffer(req.body) || !req.body.length) return bad(res, "Empty voice note.");
  const gate = await requestGate(req.uid, to);
  if (gate) return bad(res, gate, 403);
  const id = crypto.randomUUID();
  await db.query("INSERT INTO voice_notes(id,from_id,to_id,data) VALUES($1,$2,$3,$4)", [id, req.uid, to, req.body]);
  res.json({ id });
}));
app.get("/api/voice/:id", need, wrap(async (req, res) => {
  if (!isId(req.params.id)) return bad(res, "Invalid id.", 404);
  const r = (await db.query("SELECT data FROM voice_notes WHERE id=$1 AND (from_id=$2 OR to_id=$2)", [req.params.id.toLowerCase(), req.uid])).rows[0];
  if (!r) return bad(res, "Voice note not found.", 404);
  res.set("Content-Type", "application/octet-stream");
  res.send(r.data);
}));
setInterval(() => db.query("DELETE FROM voice_notes WHERE created_at < now() - interval '30 days'").catch(() => {}), 3600000);
// ---- Groups: anyone can start one. Posts rotate inside, with likes and comments. ----
const cnum = (v) => (/^\d{1,12}$/.test(String(v)) ? Number(v) : 0);
async function commRole(cid, uid) {
  return (await db.query("SELECT role, muted FROM community_members WHERE community_id=$1 AND user_id=$2", [cid, uid])).rows[0] || null;
}
// Ranks: admin > co-admin > moderator > member. You can act only on people below you.
const RANK = { admin: 3, coadmin: 2, mod: 1, member: 0 };
const canAct = (actor, target) => !!actor && RANK[actor.role] >= 1 && RANK[actor.role] > RANK[target.role];
async function commFind(cid) {
  return (await db.query("SELECT id, owner, name, about, is_public, join_mode, members_count, photo FROM communities WHERE id=$1 AND NOT removed", [cid])).rows[0] || null;
}
app.get("/api/communities", need, wrap(async (req, res) => {
  // ?q= searches by name (the words you type, matched anywhere in the name)
  const q = String(req.query.q || "").trim().slice(0, 60).replace(/[%_\\]/g, "\\$&");
  const pattern = q ? "%" + q + "%" : "%";
  const r = await db.query(`SELECT c.id, c.name, c.about, c.is_public, c.join_mode, c.members_count, c.photo, m.role AS my_role
    FROM communities c LEFT JOIN community_members m ON m.community_id=c.id AND m.user_id=$1
    WHERE NOT c.removed AND (c.is_public OR m.user_id IS NOT NULL) AND c.name ILIKE $2
    ORDER BY (m.user_id IS NOT NULL) DESC, c.members_count DESC, c.id DESC LIMIT 100`, [req.uid, pattern]);
  res.json({ communities: r.rows });
}));
app.post("/api/communities", need, wrap(async (req, res) => {
  const name = String(req.body.name || "").trim().slice(0, 60);
  const about = String(req.body.about || "").trim().slice(0, 300);
  if (name.length < 3) return bad(res, "Give the community a name (at least 3 letters).");
  const mode = req.body.join_mode === "request" ? "request" : "direct";
  const c = (await db.query("INSERT INTO communities(owner,name,about,is_public,join_mode,members_count) VALUES($1,$2,$3,$4,$5,1) RETURNING id", [req.uid, name, about, req.body.is_public !== false, mode])).rows[0];
  await db.query("INSERT INTO community_members(community_id,user_id,role) VALUES($1,$2,'admin')", [c.id, req.uid]);
  res.json({ id: c.id });
}));
app.get("/api/communities/:id", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), c = cid && (await commFind(cid));
  if (!c) return bad(res, "Community not found.", 404);
  const m = await commRole(cid, req.uid);
  if (!c.is_public && !m) return bad(res, "Community not found.", 404);
  const rq = (await db.query("SELECT 1 FROM community_requests WHERE community_id=$1 AND user_id=$2", [cid, req.uid])).rowCount > 0;
  res.json({ community: c, me: m ? { role: m.role, muted: !!m.muted } : null, requested: rq });
}));
app.post("/api/communities/:id/join", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), c = cid && (await commFind(cid));
  if (!c) return bad(res, "Community not found.", 404);
  if (await commRole(cid, req.uid)) return res.json({ ok: true, joined: true });
  if (!c.is_public && c.join_mode !== "request") return bad(res, "This community is private.", 403);
  if (c.join_mode === "request") {
    await db.query("INSERT INTO community_requests(community_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING", [cid, req.uid]);
    return res.json({ ok: true, requested: true });
  }
  await db.query("INSERT INTO community_members(community_id,user_id,role) VALUES($1,$2,'member') ON CONFLICT DO NOTHING", [cid, req.uid]);
  await db.query("UPDATE communities SET members_count=(SELECT count(*) FROM community_members WHERE community_id=$1) WHERE id=$1", [cid]);
  res.json({ ok: true, joined: true });
}));
app.post("/api/communities/:id/leave", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), c = cid && (await commFind(cid));
  if (!c) return bad(res, "Community not found.", 404);
  if (c.owner === req.uid) return bad(res, "The admin cannot leave their own community.");
  await db.query("DELETE FROM community_members WHERE community_id=$1 AND user_id=$2", [cid, req.uid]);
  await db.query("UPDATE communities SET members_count=(SELECT count(*) FROM community_members WHERE community_id=$1) WHERE id=$1", [cid]);
  res.json({ ok: true });
}));
app.get("/api/communities/:id/requests", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), m = cid && (await commRole(cid, req.uid));
  if (!m || m.role !== "admin") return bad(res, "Only the admin can see requests.", 403);
  const r = await db.query("SELECT u.id, u.name FROM community_requests rq JOIN users u ON u.id=rq.user_id WHERE rq.community_id=$1 ORDER BY rq.created_at ASC LIMIT 100", [cid]);
  res.json({ requests: r.rows });
}));
app.post("/api/communities/:id/requests/:uid/:act", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), m = cid && (await commRole(cid, req.uid));
  if (!m || m.role !== "admin") return bad(res, "Only the admin can decide requests.", 403);
  if (!isId(req.params.uid)) return bad(res, "Invalid id.");
  const who = req.params.uid.toLowerCase();
  if (req.params.act === "accept") await db.query("INSERT INTO community_members(community_id,user_id,role) VALUES($1,$2,'member') ON CONFLICT DO NOTHING", [cid, who]);
  await db.query("DELETE FROM community_requests WHERE community_id=$1 AND user_id=$2", [cid, who]);
  await db.query("UPDATE communities SET members_count=(SELECT count(*) FROM community_members WHERE community_id=$1) WHERE id=$1", [cid]);
  res.json({ ok: true });
}));
app.get("/api/communities/:id/posts", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), c = cid && (await commFind(cid));
  if (!c) return bad(res, "Community not found.", 404);
  if (!c.is_public && !(await commRole(cid, req.uid))) return bad(res, "Community not found.", 404);
  const off = Math.max(0, Number(req.query.offset) || 0);
  const r = await db.query(`SELECT p.id, p.body, p.created_at, p.edited, u.id AS user_id, u.name,
      (SELECT count(*)::int FROM community_likes l WHERE l.post_id=p.id) AS likes,
      (SELECT count(*)::int FROM community_comments cm WHERE cm.post_id=p.id AND NOT cm.removed) AS comments,
      EXISTS (SELECT 1 FROM community_likes l WHERE l.post_id=p.id AND l.user_id=$2) AS liked
    FROM community_posts p JOIN users u ON u.id=p.user_id
    WHERE p.community_id=$1 AND NOT p.removed
    ORDER BY (p.user_id=$2) ASC, p.id DESC LIMIT 20 OFFSET $3`, [cid, req.uid, off]);
  res.json({ posts: r.rows });
}));
app.post("/api/communities/:id/posts", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), m = cid && (await commRole(cid, req.uid));
  if (!m) return bad(res, "Join the community first.", 403);
  if (m.muted) return bad(res, "You are muted in this group.", 403);
  const body = String(req.body.body || "").trim().slice(0, 1000);
  if (!body) return bad(res, "Write something first.");
  const r = await db.query("INSERT INTO community_posts(community_id,user_id,body) VALUES($1,$2,$3) RETURNING id", [cid, req.uid, body]);
  res.json({ id: r.rows[0].id });
}));
app.post("/api/communities/:id/posts/:pid/like", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), pid = cnum(req.params.pid), m = cid && (await commRole(cid, req.uid));
  if (!m) return bad(res, "Join the community first.", 403);
  const on = req.body.on !== false;
  if (on) await db.query("INSERT INTO community_likes(post_id,user_id) SELECT id, $2 FROM community_posts WHERE id=$1 AND community_id=$3 ON CONFLICT DO NOTHING", [pid, req.uid, cid]);
  else await db.query("DELETE FROM community_likes WHERE post_id=$1 AND user_id=$2", [pid, req.uid]);
  res.json({ liked: on });
}));
app.post("/api/communities/:id/posts/:pid/remove", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), pid = cnum(req.params.pid), m = cid && (await commRole(cid, req.uid));
  const author = (await db.query("SELECT user_id FROM community_posts WHERE id=$1 AND community_id=$2", [pid, cid])).rows[0];
  if (!author) return bad(res, "This post is no longer available.", 404);
  const isMod = !!m && RANK[m.role] >= 1 && RANK[m.role] >= 1;
  if (author.user_id !== req.uid && !(isMod && (await canRemoveAuthor(cid, m, author.user_id)))) return bad(res, "You cannot delete this post.", 403);
  await db.query("UPDATE community_posts SET removed=true WHERE id=$1", [pid]);
  res.json({ ok: true });
}));
app.get("/api/communities/:id/posts/:pid/comments", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), pid = cnum(req.params.pid), c = cid && (await commFind(cid));
  if (!c) return bad(res, "Community not found.", 404);
  if (!c.is_public && !(await commRole(cid, req.uid))) return bad(res, "Community not found.", 404);
  const r = await db.query("SELECT cm.id, cm.body, cm.created_at, u.id AS user_id, u.name FROM community_comments cm JOIN users u ON u.id=cm.user_id WHERE cm.post_id=$1 AND NOT cm.removed ORDER BY cm.id ASC LIMIT 200", [pid]);
  res.json({ comments: r.rows });
}));
app.post("/api/communities/:id/posts/:pid/comments", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), pid = cnum(req.params.pid), m = cid && (await commRole(cid, req.uid));
  if (!m) return bad(res, "Join the community first.", 403);
  if (m.muted) return bad(res, "You are muted in this group.", 403);
  const body = String(req.body.body || "").trim().slice(0, 300);
  if (!body) return bad(res, "Write a comment first.");
  const ok = (await db.query("SELECT 1 FROM community_posts WHERE id=$1 AND community_id=$2 AND NOT removed", [pid, cid])).rowCount;
  if (!ok) return bad(res, "This post is no longer available.", 404);
  await db.query("INSERT INTO community_comments(post_id,user_id,body) VALUES($1,$2,$3)", [pid, req.uid, body]);
  res.json({ ok: true });
}));
// A moderator can remove a post by someone with a lower rank (not an admin, co-admin or another moderator above them).
async function canRemoveAuthor(cid, actor, authorId) {
  const t = (await db.query("SELECT role FROM community_members WHERE community_id=$1 AND user_id=$2", [cid, authorId])).rows[0];
  return !t ? true : canAct(actor, t);
}
// ---- Members and roles ----
app.get("/api/communities/:id/members", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), m = cid && (await commRole(cid, req.uid));
  if (!m) return bad(res, "Join the community first.", 403);
  const r = await db.query(`SELECT u.id, u.name, cm.role, cm.muted FROM community_members cm JOIN users u ON u.id=cm.user_id
    WHERE cm.community_id=$1 ORDER BY CASE cm.role WHEN 'admin' THEN 0 WHEN 'coadmin' THEN 1 WHEN 'mod' THEN 2 ELSE 3 END, u.name LIMIT 500`, [cid]);
  res.json({ members: r.rows, me: { role: m.role, muted: !!m.muted, id: req.uid } });
}));
app.post("/api/communities/:id/members/:uid/:act", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), actor = cid && (await commRole(cid, req.uid));
  if (!isId(req.params.uid)) return bad(res, "Invalid id.");
  const who = req.params.uid.toLowerCase();
  if (who === req.uid) return bad(res, "You cannot do this to yourself.");
  const target = (await db.query("SELECT role FROM community_members WHERE community_id=$1 AND user_id=$2", [cid, who])).rows[0];
  if (!target) return bad(res, "This person is not in the group.", 404);
  if (!canAct(actor, target)) return bad(res, "You cannot do this to this person.", 403);
  const act = req.params.act;
  if (act === "mute") {
    await db.query("UPDATE community_members SET muted=$3 WHERE community_id=$1 AND user_id=$2", [cid, who, req.body.on !== false]);
  } else if (act === "role") {
    const role = ["coadmin", "mod", "member"].includes(req.body.role) ? req.body.role : "member";
    if (RANK[role] >= RANK[actor.role]) return bad(res, "You cannot give this role.", 403);
    await db.query("UPDATE community_members SET role=$3 WHERE community_id=$1 AND user_id=$2", [cid, who, role]);
  } else if (act === "remove") {
    await db.query("DELETE FROM community_members WHERE community_id=$1 AND user_id=$2", [cid, who]);
    await db.query("UPDATE communities SET members_count=(SELECT count(*) FROM community_members WHERE community_id=$1) WHERE id=$1", [cid]);
  } else return bad(res, "Unknown action.");
  res.json({ ok: true });
}));
// ---- Reports: members report a post; the admin and moderators decide ----
app.post("/api/communities/:id/posts/:pid/report", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), pid = cnum(req.params.pid), m = cid && (await commRole(cid, req.uid));
  if (!m) return bad(res, "Join the community first.", 403);
  const reason = String(req.body.reason || "Other").slice(0, 120);
  const ok = (await db.query("SELECT 1 FROM community_posts WHERE id=$1 AND community_id=$2 AND NOT removed", [pid, cid])).rowCount;
  if (!ok) return bad(res, "This post is no longer available.", 404);
  await db.query("INSERT INTO community_reports(community_id,post_id,reporter,reason) VALUES($1,$2,$3,$4)", [cid, pid, req.uid, reason]);
  res.json({ ok: true });
}));
app.get("/api/communities/:id/reports", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), m = cid && (await commRole(cid, req.uid));
  if (!m || RANK[m.role] < 1) return bad(res, "Only moderators can see reports.", 403);
  const r = await db.query(`SELECT rp.id, rp.reason, rp.created_at, rp.post_id, p.body, u.name AS reporter
    FROM community_reports rp JOIN community_posts p ON p.id=rp.post_id JOIN users u ON u.id=rp.reporter
    WHERE rp.community_id=$1 AND NOT rp.handled ORDER BY rp.id DESC LIMIT 100`, [cid]);
  res.json({ reports: r.rows });
}));
app.post("/api/communities/:id/reports/:rid/resolve", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), rid = cnum(req.params.rid), m = cid && (await commRole(cid, req.uid));
  if (!m || RANK[m.role] < 1) return bad(res, "Only moderators can decide reports.", 403);
  const rp = (await db.query("SELECT post_id FROM community_reports WHERE id=$1 AND community_id=$2", [rid, cid])).rows[0];
  if (!rp) return bad(res, "Report not found.", 404);
  if (req.body.remove === true) await db.query("UPDATE community_posts SET removed=true WHERE id=$1", [rp.post_id]);
  await db.query("UPDATE community_reports SET handled=true WHERE id=$1", [rid]);
  res.json({ ok: true });
}));
// Public groups suggested on Home: ones this person has not joined or asked to join.
app.get("/api/communities-suggest", need, wrap(async (req, res) => {
  const r = await db.query(`SELECT c.id, c.name, c.about, c.join_mode, c.members_count FROM communities c
    WHERE c.is_public AND NOT c.removed
      AND NOT EXISTS (SELECT 1 FROM community_members m WHERE m.community_id=c.id AND m.user_id=$1)
      AND NOT EXISTS (SELECT 1 FROM community_requests rq WHERE rq.community_id=c.id AND rq.user_id=$1)
    ORDER BY c.members_count DESC, random() LIMIT 6`, [req.uid]);
  res.json({ groups: r.rows });
}));
// Group settings: the admin and co-admins change the name, about, privacy, how people join, and the group photo.
app.post("/api/communities/:id/settings", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), m = cid && (await commRole(cid, req.uid));
  if (!m || RANK[m.role] < 2) return bad(res, "Only the admin or a co-admin can change the community.", 403);
  const name = req.body.name != null ? String(req.body.name).trim().slice(0, 60) : null;
  if (name !== null && name.length < 3) return bad(res, "Give the community a name (at least 3 letters).");
  const about = req.body.about != null ? String(req.body.about).trim().slice(0, 300) : null;
  const pub = typeof req.body.is_public === "boolean" ? req.body.is_public : null;
  const mode = req.body.join_mode === "request" ? "request" : (req.body.join_mode === "direct" ? "direct" : null);
  let photo = undefined;
  if (req.body.photo === null) photo = null;
  else if (typeof req.body.photo === "string" && req.body.photo) {
    if (!/^data:image\/(jpeg|png|webp);base64,/.test(req.body.photo) || req.body.photo.length > 300000) return bad(res, "Choose a smaller picture (JPG, PNG or WEBP).");
    photo = req.body.photo;
  }
  await db.query("UPDATE communities SET name=COALESCE($2,name), about=COALESCE($3,about), is_public=COALESCE($4,is_public), join_mode=COALESCE($5,join_mode), photo=CASE WHEN $6::boolean THEN $7 ELSE photo END WHERE id=$1",
    [cid, name, about, pub, mode, photo !== undefined, photo === undefined ? null : photo]);
  res.json({ ok: true });
}));
// Search posts (plain text on the server). Only posts this person is allowed to see.
app.get("/api/search-posts", need, wrap(async (req, res) => {
  const q = String(req.query.q || "").trim().slice(0, 60);
  if (q.length < 2) return res.json({ posts: [] });
  const like = "%" + q.replace(/[\\%_]/g, "\\$&") + "%";
  const r = await db.query(`SELECT ${POST_COLS} FROM posts p JOIN users u ON u.id=p.user_id WHERE ${POST_OK} AND p.body ILIKE $2 ORDER BY p.id DESC LIMIT 30`, [req.uid, like]);
  res.json({ posts: r.rows });
}));
// ---- Scheduled messages: the text is already encrypted on the phone; the server only waits and then delivers it ----
app.post("/api/scheduled", need, wrap(async (req, res) => {
  const to = String(req.body.to || "").toLowerCase();
  if (!isId(to) || to === req.uid) return bad(res, "Invalid recipient.");
  const body = String(req.body.body || "");
  if (!body.startsWith("e2e1:") || body.length > 40000) return bad(res, "Scheduled messages must be end-to-end encrypted.");
  const when = new Date(req.body.send_at), now = Date.now();
  if (isNaN(when.getTime()) || when.getTime() < now + 60000) return bad(res, "Choose a time at least 1 minute ahead.");
  if (when.getTime() > now + 30 * 86400000) return bad(res, "You can schedule up to 30 days ahead.");
  if (!(await db.query("SELECT 1 FROM users WHERE id=$1", [to])).rowCount) return bad(res, "Recipient not found.", 404);
  const gate = await requestGate(req.uid, to);
  if (gate) return bad(res, gate, 403);
  const r = await db.query("INSERT INTO scheduled_msgs(from_id,to_id,body,send_at) VALUES($1,$2,$3,$4) RETURNING id", [req.uid, to, body, when]);
  res.json({ id: r.rows[0].id });
}));
app.get("/api/scheduled", need, wrap(async (req, res) => {
  const r = await db.query("SELECT s.id, s.to_id, s.body, s.send_at, u.name AS to_name FROM scheduled_msgs s JOIN users u ON u.id=s.to_id WHERE s.from_id=$1 AND NOT s.sent ORDER BY s.send_at ASC LIMIT 100", [req.uid]);
  res.json({ items: r.rows });
}));
app.post("/api/scheduled/:id/cancel", need, wrap(async (req, res) => {
  const id = Number(req.params.id) || 0;
  const r = await db.query("DELETE FROM scheduled_msgs WHERE id=$1 AND from_id=$2 AND NOT sent RETURNING id", [id, req.uid]);
  if (!r.rowCount) return bad(res, "This message is no longer scheduled.", 404);
  res.json({ ok: true });
}));
// Every 30 seconds: send the scheduled messages that are due, into the chat as normal messages.
async function deliverScheduled() {
  const due = (await db.query("SELECT id, from_id, to_id, body FROM scheduled_msgs WHERE NOT sent AND send_at <= now() ORDER BY send_at LIMIT 100")).rows;
  for (const d of due) {
    try {
      const bl = (await db.query("SELECT blocker FROM blocks WHERE (blocker=$1 AND blocked=$2) OR (blocker=$2 AND blocked=$1)", [d.from_id, d.to_id])).rows;
      const hide = bl.length > 0;
      const ttl = await chatTtl(d.from_id, d.to_id);
      await db.query("INSERT INTO messages(from_id,to_id,body,reply,view_once,forwarded,del_to,expires_at) VALUES($1,$2,$3,NULL,false,false,$4,$5)",
        [d.from_id, d.to_id, d.body, hide, ttl ? new Date(Date.now() + ttl * 1000) : null]);
      await db.query("UPDATE chat_prefs SET archived=false WHERE (owner=$1 AND peer=$2) OR (owner=$2 AND peer=$1)", [d.from_id, d.to_id]);
      await db.query("UPDATE scheduled_msgs SET sent=true WHERE id=$1", [d.id]);
      if (webpush && !hide) notify(d.to_id, "msg", { title: "Orivoclass", body: "New message", tag: "m" + d.from_id, type: "msg", peer: d.from_id }).catch(() => {});
    } catch (e) { /* tried again on the next round */ }
  }
}
setInterval(() => deliverScheduled().catch(() => {}), 30000);
// Birthday reminders: once an hour, the followers of someone whose birthday it is today get a notice in their Activity.
async function birthdayReminders() {
  const people = (await db.query("SELECT id, name FROM users WHERE birthday_md IS NOT NULL AND NOT banned AND birthday_md = to_char(now() AT TIME ZONE 'Africa/Nairobi', 'MM-DD') LIMIT 500")).rows;
  for (const p of people) {
    const fl = (await db.query("SELECT follower FROM follows WHERE followee=$1 LIMIT 1000", [p.id])).rows;
    for (const f of fl) {
      const done = (await db.query("SELECT 1 FROM notifications WHERE user_id=$1 AND actor_id=$2 AND kind='birthday' AND created_at > now() - interval '20 hours' LIMIT 1", [f.follower, p.id])).rowCount;
      if (!done) await db.query("INSERT INTO notifications(user_id,actor_id,kind) VALUES($1,$2,'birthday')", [f.follower, p.id]);
    }
  }
}
setInterval(() => birthdayReminders().catch(() => {}), 3600000);
// ---- Video: stored on OUR media server (the VPS). Render only gives short-lived permission to upload and to watch. ----
const MEDIA_BASE = (process.env.MEDIA_BASE || "").replace(/\/$/, "");
const MEDIA_SECRET = process.env.MEDIA_SECRET || "";
const mediaSign = (msg) => require("crypto").createHmac("sha256", MEDIA_SECRET).update(msg).digest("hex");
const videoLimit = rateLimit({ windowMs: 60 * 60000, max: 10, keyGenerator: (req) => String(req.uid) });
// The phone asks for a permission to upload one video (valid 10 minutes).
app.post("/api/video/upload-url", need, videoLimit, wrap(async (req, res) => {
  if (!MEDIA_BASE || MEDIA_SECRET.length < 32) return bad(res, "Video is not set up yet.", 503);
  if (await onRest(req.uid) || await isRestricted(req.uid)) return bad(res, "Your account cannot post for now.", 403);
  const id = require("crypto").randomBytes(16).toString("hex");
  const exp = Math.floor(Date.now() / 1000) + 600;
  const sig = mediaSign("up|" + id + "|" + exp);
  res.json({ id, url: MEDIA_BASE + "/upload?id=" + id + "&exp=" + exp + "&sig=" + sig });
}));
// A link to watch a video for 2 hours. Added to posts as they are shown.
function videoLink(id) {
  if (!id || !MEDIA_BASE || MEDIA_SECRET.length < 32) return null;
  const exp = Math.floor(Date.now() / 1000) + 7200;
  return MEDIA_BASE + "/v/" + id + ".mp4?exp=" + exp + "&sig=" + mediaSign("view|" + id + "|" + exp);
}
// Adds a playable link to posts that have a video (the link expires; the app asks again when it needs one).
function addVideo(rows) { return rows.map((r) => (r.video_id ? { ...r, video_url: videoLink(r.video_id) } : r)); }

// ---- Partners (a separate project, in its own repository). Each person has a referral code; a verified join is reported once. ----
const PARTNERS_URL = (process.env.PARTNERS_URL || "").replace(/\/$/, "");
const PARTNERS_SECRET = process.env.PARTNERS_SECRET || "";
function referralCode(uid) { return String(uid).replace(/-/g, "").slice(0, 8); }
function partnerJoin(code, uid) {
  if (!PARTNERS_URL || PARTNERS_SECRET.length < 16 || !/^[a-f0-9]{8}$/.test(String(code || ""))) return;
  const uidHash = require("crypto").createHmac("sha256", PARTNERS_SECRET).update(String(uid)).digest("hex");
  fetch(PARTNERS_URL + "/api/events/join", { method: "POST", headers: { "Content-Type": "application/json", "x-partners-secret": PARTNERS_SECRET }, body: JSON.stringify({ code, uid_hash: uidHash }), signal: AbortSignal.timeout(8000) }).catch(() => {});
}
// The person's own referral link, for sharing.
app.get("/api/me/referral", need, wrap(async (req, res) => {
  const code = referralCode(req.uid);
  res.json({ code, link: (process.env.APP_URL || "https://orivoclass.onrender.com").replace(/\/$/, "") + "/?ref=" + code });
}));
// Friends: people you follow who also follow you.
app.get("/api/friends", need, wrap(async (req, res) => {
  const r = await db.query(`SELECT u.id, u.name FROM follows a JOIN follows b ON b.follower=a.followee AND b.followee=a.follower
    JOIN users u ON u.id=a.followee WHERE a.follower=$1 AND NOT u.banned ORDER BY u.name LIMIT 500`, [req.uid]);
  res.json({ friends: r.rows });
}));
// The owner can delete the whole group (its posts go with it for everyone).
app.post("/api/communities/:id/delete", need, wrap(async (req, res) => {
  const cid = cnum(req.params.id), c = cid && (await commFind(cid));
  if (!c) return bad(res, "Community not found.", 404);
  if (c.owner !== req.uid) return bad(res, "Only the owner can delete the community.", 403);
  await db.query("UPDATE communities SET removed=true WHERE id=$1", [cid]);
  res.json({ ok: true });
}));

// ---- Bot API: a person can make up to 3 bots. A chat with a bot is not encrypted, and it starts only when the person writes first. ----
const BOT_MAX = 3;
const botLimit = rateLimit({ windowMs: 60000, max: 60, keyGenerator: (req) => "bot" + (req.bot ? req.bot.id : req.uid || req.ip) });
const userBotLimit = rateLimit({ windowMs: 60000, max: 30, keyGenerator: (req) => "ub" + req.uid });
const botHash = (t) => require("crypto").createHash("sha256").update(String(t)).digest("hex");
// A bot calls the API with its token: Authorization: Bot <token>
const botAuth = wrap(async (req, res, next) => {
  const m = /^Bot (\S+)$/.exec(req.headers.authorization || "");
  if (!m) return bad(res, "Missing bot token.", 401);
  const r = await db.query("SELECT id, owner_id, name, webhook_url FROM bots WHERE token_hash=$1 AND active AND NOT removed", [botHash(m[1])]);
  if (!r.rows[0]) return bad(res, "Invalid bot token.", 401);
  req.bot = r.rows[0];
  next();
});
// Orivoclass Help: answers common questions right away. It is not owned by anyone and cannot be deleted.
const HELP_FAQ = [
  [["post", "posts", "share", "write"], "To post, tap 'Share something today' on Home. You can add a photo or a video of up to 1 minute. Posts must follow the Community Rules."],
  [["verif", "badge", "tick"], "Verified badge: you start with a 1-month trial. Open Me → Verified badge and fill the short form. Renewal is KSh 80 for 45 days, or prepay 7 months for KSh 200, or 1 year for KSh 700."],
  [["status"], "A status lasts 24 hours. Open the Status tab and tap + to add one. Choose who can see it: Followers or Friends."],
  [["friend"], "Friends are people who follow each other. If you unfollow a friend, the friendship ends completely."],
  [["community", "communities", "group"], "Communities are in Me → Community. Anyone can create one, public or private, and set whether people join directly or need approval."],
  [["restrict", "removed", "appeal", "review", "suspend", "banned"], "If something you posted was removed, open Me → Account review to see why, and send an appeal."],
  [["rule", "guideline", "policy"], "Read the Community Rules in Me → Help and legal → Community Rules."],
  [["encrypt", "private chat", "secure"], "Chats between two people are end-to-end encrypted. Chats with a Business AI are not encrypted."],
  [["business ai", "bot", "api"], "Business AI: open Me → Business AI. You can make up to 3. Developer docs are at orivoclass.onrender.com/bot-docs.html."],
  [["install", "app"], "To install Orivoclass, tap Install on the banner at the top of Home. On iPhone, tap Share, then Add to Home Screen."],
  [["delete account", "delete my account"], "To delete your account, open Me and tap Delete my account at the bottom. This cannot be undone."],
];
function helpAnswer(text) {
  const t = String(text || "").toLowerCase();
  const hit = HELP_FAQ.find(([words]) => words.some((w) => t.includes(w)));
  return hit ? hit[1] : "I do not know that yet. You can ask about posts, status, friends, communities, verification, restrictions, the rules, or installing the app.";
}
async function ensureHelpBot() {
  await db.query("INSERT INTO bots(name,about,token_hash,builtin) SELECT 'Orivoclass Help', 'Ask about posts, status, friends, verification and the rules.', 'builtin-help', true WHERE NOT EXISTS (SELECT 1 FROM bots WHERE builtin)");
}
setTimeout(() => ensureHelpBot().catch((e) => console.log("Help bot:", e.message)), 3000);
// An owner's Gemini key is kept encrypted (AES-256-GCM). Only its last 4 characters are ever shown.
const BIZ_AI_DAILY = Number(process.env.BIZ_AI_DAILY_LIMIT) || 300; // replies per Business AI per day, when it uses OUR key
function bizKeySecret() { return require("crypto").createHash("sha256").update(String(process.env.BOT_KEY_SECRET || process.env.JWT_SECRET || "orivoclass")).digest(); }
function encryptBizKey(plain) {
  const iv = require("crypto").randomBytes(12), c = require("crypto").createCipheriv("aes-256-gcm", bizKeySecret(), iv);
  const data = Buffer.concat([c.update(String(plain), "utf8"), c.final()]), tag = c.getAuthTag();
  return [iv, tag, data].map((b) => b.toString("base64")).join(":");
}
function decryptBizKey(enc) {
  if (!enc) return null;
  const [iv, tag, data] = String(enc).split(":").map((x) => Buffer.from(x, "base64"));
  const d = require("crypto").createDecipheriv("aes-256-gcm", bizKeySecret(), iv); d.setAuthTag(tag);
  return Buffer.concat([d.update(data), d.final()]).toString("utf8");
}
// The AI for a Business AI: it speaks only from the owner's information.
async function bizAnswer(bot, history, key) {
  const system = "You are the friendly customer assistant for the business '" + bot.name + "'. Greet people warmly and answer the way a helpful person would, in a short, natural way (one or two sentences, sometimes a light emoji). "
    + "Use the business information below for prices, opening hours, services, delivery and payment. Do not invent prices, promises or details that are not in it. "
    + "If someone asks something that is not in the information, say kindly that you will pass the question to the business, and suggest what they can ask instead. "
    + "End with a short, helpful question when it fits, such as what they need today. Answer in the language the customer uses (Swahili or English).\n\nBusiness information:\n" + (bot.knowledge || "(none given yet)");
  const model = process.env.GEMINI_MODEL || "gemini-3.8-flash";
  const r = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + model + ":generateContent?key=" + encodeURIComponent(key), {
    method: "POST", headers: { "Content-Type": "application/json" }, signal: AbortSignal.timeout(12000),
    body: JSON.stringify({ systemInstruction: { parts: [{ text: system }] }, contents: history.map((m) => ({ role: m.role, parts: [{ text: m.content }] })) }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error("AI error " + r.status);
  return ((j.candidates && j.candidates[0] && j.candidates[0].content && j.candidates[0].content.parts) || []).map((p) => p.text || "").join("").trim();
}
// After a customer writes, the AI answers (only if the owner has not set a webhook and AI is on).
async function answerWithAI(bot, userId) {
  if (!bot.ai_reply || bot.webhook_url) return;
  const ownerNow = (await db.query("SELECT 1 FROM bot_messages WHERE bot_id=$1 AND user_id=$2 AND from_owner AND created_at > now() - interval '30 minutes' LIMIT 1", [bot.id, userId])).rowCount;
  if (ownerNow) return; // the owner is answering this customer himself
  let key = decryptBizKey(bot.gemini_key_enc);
  if (!key) { // no key of its own: our key is used, within the daily limit
    key = process.env.GEMINI_API_KEY || null;
    if (!key) return;
    const today = (await db.query("SELECT count(*)::int AS n FROM bot_messages WHERE bot_id=$1 AND direction='out' AND created_at > now() - interval '24 hours'", [bot.id])).rows[0].n;
    if (today >= BIZ_AI_DAILY) { await db.query("INSERT INTO bot_messages(bot_id,user_id,direction,body,delivered) VALUES($1,$2,'out',$3,true)", [bot.id, userId, "This Business AI is busy today. Please try again tomorrow."]); return; }
  }
  const rows = (await db.query("SELECT direction, body FROM bot_messages WHERE bot_id=$1 AND user_id=$2 ORDER BY id DESC LIMIT 8", [bot.id, userId])).rows.reverse();
  const history = rows.map((m) => ({ role: m.direction == "in" ? "user" : "assistant", content: m.body }));
  let reply;
  try { reply = await bizAnswer(bot, history, key); } catch (e) { reply = "Sorry, we could not answer right now. Please try again shortly."; }
  if (!reply) reply = "Thank you. We will get back to you soon.";
  await db.query("INSERT INTO bot_messages(bot_id,user_id,direction,body,delivered) VALUES($1,$2,'out',$3,true)", [bot.id, userId, reply.slice(0, 1000)]);
}
function validWebhook(u) { return !u || /^https:\/\/[^\s]{4,400}$/.test(String(u)); }

// Find a bot by name (any signed-in person can search the active bots).
app.get("/api/bots/public", need, wrap(async (req, res) => {
  const q = String(req.query.q || "").trim().slice(0, 40).replace(/[%_\\]/g, "\\$&");
  const r = await db.query("SELECT id, name, about FROM bots WHERE active AND NOT removed AND name ILIKE $1 ORDER BY id DESC LIMIT 50", [q ? "%" + q + "%" : "%"]);
  res.json({ bots: r.rows });
}));
// The owner makes a bot. The token is shown ONCE; only its fingerprint is kept.
app.post("/api/bots", need, wrap(async (req, res) => {
  const name = String(req.body.name || "").trim().slice(0, 40), about = String(req.body.about || "").trim().slice(0, 200);
  const webhook = String(req.body.webhook_url || "").trim() || null;
  const knowledge = String(req.body.knowledge || "").trim().slice(0, 3000);
  if (name.length < 2) return bad(res, "Give the bot a name (at least 2 letters).");
  if (!validWebhook(webhook)) return bad(res, "The webhook must start with https://");
  const n = (await db.query("SELECT count(*)::int AS n FROM bots WHERE owner_id=$1 AND NOT removed", [req.uid])).rows[0].n;
  if (n >= BOT_MAX) return bad(res, "You can have up to " + BOT_MAX + " bots.", 403);
  const token = "obt_" + require("crypto").randomBytes(24).toString("hex");
  const r = await db.query("INSERT INTO bots(owner_id,name,about,token_hash,webhook_url,knowledge) VALUES($1,$2,$3,$4,$5,$6) RETURNING id", [req.uid, name, about, botHash(token), webhook, knowledge]);
  res.json({ id: r.rows[0].id, token });
}));
app.patch("/api/bots/:id", need, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const knowledge = String(req.body.knowledge || "").trim().slice(0, 3000), about = String(req.body.about || "").trim().slice(0, 200);
  const r = await db.query("UPDATE bots SET knowledge=$3, about=$4, ai_reply=$5 WHERE id=$1 AND owner_id=$2 AND NOT removed RETURNING id", [req.params.id, req.uid, knowledge, about, req.body.ai_reply !== false]);
  if (!r.rowCount) return bad(res, "Business AI not found.", 404);
  const newKey = String(req.body.gemini_key || "").trim();
  if (req.body.clear_key === true) await db.query("UPDATE bots SET gemini_key_enc=NULL, gemini_key_hint=NULL WHERE id=$1", [req.params.id]);
  else if (newKey) {
    // the key is tested with a tiny request before it is kept
    const t = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + (process.env.GEMINI_MODEL || "gemini-3.8-flash") + ":generateContent?key=" + encodeURIComponent(newKey), {
      method: "POST", headers: { "Content-Type": "application/json" }, signal: AbortSignal.timeout(15000),
      body: JSON.stringify({ contents: [{ role: "user", parts: [{ text: "ping" }] }] }) }).catch(() => null);
    if (!t || !t.ok) return bad(res, "This Gemini key does not work. Check it in Google AI Studio and try again.");
    await db.query("UPDATE bots SET gemini_key_enc=$2, gemini_key_hint=$3 WHERE id=$1", [req.params.id, encryptBizKey(newKey), newKey.slice(-4)]);
  }
  res.json({ ok: true });
}));
app.get("/api/bots", need, wrap(async (req, res) => {
  const r = await db.query("SELECT id, name, about, knowledge, ai_reply, webhook_url, active, created_at, (gemini_key_enc IS NOT NULL) AS has_key, gemini_key_hint FROM bots WHERE owner_id=$1 AND NOT removed ORDER BY id", [req.uid]);
  res.json({ bots: r.rows });
}));
app.delete("/api/bots/:id", need, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  await db.query("UPDATE bots SET removed=true, active=false WHERE id=$1 AND owner_id=$2", [req.params.id, req.uid]);
  res.json({ ok: true });
}));

// A person writes to a bot. The first message starts the chat. If the bot has a webhook, it is told at once.
app.post("/api/bots/:id/chat", need, userBotLimit, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const text = String(req.body.text || "").trim().slice(0, 1000);
  if (!text) return bad(res, "Write something first.");
  const b = (await db.query("SELECT id, name, webhook_url, builtin, knowledge, ai_reply, gemini_key_enc FROM bots WHERE id=$1 AND active AND NOT removed", [req.params.id])).rows[0];
  if (!b) return bad(res, "This bot is not available.", 404);
  const ins = await db.query("INSERT INTO bot_messages(bot_id,user_id,direction,body) VALUES($1,$2,'in',$3) RETURNING id, created_at", [b.id, req.uid, text]);
  if (b.builtin) { // the help bot answers at once
    await db.query("INSERT INTO bot_messages(bot_id,user_id,direction,body,delivered) VALUES($1,$2,'out',$3,true)", [b.id, req.uid, helpAnswer(text)]);
    return res.json({ ok: true, id: ins.rows[0].id });
  }
  if (b.webhook_url) { // the bot's server is told about it; no answer is needed here
    const me = (await db.query("SELECT name FROM users WHERE id=$1", [req.uid])).rows[0];
    fetch(b.webhook_url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ event: "message", bot_id: b.id, message_id: ins.rows[0].id, user_id: req.uid, user_name: me ? me.name : "", text }), signal: AbortSignal.timeout(8000) }).catch(() => {});
  }
  res.json({ ok: true, id: ins.rows[0].id }); // the AI's reply (if any) is written a moment later; the chat picks it up
  answerWithAI(b, req.uid).catch(() => {});
}));
// The owner sees his customers (one row each, newest first) and can answer them himself.
async function ownBot(req, res) {
  if (!numId(req.params.id)) { bad(res, "Invalid id."); return null; }
  const b = (await db.query("SELECT id, name, ai_reply, webhook_url FROM bots WHERE id=$1 AND owner_id=$2 AND NOT removed", [req.params.id, req.uid])).rows[0];
  if (!b) { bad(res, "Business AI not found.", 404); return null; }
  return b;
}
app.get("/api/bots/:id/customers", need, wrap(async (req, res) => {
  const b = await ownBot(req, res); if (!b) return;
  const r = await db.query(`SELECT * FROM (SELECT DISTINCT ON (m.user_id) m.user_id, u.name, m.body, m.direction, m.created_at FROM bot_messages m JOIN users u ON u.id=m.user_id
    WHERE m.bot_id=$1 ORDER BY m.user_id, m.id DESC) t ORDER BY created_at DESC LIMIT 200`, [b.id]);
  res.json({ customers: r.rows });
}));
app.get("/api/bots/:id/customers/:uid/chat", need, wrap(async (req, res) => {
  const b = await ownBot(req, res); if (!b) return;
  const uid = String(req.params.uid || "").toLowerCase(); if (!isId(uid)) return bad(res, "Invalid id.");
  const r = await db.query("SELECT id, direction, body, from_owner, created_at FROM (SELECT id, direction, body, from_owner, created_at FROM bot_messages WHERE bot_id=$1 AND user_id=$2 ORDER BY id DESC LIMIT 60) t ORDER BY id", [b.id, uid]);
  res.json({ messages: r.rows });
}));
app.post("/api/bots/:id/customers/:uid/reply", need, userBotLimit, wrap(async (req, res) => {
  const b = await ownBot(req, res); if (!b) return;
  const uid = String(req.params.uid || "").toLowerCase(); if (!isId(uid)) return bad(res, "Invalid id.");
  const text = String(req.body.text || "").trim().slice(0, 1000);
  if (!text) return bad(res, "Write something first.");
  const r = await db.query("INSERT INTO bot_messages(bot_id,user_id,direction,body,delivered,from_owner) VALUES($1,$2,'out',$3,true,true) RETURNING id", [b.id, uid, text]);
  res.json({ ok: true, id: r.rows[0].id });
}));
// The chat with a bot, newest last.
app.get("/api/bots/:id/chat", need, wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const r = await db.query("SELECT id, direction, body, created_at FROM (SELECT id, direction, body, created_at FROM bot_messages WHERE bot_id=$1 AND user_id=$2 ORDER BY id DESC LIMIT 50) t ORDER BY id", [req.params.id, req.uid]);
  res.json({ messages: r.rows });
}));

// The bot's server sends a message to a person who has written to the bot first.
app.post("/bot/api/send", botAuth, botLimit, wrap(async (req, res) => {
  const to = String(req.body.user_id || "").toLowerCase(), text = String(req.body.text || "").trim().slice(0, 1000);
  if (!isId(to) || !text) return bad(res, "Send a user_id and a text.");
  const started = (await db.query("SELECT 1 FROM bot_messages WHERE bot_id=$1 AND user_id=$2 AND direction='in' LIMIT 1", [req.bot.id, to])).rowCount;
  if (!started) return bad(res, "That person has not written to this bot yet.", 403);
  const r = await db.query("INSERT INTO bot_messages(bot_id,user_id,direction,body,delivered) VALUES($1,$2,'out',$3,true) RETURNING id", [req.bot.id, to, text]);
  res.json({ ok: true, id: r.rows[0].id });
}));
// The bot's server picks up the new messages people sent to it (each one once).
app.get("/bot/api/updates", botAuth, botLimit, wrap(async (req, res) => {
  const r = await db.query(`WITH t AS (SELECT id FROM bot_messages WHERE bot_id=$1 AND direction='in' AND NOT delivered ORDER BY id LIMIT 100)
    UPDATE bot_messages m SET delivered=true FROM t WHERE m.id=t.id RETURNING m.id, m.user_id, m.body, m.created_at ORDER BY m.id`, [req.bot.id]);
  res.json({ updates: r.rows.map((x) => ({ id: x.id, user_id: x.user_id, text: x.body, created_at: x.created_at })) });
}));

// ---- Talks.africa events: sms.sent, sms.delivered, sms.failed. Kept so we can see whether OTP messages arrived. ----
app.post("/hooks/talks", wrap(async (req, res) => {
  const secret = process.env.TALKS_HOOK_SECRET || "";
  if (secret && (req.query.secret !== secret && req.headers["x-hook-secret"] !== secret)) return bad(res, "Not allowed.", 401);
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const data = body.data && typeof body.data === "object" ? body.data : {};
  const raw = JSON.stringify(body).slice(0, 4000);
  await db.query("INSERT INTO sms_events(event,message_id,recipient,status,raw) VALUES($1,$2,$3,$4,$5)",
    [String(body.event || body.type || "").slice(0, 60), String(data.id || body.id || "").slice(0, 120), String(data.to || data.recipient || "").slice(0, 40), String(data.status || "").slice(0, 40), raw]);
  console.log("SMS event:", String(body.event || body.type || "?"), "| to:", String(data.to || data.recipient || "?"), "| status:", String(data.status || "?"), "| id:", String(data.id || body.id || "?"));
  res.json({ ok: true });
}));
// The newest events, for checking delivery (owner-only, key from the server settings).
app.get("/api/admin/sms-events", (req, res, next) => {
  if (!process.env.ADMIN_KEY || req.headers["x-admin-key"] !== process.env.ADMIN_KEY) return bad(res, "Not allowed.", 401);
  next();
}, wrap(async (req, res) => {
  const r = await db.query("SELECT id, event, message_id, recipient, status, created_at FROM sms_events ORDER BY id DESC LIMIT 100");
  res.json({ events: r.rows });
}));
// Keep-alive from inside the app: while the service is awake, it calls its own /health every 10 minutes.
// (An outside monitor such as UptimeRobot is still needed, because a sleeping service cannot wake itself.)
if (process.env.RENDER_EXTERNAL_URL) {
  setInterval(() => {
    fetch(process.env.RENDER_EXTERNAL_URL.replace(/\/$/, "") + "/health", { signal: AbortSignal.timeout(15000) }).catch(() => {});
  }, 10 * 60 * 1000);
}

// ---- Music library: royalty-free tracks the admin uploads. Anyone signed in can listen and save one to the phone. ----
app.post("/api/admin/music", adminLimit, adminOnly, wrap(async (req, res) => {
  const title = String(req.body.title || "").trim().slice(0, 80), artist = String(req.body.artist || "").trim().slice(0, 80), license = String(req.body.license || "").trim().slice(0, 200);
  if (!title || !artist || !license) return bad(res, "Add the title, the artist and the license.");
  const m = /^data:(audio\/(?:mpeg|mp4|aac|ogg|wav));base64,([A-Za-z0-9+\/=]+)$/.exec(String(req.body.data || ""));
  if (!m) return bad(res, "Upload an MP3, M4A, AAC, OGG or WAV file.");
  if (m[2].length > 7000000) return bad(res, "The file is too big. Keep a track under about 5 MB.");
  const r = await db.query("INSERT INTO music_tracks(title,artist,license,mime,data) VALUES($1,$2,$3,$4,$5) RETURNING id", [title, artist, license, m[1], m[2]]);
  res.json({ ok: true, id: r.rows[0].id });
}));
app.get("/api/music", need, wrap(async (req, res) => {
  const r = await db.query("SELECT id, title, artist, license, created_at FROM music_tracks ORDER BY id DESC LIMIT 200");
  res.json({ tracks: r.rows });
}));
app.get("/api/music/:id/file", wrap(async (req, res) => {
  if (!numId(req.params.id)) return bad(res, "Invalid id.");
  const r = await db.query("SELECT title, mime, data FROM music_tracks WHERE id=$1", [req.params.id]);
  if (!r.rows[0]) return bad(res, "Not found.", 404);
  res.setHeader("Content-Type", r.rows[0].mime);
  res.setHeader("Accept-Ranges", "bytes");
  if (req.query.dl === "1") res.setHeader("Content-Disposition", 'attachment; filename="' + r.rows[0].title.replace(/[^a-zA-Z0-9 _-]/g, "") + '.mp3"');
  res.send(Buffer.from(r.rows[0].data, "base64"));
}));
// Find people: people on Orivoclass you can follow. Private accounts, blocked people and banned accounts are left out.
// My county: used to suggest people who live in the same county.
app.put("/api/me/county", need, wrap(async (req, res) => {
  const county = String(req.body.county || "").trim().slice(0, 40);
  await db.query("UPDATE users SET county=$2 WHERE id=$1", [req.uid, county || null]);
  res.json({ ok: true, county: county || null });
}));
app.get("/api/people/suggest", need, wrap(async (req, res) => {
  const q = String(req.query.q || "").trim().slice(0, 40).replace(/[%_\\]/g, "\\$&");
  const r = await db.query(`SELECT u.id, u.name, u.about, u.county,
      (u.county IS NOT NULL AND lower(u.county) = (SELECT lower(county) FROM users WHERE id=$1)) AS same_county,
      (SELECT count(*)::int FROM follows f WHERE f.followee=u.id) AS followers,
      EXISTS (SELECT 1 FROM follows f WHERE f.follower=$1 AND f.followee=u.id) AS am_following,
      EXISTS (SELECT 1 FROM follows f WHERE f.follower=u.id AND f.followee=$1) AS follows_me
    FROM users u
    WHERE u.id<>$1 AND NOT u.banned AND NOT u.locked AND u.name ILIKE $2
      AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker=$1 AND b.blocked=u.id) OR (b.blocker=u.id AND b.blocked=$1))
    ORDER BY am_following ASC, same_county DESC, followers DESC, u.id DESC LIMIT 40`, [req.uid, q ? "%" + q + "%" : "%"]);
  res.json({ people: r.rows });
}));
// END OF PART 10
