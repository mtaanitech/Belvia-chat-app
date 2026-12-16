// Business AI example bot for Orivoclass.
// It answers every message that people send to it.
// Run with:  ORIVO_TOKEN=obt_xxx node example-bot.js
// (Node 22 or newer. No extra packages needed.)

const BASE = process.env.BASE_URL || "https://orivoclass.onrender.com";
const TOKEN = process.env.ORIVO_TOKEN;
if (!TOKEN) { console.log("Set ORIVO_TOKEN first."); process.exit(1); }

const headers = { Authorization: "Bot " + TOKEN, "Content-Type": "application/json" };

async function send(userId, text) {
  const r = await fetch(BASE + "/bot/api/send", { method: "POST", headers, body: JSON.stringify({ user_id: userId, text }) });
  if (!r.ok) console.log("send failed:", r.status, await r.text());
}

async function main() {
  console.log("Business AI is running.");
  while (true) {
    try {
      const r = await fetch(BASE + "/bot/api/updates", { headers });
      const j = await r.json();
      for (const u of j.updates || []) {
        console.log("from", u.user_id, ":", u.text);
        await send(u.user_id, "Thanks, we got your message: " + u.text);
      }
    } catch (e) {
      console.log("poll error:", e.message);
    }
    await new Promise((res) => setTimeout(res, 2000)); // check every 2 seconds
  }
}

main();
