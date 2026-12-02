// Orivoclass media server. Runs on OUR VPS (not on Render). It stores videos on the VPS disk.
// Env: MEDIA_SECRET (same value as on Render), MEDIA_DIR (e.g. /var/orivoclass/videos), PORT (e.g. 8080)
// Start with: node media-server.js   (behind HTTPS, see the notes below)
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const SECRET = process.env.MEDIA_SECRET || "";
const DIR = process.env.MEDIA_DIR || path.join(__dirname, "videos");
const PORT = Number(process.env.PORT) || 8080;
const MAX_BYTES = 25 * 1024 * 1024; // 25 MB: about one minute at 720p
if (!SECRET || SECRET.length < 32) { console.error("MEDIA_SECRET must be set (32+ characters)"); process.exit(1); }
fs.mkdirSync(DIR, { recursive: true });

const sign = (msg) => crypto.createHmac("sha256", SECRET).update(msg).digest("hex");
const okSig = (msg, sig) => { const a = Buffer.from(sign(msg)), b = Buffer.from(String(sig || "")); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const send = (res, code, obj) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(obj)); };

http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");

  // 1) upload: POST /upload?id=ID&exp=TS&sig=SIG   body = raw video bytes
  if (req.method === "POST" && u.pathname === "/upload") {
    const id = u.searchParams.get("id") || "", exp = Number(u.searchParams.get("exp") || 0), sig = u.searchParams.get("sig") || "";
    if (!/^[a-f0-9]{32}$/.test(id) || Date.now() > exp * 1000 || !okSig("up|" + id + "|" + exp, sig)) return send(res, 403, { error: "Upload not allowed." });
    const file = path.join(DIR, id + ".mp4");
    let size = 0; const chunks = [];
    req.on("data", (c) => { size += c.length; if (size > MAX_BYTES) { req.destroy(); return; } chunks.push(c); });
    req.on("end", () => {
      if (size > MAX_BYTES) return send(res, 413, { error: "The video is too big. Keep it under 1 minute." });
      if (!size) return send(res, 400, { error: "Empty video." });
      fs.writeFile(file, Buffer.concat(chunks), (err) => err ? send(res, 500, { error: "Could not save." }) : send(res, 200, { ok: true }));
    });
    return;
  }

  // 2) play: GET /v/ID.mp4?exp=TS&sig=SIG  (supports Range, so the phone can start before it finishes)
  const m = /^\/v\/([a-f0-9]{32})\.mp4$/.exec(u.pathname);
  if (req.method === "GET" && m) {
    const exp = Number(u.searchParams.get("exp") || 0), sig = u.searchParams.get("sig") || "";
    if (Date.now() > exp * 1000 || !okSig("view|" + m[1] + "|" + exp, sig)) return send(res, 403, { error: "Link expired." });
    const file = path.join(DIR, m[1] + ".mp4");
    fs.stat(file, (err, st) => {
      if (err) return send(res, 404, { error: "Not found." });
      const range = req.headers.range;
      const headers = { "Content-Type": "video/mp4", "Accept-Ranges": "bytes", "Cache-Control": "private, max-age=300" };
      if (range) {
        const [a, b] = range.replace(/bytes=/, "").split("-");
        const start = Number(a) || 0, end = b ? Math.min(Number(b), st.size - 1) : st.size - 1;
        res.writeHead(206, { ...headers, "Content-Range": "bytes " + start + "-" + end + "/" + st.size, "Content-Length": end - start + 1 });
        fs.createReadStream(file, { start, end }).pipe(res);
      } else {
        res.writeHead(200, { ...headers, "Content-Length": st.size });
        fs.createReadStream(file).pipe(res);
      }
    });
    return;
  }

  send(res, 404, { error: "Not found." });
}).listen(PORT, () => console.log("Orivoclass media server on port " + PORT));

// Used by the main app (Render) to make a short-lived link for the phone. Export the helpers for that.
module.exports = { sign };
