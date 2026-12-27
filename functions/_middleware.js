const encoder = new TextEncoder();
// Browsers cap persistent cookies (commonly at 400 days). Renew this cookie on every authenticated request.
const COOKIE_MAX_AGE = 400 * 24 * 60 * 60;

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function fromBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}
async function signingKey(secret) {
  return crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function issueSession(username, secret) {
  // No fixed token expiry: the persistent cookie is renewed on each authenticated visit.
  const payload = toBase64Url(encoder.encode(JSON.stringify({ u: username })));
  const key = await signingKey(secret);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  return payload + "." + toBase64Url(signature);
}
async function validSession(token, secret, username) {
  try {
    const [payload, signature] = token.split(".");
    if (!payload || !signature) return false;
    const key = await signingKey(secret);
    const valid = await crypto.subtle.verify("HMAC", key, fromBase64Url(signature), encoder.encode(payload));
    if (!valid) return false;
    const data = JSON.parse(new TextDecoder().decode(fromBase64Url(payload)));
    // Accept unexpired legacy tokens while supporting new non-expiring signed tokens.
    return data.u === username && (data.exp === undefined || Number(data.exp) > Math.floor(Date.now() / 1000));
  } catch (_) { return false; }
}
function sessionCookie(token) {
  return "site_session=" + token + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + COOKIE_MAX_AGE;
}
function loginPage() {
  const html = `<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>ورود به سامانه</title><style>
  *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#171411;color:#f4ede5;font-family:Tahoma,Arial,sans-serif;padding:20px}
  .card{width:min(100%,390px);background:#241f1a;border:1px solid #514334;border-radius:20px;padding:28px;box-shadow:0 18px 55px #0006}
  .mark{width:54px;height:54px;border-radius:16px;background:#d9a25322;border:1px solid #d9a25366;display:grid;place-items:center;color:#e5ad5d;font-size:26px;margin:0 auto 15px}
  h1{text-align:center;font-size:20px;margin:0 0 7px;color:#edb766}p{text-align:center;color:#b9aa99;font-size:13px;margin:0 0 22px}
  label{display:block;font-size:13px;color:#d9cbbb;margin:13px 0 6px}input{width:100%;padding:12px;border:1px solid #514334;border-radius:10px;background:#171411;color:#fff;font-size:16px;outline:none}input:focus{border-color:#e5ad5d}
  button{width:100%;margin-top:20px;padding:12px;border:0;border-radius:10px;background:#e5ad5d;color:#21180e;font-weight:700;font-size:15px;cursor:pointer}
  #msg{min-height:22px;margin-top:12px;color:#ef8279;text-align:center;font-size:13px}
  </style><main class="card"><div class="mark">🔒</div><h1>ورود به سامانه</h1><p>برای ادامه، نام کاربری و رمز عبور را وارد کنید.</p>
  <form id="login"><label for="username">نام کاربری</label><input id="username" name="username" autocomplete="username" required><label for="password">رمز عبور</label><input id="password" name="password" type="password" autocomplete="current-password" required><button type="submit">ورود</button><div id="msg" role="alert"></div></form></main>
  <script>document.getElementById('login').addEventListener('submit',async e=>{e.preventDefault();const b=e.currentTarget.querySelector('button');const m=document.getElementById('msg');b.disabled=true;b.textContent='در حال بررسی…';m.textContent='';try{const r=await fetch('/__auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('username').value,password:document.getElementById('password').value})});if(r.ok){location.replace(location.pathname+location.search)}else{m.textContent='نام کاربری یا رمز عبور اشتباه است.'}}catch(_){m.textContent='خطا در اتصال. دوباره تلاش کنید.'}finally{b.disabled=false;b.textContent='ورود'}});</script></html>`;
  return new Response(html, { status: 401, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store, private", "Pragma": "no-cache", "X-Robots-Tag": "noindex, nofollow" } });
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const username = env.SITE_USERNAME;
  const salt = env.ACCESS_SALT;
  const expectedHash = env.ACCESS_CHECKSUM;
  const seal = env.COOKIE_SEAL;

  if (!username || !salt || !expectedHash || !seal) {
    return new Response("Site access is not configured.", { status: 503, headers: { "Cache-Control": "no-store" } });
  }

  if (url.pathname === "/__auth/login" && request.method === "POST") {
    try {
      const body = await request.json();
      const suppliedUser = String(body.username || "");
      const suppliedPassword = String(body.password || "");
      const suppliedHash = await sha256(salt + suppliedPassword);
      if (suppliedUser !== username || suppliedHash !== expectedHash) {
        return Response.json({ ok: false }, { status: 401, headers: { "Cache-Control": "no-store" } });
      }
      const token = await issueSession(username, seal);
      return Response.json({ ok: true }, { headers: { "Set-Cookie": sessionCookie(token), "Cache-Control": "no-store" } });
    } catch (_) {
      return Response.json({ ok: false }, { status: 400, headers: { "Cache-Control": "no-store" } });
    }
  }

  if (url.pathname === "/__auth/logout") {
    return new Response(null, { status: 302, headers: { "Location": "/", "Set-Cookie": "site_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0", "Cache-Control": "no-store" } });
  }

  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\\s*)site_session=([^;]+)/);
  if (!match || !(await validSession(match[1], seal, username))) return loginPage();

  const response = await context.next();
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", "no-store, private");
  headers.set("Pragma", "no-cache");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  // Sliding renewal keeps returning visitors signed in across browser restarts.
  headers.append("Set-Cookie", sessionCookie(match[1]));
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}