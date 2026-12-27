"""Earth - a small social network. Run: python3 earth.py  ->  http://localhost:8000"""
import base64, hashlib, hmac, json, os, re, secrets, sqlite3, time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE = Path(__file__).parent
DB = os.environ.get("EARTH_DB", str(BASE / "earth.db"))
ADMIN = os.environ.get("EARTH_ADMIN", "").lower()
HTTPS = os.environ.get("EARTH_HTTPS") == "1"
HITS = {}

def limit(key, most, seconds):
    now = time.time()
    recent = [t for t in HITS.get(key, []) if now - t < seconds]
    if len(recent) >= most:
        raise Error("Too many tries. Please wait a while.", 429)
    HITS[key] = recent + [now]
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, salt BLOB, pw BLOB);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER);
CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, user_id INTEGER, body TEXT, parent INTEGER,
  created TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')));
CREATE TABLE IF NOT EXISTS likes(user_id INTEGER, post_id INTEGER, UNIQUE(user_id, post_id));
CREATE TABLE IF NOT EXISTS reposts(user_id INTEGER, post_id INTEGER, UNIQUE(user_id, post_id));
CREATE TABLE IF NOT EXISTS follows(user_id INTEGER, target INTEGER, UNIQUE(user_id, target));
CREATE TABLE IF NOT EXISTS blocks(user_id INTEGER, target INTEGER, UNIQUE(user_id, target));
CREATE TABLE IF NOT EXISTS reports(user_id INTEGER, post_id INTEGER, UNIQUE(user_id, post_id));
CREATE TABLE IF NOT EXISTS bios(user_id INTEGER PRIMARY KEY, bio TEXT);
CREATE TABLE IF NOT EXISTS images(post_id INTEGER PRIMARY KEY, data BLOB);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, user_id INTEGER, actor INTEGER, kind TEXT, post_id INTEGER,
  UNIQUE(user_id, actor, kind, post_id));
"""

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Earth</title>
<style>
:root{--bg:#fff;--fg:#10201a;--dim:#66756d;--line:#e6ebe8;--accent:#17734a}
@media(prefers-color-scheme:dark){:root{--bg:#000;--fg:#eef3f0;--dim:#7d8b83;--line:#27302b;--accent:#2fa872}}
*{box-sizing:border-box}
body{margin:0;font:15px/1.4 system-ui,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:600px;margin:auto;min-height:100vh;padding-bottom:70px}
header{position:sticky;top:0;background:var(--bg);z-index:2}
h1{margin:0;padding:10px;text-align:center;font-size:20px;color:var(--accent)}
input,textarea{width:100%;font:inherit;padding:11px 14px;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:22px;margin:5px 0}
textarea{border:0;font-size:19px;resize:none;padding:8px 0}
button{font:inherit;font-weight:600;border:0;border-radius:22px;padding:8px 16px;background:var(--accent);color:#fff;cursor:pointer}
button:disabled{opacity:.5}
button.ghost{background:none;color:var(--dim);font-weight:400;padding:6px 8px}
button.on{color:var(--accent);font-weight:700}
.row{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
#auth,#about .card,#feed>.card{margin:0;padding:14px;border-bottom:1px solid var(--line)}
#tabs{display:flex;border-bottom:1px solid var(--line)}
#tabs button{flex:1;border-radius:0;padding:12px}
#tabs button.on{color:var(--fg);box-shadow:inset 0 -3px var(--accent)}
#search{padding:0 12px 6px}
article{display:flex;gap:10px;padding:12px;border-bottom:1px solid var(--line)}
article>.main{flex:1;min-width:0}
.avatar{flex:none;width:42px;height:42px;border-radius:50%;background:var(--accent);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:18px}
.head{display:flex;gap:6px;align-items:center}
.head .name{color:var(--fg);font-weight:700;padding:0;background:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.head small{white-space:nowrap}
.head .ghost:last-child:not(.name){margin-left:auto;padding:0;color:var(--accent)}
.body{white-space:pre-wrap;overflow-wrap:anywhere;margin:3px 0}
.actions{display:flex;justify-content:space-between;margin-left:-8px}
.reply{padding-left:28px}
img{max-width:100%;border-radius:16px;display:block;margin:8px 0;border:1px solid var(--line)}
small,.dim{color:var(--dim)}
#feed>p{text-align:center;color:var(--dim);padding:30px}
#compose{position:fixed;inset:0;background:var(--bg);z-index:5;padding:12px;overflow:auto}
#compose .top{justify-content:space-between}
#fab{position:fixed;right:max(16px,calc(50% - 284px));bottom:76px;width:56px;height:56px;border-radius:50%;font-size:30px;padding:0;z-index:3}
#bar{position:fixed;bottom:0;left:0;right:0;max-width:600px;margin:auto;display:flex;background:var(--bg);border-top:1px solid var(--line);z-index:3}
#bar button{flex:1;font-size:12px;padding:8px 0;border-radius:0}
#bar span{display:block;font-size:21px;line-height:1.2}
#error{position:fixed;left:16px;right:16px;bottom:140px;max-width:560px;margin:auto;background:#b91c1c;color:#fff;padding:10px;border-radius:10px;text-align:center;z-index:9}
#error:empty{display:none}
[hidden]{display:none!important}
</style>
</head>
<body>
<main>
  <header><h1>🌍 Earth</h1></header>
  <div id="error" role="alert"></div>

  <form id="auth" class="card" hidden>
    <input id="name" placeholder="Username" autocomplete="username" required>
    <input id="password" type="password" placeholder="Password (8+ characters)" autocomplete="current-password" required>
    <div class="row">
      <button value="login">Log in</button>
      <button value="signup">Create account</button>
    </div>
    <p><small>Rules: be honest and respectful. No abuse, scams or sexual content. Posts are visible to other members. We store your username, a scrambled password and what you post.</small></p>
  </form>

  <section id="app" hidden>
    <nav id="tabs"><button id="home" class="ghost">For you</button><button id="following" class="ghost">Following</button></nav>
    <form id="search" hidden><input id="term" type="search" placeholder="Search Earth"></form>
    <div id="about"></div>
    <div id="feed"></div>
    <form id="compose" hidden>
      <div class="row top"><button type="button" id="cancel" class="ghost">Cancel</button><button id="send">Post</button></div>
      <textarea id="text" rows="5" maxlength="280" placeholder="What's happening on Earth?"></textarea>
      <input id="photo" type="file" accept="image/*" aria-label="Add a photo">
      <small><span id="count">280</span> characters left</small>
    </form>
    <button id="fab" aria-label="New post">+</button>
    <nav id="bar">
      <button id="nav-home" class="ghost"><span>⌂</span>Home</button>
      <button id="nav-search" class="ghost"><span>⌕</span>Search</button>
      <button id="alerts" class="ghost"><span>♢</span>Alerts</button>
      <button id="profile" class="ghost"><span>☺</span>Profile</button>
    </nav>
  </section>
</main>
<script>
const $ = id => document.getElementById(id);
let me = "", admin = false, view = "", parent = null;
const store = {
  get(k) { try { return localStorage.getItem(k) || ""; } catch { return ""; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch {} }
};
// shrink on the phone so uploads are small
async function shrink(file) {
  const bmp = await new Promise((ok, fail) => {
    const i = new Image(), url = URL.createObjectURL(file);
    i.onload = () => { URL.revokeObjectURL(url); ok(i); };
    i.onerror = () => { URL.revokeObjectURL(url); fail(new Error("Can't open that photo. Pick another one, or take a screenshot of it and choose that.")); };
    i.src = url;
  });
  const scale = Math.min(1, 1080 / Math.max(bmp.width, bmp.height));
  const c = document.createElement("canvas");
  c.width = Math.round(bmp.width * scale); c.height = Math.round(bmp.height * scale);
  const g = c.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height);
  g.drawImage(bmp, 0, 0, c.width, c.height);
  for (let q = 0.7; q > 0.2; q -= 0.15) {
    const url = c.toDataURL("image/jpeg", q);
    if (url.length < 390000) return url;
  }
  throw new Error("That photo is too large");
}
function picture(id) {
  const img = el("img"); img.src = "/img/" + id; img.alt = "Photo in post"; img.loading = "lazy";
  return img;
}
async function about() {
  $("about").replaceChildren();
  if (!view.startsWith("user=")) return;
  const u = await api("profile?name=" + view.slice(5));
  const card = el("div", "", "card");
  card.append(el("strong", "@" + u.name), el("div", u.bio, "body"),
    el("small", u.followers + " followers · " + u.follows + " following"));
  const row = el("div", "", "row");
  if (u.name.toLowerCase() === me.toLowerCase()) {
    row.append(button("Data saver: " + (store.get("saver") === "on" ? "on" : "off"), false, async () => {
      store.set("saver", store.get("saver") === "on" ? "off" : "on"); await load();
    }), button("Log out", false, async () => { await api("logout", {}); resetReply(); view = ""; await start(); }));
    if (admin) row.append(button("Reports", false, () => show("reports")));
    row.append(button("Edit bio", false, async () => {
      const bio = prompt("Your bio (160 characters)", u.bio);
      if (bio !== null) { await api("bio", {bio}); await load(); }
    }), button("Delete account", false, async () => {
      const password = prompt("This deletes your account for good. Type your password to confirm.");
      if (password) { await api("delete-account", {password}); view = ""; await start(); }
    }));
  } else {
    row.append(button(u.blocked ? "Unblock" : "Block", u.blocked, async () => {
      await api("block", {name: u.name}); await load();
    }));
  }
  card.append(row);
  $("about").append(card);
}

async function api(path, data) {
  const res = await fetch("/api/" + path, data && {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(data)
  });
  const out = await res.json();
  if (!res.ok) throw new Error(out.error);
  return out;
}
let timer;
function toast(msg) {
  $("error").textContent = msg;
  clearTimeout(timer);
  timer = setTimeout(() => $("error").textContent = "", 6000);
}
const run = fn => async (...a) => {
  $("error").textContent = "";
  try { await fn(...a); } catch (e) { toast(e.message); }
};
// textContent only, so user text can never run as HTML
function el(tag, text, cls) {
  const n = document.createElement(tag);
  n.textContent = text || "";
  if (cls) n.className = cls;
  return n;
}
function button(label, on, fn) {
  const b = el("button", label, "ghost" + (on ? " on" : ""));
  b.onclick = run(fn);
  return b;
}
async function load() {
  const mine = view === "user=" + me;
  for (const [id, on] of [["home", view === ""], ["following", view === "following=1"], ["nav-home", view === "" || view === "following=1"],
      ["nav-search", view.startsWith("search")], ["alerts", view === "alerts"], ["profile", mine]]) $(id).classList.toggle("on", on);
  $("tabs").hidden = !(view === "" || view === "following=1");
  $("search").hidden = !view.startsWith("search");
  await about();
  if (view === "alerts" || view === "reports") {
    const list = await api(view === "alerts" ? "notes" : "reports");
    $("feed").replaceChildren(...list.map(n => {
      const card = el("div", "", "card");
      if (view === "alerts") {
        card.append(button("@" + n.name + " " + n.kind, false, () => show(n.post_id ? "thread=" + n.post_id : "user=" + n.name)));
      } else {
        card.append(el("strong", "@" + n.name + " · " + n.count + " report(s)"), el("div", n.body, "body"),
          button("View", false, () => show("thread=" + n.id)),
          button("Remove post", false, async () => { await api("delete", {id: n.id}); await load(); }));
      }
      return card;
    }));
    if (!list.length) $("feed").append(el("p", "Nothing here yet."));
    return;
  }
  const posts = await api("posts?" + view);
  $("feed").replaceChildren(...posts.map(render));
  if (!posts.length) $("feed").append(el("p", "Nothing here yet."));
}
const show = run(async v => { view = v; await load(); });

function age(date) {
  const s = (Date.now() - new Date(date)) / 1000;
  if (s < 60) return "now";
  if (s < 3600) return Math.floor(s / 60) + "m";
  if (s < 86400) return Math.floor(s / 3600) + "h";
  return new Date(date).toLocaleDateString(undefined, {day: "numeric", month: "short"});
}
function render(p) {
  const card = el("article", "", view.startsWith("thread") && p.parent ? "reply" : "");
  const main = el("div", "", "main"), head = el("div", "", "head");
  const name = button(p.name, false, () => show("user=" + p.name));
  name.classList.add("name");
  head.append(name, el("small", "· " + age(p.created)));
  if (!p.mine) head.append(button(p.following ? "Following" : "Follow", false,
    async () => { await api("follow", {name: p.name}); await load(); }));
  const act = path => async () => { await api(path, {id: p.id}); await load(); };
  const actions = el("div", "", "actions");
  actions.append(
    button("💬 " + p.replies, false, async () => {
      await show("thread=" + p.id);
      parent = p.id;
      openCompose("Reply to @" + p.name);
    }),
    button("🔁 " + p.reposts, p.reposted, act("repost")),
    button("♥ " + p.likes, p.liked, act("like"))
  );
  if (!p.mine) actions.append(button("Report", false, async () => {
    if (confirm("Report this post to the admin?")) {
      await api("report", {id: p.id});
      toast("Reported. Thank you.");
    }
  }));
  if (p.mine || admin) actions.append(button("Delete", false, async () => {
    if (confirm("Delete this post?")) await act("delete")();
  }));
  main.append(head, el("div", p.body, "body"));
  if (p.image) {
    if (store.get("saver") === "on") {
      const b = button("Tap to load photo", false, () => b.replaceWith(picture(p.id)));
      main.append(b);
    } else main.append(picture(p.id));
  }
  main.append(actions);
  card.append(el("div", p.name[0].toUpperCase(), "avatar"), main);
  return card;
}
function openCompose(hint) {
  $("text").placeholder = hint || "What's happening on Earth?";
  $("compose").hidden = false;
  $("text").focus();
}
function resetReply() {
  parent = null;
  $("compose").hidden = true;
}
async function start() {
  try { ({name: me, admin} = await api("me")); }
  catch { $("auth").hidden = false; $("app").hidden = true; return; }
  $("auth").hidden = true; $("app").hidden = false;
  $("text").value = store.get("draft:" + me);
  $("count").textContent = 280 - $("text").value.length;
  await load();
}
$("auth").onsubmit = run(async e => {
  e.preventDefault();
  await api(e.submitter?.value || "login", {name: $("name").value, password: $("password").value});
  $("password").value = "";
  await start();
});
$("compose").onsubmit = run(async e => {
  e.preventDefault();
  const btn = e.submitter; if (btn) btn.disabled = true;
  try {
    const file = $("photo").files[0];
    await api("post", {body: $("text").value, parent, image: file ? await shrink(file) : null});
  } catch (err) {
    if (err instanceof TypeError) throw new Error("No connection. Your text is saved, try again.");
    throw err;
  } finally { if (btn) btn.disabled = false; }
  $("photo").value = ""; store.set("draft:" + me, "");
  $("text").value = ""; $("count").textContent = 280;
  view = parent ? "thread=" + parent : "";
  resetReply();
  await load();
});
$("text").oninput = () => {
  $("count").textContent = 280 - $("text").value.length;
  store.set("draft:" + me, $("text").value);
};
$("fab").onclick = () => { resetReply(); openCompose(); };
$("cancel").onclick = resetReply;
$("search").onsubmit = e => { e.preventDefault(); show("search=" + encodeURIComponent($("term").value)); };
const go = v => () => { resetReply(); show(v()); };
$("home").onclick = $("nav-home").onclick = go(() => "");
$("following").onclick = go(() => "following=1");
$("nav-search").onclick = go(() => "search=" + encodeURIComponent($("term").value));
$("profile").onclick = go(() => "user=" + me);
$("alerts").onclick = go(() => "alerts");
run(start)();
</script>
</body>
</html>
"""

class Error(Exception):
    def __init__(self, msg, code=400):
        self.msg, self.code = msg, code

def feed(con, me, q):
    where, args = ["1"], []
    if q.get("thread"):
        where, args = ["(p.id=? OR p.parent=?)"], [q["thread"]] * 2
    elif q.get("user"):
        where, args = ["(u.name=? OR p.id IN (SELECT post_id FROM reposts r JOIN users x ON x.id=r.user_id WHERE x.name=?))"], [q["user"]] * 2
    elif q.get("search"):
        where, args = ["instr(lower(p.body), lower(?))>0"], [q["search"]]
    elif q.get("following"):
        where, args = ["""(p.user_id=? OR p.user_id IN (SELECT target FROM follows WHERE user_id=?)
            OR p.id IN (SELECT post_id FROM reposts WHERE user_id IN (SELECT target FROM follows WHERE user_id=?)))"""], [me] * 3
    order = "p.id ASC" if q.get("thread") else "p.id DESC"
    sql = f"""SELECT p.id, p.body, p.parent, p.created, u.name,
      (SELECT COUNT(*) FROM likes WHERE post_id=p.id) likes,
      (SELECT COUNT(*) FROM reposts WHERE post_id=p.id) reposts,
      (SELECT COUNT(*) FROM posts c WHERE c.parent=p.id) replies,
      EXISTS(SELECT 1 FROM likes WHERE post_id=p.id AND user_id=?) liked,
      EXISTS(SELECT 1 FROM reposts WHERE post_id=p.id AND user_id=?) reposted,
      EXISTS(SELECT 1 FROM follows WHERE target=p.user_id AND user_id=?) following,
      p.user_id=? mine,
      EXISTS(SELECT 1 FROM images WHERE post_id=p.id) image
      FROM posts p JOIN users u ON u.id=p.user_id WHERE {where[0]} AND p.user_id NOT IN (SELECT target FROM blocks WHERE user_id=?
        UNION SELECT user_id FROM blocks WHERE target=?) ORDER BY {order} LIMIT 100"""
    return [dict(r) for r in con.execute(sql, [me] * 4 + args + [me, me])]

def toggle(con, table, col, me, other):
    if con.execute(f"DELETE FROM {table} WHERE user_id=? AND {col}=?", (me, other)).rowcount == 0:
        con.execute(f"INSERT INTO {table}(user_id,{col}) VALUES(?,?)", (me, other))

def blocked(con, a, b):
    return con.execute("SELECT 1 FROM blocks WHERE (user_id=? AND target=?) OR (user_id=? AND target=?)", (a, b, b, a)).fetchone()

def notify(con, user, actor, kind, post=0):
    if user != actor and not blocked(con, user, actor):
        con.execute("INSERT OR IGNORE INTO notes(user_id,actor,kind,post_id) VALUES(?,?,?,?)", (user, actor, kind, post))

def remove_post(con, pid):
    for t in ("likes", "reposts", "reports", "images", "notes"):
        con.execute(f"DELETE FROM {t} WHERE post_id=?", (pid,))
    con.execute("DELETE FROM posts WHERE id=?", (pid,))

def api(con, method, path, q, data, token):
    """Returns (response, new_session_token_or_None)."""
    row = con.execute("SELECT u.id, u.name FROM sessions s JOIN users u ON u.id=s.user_id WHERE token=?", (token,)).fetchone()

    if method == "POST" and path in ("/api/signup", "/api/login"):
        name, pw = str(data.get("name", "")).strip(), str(data.get("password", ""))
        if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", name):
            raise Error("Username: 3-20 letters, numbers or _")
        if len(pw) < 8:
            raise Error("Password needs at least 8 characters")
        limit(("auth", name.lower()), 10, 600)
        if path == "/api/signup":
            limit("signup", 100, 3600)
            salt = os.urandom(16)
            try:
                uid = con.execute("INSERT INTO users(name,salt,pw) VALUES(?,?,?)", (name, salt, hash_pw(pw, salt))).lastrowid
            except sqlite3.IntegrityError:
                raise Error("That username is taken")
        else:
            u = con.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
          if not u or not hmac.compare_digest(u["pw"], hash_pw(pw, u["salt"])):
                       raise Error("Wrong username or password", 401)
            uid = u["id"]
        new = secrets.token_urlsafe(32)
        con.execute("INSERT INTO sessions VALUES(?,?)", (new, uid))
        return {"ok": True}, new

    if not row:
        raise Error("Please log in", 401)
    me = row["id"]
    admin = bool(ADMIN) and row["name"].lower() == ADMIN

    if method == "GET" and path == "/api/me":
        return {"name": row["name"], "admin": admin}, None
    if method == "GET" and path == "/api/profile":
        u = con.execute("SELECT id, name FROM users WHERE name=?", (q.get("name"),)).fetchone()
        if not u:
            raise Error("User not found", 404)
        one = lambda sql, *a: con.execute(sql, a).fetchone()
        bio = one("SELECT bio FROM bios WHERE user_id=?", u["id"])
        return {"name": u["name"], "bio": bio[0] if bio else "",
                "followers": one("SELECT COUNT(*) FROM follows WHERE target=?", u["id"])[0],
                "follows": one("SELECT COUNT(*) FROM follows WHERE user_id=?", u["id"])[0],
                "blocked": bool(one("SELECT 1 FROM blocks WHERE user_id=? AND target=?", me, u["id"]))}, None
    if method == "GET" and path == "/api/notes":
        return [dict(r) for r in con.execute("""SELECT u.name, n.kind, n.post_id FROM notes n JOIN users u ON u.id=n.actor
            WHERE n.user_id=? ORDER BY n.id DESC LIMIT 50""", (me,))], None
    if method == "GET" and path == "/api/reports":
        if not admin:
            raise Error("Admins only", 403)
        return [dict(r) for r in con.execute("""SELECT p.id, p.body, u.name, COUNT(*) count FROM reports r
            JOIN posts p ON p.id=r.post_id JOIN users u ON u.id=p.user_id GROUP BY p.id ORDER BY count DESC""")], None
    if method == "GET" and path == "/api/posts":
        return feed(con, me, q), None
    if method != "POST":
        raise Error("Not found", 404)

    if path == "/api/logout":
        con.execute("DELETE FROM sessions WHERE token=?", (token,))
        return {"ok": True}, ""
    pid = data.get("id")
    def post_owner():
        p = con.execute("SELECT user_id FROM posts WHERE id=?", (pid,)).fetchone()
        if not p or blocked(con, me, p[0]):
            raise Error("Post not found", 404)
        return p[0]
    def other_user():
        u = con.execute("SELECT id FROM users WHERE name=?", (str(data.get("name", "")),)).fetchone()
        if not u or u[0] == me:
            raise Error("Not possible for that user")
        return u[0]

    if path == "/api/post":
        limit(("post", me), 20, 600)
        body, parent = str(data.get("body", "")).strip(), data.get("parent")
        image = data.get("image")
        if len(body) > 280 or not (body or image):
            raise Error("Write something (280 characters at most) or add a photo")
        if image:
            try:
                image = base64.b64decode(str(image).removeprefix("data:image/jpeg;base64,"), validate=True)
            except ValueError:
                raise Error("Bad photo")
            if not image.startswith(b"\xff\xd8\xff") or len(image) > 300_000:
                raise Error("Photo must be a JPEG under 300 KB")
        if parent is not None:
            pid = parent
            owner = post_owner()
        new = con.execute("INSERT INTO posts(user_id,body,parent) VALUES(?,?,?)", (me, body, parent)).lastrowid
        if image:
            con.execute("INSERT INTO images VALUES(?,?)", (new, image))
        if parent is not None:
            notify(con, owner, me, "replied to you", new)
    elif path in ("/api/like", "/api/repost"):
        owner = post_owner()
        toggle(con, path[5:] + "s", "post_id", me, pid)
        notify(con, owner, me, "liked your post" if path == "/api/like" else "reposted you", pid)
    elif path == "/api/follow":
        other = other_user()
        if blocked(con, me, other):
            raise Error("Not possible for that user")
        toggle(con, "follows", "target", me, other)
        notify(con, other, me, "followed you")
    elif path == "/api/block":
        other = other_user()
        toggle(con, "blocks", "target", me, other)
        con.execute("DELETE FROM follows WHERE (user_id=? AND target=?) OR (user_id=? AND target=?)", (me, other, other, me))
    elif path == "/api/report":
        post_owner()
        con.execute("INSERT OR IGNORE INTO reports VALUES(?,?)", (me, pid))
    elif path == "/api/bio":
        bio = str(data.get("bio", "")).strip()
        if len(bio) > 160:
            raise Error("Bio is 160 characters at most")
        con.execute("INSERT OR REPLACE INTO bios VALUES(?,?)", (me, bio))
    elif path == "/api/delete":
        p = con.execute("SELECT user_id FROM posts WHERE id=?", (pid,)).fetchone()
        if not p or (p[0] != me and not admin):
            raise Error("Not your post", 403)
        remove_post(con, pid)
    elif path == "/api/delete-account":
        u = con.execute("SELECT * FROM users WHERE id=?", (me,)).fetchone()
        limit(("delete", me), 5, 600)
        if not hmac.compare_digest(u["pw"], hash_pw(str(data.get("password", "")), u["salt"])):
            raise Error("Wrong password", 403)
        for p in con.execute("SELECT id FROM posts WHERE user_id=?", (me,)).fetchall():
            remove_post(con, p[0])
        for t in ("follows", "blocks"):
            con.execute(f"DELETE FROM {t} WHERE user_id=? OR target=?", (me, me))
        con.execute("DELETE FROM notes WHERE user_id=? OR actor=?", (me, me))
        for t in ("likes", "reposts", "reports", "bios", "sessions"):
            con.execute(f"DELETE FROM {t} WHERE user_id=?", (me,))
        con.execute("DELETE FROM users WHERE id=?", (me,))
        return {"ok": True}, ""
    else:
        raise Error("Not found", 404)
    return {"ok": True}, None

class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def send(self, code, body, ctype="application/json", cookie=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if cookie is not None:
            age = 0 if cookie == "" else 2592000
            self.send_header("Set-Cookie", f"s={cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age={age}" + ("; Secure" if HTTPS else ""))
        self.end_headers()
        self.wfile.write(body)

    def handle_request(self, method):
        url = urlparse(self.path)
        if method == "GET" and url.path == "/":
            return self.send(200, PAGE.encode(), "text/html")
        image = re.fullmatch(r"/img/(\d{1,12})", url.path)
        if method == "GET" and image:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("s")
            con = db()
            row = con.execute("""SELECT data FROM images WHERE post_id=? AND EXISTS(SELECT 1 FROM sessions WHERE token=?)""",
                              (image[1], cookie.value if cookie else "")).fetchone()
            con.close()
            return self.send(200, row[0], "image/jpeg") if row else self.send(404, b"{}")
        try:
            data = {}
            if method == "POST":
                if self.headers.get("Content-Type") != "application/json":
                    raise Error("JSON only", 415)
                size = int(self.headers.get("Content-Length", 0))
                if not 0 <= size <= 450_000:
                    raise Error("Request too large", 413)
                data = json.loads(self.rfile.read(size) or b"{}")
                if not isinstance(data, dict) or not isinstance(data.get("id", 0), int) \
                   or not isinstance(data.get("parent"), (int, type(None))):
                    raise Error("Bad request")
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("s")
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            con = db()
            try:
                with con:
                    result, new = api(con, method, url.path, q, data, cookie.value if cookie else "")
            finally:
                con.close()
            self.send(200, json.dumps(result).encode(), cookie=new)
        except Error as e:
            self.send(e.code, json.dumps({"error": e.msg}).encode())
        except (ValueError, OverflowError):
            self.send(400, b'{"error":"Bad request"}')

    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")

with db() as c:
    c.executescript(SCHEMA)

if __name__ == "__main__":
    print("Earth is running at http://localhost:" + os.environ.get("PORT", "8000"))
    host, port = os.environ.get("EARTH_HOST", "0.0.0.0"), int(os.environ.get("PORT", 8000))
    ThreadingHTTPServer((host, port), Handler).serve_forever()
    
