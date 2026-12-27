"""Earth V2 - X + Instagram in one file. Run: python3 earth.py"""
import base64, hashlib, hmac, json, os, re, secrets, sqlite3, time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE = Path(__file__).parent
DB = os.environ.get("EARTH_DB", str(BASE / "earth.db"))
ADMIN = os.environ.get("EARTH_ADMIN", "").lower()
INVITE = os.environ.get("EARTH_INVITE", "")
HTTPS = os.environ.get("EARTH_HTTPS") == "1"
HITS = {}
MAX_JSON = 12_000_000

def limit(key, most, seconds):
    now = time.time()
    recent = [t for t in HITS.get(key, []) if now - t < seconds]
    if len(recent) >= most:
        raise Error("Too many tries. Please wait a while.", 429)
    HITS[key] = recent + [now]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, salt BLOB, pw BLOB, avatar BLOB);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER);
CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, user_id INTEGER, body TEXT, parent INTEGER, quote_id INTEGER, edited_at TEXT, views INTEGER DEFAULT 0, created TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')));
CREATE TABLE IF NOT EXISTS likes(user_id INTEGER, post_id INTEGER, UNIQUE(user_id, post_id));
CREATE TABLE IF NOT EXISTS reposts(user_id INTEGER, post_id INTEGER, UNIQUE(user_id, post_id));
CREATE TABLE IF NOT EXISTS bookmarks(user_id INTEGER, post_id INTEGER, UNIQUE(user_id, post_id));
CREATE TABLE IF NOT EXISTS follows(user_id INTEGER, target INTEGER, UNIQUE(user_id, target));
CREATE TABLE IF NOT EXISTS blocks(user_id INTEGER, target INTEGER, UNIQUE(user_id, target));
CREATE TABLE IF NOT EXISTS reports(user_id INTEGER, post_id INTEGER, UNIQUE(user_id, post_id));
CREATE TABLE IF NOT EXISTS bios(user_id INTEGER PRIMARY KEY, bio TEXT);
CREATE TABLE IF NOT EXISTS images(post_id INTEGER PRIMARY KEY, data BLOB);
CREATE TABLE IF NOT EXISTS media(id INTEGER PRIMARY KEY, post_id INTEGER, kind TEXT, mime TEXT, data BLOB, ord INTEGER);
CREATE TABLE IF NOT EXISTS stories(id INTEGER PRIMARY KEY, user_id INTEGER, kind TEXT, mime TEXT, data BLOB, caption TEXT, created INTEGER, expires INTEGER);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, sender INTEGER, receiver INTEGER, body TEXT, created TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')), seen INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS polls(id INTEGER PRIMARY KEY, post_id INTEGER, question TEXT);
CREATE TABLE IF NOT EXISTS poll_options(id INTEGER PRIMARY KEY, poll_id INTEGER, text TEXT);
CREATE TABLE IF NOT EXISTS poll_votes(user_id INTEGER, poll_id INTEGER, option_id INTEGER, UNIQUE(user_id, poll_id));
CREATE TABLE IF NOT EXISTS hashtags(tag TEXT, post_id INTEGER);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, user_id INTEGER, actor INTEGER, kind TEXT, post_id INTEGER, UNIQUE(user_id, actor, kind, post_id));
CREATE INDEX IF NOT EXISTS idx_media_post ON media(post_id);
CREATE INDEX IF NOT EXISTS idx_posts_user ON posts(user_id);
CREATE INDEX IF NOT EXISTS idx_hashtag ON hashtags(tag);
"""

class Error(Exception):
    def __init__(self, msg, code=400):
        self.msg, self.code = msg, code

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)

def extract_tags(body):
    tags = re.findall(r"#(\w{2,30})", body or "")
    mentions = re.findall(r"@([A-Za-z0-9_]{3,20})", body or "")
    return [t.lower() for t in tags], mentions

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Earth</title><style>
:root{--bg:#fff;--fg:#10201a;--dim:#66756d;--line:#e6ebe8;--accent:#17734a}
@media(prefers-color-scheme:dark){:root{--bg:#000;--fg:#eef3f0;--dim:#7d8b83;--line:#27302b;--accent:#2fa872}}
*{box-sizing:border-box}body{margin:0;font:15px/1.4 system-ui,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:600px;margin:auto;min-height:100vh;padding-bottom:80px}header{position:sticky;top:0;background:var(--bg);z-index:2}
h1{margin:0;padding:10px;text-align:center;font-size:20px;color:var(--accent)}
input,textarea,select{width:100%;font:inherit;padding:11px 14px;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:22px;margin:5px 0}
textarea{border:0;font-size:19px;resize:none;padding:8px 0}button{font:inherit;font-weight:600;border:0;border-radius:22px;padding:8px 16px;background:var(--accent);color:#fff;cursor:pointer}
button:disabled{opacity:.5}button.ghost{background:none;color:var(--dim);font-weight:400;padding:6px 8px}button.on{color:var(--accent);font-weight:700}
.row{display:flex;gap:6px;align-items:center;flex-wrap:wrap}.card{margin:0;padding:14px;border-bottom:1px solid var(--line)}
#tabs{display:flex;border-bottom:1px solid var(--line)}#tabs button{flex:1;border-radius:0;padding:12px}#tabs button.on{color:var(--fg);box-shadow:inset 0 -3px var(--accent)}
#search{padding:0 12px 6px}article{display:flex;gap:10px;padding:12px;border-bottom:1px solid var(--line)}article>.main{flex:1;min-width:0}
.avatar{flex:none;width:42px;height:42px;border-radius:50%;background:var(--accent);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:18px;overflow:hidden}
.avatar img{width:100%;height:100%;object-fit:cover}.head{display:flex;gap:6px;align-items:center}.head .name{color:var(--fg);font-weight:700;padding:0;background:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.head small{white-space:nowrap}.body{white-space:pre-wrap;overflow-wrap:anywhere;margin:3px 0}.actions{display:flex;justify-content:space-between;margin-left:-8px;flex-wrap:wrap}
.reply{padding-left:28px}img,video{max-width:100%;border-radius:16px;display:block;margin:8px 0;border:1px solid var(--line)}video{width:100%;background:#000}
small,.dim{color:var(--dim)}#feed>p{text-align:center;color:var(--dim);padding:30px}
#compose{position:fixed;inset:0;background:var(--bg);z-index:5;padding:12px;overflow:auto}#compose .top{justify-content:space-between}
#fab{position:fixed;right:max(16px,calc(50% - 284px));bottom:76px;width:56px;height:56px;border-radius:50%;font-size:30px;padding:0;z-index:3}
#bar{position:fixed;bottom:0;left:0;right:0;max-width:600px;margin:auto;display:flex;background:var(--bg);border-top:1px solid var(--line);z-index:3}
#bar button{flex:1;font-size:12px;padding:8px 0;border-radius:0}#bar span{display:block;font-size:21px;line-height:1.2}
#error{position:fixed;left:16px;right:16px;bottom:140px;max-width:560px;margin:auto;background:#b91c1c;color:#fff;padding:10px;border-radius:10px;text-align:center;z-index:9}
#error:empty{display:none}[hidden]{display:none!important}.stories{display:flex;gap:10px;overflow-x:auto;padding:10px;border-bottom:1px solid var(--line)}
.story{flex:none;text-align:center;width:64px;cursor:pointer}.story .avatar{width:56px;height:56px;margin:auto;border:3px solid var(--accent)}
.story small{display:block;font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:2px}.grid img,.grid video{border-radius:0;margin:0;aspect-ratio:1;object-fit:cover;width:100%}
.poll{border:1px solid var(--line);border-radius:12px;padding:8px;margin:8px 0}.poll button{display:block;width:100%;margin:4px 0;text-align:left}
.chip{display:inline-block;background:var(--line);border-radius:12px;padding:2px 8px;margin:2px;font-size:13px}
</style></head><body><main><header><h1>🌍 Earth</h1></header><div id="error" role="alert"></div>
<form id="auth" class="card" hidden>
<input id="name" placeholder="Username" autocomplete="username" required>
<input id="password" type="password" placeholder="Password (8+ characters)" autocomplete="current-password" required>
<input id="invite" placeholder="Invite Code (if required)">
<div class="row"><button value="login">Log in</button><button value="signup">Create account</button></div>
<p><small>Rules: be honest and respectful. No abuse, scams or sexual content. Posts are visible to other members.</small></p></form>
<section id="app" hidden>
<nav id="tabs"><button id="home" class="ghost">For you</button><button id="following" class="ghost">Following</button><button id="exploreBtn" class="ghost">Explore</button><button id="reelsBtn" class="ghost">Reels</button></nav>
<div id="stories" class="stories"></div>
<form id="search" hidden><input id="term" type="search" placeholder="Search Earth, #hashtag, @user"></form>
<div id="about"></div><div id="feed"></div>
<div id="dmBox" hidden><h3 style="padding:0 12px">Messages</h3><div id="dmList"></div><div style="padding:12px"><input id="dmTo" placeholder="To @username"><textarea id="dmText" rows="2" placeholder="Message..."></textarea><button id="dmSend">Send</button></div></div>
<form id="compose" hidden>
<div class="row top"><button type="button" id="cancel" class="ghost">Cancel</button><button id="send">Post</button></div>
<textarea id="text" rows="5" maxlength="1000" placeholder="What's happening on Earth?"></textarea>
<input id="photo" type="file" accept="image/*,video/*" multiple aria-label="Add photos or video">
<small><span id="count">1000</span> characters left — up to 4 photos or 1 video</small>
<div style="margin-top:10px"><label><input type="checkbox" id="isPoll" style="width:auto"> Add Poll</label><div id="pollInputs" hidden><input id="p1" placeholder="Option 1"><input id="p2" placeholder="Option 2"><input id="p3" placeholder="Option 3 (optional)"><input id="p4" placeholder="Option 4 (optional)"></div></div>
<div style="margin-top:10px"><label><input type="checkbox" id="isStory" style="width:auto"> Post as Story (24h)</label></div>
</form>
<button id="fab" aria-label="New post">+</button>
<nav id="bar"><button id="nav-home" class="ghost"><span>⌂</span>Home</button><button id="nav-search" class="ghost"><span>⌕</span>Search</button><button id="nav-reels" class="ghost"><span>▶</span>Reels</button><button id="alerts" class="ghost"><span>♢</span>Alerts</button><button id="nav-dm" class="ghost"><span>✉</span>DMs</button><button id="profile" class="ghost"><span>☺</span>Profile</button></nav>
</section></main><script>
const $=id=>document.getElementById(id);let me="",admin=false,view="",parent=null,quoteId=null;
const store={get(k){try{return localStorage.getItem(k)||""}catch{return""}},set(k,v){try{localStorage.setItem(k,v)}catch{}}};
async function shrinkImage(file){let bmp=null;try{bmp=await createImageBitmap(file)}catch{ bmp=await new Promise((ok,fail)=>{const i=new Image(),u=URL.createObjectURL(file);i.onload=()=>{URL.revokeObjectURL(u);ok(i)};i.onerror=()=>{URL.revokeObjectURL(u);fail(new Error("Can't open that photo. It may be HEIC. Take a screenshot and choose that."))};i.src=u})}
const scale=Math.min(1,1080/Math.max(bmp.width,bmp.height));const c=document.createElement("canvas");c.width=Math.round(bmp.width*scale);c.height=Math.round(bmp.height*scale);const g=c.getContext("2d");g.fillStyle="#fff";g.fillRect(0,0,c.width,c.height);g.drawImage(bmp,0,0,c.width,c.height);
for(let q=.8;q>.2;q-=.15){const u=c.toDataURL("image/jpeg",q);if(u.length<650000)return{kind:"image",mime:"image/jpeg",data:u}}throw new Error("That photo is too large")}
async function fileToMedia(file){if(file.type.startsWith("video/")){if(file.size>10*1024*1024)throw new Error("Video must be under 10MB");return new Promise((ok,fail)=>{const r=new FileReader();r.onload=()=>ok({kind:"video",mime:file.type,data:r.result});r.onerror=()=>fail(new Error("Can't read video"));r.readAsDataURL(file)})} if(file.type.startsWith("image/")){return await shrinkImage(file)} throw new Error("Only photos and videos allowed")}
function picture(id){const img=el("img");img.src="/media/"+id;img.alt="Photo";img.loading="lazy";return img}
async function about(){ $("about").replaceChildren(); if(!view.startsWith("user="))return; const u=await api("profile?name="+view.slice(5)); const card=el("div","","card"); const av=el("div","","avatar"); if(u.avatar) {const im=document.createElement("img");im.src="/avatar/"+u.name;av.append(im)} else av.textContent=u.name[0].toUpperCase(); card.append(av, el("strong","@"+u.name), el("div",u.bio,"body"), el("small",u.followers+" followers · "+u.follows+" following · "+u.posts+" posts")); const row=el("div","","row");
if(u.name.toLowerCase()===me.toLowerCase()){ row.append(button("Change Profile Photo",false,async()=>{const inp=document.createElement("input");inp.type="file";inp.accept="image/*";inp.onchange=async()=>{const m=await shrinkImage(inp.files[0]);await api("avatar",{image:m.data});await load()};inp.click()}), button("Data saver: "+(store.get("saver")==="on"?"on":"off"),false,async()=>{store.set("saver",store.get("saver")==="on"?"off":"on");await load()}), button("Log out",false,async()=>{await api("logout",{});resetReply();view="";await start()})); if(admin) row.append(button("Reports",false,()=>show("reports"))); row.append(button("Edit bio",false,async()=>{const bio=prompt("Your bio (160 characters)",u.bio);if(bio!==null){await api("bio",{bio});await load()}}), button("Delete account",false,async()=>{const pw=prompt("This deletes your account for good. Type your password to confirm.");if(pw){await api("delete-account",{password:pw});view="";await start()}})); } else { row.append(button(u.blocked?"Unblock":"Block",u.blocked,async()=>{await api("block",{name:u.name});await load()}), button("Message",false,()=>{view="dm";loadDMs();$("dmTo").value=u.name})); } card.append(row); $("about").append(card)}
async function api(path,data){const res=await fetch("/api/"+path,data&&{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});const out=await res.json();if(!res.ok)throw new Error(out.error);return out}
let timer;function toast(m){$("error").textContent=m;clearTimeout(timer);timer=setTimeout(()=>$("error").textContent="",6000)}const run=fn=>async(...a)=>{$("error").textContent="";try{await fn(...a)}catch(e){toast(e.message)}};
function el(tag,text,cls){const n=document.createElement(tag);n.textContent=text||"";if(cls)n.className=cls;return n}
function button(label,on,fn){const b=el("button",label,"ghost"+(on?" on":""));b.onclick=run(fn);return b}
function linkify(text){const d=document.createElement("div");d.className="body";let parts=text.split(/([#@][A-Za-z0-9_]+)/g);parts.forEach(p=>{if(p.startsWith("#")){const b=document.createElement("button");b.className="ghost";b.style.color="var(--accent)";b.textContent=p;b.onclick=()=>show("search="+encodeURIComponent(p));d.append(b)}else if(p.startsWith("@")){const b=document.createElement("button");b.className="ghost";b.style.color="var(--accent)";b.textContent=p;b.onclick=()=>show("user="+p.slice(1));d.append(b)}else d.append(document.createTextNode(p))});return d}
async function loadStories(){try{const s=await api("stories");$("stories").replaceChildren();const add=el("div","","story");add.innerHTML="<div class='avatar'>+</div><small>Your Story</small>";add.onclick=()=>{openCompose();$("isStory").checked=true};$("stories").append(add);s.forEach(st=>{const d=el("div","","story");const av=el("div","","avatar");av.textContent=st.name[0].toUpperCase();d.append(av,el("small","@"+st.name));d.onclick=()=>{alert(st.name+": "+(st.caption||"Story"));};$("stories").append(d)})}catch{}}
async function load(){const mine=view==="user="+me;for(const [id,on] of [["home",view===""],["following",view==="following=1"],["nav-home",view===""||view==="following=1"],["nav-search",view.startsWith("search")],["alerts",view==="alerts"],["profile",mine]]) $(id).classList.toggle("on",on);
$("tabs").hidden=!(view===""||view==="following=1"||view.startsWith("explore")||view.startsWith("reels"));$("search").hidden=!view.startsWith("search");$("dmBox").hidden=view!=="dm";await about();await loadStories();
if(view==="dm"){await loadDMs();$("feed").replaceChildren();return}
if(view==="alerts"||view==="reports"){const list=await api(view==="alerts"?"notes":"reports");$("feed").replaceChildren(...list.map(n=>{const card=el("div","","card");if(view==="alerts"){card.append(button("@"+n.name+" "+n.kind,false,()=>show(n.post_id?"thread="+n.post_id:"user="+n.name)))}else{card.append(el("strong","@"+n.name+" · "+n.count+" report(s)"),el("div",n.body,"body"),button("View",false,()=>show("thread="+n.id)),button("Remove post",false,async()=>{await api("delete",{id:n.id});await load()}))}return card}));if(!list.length)$("feed").append(el("p","Nothing here yet."));return}
if(view.startsWith("explore")){const posts=await api("explore");$("feed").replaceChildren();const grid=el("div","","grid");posts.forEach(p=>{if(p.media_count){const im=document.createElement("img");im.src="/media/"+p.first_media;im.onclick=()=>show("thread="+p.id);grid.append(im)}});$("feed").append(grid);if(!posts.length)$("feed").append(el("p","Nothing here yet."));return}
if(view.startsWith("reels")){const posts=await api("reels");$("feed").replaceChildren(...posts.map(render));if(!posts.length)$("feed").append(el("p","No reels yet. Post a video!"));return}
const posts=await api("posts?"+view);$("feed").replaceChildren(...posts.map(render));if(!posts.length)$("feed").append(el("p","Nothing here yet."))}
async function loadDMs(){const list=await api("messages");$("dmList").replaceChildren(...list.map(m=>{const d=el("div","","card");d.append(el("strong",m.sender===me?"You → @"+m.receiver:"@" + m.sender),el("div",m.body,"body"),el("small",m.created));return d}));}
const show=run(async v=>{view=v;await load()});
function age(d){const s=(Date.now()-new Date(d))/1000;if(s<60)return "now";if(s<3600)return Math.floor(s/60)+"m";if(s<86400)return Math.floor(s/3600)+"h";return new Date(d).toLocaleDateString(undefined,{day:"numeric",month:"short"})}
function render(p){const card=el("article","",view.startsWith("thread")&&p.parent?"reply":"");const main=el("div","","main"),head=el("div","","head");const av=el("div","","avatar");if(p.avatar){const im=document.createElement("img");im.src="/avatar/"+p.name;av.append(im)}else av.textContent=p.name[0].toUpperCase();const name=button(p.name,false,()=>show("user="+p.name));name.classList.add("name");head.append(name,el("small","· "+age(p.created)+" · 👁 "+(p.views||0)));if(!p.mine)head.append(button(p.following?"Following":"Follow",false,async()=>{await api("follow",{name:p.name});await load()}));
const act=path=>async()=>{await api(path,{id:p.id});await load()};const actions=el("div","","actions");
actions.append(button("💬 "+p.replies,false,async()=>{await show("thread="+p.id);parent=p.id;openCompose("Reply to @"+p.name)}),button("🔁 "+p.reposts,p.reposted,act("repost")),button("♥ "+p.likes,p.liked,act("like")),button("🔖 "+(p.bookmarked?"Saved":"Save"),p.bookmarked,act("bookmark")),button("💬 Quote",false,async()=>{await show("thread="+p.id);quoteId=p.id;openCompose("Quote @"+p.name)}));
if(p.poll){const pd=el("div","","poll");pd.append(el("strong","📊 Poll"));p.poll.options.forEach(o=>{pd.append(button(o.text+" — "+o.votes+" votes",p.poll.voted===o.id,async()=>{await api("vote",{poll_id:p.poll.id,option_id:o.id});await load()}))});main.append(pd)}
if(!p.mine)actions.append(button("Report",false,async()=>{if(confirm("Report this post?")){await api("report",{id:p.id});toast("Reported. Thank you.")}}));
if(p.mine)actions.append(button("Edit",false,async()=>{const t=prompt("Edit post",p.body);if(t!==null){await api("edit",{id:p.id,body:t});await load()}}));
if(p.mine||admin)actions.append(button("Delete",false,async()=>{if(confirm("Delete this post?"))await act("delete")()}));
main.append(head,linkify(p.body));if(p.quote_body)main.append(el("div","↳ Quote: @"+p.quote_name+": "+p.quote_body,"body"));
if(p.media&&p.media.length){p.media.forEach(m=>{if(store.get("saver")==="on"){const b=button("Tap to load "+m.kind,false,()=>{if(m.kind==="video"){const v=document.createElement("video");v.src="/media/"+m.id;v.controls=true;b.replaceWith(v)}else b.replaceWith(picture(m.id))});main.append(b)}else if(m.kind==="video"){const v=document.createElement("video");v.src="/media/"+m.id;v.controls=true;v.playsInline=true;v.preload="metadata";main.append(v)}else main.append(picture(m.id))})}else if(p.image){main.append(picture(p.id))}
main.append(actions);card.append(av,main);return card}
function openCompose(hint){$("text").placeholder=hint||"What's happening on Earth?";$("compose").hidden=false;$("text").focus()}
function resetReply(){parent=null;quoteId=null;$("compose").hidden=true}
async function start(){try{({name:me,admin}=await api("me"))}catch{$("auth").hidden=false;$("app").hidden=true;return}$("auth").hidden=true;$("app").hidden=false;$("text").value=store.get("draft:"+me);$("count").textContent=1000-$("text").value.length;await load()}
$("auth").onsubmit=run(async e=>{e.preventDefault();await api(e.submitter?.value||"login",{name:$("name").value,password:$("password").value,invite:$("invite").value});$("password").value="";await start()});
$("compose").onsubmit=run(async e=>{e.preventDefault();const btn=e.submitter;if(btn)btn.disabled=true;try{const files=[...$("photo").files];let media=[];if(files.length>4)throw new Error("Max 4 photos or 1 video");let hasVideo=files.some(f=>f.type.startsWith("video/"));if(hasVideo&&files.length>1)throw new Error("Video posts can have only 1 video");for(const f of files)media.push(await fileToMedia(f));if($("isStory").checked){if(!media.length)throw new Error("Story needs a photo or video");await api("story",{media:media[0],caption:$("text").value});}else{let poll=null;if($("isPoll").checked){poll={options:[$("p1").value,$("p2").value,$("p3").value,$("p4").value].filter(Boolean)};if(poll.options.length<2)throw new Error("Poll needs at least 2 options")}await api("post",{body:$("text").value,parent,quote_id:quoteId,media,poll})} }catch(err){if(err instanceof TypeError)throw new Error("No connection. Your text is saved, try again.");throw err}finally{if(btn)btn.disabled=false}
$("photo").value="";store.set("draft:"+me,"");$("text").value="";$("count").textContent=1000;$("isPoll").checked=false;$("isStory").checked=false;view=parent?"thread="+parent:"";resetReply();await load()});
$("text").oninput=()=>{$("count").textContent=1000-$("text").value.length;store.set("draft:"+me,$("text").value)};
$("isPoll").onchange=()=>{$("pollInputs").hidden=!$("isPoll").checked};
$("fab").onclick=()=>{resetReply();openCompose()};$("cancel").onclick=resetReply;
$("search").onsubmit=e=>{e.preventDefault();show("search="+encodeURIComponent($("term").value))};
const go=v=>()=>{resetReply();show(v())};$("home").onclick=$("nav-home").onclick=go(()=> "");$("following").onclick=go(()=>"following=1");$("exploreBtn").onclick=go(()=>"explore");$("reelsBtn").onclick=$("nav-reels").onclick=go(()=>"reels");
$("nav-search").onclick=go(()=>"search="+encodeURIComponent($("term").value));$("profile").onclick=go(()=>"user="+me);$("alerts").onclick=go(()=>"alerts");$("nav-dm").onclick=go(()=>"dm");
$("dmSend").onclick=run(async()=>{await api("send-message",{to:$("dmTo").value.replace("@",""),body:$("dmText").value});$("dmText").value="";await loadDMs()});
run(start)();</script></body></html>"""

def feed(con, me, q):
    where, args = ["1"], []
    if q.get("thread"):
        where, args = ["(p.id=? OR p.parent=?)"], [q["thread"]]*2
    elif q.get("user"):
        where, args = ["(u.name=? OR p.id IN (SELECT post_id FROM reposts r JOIN users x ON x.id=r.user_id WHERE x.name=?))"], [q["user"]]*2
    elif q.get("search"):
        s = q["search"]
        if s.startswith("#"):
            where, args = ["p.id IN (SELECT post_id FROM hashtags WHERE tag=?)"], [s[1:].lower()]
        elif s.startswith("@"):
            where, args = ["u.name=?"], [s[1:]]
        else:
            where, args = ["instr(lower(p.body), lower(?))>0"], [s]
    elif q.get("following"):
        where, args = ["""(p.user_id=? OR p.user_id IN (SELECT target FROM follows WHERE user_id=?)
            OR p.id IN (SELECT post_id FROM reposts WHERE user_id IN (SELECT target FROM follows WHERE user_id=?)))"""], [me]*3
    order = "p.id ASC" if q.get("thread") else "p.id DESC"
    sql = f"""SELECT p.id, p.body, p.parent, p.created, p.views, u.name,
      (SELECT COUNT(*) FROM likes WHERE post_id=p.id) likes,
      (SELECT COUNT(*) FROM reposts WHERE post_id=p.id) reposts,
      (SELECT COUNT(*) FROM posts c WHERE c.parent=p.id) replies,
      EXISTS(SELECT 1 FROM likes WHERE post_id=p.id AND user_id=?) liked,
      EXISTS(SELECT 1 FROM reposts WHERE post_id=p.id AND user_id=?) reposted,
      EXISTS(SELECT 1 FROM bookmarks WHERE post_id=p.id AND user_id=?) bookmarked,
      EXISTS(SELECT 1 FROM follows WHERE target=p.user_id AND user_id=?) following,
      p.user_id=? mine,
      EXISTS(SELECT 1 FROM images WHERE post_id=p.id) image,
      (SELECT body FROM posts WHERE id=p.quote_id) quote_body,
      (SELECT name FROM users WHERE id=(SELECT user_id FROM posts WHERE id=p.quote_id)) quote_name,
      (SELECT COUNT(*) FROM media WHERE post_id=p.id) media_count
      FROM posts p JOIN users u ON u.id=p.user_id WHERE {where[0]} AND p.user_id NOT IN (SELECT target FROM blocks WHERE user_id=? UNION SELECT user_id FROM blocks WHERE target=?) ORDER BY {order} LIMIT 100"""
    rows = [dict(r) for r in con.execute(sql, [me]*4 + args + [me, me])]
    for r in rows:
        r["media"] = [dict(x) for x in con.execute("SELECT id, kind, mime FROM media WHERE post_id=? ORDER BY ord", (r["id"],))]
        r["avatar"] = bool(con.execute("SELECT 1 FROM users WHERE name=? AND avatar IS NOT NULL", (r["name"],)).fetchone())
        poll = con.execute("SELECT id FROM polls WHERE post_id=?", (r["id"],)).fetchone()
        if poll:
            opts = [dict(x) for x in con.execute("SELECT o.id, o.text, (SELECT COUNT(*) FROM poll_votes WHERE option_id=o.id) votes FROM poll_options o WHERE poll_id=?", (poll[0],))]
            voted = con.execute("SELECT option_id FROM poll_votes WHERE poll_id=? AND user_id=?", (poll[0], me)).fetchone()
            r["poll"] = {"id": poll[0], "options": opts, "voted": voted[0] if voted else None}
        # views increment for feed
        con.execute("UPDATE posts SET views=views+1 WHERE id=?", (r["id"],))
    return rows

def toggle(con, table, col, me, other):
    if con.execute(f"DELETE FROM {table} WHERE user_id=? AND {col}=?", (me, other)).rowcount == 0:
        con.execute(f"INSERT INTO {table}(user_id,{col}) VALUES(?,?)", (me, other))

def blocked(con, a, b):
    return con.execute("SELECT 1 FROM blocks WHERE (user_id=? AND target=?) OR (user_id=? AND target=?)", (a, b, b, a)).fetchone()

def notify(con, user, actor, kind, post=0):
    if user != actor and not blocked(con, user, actor):
        con.execute("INSERT OR IGNORE INTO notes(user_id,actor,kind,post_id) VALUES(?,?,?,?)", (user, actor, kind, post))

def remove_post(con, pid):
    for t in ("likes", "reposts", "reports", "images", "notes", "bookmarks"):
        con.execute(f"DELETE FROM {t} WHERE post_id=?", (pid,))
    con.execute("DELETE FROM poll_votes WHERE poll_id IN (SELECT id FROM polls WHERE post_id=?)", (pid,))
    con.execute("DELETE FROM poll_options WHERE poll_id IN (SELECT id FROM polls WHERE post_id=?)", (pid,))
    con.execute("DELETE FROM polls WHERE post_id=?", (pid,))
    con.execute("DELETE FROM media WHERE post_id=?", (pid,))
    con.execute("DELETE FROM hashtags WHERE post_id=?", (pid,))
    con.execute("DELETE FROM posts WHERE id=?", (pid,))

def api(con, method, path, q, data, token):
    row = con.execute("SELECT u.id, u.name FROM sessions s JOIN users u ON u.id=s.user_id WHERE token=?", (token,)).fetchone()
    if method == "POST" and path in ("/api/signup", "/api/login"):
        name, pw = str(data.get("name", "")).strip(), str(data.get("password", ""))
        if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", name):
            raise Error("Username: 3-20 letters, numbers or _")
        if len(pw) < 8:
            raise Error("Password needs at least 8 characters")
        limit(("auth", name.lower()), 10, 600)
        if path == "/api/signup":
            if INVITE and str(data.get("invite", "")).strip() != INVITE:
                raise Error("Wrong invite code. Ask a member for the code.")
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
        if not u: raise Error("User not found", 404)
        one = lambda sql, *a: con.execute(sql, a).fetchone()
        bio = one("SELECT bio FROM bios WHERE user_id=?", u["id"])
        return {"name": u["name"], "bio": bio[0] if bio else "", "followers": one("SELECT COUNT(*) FROM follows WHERE target=?", u["id"])[0], "follows": one("SELECT COUNT(*) FROM follows WHERE user_id=?", u["id"])[0], "posts": one("SELECT COUNT(*) FROM posts WHERE user_id=?", u["id"])[0], "blocked": bool(one("SELECT 1 FROM blocks WHERE user_id=? AND target=?", me, u["id"])), "avatar": bool(one("SELECT 1 FROM users WHERE id=? AND avatar IS NOT NULL", u["id"]))}, None
    if method == "GET" and path == "/api/notes":
        return [dict(r) for r in con.execute("""SELECT u.name, n.kind, n.post_id FROM notes n JOIN users u ON u.id=n.actor WHERE n.user_id=? ORDER BY n.id DESC LIMIT 50""", (me,))], None
    if method == "GET" and path == "/api/reports":
        if not admin: raise Error("Admins only", 403)
        return [dict(r) for r in con.execute("""SELECT p.id, p.body, u.name, COUNT(*) count FROM reports r JOIN posts p ON p.id=r.post_id JOIN users u ON u.id=p.user_id GROUP BY p.id ORDER BY count DESC""")], None
    if method == "GET" and path == "/api/posts":
        return feed(con, me, q), None
    if method == "GET" and path == "/api/explore":
        rows = [dict(r) for r in con.execute("SELECT p.id, (SELECT id FROM media WHERE post_id=p.id ORDER BY ord LIMIT 1) first_media, (SELECT COUNT(*) FROM media WHERE post_id=p.id) media_count FROM posts p ORDER BY p.views DESC LIMIT 60")]
        return rows, None
    if method == "GET" and path == "/api/reels":
        # only posts with video
        fake_q = {"thread": None}
        all_posts = feed(con, me, {})
        reels = [p for p in all_posts if any(m["kind"]=="video" for m in p["media"])]
        return reels[:30], None
    if method == "GET" and path == "/api/stories":
        now = int(time.time())
        con.execute("DELETE FROM stories WHERE expires<?", (now,))
        return [dict(r) for r in con.execute("SELECT s.id, s.caption, u.name FROM stories s JOIN users u ON u.id=s.user_id WHERE s.expires>? ORDER BY s.id DESC LIMIT 50", (now,))], None
    if method == "GET" and path == "/api/messages":
        rows = [dict(r) for r in con.execute("SELECT m.body, m.created, a.name sender, b.name receiver FROM messages m JOIN users a ON a.id=m.sender JOIN users b ON b.id=m.receiver WHERE m.sender=? OR m.receiver=? ORDER BY m.id ASC LIMIT 100", (me, me))]
        return rows, None
    if method == "GET" and path == "/api/trending":
        return [dict(r) for r in con.execute("SELECT tag, COUNT(*) c FROM hashtags GROUP BY tag ORDER BY c DESC LIMIT 20")], None
    if method != "POST":
        raise Error("Not found", 404)
    if path == "/api/logout":
        con.execute("DELETE FROM sessions WHERE token=?", (token,))
        return {"ok": True}, ""
    pid = data.get("id")
    def post_owner():
        p = con.execute("SELECT user_id FROM posts WHERE id=?", (pid,)).fetchone()
        if not p or blocked(con, me, p[0]): raise Error("Post not found", 404)
        return p[0]
    def other_user():
        u = con.execute("SELECT id FROM users WHERE name=?", (str(data.get("name", "")),)).fetchone()
        if not u or u[0] == me: raise Error("Not possible for that user")
        return u[0]
    if path == "/api/post":
        limit(("post", me), 20, 600)
        body, parent = str(data.get("body", "")).strip(), data.get("parent")
        quote_id = data.get("quote_id")
        media = data.get("media") or []
        poll = data.get("poll")
        if len(body) > 1000 or not (body or media):
            raise Error("Write something (1000 chars) or add a photo/video")
        if len(media) > 4: raise Error("Max 4 photos or 1 video")
        if any(m.get("kind")=="video" for m in media) and len(media)>1: raise Error("Video posts can have only 1 video")
        if parent is not None:
            owner = post_owner()
        new = con.execute("INSERT INTO posts(user_id,body,parent,quote_id) VALUES(?,?,?,?)", (me, body, parent, quote_id)).lastrowid
        for i, m in enumerate(media):
            try:
                raw = base64.b64decode(str(m.get("data","")).split(",",1)[-1], validate=True)
            except: raise Error("Bad media")
            if m.get("kind")=="image":
                if not raw.startswith(b"\xff\xd8\xff") or len(raw)>600_000: raise Error("Photo must be JPEG under 600KB")
            if m.get("kind")=="video":
                if len(raw)>10_000_000: raise Error("Video must be under 10MB")
            con.execute("INSERT INTO media(post_id,kind,mime,data,ord) VALUES(?,?,?,?,?)", (new, m.get("kind"), m.get("mime",""), raw, i))
            # also keep old images table for backwards compat if single image
            if len(media)==1 and m.get("kind")=="image":
                con.execute("INSERT OR REPLACE INTO images VALUES(?,?)", (new, raw))
        tags, mentions = extract_tags(body)
        for t in tags: con.execute("INSERT INTO hashtags VALUES(?,?)", (t, new))
        for mn in mentions:
            u2 = con.execute("SELECT id FROM users WHERE name=? COLLATE NOCASE", (mn,)).fetchone()
            if u2: notify(con, u2[0], me, "mentioned you", new)
        if poll and poll.get("options"):
            poll_id = con.execute("INSERT INTO polls(post_id,question) VALUES(?,?)", (new, "Poll")).lastrowid
            for opt in poll["options"][:4]:
                con.execute("INSERT INTO poll_options(poll_id,text) VALUES(?,?)", (poll_id, str(opt)[:100]))
        if parent is not None: notify(con, owner, me, "replied to you", new)
        if quote_id: 
            qo = con.execute("SELECT user_id FROM posts WHERE id=?", (quote_id,)).fetchone()
            if qo: notify(con, qo[0], me, "quoted you", new)
        return {"ok": True, "id": new}, None
    elif path == "/api/story":
        m = data.get("media")
        if not m: raise Error("Story needs media")
        raw = base64.b64decode(str(m.get("data","")).split(",",1)[-1], validate=True)
        now = int(time.time())
        con.execute("INSERT INTO stories(user_id,kind,mime,data,caption,created,expires) VALUES(?,?,?,?,?,?,?)", (me, m.get("kind"), m.get("mime",""), raw, str(data.get("caption",""))[:200], now, now+86400))
        return {"ok": True}, None
    elif path == "/api/avatar":
        img = data.get("image")
        if not img: raise Error("No photo")
        raw = base64.b64decode(str(img).split(",",1)[-1], validate=True)
        if len(raw)>600_000: raise Error("Profile photo too large")
        con.execute("UPDATE users SET avatar=? WHERE id=?", (raw, me))
        return {"ok": True}, None
    elif path == "/api/send-message":
        to_name = str(data.get("to","")).strip()
        body = str(data.get("body","")).strip()
        if not body or len(body)>1000: raise Error("Message 1-1000 chars")
        u = con.execute("SELECT id FROM users WHERE name=? COLLATE NOCASE", (to_name,)).fetchone()
        if not u: raise Error("User not found")
        if blocked(con, me, u[0]): raise Error("Blocked")
        con.execute("INSERT INTO messages(sender,receiver,body) VALUES(?,?,?)", (me, u[0], body))
        notify(con, u[0], me, "sent you a message", 0)
        return {"ok": True}, None
    elif path == "/api/vote":
        poll_id = data.get("poll_id"); opt = data.get("option_id")
        con.execute("INSERT OR REPLACE INTO poll_votes(user_id,poll_id,option_id) VALUES(?,?,?)", (me, poll_id, opt))
        return {"ok": True}, None
    elif path in ("/api/like", "/api/repost", "/api/bookmark"):
        owner = post_owner()
        table = {"like":"likes","repost":"reposts","bookmark":"bookmarks"}[path[5:]]
        toggle(con, table, "post_id", me, pid)
        if path != "/api/bookmark": notify(con, owner, me, "liked your post" if path=="/api/like" else "reposted you", pid)
    elif path == "/api/follow":
        other = other_user()
        if blocked(con, me, other): raise Error("Not possible for that user")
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
        if len(bio) > 160: raise Error("Bio is 160 characters at most")
        con.execute("INSERT OR REPLACE INTO bios VALUES(?,?)", (me, bio))
    elif path == "/api/edit":
        p = con.execute("SELECT user_id, created FROM posts WHERE id=?", (pid,)).fetchone()
        if not p or p[0] != me: raise Error("Not your post", 403)
        body = str(data.get("body","")).strip()
        if len(body)>1000: raise Error("Too long")
        con.execute("UPDATE posts SET body=?, edited_at=? WHERE id=?", (body, time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), pid))
        con.execute("DELETE FROM hashtags WHERE post_id=?", (pid,))
        tags,_ = extract_tags(body)
        for t in tags: con.execute("INSERT INTO hashtags VALUES(?,?)", (t, pid))
    elif path == "/api/delete":
        p = con.execute("SELECT user_id FROM posts WHERE id=?", (pid,)).fetchone()
        if not p or (p[0] != me and not admin): raise Error("Not your post", 403)
        remove_post(con, pid)
    elif path == "/api/delete-account":
        u = con.execute("SELECT * FROM users WHERE id=?", (me,)).fetchone()
        limit(("delete", me), 5, 600)
        if not hmac.compare_digest(u["pw"], hash_pw(str(data.get("password", "")), u["salt"])):
            raise Error("Wrong password", 403)
        for p in con.execute("SELECT id FROM posts WHERE user_id=?", (me,)).fetchall(): remove_post(con, p[0])
        for t in ("follows", "blocks"): con.execute(f"DELETE FROM {t} WHERE user_id=? OR target=?", (me, me))
        con.execute("DELETE FROM notes WHERE user_id=? OR actor=?", (me, me))
        con.execute("DELETE FROM stories WHERE user_id=?", (me,))
        con.execute("DELETE FROM messages WHERE sender=? OR receiver=?", (me, me))
        for t in ("likes", "reposts", "reports", "bios", "sessions", "bookmarks", "poll_votes"): con.execute(f"DELETE FROM {t} WHERE user_id=?", (me,))
        con.execute("DELETE FROM users WHERE id=?", (me,))
        return {"ok": True}, ""
    else:
        raise Error("Not found", 404)
    return {"ok": True}, None

class Handler(BaseHTTPRequestHandler):
    timeout = 30
    def send(self, code, body, ctype="application/json", cookie=None):
        self.send_response(code); self.send_header("Content-Type", ctype + "; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.send_header("X-Content-Type-Options", "nosniff")
        if cookie is not None:
            age = 0 if cookie == "" else 2592000
            self.send_header("Set-Cookie", f"s={cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age={age}" + ("; Secure" if HTTPS else ""))
        self.end_headers(); self.wfile.write(body)
    def handle_request(self, method):
        url = urlparse(self.path)
        if method == "GET" and url.path == "/":
            return self.send(200, PAGE.encode(), "text/html")
        m = re.fullmatch(r"/media/(\d{1,12})", url.path)
        if method == "GET" and m:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("s")
            con = db(); row = con.execute("""SELECT data, mime FROM media WHERE id=? AND EXISTS(SELECT 1 FROM sessions WHERE token=?)""", (m[1], cookie.value if cookie else "")).fetchone(); con.close()
            return self.send(200, row[0], row[1] or "image/jpeg") if row else self.send(404, b"{}")
        img = re.fullmatch(r"/img/(\d{1,12})", url.path)
        if method == "GET" and img:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("s")
            con = db(); row = con.execute("""SELECT data FROM images WHERE post_id=? AND EXISTS(SELECT 1 FROM sessions WHERE token=?)""", (img[1], cookie.value if cookie else "")).fetchone(); con.close()
            return self.send(200, row[0], "image/jpeg") if row else self.send(404, b"{}")
        av = re.fullmatch(r"/avatar/([A-Za-z0-9_]{3,20})", url.path)
        if method == "GET" and av:
            con = db(); row = con.execute("SELECT avatar FROM users WHERE name=? COLLATE NOCASE", (av[1],)).fetchone(); con.close()
            return self.send(200, row[0], "image/jpeg") if row and row[0] else self.send(404, b"{}")
        try:
            data = {}
            if method == "POST":
                if self.headers.get("Content-Type") != "application/json": raise Error("JSON only", 415)
                size = int(self.headers.get("Content-Length", 0))
                if not 0 <= size <= MAX_JSON: raise Error("Request too large", 413)
                data = json.loads(self.rfile.read(size) or b"{}")
                if not isinstance(data, dict): raise Error("Bad request")
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("s")
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            con = db()
            try:
                with con: result, new = api(con, method, url.path, q, data, cookie.value if cookie else "")
            finally: con.close()
            self.send(200, json.dumps(result).encode(), cookie=new)
        except Error as e: self.send(e.code, json.dumps({"error": e.msg}).encode())
        except (ValueError, OverflowError): self.send(400, b'{"error":"Bad request"}')
    def do_GET(self): self.handle_request("GET")
    def do_POST(self): self.handle_request("POST")

with db() as c: c.executescript(SCHEMA)
if __name__ == "__main__":
    print("Earth V2 running at http://localhost:" + os.environ.get("PORT", "8000"))
    host, port = os.environ.get("EARTH_HOST", "0.0.0.0"), int(os.environ.get("PORT", 8000))
    ThreadingHTTPServer((host, port), Handler).serve_forever()
    
