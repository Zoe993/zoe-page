const encoder = new TextEncoder();
const TTL = 86400;
const COOKIE = '__Host-zoe_session';
const SESSION_VERSION = '3'; // 轮换此值使全部旧会话失效；cookie为会话级，关浏览器即失效，每次重新访问都要输口令（2026-12-22 Zoe定）
const form = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="Zoe 的个人模块聚合页：多个来源每日拉取转换并融合，朋友间小范围使用。"><title>模块聚合 — zoe.loc.cc</title><style>body{margin:0;background:#111827;color:#f9fafb;font:16px/1.7 system-ui}main{max-width:680px;margin:0 auto;padding:48px 24px}h1{font-size:32px;margin:0 0 8px}.sub{color:#fbbf24;font-weight:600}p{color:#cbd5e1}section{background:#1f2937;border-radius:18px;padding:28px;margin-top:28px}input,button{box-sizing:border-box;width:100%;padding:14px;margin-top:14px;border-radius:10px;border:1px solid #475569;font:inherit}button{background:#2563eb;color:white;border:0}.error{color:#fca5a5}footer{color:#64748b;font-size:14px;margin-top:40px}</style><main><h1>模块聚合</h1><p class="sub">此页内容仅朋友间小范围使用，禁止分享传播。</p><p>这里是 Zoe 维护的代理模块聚合页。多个来源每日自动拉取、转换并融合：同类模块融合所有来源，只并入验证通过的规则，说明中标注融合来源，卡片标注来源。支持 Surge、Stash、Loon、Quantumult X、Shadowrocket、Egern 等软件的一键导入，并提供整套 Surge 懒人配置。</p><p>模块列表仅对受邀朋友开放，请输入口令进入。获取口令请联系 <a href="https://t.me/Zoe93Bot" style="color:#60a5fa">@Zoe93Bot</a></p><section><h2>访问验证</h2>ERROR<form action="/__auth/login" method="post"><input type="hidden" name="csrf" value="FORM_TOKEN"><input type="password" name="password" placeholder="访问口令" autocomplete="current-password" required maxlength="256"><button>进入网站</button></form></section><footer>zoe.loc.cc · 每日自动同步 · 今日访问 <span id="visitors">…</span> 人</footer><script>async function v(){try{const r=await fetch('/__visitors');const d=await r.json();document.getElementById('visitors').textContent=d.count}catch(e){}}v();setInterval(v,30000)</script></main></html>`;
function headers(extra = {}) { return {'Cache-Control':'private, no-store', 'Content-Type':'text/html; charset=utf-8','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'", ...extra}; }
async function sign(secret, text) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
  const signature = new Uint8Array(await crypto.subtle.sign('HMAC',key,encoder.encode(text)));
  return Array.from(signature,b=>b.toString(16).padStart(2,'0')).join('');
}
function equal(a,b) { if (a.length !== b.length) return false; let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0; }
async function page(env,origin,error=false,status=200) {
  const expiry=String(Math.floor(Date.now()/1000)+900);
  const csrf=expiry+'.'+await sign(env.AUTH_SECRET,'form|'+origin+'|'+expiry);
  return new Response(form.replace('ERROR',error?'<p class="error">口令不正确，请重试</p>':'').replace('FORM_TOKEN',csrf),{status,headers:headers()});
}
export async function onRequest({request,env,next}) {
  if (!env.SITE_PASSWORD || !env.AUTH_SECRET) return new Response('访问验证暂不可用，请稍后重试',{status:503,headers:headers()});
  const url=new URL(request.url);
  if (url.pathname==='/__auth/login' && request.method==='POST') {
    const origin=request.headers.get('Origin');
    if (origin && origin !== 'null' && origin !== url.origin) return new Response('Forbidden',{status:403,headers:headers()});
    const type=request.headers.get('Content-Type')||'';
    if (!type.startsWith('application/x-www-form-urlencoded') || Number(request.headers.get('Content-Length')||0)>2048) return page(env,url.origin,true,400);
    const body=await request.text(); if(body.length>2048) return page(env,url.origin,true,400);
    const params=new URLSearchParams(body);
    const csrf=(params.get('csrf')||'').match(/^(\d+)\.([a-f0-9]{64})$/);
    const now=Math.floor(Date.now()/1000);
    if (!csrf || Number(csrf[1])<=now || Number(csrf[1])>now+900 || !equal(csrf[2],await sign(env.AUTH_SECRET,'form|'+url.origin+'|'+csrf[1]))) return page(env,url.origin,true,400);
    const password=params.get('password')||'';
    if (!equal(await sign(env.AUTH_SECRET,password.toLowerCase()),await sign(env.AUTH_SECRET,env.SITE_PASSWORD.toLowerCase()))) return page(env,url.origin,true,401);
    const expires=String(Math.floor(Date.now()/1000)+TTL);
    const token=expires+'.'+await sign(env.AUTH_SECRET,SESSION_VERSION+'|'+expires+'|'+env.SITE_PASSWORD);
    return new Response(null,{status:303,headers:headers({'Location':'/','Set-Cookie':COOKIE+'='+token+'; Path=/; HttpOnly; Secure; SameSite=Strict'})});
  }
  const match=(request.headers.get('Cookie')||'').match(/(?:^|;\s*)__Host-zoe_session=(\d+)\.([a-f0-9]{64})(?:;|$)/);
  const now=Math.floor(Date.now()/1000);
  if (match && Number(match[1])>now && Number(match[1])<=now+TTL && equal(match[2],await sign(env.AUTH_SECRET,SESSION_VERSION+'|'+match[1]+'|'+env.SITE_PASSWORD))) {
    const response=await next();const result=new Response(response.body,response);result.headers.set('Cache-Control','private, no-store');return result;
  }
  if (request.method==='GET' || request.method==='HEAD') return page(env,url.origin);
  return new Response('Authentication required',{status:401,headers:headers()});
}
