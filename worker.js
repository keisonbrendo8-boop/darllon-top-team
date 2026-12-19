const COOKIE = "dtt_session";
const SESSION_SECONDS = 60 * 60 * 12;
function json(data, status = 200, headers = {}) { return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers } }); }
function cookieHeader(value, maxAge = SESSION_SECONDS) { return COOKIE + "=" + value + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + maxAge; }
function readCookie(request, name) { const raw = request.headers.get("Cookie") || ""; const item = raw.split(";").map(x => x.trim()).find(x => x.startsWith(name + "=")); return item ? item.slice(name.length + 1) : ""; }
function randomToken() { const bytes = crypto.getRandomValues(new Uint8Array(32)); return [...bytes].map(x => x.toString(16).padStart(2, "0")).join(""); }
async function sha256(value) { const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)); return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join(""); }
function sameOrigin(request) { const origin = request.headers.get("Origin"); return !origin || origin === new URL(request.url).origin; }
async function session(request, env) { const token = readCookie(request, COOKIE); if (!token) return null; const row = await env.DB.prepare("SELECT role, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ?").bind(await sha256(token), Math.floor(Date.now()/1000)).first(); return row ? { role: row.role } : null; }
async function adminCanUpdate(env, nextState) { const current = await env.DB.prepare("SELECT payload FROM app_state WHERE id = 1").first(); if (!current) return true; let before; try { before = JSON.parse(current.payload); } catch { return false; } const keep = (oldItems, newItems, key) => { const ids = new Set((newItems || []).map(x => String(x?.[key]))); return (oldItems || []).every(x => ids.has(String(x?.[key]))); }; return keep(before.students,nextState.students,"id") && keep(before.receipts,nextState.receipts,"code"); }
async function handle(request, env) {
 const url = new URL(request.url);
 if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);
 if (request.method === "OPTIONS") return new Response(null,{status:204,headers:{"allow":"GET, POST, PUT, OPTIONS"}});
 if (!sameOrigin(request)) return json({error:"Origem não autorizada."},403);
 if (url.pathname === "/api/login" && request.method === "POST") {
  const body = await request.json().catch(()=>null); const username = String(body?.username||"").trim().toLowerCase(); const password = String(body?.password||""); let role = null;
  if (username === "proprietario" && env.OWNER_PASSWORD && password === env.OWNER_PASSWORD) role = "owner";
  if (username === "administradora" && env.ADMIN_PASSWORD && password === env.ADMIN_PASSWORD) role = "admin";
  if (!role) return json({error:"Usuário ou senha inválidos."},401);
  const token = randomToken(), hash = await sha256(token), now = Math.floor(Date.now()/1000);
  await env.DB.prepare("INSERT INTO sessions (token_hash,role,expires_at,created_at) VALUES (?,?,?,?)").bind(hash,role,now+SESSION_SECONDS,now).run();
  return json({ok:true,role},200,{"set-cookie":cookieHeader(token)});
 }
 if (url.pathname === "/api/logout" && request.method === "POST") { const token=readCookie(request,COOKIE); if(token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run(); return json({ok:true},200,{"set-cookie":cookieHeader("",0)}); }
 const who = await session(request,env); if(!who) return json({error:"Sessão expirada. Entre novamente."},401);
 if(url.pathname === "/api/me" && request.method === "GET") return json({role:who.role});
 if(url.pathname === "/api/state" && request.method === "GET") { const row=await env.DB.prepare("SELECT payload,version,updated_at FROM app_state WHERE id=1").first(); if(!row) return json({state:null,version:0}); let state; try{state=JSON.parse(row.payload)}catch{return json({error:"Dados do banco inválidos."},500)} return json({state,version:row.version,updatedAt:row.updated_at}); }
 if(url.pathname === "/api/state" && request.method === "PUT") {
  const body=await request.json().catch(()=>null), nextState=body?.state, expectedVersion=Number(body?.version);
  if(!nextState || !Array.isArray(nextState.students) || !Array.isArray(nextState.receipts) || !Number.isInteger(expectedVersion) || expectedVersion<0) return json({error:"Formato de dados inválido."},400);
  if(who.role==="admin" && !(await adminCanUpdate(env,nextState))) return json({error:"A administradora não tem permissão para excluir alunos ou recibos."},403);
  const now=Math.floor(Date.now()/1000);
  if(expectedVersion===0){ const existing=await env.DB.prepare("SELECT version FROM app_state WHERE id=1").first(); if(existing) return json({error:"Os dados já existem. Atualize antes de salvar.",conflict:true,version:existing.version},409); await env.DB.prepare("INSERT INTO app_state(id,payload,version,updated_at) VALUES(1,?,1,?)").bind(JSON.stringify(nextState),now).run(); return json({ok:true,version:1}); }
  const result=await env.DB.prepare("UPDATE app_state SET payload=?,version=version+1,updated_at=? WHERE id=1 AND version=?").bind(JSON.stringify(nextState),now,expectedVersion).run();
  if(result.meta.changes===0){const existing=await env.DB.prepare("SELECT version FROM app_state WHERE id=1").first(); return json({error:"Os dados foram alterados em outro aparelho. Atualize antes de salvar.",conflict:true,version:existing?.version||0},409);}
  const saved=await env.DB.prepare("SELECT version FROM app_state WHERE id=1").first(); return json({ok:true,version:saved?.version||expectedVersion+1});
 }
 return json({error:"Rota não encontrada."},404);
}
export default { fetch: handle };