/* ShadowTrace backend: a Cloudflare Worker in front of a D1 (SQLite) database.
   Static files in /public are served by Cloudflare directly; this code only handles /api/*.

   GET    /api/health          public   liveness check
   GET    /api/fleet           public   hosts + events + triage status (read from a cached snapshot)
   POST   /api/scans           INGEST   an endpoint agent uploads a scan
   POST   /api/triage          ADMIN    set the status of a detection
   DELETE /api/hosts/<name>    ADMIN    remove an endpoint and its events                              */

const dayMs=864e5;
const maxBodyBytes=256*1024,maxEventsPerScan=1000,maxHosts=50,retentionDays=30;
const eventTypes=['process','net','dlp','listener','mcp','secret','file','sensor','posture'];
const triageStatuses=['open','ack','resolved','falsePositive'];
const securityHeaders={'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','referrer-policy':'no-referrer'};

const json=(obj,status=200,extra={})=>new Response(JSON.stringify(obj),{status,headers:{...securityHeaders,...extra}});

export default{
  async fetch(request,env){
    const url=new URL(request.url);
    if(!url.pathname.startsWith('/api/'))return env.ASSETS.fetch(request);
    try{
      return await route(request,env,url);
    }catch(err){
      console.error(err); // details go to the Worker log, never to the caller
      return json({error:'internal error'},500);
    }
  }
};

async function route(request,env,url){
  const now=Date.now(),path=url.pathname,method=request.method;
  const ip=request.headers.get('cf-connecting-ip')||'local';
  if(path==='/api/health')return json({ok:true,time:now});

  if(path==='/api/fleet'){
    if(method!=='GET')return json({error:'method not allowed'},405,{allow:'GET'});
    if(!await rateLimit(env,ip,'read',120,now))return tooMany();
    const row=await env.DB.prepare('SELECT v FROM kv WHERE k=\'fleet\'').first();
    const body=row?row.v:await rebuildSnapshot(env,now);
    return new Response(body,{headers:securityHeaders});
  }

  if(path==='/api/scans'){
    if(method!=='POST')return json({error:'method not allowed'},405,{allow:'POST'});
    if(!await rateLimit(env,ip,'scan',10,now))return tooMany();
    const denied=await requireKey(request,env.INGEST_KEY);if(denied)return denied;
    return handleScan(request,env,now);
  }

  if(path==='/api/triage'){
    if(method!=='POST')return json({error:'method not allowed'},405,{allow:'POST'});
    if(!await rateLimit(env,ip,'admin',30,now))return tooMany();
    const denied=await requireKey(request,env.ADMIN_KEY);if(denied)return denied;
    const body=await readJson(request);
    if(!body||typeof body.key!=='string'||body.key.length<3||body.key.length>400||!triageStatuses.includes(body.status))return json({error:'invalid triage request'},400);
    if(body.status==='open')await env.DB.prepare('DELETE FROM triage WHERE detKey=?1').bind(body.key).run();
    else await env.DB.prepare('INSERT INTO triage(detKey,status,updated) VALUES(?1,?2,?3) ON CONFLICT(detKey) DO UPDATE SET status=?2,updated=?3').bind(body.key,body.status,now).run();
    await rebuildSnapshot(env,now);
    return json({ok:true});
  }

  if(path.startsWith('/api/hosts/')){
    if(method!=='DELETE')return json({error:'method not allowed'},405,{allow:'DELETE'});
    if(!await rateLimit(env,ip,'admin',30,now))return tooMany();
    const denied=await requireKey(request,env.ADMIN_KEY);if(denied)return denied;
    const name=decodeURIComponent(path.slice('/api/hosts/'.length));
    if(!/^[A-Za-z0-9._-]{1,64}$/.test(name))return json({error:'invalid host name'},400);
    await env.DB.batch([
      env.DB.prepare('DELETE FROM events WHERE host=?1').bind(name),
      env.DB.prepare('DELETE FROM triage WHERE detKey LIKE ?1').bind('%|'+name+'|%'),
      env.DB.prepare('DELETE FROM hosts WHERE name=?1').bind(name)]);
    await rebuildSnapshot(env,now);
    return json({ok:true});
  }
  return json({error:'not found'},404);
}

const tooMany=()=>json({error:'rate limit exceeded, retry in a minute'},429,{'retry-after':'60'});

/* Fixed-window rate limit: one counter per route + IP + minute, kept in D1.
   The upsert is a single atomic statement, so concurrent requests cannot both slip under the limit. */
async function rateLimit(env,ip,routeName,limit,now){
  const bucket=routeName+'|'+ip+'|'+Math.floor(now/60000);
  const row=await env.DB.prepare('INSERT INTO rate(bucket,n,exp) VALUES(?1,1,?2) ON CONFLICT(bucket) DO UPDATE SET n=n+1 RETURNING n').bind(bucket,now+120000).first();
  if(Math.random()<.02)await env.DB.prepare('DELETE FROM rate WHERE exp<?1').bind(now).run();
  return row.n<=limit;
}

/* Bearer-token check. Fails closed (503) if the secret was never configured.
   Both values are hashed first so the comparison is constant-time and length-independent. */
async function requireKey(request,expected){
  if(!expected||expected.length<16)return json({error:'server key not configured'},503);
  const header=request.headers.get('authorization')||'';
  const given=header.startsWith('Bearer ')?header.slice(7):'';
  if(!given||!await safeEqual(given,expected))return json({error:'unauthorized'},401,{'www-authenticate':'Bearer'});
  return null;
}
async function safeEqual(a,b){
  const enc=new TextEncoder();
  const [ha,hb]=await Promise.all([crypto.subtle.digest('SHA-256',enc.encode(a)),crypto.subtle.digest('SHA-256',enc.encode(b))]);
  const x=new Uint8Array(ha),y=new Uint8Array(hb);
  let diff=0;
  for(let i=0;i<x.length;i++)diff|=x[i]^y[i];
  return diff===0;
}

// Read a JSON body with a hard size cap. Returns null for anything oversized or malformed.
async function readJson(request){
  if(!(request.headers.get('content-type')||'').includes('application/json'))return null;
  if(Number(request.headers.get('content-length')||0)>maxBodyBytes)return null;
  const text=await request.text();
  if(text.length>maxBodyBytes)return null;
  try{return JSON.parse(text);}catch{return null;}
}

// Keep only known fields of known types, with length caps. Unknown fields are dropped, not stored.
function sanitizeEvent(e){
  if(!e||typeof e!=='object'||!eventTypes.includes(e.type))return null;
  const str=(v,n)=>String(v==null?'':v).slice(0,n);
  const list=v=>Array.isArray(v)?v.slice(0,10).map(c=>str(c,32)):[];
  const out={type:e.type};
  if(e.type==='process')Object.assign(out,{proc:str(e.proc,64),parent:str(e.parent,64),cmd:str(e.cmd,300)});
  else if(e.type==='net')Object.assign(out,{domain:str(e.domain,128),bytesOut:Math.max(0,Number(e.bytesOut)||0)});
  else if(e.type==='dlp')Object.assign(out,{domain:str(e.domain,128),classifiers:list(e.classifiers),action:str(e.action,16)});
  else if(e.type==='listener')Object.assign(out,{service:str(e.service,64),port:Math.max(0,Math.min(65535,Number(e.port)||0)),bind:str(e.bind,64)});
  else if(e.type==='mcp')Object.assign(out,{server:str(e.server,64),command:str(e.command,300),caps:list(e.caps),pinned:e.pinned!==false});
  else if(e.type==='secret')Object.assign(out,{path:str(e.path,300),kind:str(e.kind,64)});
  else if(e.type==='file')Object.assign(out,{path:str(e.path,300),ext:str(e.ext,16),srcDomain:str(e.srcDomain,128)});
  else if(e.type==='sensor')Object.assign(out,{state:str(e.state,16)});
  else if(e.type==='posture')Object.assign(out,{check:str(e.check,32),state:str(e.state,16)});
  return out;
}

async function handleScan(request,env,now){
  const body=await readJson(request);
  if(!body)return json({error:'body must be JSON under '+maxBodyBytes+' bytes'},400);
  if(body.schema!=='shadowtrace/v1'||!Array.isArray(body.events))return json({error:'not a shadowtrace/v1 scan'},400);
  if(typeof body.host!=='string'||!/^[A-Za-z0-9._-]{1,64}$/.test(body.host))return json({error:'host must match [A-Za-z0-9._-]{1,64}'},400);
  if(body.events.length>maxEventsPerScan)return json({error:'too many events (max '+maxEventsPerScan+')'},400);
  const events=body.events.map(sanitizeEvent).filter(Boolean);
  const os=String(body.os||'unknown').slice(0,32);

  const existing=await env.DB.prepare('SELECT name FROM hosts WHERE name=?1').bind(body.host).first();
  if(!existing){
    const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM hosts').first();
    if(count.n>=maxHosts)return json({error:'host limit reached'},429);
  }
  // Timestamps come from the server clock; the client's clock is not trusted.
  // All events are inserted by ONE statement using json_each, and every value is a bound parameter (no SQL injection).
  await env.DB.batch([
    env.DB.prepare('INSERT INTO hosts(name,os,firstSeen,lastSeen,scans) VALUES(?1,?2,?3,?3,1) ON CONFLICT(name) DO UPDATE SET os=?2,lastSeen=?3,scans=scans+1').bind(body.host,os,now),
    env.DB.prepare('INSERT INTO events(host,ts,type,data) SELECT ?1,?2,json_extract(value,\'$.type\'),value FROM json_each(?3)').bind(body.host,now,JSON.stringify(events)),
    env.DB.prepare('DELETE FROM events WHERE ts<?1').bind(now-retentionDays*dayMs)]);
  await rebuildSnapshot(env,now);
  return json({ok:true,host:body.host,stored:events.length,dropped:body.events.length-events.length},201);
}

/* The dashboard reads one pre-built JSON row instead of scanning the events table on every page view.
   It is rebuilt only when something changes (scan upload, triage, delete), which keeps reads cheap and fast. */
async function rebuildSnapshot(env,now){
  const [hosts,events,triage]=await env.DB.batch([
    env.DB.prepare('SELECT name,os,firstSeen,lastSeen,scans FROM hosts ORDER BY lastSeen DESC LIMIT ?1').bind(maxHosts),
    env.DB.prepare('SELECT host,ts,data FROM events WHERE ts>?1 ORDER BY ts DESC LIMIT 2000').bind(now-14*dayMs),
    env.DB.prepare('SELECT detKey,status FROM triage ORDER BY updated DESC LIMIT 2000')]);
  const snapshot=JSON.stringify({
    generatedAt:now,
    hosts:hosts.results,
    events:events.results.map(r=>({...JSON.parse(r.data),host:r.host,ts:r.ts})),
    triage:Object.fromEntries(triage.results.map(r=>[r.detKey,r.status]))});
  await env.DB.prepare('INSERT INTO kv(k,v) VALUES(\'fleet\',?1) ON CONFLICT(k) DO UPDATE SET v=?1').bind(snapshot).run();
  return snapshot;
}
