import express from "express";
import pg from "pg";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import http from "node:http";
import {WebSocketServer} from "ws";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import QRCode from "qrcode";
import path from "node:path";
import {fileURLToPath} from "node:url";

const {Pool}=pg, app=express(), server=http.createServer(app);
const __dirname=path.dirname(fileURLToPath(import.meta.url));
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL?{rejectUnauthorized:false}:false});
const OWNER_PASSWORD=process.env.OWNER_PASSWORD;
const MASTER_KEY=process.env.MASTER_KEY;
const SESSION_SECRET=process.env.SESSION_SECRET;
const DEVICE_COOKIE="phb_device";
const DEVICE_COOKIE_MAX_AGE=180*24*60*60;
if(!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
if(!OWNER_PASSWORD||OWNER_PASSWORD.length<12) throw new Error("OWNER_PASSWORD must be at least 12 characters");
if(!SESSION_SECRET||Buffer.byteLength(SESSION_SECRET)<32) throw new Error("SESSION_SECRET must be at least 32 bytes");

// Render generateValue secrets are base64-encoded 256-bit values. The legacy
// 64-character hexadecimal format remains accepted for existing deployments.
function parseMasterKey(value){
 const raw=String(value||"").trim();
 if(/^[0-9a-f]{64}$/i.test(raw))return Buffer.from(raw,"hex");
 const decoded=Buffer.from(raw,"base64");
 const canonical=decoded.toString("base64");
 if(decoded.length===32 && canonical.replace(/=+$/,'')===raw.replace(/=+$/,''))return decoded;
 throw new Error("MASTER_KEY must be 64 hex characters or a base64-encoded 32-byte key");
}
const MASTER_KEY_BYTES=parseMasterKey(MASTER_KEY);

app.set("trust proxy",1);
app.use(helmet({contentSecurityPolicy:{directives:{
 defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'","'unsafe-inline'"],
 connectSrc:["'self'","ws:","wss:"],imgSrc:["'self'","data:"],objectSrc:["'none'"],
 baseUri:["'self'"],frameAncestors:["'none'"]
}}}));
const allowedOrigins=(process.env.EXTENSION_ORIGINS||"").split(",").map(x=>x.trim()).filter(Boolean);
function isAllowedExtensionOrigin(origin){
 if(!origin)return false;
 if(allowedOrigins.includes(origin))return true;
 return process.env.NODE_ENV!=="production" && (origin.startsWith("http://localhost:") || origin.startsWith("https://localhost:"));
}
function requireExtensionOrigin(req,res,next){
 if(!isAllowedExtensionOrigin(req.headers.origin))return res.status(403).json({error:"extension_origin_not_allowed"});
 next();
}
app.use((req,res,next)=>{
 const origin=req.headers.origin;
 if(isAllowedExtensionOrigin(origin)){
   res.setHeader("Access-Control-Allow-Origin",origin);
   res.setHeader("Vary","Origin");
   res.setHeader("Access-Control-Allow-Credentials","true");
   res.setHeader("Access-Control-Allow-Headers","Authorization, Content-Type");
   res.setHeader("Access-Control-Allow-Methods","GET, POST, DELETE, OPTIONS");
 }
 if(req.method==="OPTIONS") return res.sendStatus(204);
 next();
});
app.use(express.json({limit:"512kb"}));
app.use(rateLimit({windowMs:60_000,limit:120,standardHeaders:true,legacyHeaders:false}));
app.use(express.static(path.join(__dirname,"../public"),{setHeaders(res,filePath){
 if(/\.(?:html|js)$/i.test(filePath))res.setHeader("Cache-Control","no-store, no-cache, must-revalidate, proxy-revalidate");
}}));

await pool.query(`
CREATE TABLE IF NOT EXISTS admin_users(id SERIAL PRIMARY KEY, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices(device_id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW(), last_seen_at TIMESTAMPTZ, revoked BOOLEAN DEFAULT FALSE);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS pairing_requests(
 request_id UUID PRIMARY KEY, secret_hash TEXT NOT NULL, device_id TEXT NOT NULL,
 name TEXT NOT NULL, server_url TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
 approved_at TIMESTAMPTZ, consumed_at TIMESTAMPTZ, created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pairing_requests_expiry ON pairing_requests(expires_at);
CREATE TABLE IF NOT EXISTS pair_codes(code_hash TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL);
CREATE TABLE IF NOT EXISTS records(record_id UUID PRIMARY KEY, device_id TEXT NOT NULL, encrypted BYTEA NOT NULL, iv BYTEA NOT NULL, visited_at TIMESTAMPTZ NOT NULL, received_at TIMESTAMPTZ DEFAULT NOW());
CREATE TABLE IF NOT EXISTS audit_logs(id BIGSERIAL PRIMARY KEY, action TEXT NOT NULL, detail JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ DEFAULT NOW());
CREATE INDEX IF NOT EXISTS idx_records_visited_at ON records(visited_at DESC);
CREATE INDEX IF NOT EXISTS idx_records_device_visited_at ON records(device_id, visited_at DESC);
`);
const adminExists=await pool.query("SELECT id FROM admin_users LIMIT 1");
if(!adminExists.rowCount && OWNER_PASSWORD){
 const hash=await bcrypt.hash(OWNER_PASSWORD,12);
 await pool.query("INSERT INTO admin_users(password_hash) VALUES($1)",[hash]);
}

const b64u=b=>Buffer.from(b).toString("base64url");
function sign(payload,ttl=3600){
 const body=b64u(JSON.stringify({...payload,exp:Date.now()+ttl*1000}));
 const sig=crypto.createHmac("sha256",SESSION_SECRET||"unset").update(body).digest("base64url");
 return body+"."+sig;
}
function verify(token){
 try{
  const [body,sig]=String(token||"").split(".");
  if(!body||!sig)return null;
  const expected=crypto.createHmac("sha256",SESSION_SECRET||"unset").update(body).digest();
  const actual=Buffer.from(sig,"base64url");
  if(actual.length!==expected.length||!crypto.timingSafeEqual(actual,expected))return null;
  const p=JSON.parse(Buffer.from(body,"base64url").toString());
  return p.exp>Date.now()?p:null;
 }catch{return null;}
}
function bearer(req){return (req.headers.authorization||"").replace(/^Bearer\s+/i,"");}
function cookies(req){
 const out={};
 for(const part of String(req.headers.cookie||"").split(";")){
  const index=part.indexOf("=");if(index<0)continue;
  const key=part.slice(0,index).trim();
  try{out[key]=decodeURIComponent(part.slice(index+1).trim());}catch{}
 }
 return out;
}
function setDeviceCookie(res,token){
 // The service is intended to run behind Render's HTTPS proxy.
 res.setHeader("Set-Cookie",`${DEVICE_COOKIE}=${encodeURIComponent(token)}; Max-Age=${DEVICE_COOKIE_MAX_AGE}; Path=/; HttpOnly; Secure; SameSite=None`);
}
function clearDeviceCookie(res){
 res.setHeader("Set-Cookie",`${DEVICE_COOKIE}=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=None`);
}
function admin(req,res,next){
 const p=verify(bearer(req));if(!p||p.role!=="admin")return res.status(401).json({error:"unauthorized"});
 req.auth=p;next();
}
async function device(req,res,next){
 try{
  if(!isAllowedExtensionOrigin(req.headers.origin))return res.status(403).json({error:"extension_origin_not_allowed"});
  const token=cookies(req)[DEVICE_COOKIE]||"";
  if(!token)return res.status(401).json({error:"device_cookie_required"});
  const hash=crypto.createHash("sha256").update(token).digest("hex");
  const q=await pool.query("SELECT device_id FROM devices WHERE token_hash=$1 AND revoked=false",[hash]);
  if(!q.rowCount)return res.status(401).json({error:"invalid_device_cookie"});
  req.deviceId=q.rows[0].device_id;
  await pool.query("UPDATE devices SET last_seen_at=NOW() WHERE device_id=$1",[req.deviceId]);
  next();
 }catch(e){next(e);}
}
function encryptRecord(record){
 const key=MASTER_KEY_BYTES;
 const iv=crypto.randomBytes(12), cipher=crypto.createCipheriv("aes-256-gcm",key,iv);
 const data=Buffer.concat([cipher.update(JSON.stringify(record)),cipher.final(),cipher.getAuthTag()]);
 return {iv,data};
}
function decryptRecord(row){
 const key=MASTER_KEY_BYTES;
 const blob=Buffer.from(row.encrypted), tag=blob.subarray(blob.length-16), data=blob.subarray(0,-16);
 const decipher=crypto.createDecipheriv("aes-256-gcm",key,Buffer.from(row.iv));
 decipher.setAuthTag(tag);
 return JSON.parse(Buffer.concat([decipher.update(data),decipher.final()]).toString());
}

// Short-lived, single-use tickets keep long-lived admin/device credentials out of WebSocket URLs.
const wsTickets=new Map();
function issueWsTicket(identity){
 for(const [k,v] of wsTickets)if(v.expiresAt<Date.now())wsTickets.delete(k);
 const ticket=crypto.randomBytes(32).toString("base64url");
 wsTickets.set(ticket,{...identity,expiresAt:Date.now()+30_000});
 if(wsTickets.size>5000){for(const [k,v] of wsTickets)if(v.expiresAt<Date.now())wsTickets.delete(k);}
 return ticket;
}
const wss=new WebSocketServer({noServer:true,maxPayload:512*1024});
server.on("upgrade",(req,socket,head)=>{
 const u=new URL(req.url,"http://localhost");
 if(u.pathname!=="/ws"){socket.destroy();return;}
 const ticket=u.searchParams.get("ticket");
 const identity=wsTickets.get(ticket||"");
 wsTickets.delete(ticket||"");
 if(!identity||identity.expiresAt<Date.now()){socket.destroy();return;}
 wss.handleUpgrade(req,socket,head,ws=>wss.emit("connection",ws,identity));
});

async function storeRecords(records,deviceId){
 if(!Array.isArray(records)||records.length<1||records.length>10)throw new Error("batch_must_be_1_to_10");
 const client=await pool.connect();
 let inserted=0;
 try{
  await client.query("BEGIN");
  for(const r of records){
   if(!r||typeof r.recordId!=="string"||! /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(r.recordId))continue;
   if(typeof r.url!=="string"||r.url.length>8192||!/^https?:\/\//i.test(r.url))continue;
   const visited=new Date(r.visitedAt);
   if(!Number.isFinite(visited.getTime()))continue;
   const clean={recordId:r.recordId,deviceId,url:r.url,title:String(r.title||"").slice(0,500),visitedAt:visited.toISOString()};
   const {iv,data}=encryptRecord(clean);
   const result=await client.query(`INSERT INTO records(record_id,device_id,encrypted,iv,visited_at)
     VALUES($1,$2,$3,$4,$5) ON CONFLICT(record_id) DO NOTHING RETURNING record_id`,
     [clean.recordId,deviceId,data,iv,clean.visitedAt]);
   inserted+=result.rowCount;
  }
  await client.query("COMMIT");
  return inserted;
 }catch(e){await client.query("ROLLBACK");throw e;}
 finally{client.release();}
}
function notify(event){
 for(const c of wss.clients)if(c.readyState===1&&c.identity?.role==="admin")c.send(JSON.stringify(event));
}
wss.on("connection",(ws,identity)=>{
 ws.identity=identity;
 ws.send(JSON.stringify({type:"connected",role:identity.role}));
 if(identity.role!=="device")return;
 ws.on("message",async raw=>{
  try{
   const message=JSON.parse(raw.toString());
   if(message?.type!=="sync_batch")return;
   const count=await storeRecords(message.records,identity.deviceId);
   ws.send(JSON.stringify({type:"sync_ack",count}));
   notify({type:"records_updated",deviceId:identity.deviceId,count});
  }catch(e){
   ws.send(JSON.stringify({type:"sync_error",error:e.message||"sync_failed"}));
  }
 });
});

app.get("/health",(_req,res)=>res.json({ok:true}));
app.post("/api/admin/login",async(req,res)=>{
 const {password}=req.body||{};
 const q=await pool.query("SELECT password_hash FROM admin_users LIMIT 1");
 if(!q.rowCount||!await bcrypt.compare(String(password||""),q.rows[0].password_hash))return res.status(401).json({error:"invalid_credentials"});
 res.json({token:sign({role:"admin"},8*3600)});
});
app.post("/api/admin/ws-ticket",admin,(req,res)=>res.json({ticket:issueWsTicket({role:"admin"})}));
app.post("/api/device/ws-ticket",device,(req,res)=>res.json({ticket:issueWsTicket({role:"device",deviceId:req.deviceId})}));

app.post("/api/admin/pair-code",admin,async(_req,res)=>{
 const code=crypto.randomBytes(5).toString("hex").toUpperCase();
 const hash=crypto.createHash("sha256").update(code).digest("hex");
 await pool.query("INSERT INTO pair_codes(code_hash,expires_at) VALUES($1,NOW()+INTERVAL '10 minutes')",[hash]);
 res.json({code,expiresInMinutes:10});
});

// QR pairing uses a short-lived, single-use secret. The extension displays the
// QR; the authenticated admin dashboard scans and approves it. The extension
// then completes pairing itself so the HttpOnly device cookie is set in the
// browser profile that owns the extension.
app.post("/api/device/pairing/request",requireExtensionOrigin,async(req,res)=>{
 try{
  const {deviceId,deviceName}=req.body||{};
  if(typeof deviceId!=="string"||deviceId.length<8||deviceId.length>100)
   return res.status(400).json({error:"invalid_device_id"});
  const requestId=crypto.randomUUID();
  const secret=crypto.randomBytes(32).toString("base64url");
  const secretHash=crypto.createHash("sha256").update(secret).digest("hex");
  const serverUrl=`${req.protocol}://${req.get("host")}`;
  const name=String(deviceName||"Chromium device").slice(0,120);
  await pool.query("DELETE FROM pairing_requests WHERE expires_at<NOW() OR consumed_at IS NOT NULL");
  await pool.query(`INSERT INTO pairing_requests(request_id,secret_hash,device_id,name,server_url,expires_at)
   VALUES($1,$2,$3,$4,$5,NOW()+INTERVAL '5 minutes')`,[requestId,secretHash,deviceId,name,serverUrl]);
  const payload=JSON.stringify({v:1,serverUrl,requestId,secret,deviceId,name});
  const qrDataUrl=await QRCode.toDataURL(payload,{errorCorrectionLevel:"M",margin:2,width:280});
  res.json({requestId,secret,serverUrl,qrDataUrl,expiresInSeconds:300,expiresAt:new Date(Date.now()+300000).toISOString()});
 }catch(e){console.error("QR request failed",e);res.status(500).json({error:"pairing_request_failed"});}
});

app.post("/api/admin/pairing/approve",admin,async(req,res)=>{
 const {requestId,secret,serverUrl}=req.body||{};
 if(typeof requestId!=="string"||typeof secret!=="string"||typeof serverUrl!=="string")
  return res.status(400).json({error:"invalid_qr_payload"});
 const expectedServerUrl=`${req.protocol}://${req.get("host")}`;
 if(serverUrl.replace(/\/$/,"")!==expectedServerUrl.replace(/\/$/,""))
  return res.status(400).json({error:"qr_server_mismatch"});
 const secretHash=crypto.createHash("sha256").update(secret).digest("hex");
 const q=await pool.query(`UPDATE pairing_requests SET approved_at=COALESCE(approved_at,NOW())
  WHERE request_id=$1 AND secret_hash=$2 AND expires_at>NOW() AND consumed_at IS NULL
  RETURNING device_id,name`,[requestId,secretHash]);
 if(!q.rowCount)return res.status(401).json({error:"qr_invalid_or_expired"});
 await pool.query("INSERT INTO audit_logs(action,detail) VALUES('qr_pairing_approved',$1)",[JSON.stringify({requestId,deviceId:q.rows[0].device_id})]);
 res.json({ok:true,deviceId:q.rows[0].device_id,name:q.rows[0].name});
});

app.post("/api/device/pairing/status",requireExtensionOrigin,async(req,res)=>{
 const {requestId,secret}=req.body||{};
 if(typeof requestId!=="string"||typeof secret!=="string")return res.status(400).json({error:"invalid_request"});
 const secretHash=crypto.createHash("sha256").update(secret).digest("hex");
 const q=await pool.query(`SELECT approved_at,expires_at,consumed_at FROM pairing_requests
  WHERE request_id=$1 AND secret_hash=$2`,[requestId,secretHash]);
 if(!q.rowCount)return res.status(404).json({error:"pairing_request_not_found"});
 const row=q.rows[0];
 if(row.consumed_at)return res.status(410).json({error:"pairing_request_consumed"});
 if(new Date(row.expires_at).getTime()<Date.now())return res.status(410).json({error:"pairing_request_expired"});
 res.json({approved:!!row.approved_at,expiresAt:row.expires_at});
});

app.post("/api/device/pairing/complete",requireExtensionOrigin,async(req,res)=>{
 const {requestId,secret}=req.body||{};
 if(typeof requestId!=="string"||typeof secret!=="string")return res.status(400).json({error:"invalid_request"});
 const secretHash=crypto.createHash("sha256").update(secret).digest("hex");
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const q=await client.query(`SELECT device_id,name,approved_at,expires_at,consumed_at FROM pairing_requests
   WHERE request_id=$1 AND secret_hash=$2 FOR UPDATE`,[requestId,secretHash]);
  if(!q.rowCount||!q.rows[0].approved_at||q.rows[0].consumed_at||new Date(q.rows[0].expires_at).getTime()<Date.now()){
   await client.query("ROLLBACK");return res.status(401).json({error:"pairing_not_approved_or_expired"});
  }
  const row=q.rows[0],token=crypto.randomBytes(32).toString("base64url");
  const tokenHash=crypto.createHash("sha256").update(token).digest("hex");
  await client.query("UPDATE pairing_requests SET consumed_at=NOW() WHERE request_id=$1",[requestId]);
  await client.query(`INSERT INTO devices(device_id,name,token_hash,last_seen_at,revoked) VALUES($1,$2,$3,NOW(),false)
   ON CONFLICT(device_id) DO UPDATE SET name=EXCLUDED.name,token_hash=EXCLUDED.token_hash,
   created_at=NOW(),last_seen_at=NOW(),revoked=false`,[row.device_id,row.name,tokenHash]);
  await client.query("INSERT INTO audit_logs(action,detail) VALUES('qr_device_paired',$1)",[JSON.stringify({requestId,deviceId:row.device_id})]);
  await client.query("COMMIT");
  setDeviceCookie(res,token);
  res.json({ok:true,deviceId:row.device_id,connected:true});
 }catch(e){await client.query("ROLLBACK");throw e;}
 finally{client.release();}
});
app.post("/api/device/pair",requireExtensionOrigin,async(req,res)=>{
 const {code,deviceId,deviceName}=req.body||{};
 if(typeof code!=="string"||typeof deviceId!=="string"||deviceId.length>100)return res.status(400).json({error:"invalid_request"});
 const hash=crypto.createHash("sha256").update(code.trim().toUpperCase()).digest("hex");
 const q=await pool.query("DELETE FROM pair_codes WHERE code_hash=$1 AND expires_at>NOW() RETURNING code_hash",[hash]);
 if(!q.rowCount)return res.status(401).json({error:"invalid_or_expired_code"});
 const token=crypto.randomBytes(32).toString("base64url");
 const tokenHash=crypto.createHash("sha256").update(token).digest("hex");
 await pool.query(`INSERT INTO devices(device_id,name,token_hash) VALUES($1,$2,$3)
  ON CONFLICT(device_id) DO UPDATE SET name=EXCLUDED.name,token_hash=EXCLUDED.token_hash,created_at=NOW(),revoked=false`,
  [deviceId,String(deviceName||"Chromium device").slice(0,120),tokenHash]);
 setDeviceCookie(res,token);
 res.json({deviceId,connected:true});
});
app.get("/api/device/session",device,async(req,res)=>{
 const q=await pool.query("SELECT name,created_at FROM devices WHERE device_id=$1",[req.deviceId]);
 res.json({connected:true,deviceId:req.deviceId,name:q.rows[0]?.name||""});
});
app.post("/api/device/logout",requireExtensionOrigin,async(req,res)=>{
 const token=cookies(req)[DEVICE_COOKIE]||"";
 if(token){
  const hash=crypto.createHash("sha256").update(token).digest("hex");
  await pool.query("UPDATE devices SET revoked=true WHERE token_hash=$1",[hash]);
 }
 clearDeviceCookie(res);res.json({ok:true});
});

app.post("/api/device/sync",device,async(req,res)=>{
 try{
  const count=await storeRecords(req.body?.records,req.deviceId);
  notify({type:"records_updated",deviceId:req.deviceId,count});
  res.json({ok:true,count});
 }catch(e){res.status(400).json({error:e.message||"sync_failed"});}
});

app.get("/api/admin/summary",admin,async(_req,res)=>{
 const [d,r]=await Promise.all([pool.query("SELECT COUNT(*)::int count FROM devices WHERE revoked=false"),pool.query("SELECT COUNT(*)::int count FROM records")]);
 res.json({devices:d.rows[0].count,records:r.rows[0].count});
});
app.get("/api/admin/devices",admin,async(_req,res)=>{
 const q=await pool.query("SELECT device_id,name,created_at,last_seen_at,revoked FROM devices ORDER BY created_at DESC");
 res.json({devices:q.rows});
});
app.post("/api/admin/devices/:id/revoke",admin,async(req,res)=>{
 await pool.query("UPDATE devices SET revoked=true WHERE device_id=$1",[req.params.id]);
 await pool.query("INSERT INTO audit_logs(action,detail) VALUES('device_revoked',$1)",[JSON.stringify({deviceId:req.params.id})]);
 notify({type:"device_revoked",deviceId:req.params.id});
 res.json({ok:true});
});
app.get("/api/admin/history",admin,async(req,res)=>{
 const limit=Math.max(1,Math.min(Number(req.query.limit)||500,2000));
 const where=[],params=[];
 const from=req.query.from?new Date(String(req.query.from)):null;
 const to=req.query.to?new Date(String(req.query.to)):null;
 if(req.query.from&&(!from||!Number.isFinite(from.getTime())))return res.status(400).json({error:"invalid_from_date"});
 if(req.query.to&&(!to||!Number.isFinite(to.getTime())))return res.status(400).json({error:"invalid_to_date"});
 if(from&&to&&from>=to)return res.status(400).json({error:"invalid_date_range"});
 if(from){params.push(from.toISOString());where.push(`visited_at >= $${params.length}`);}
 if(to){params.push(to.toISOString());where.push(`visited_at < $${params.length}`);}
 if(req.query.deviceId){params.push(String(req.query.deviceId).slice(0,100));where.push(`device_id = $${params.length}`);}
 const query=String(req.query.q||"").trim().slice(0,200);
 // Record payloads are encrypted at rest, so title/URL matching is done after decryption.
 const scanLimit=query?10000:limit;
 params.push(scanLimit);
 const sql=`SELECT record_id,device_id,encrypted,iv,visited_at FROM records ${where.length?`WHERE ${where.join(" AND ")}`:""} ORDER BY visited_at DESC LIMIT $${params.length}`;
 const result=await pool.query(sql,params);
 let records=result.rows.map(row=>({...decryptRecord(row),recordId:row.record_id,deviceId:row.device_id}));
 if(query){const needle=query.toLocaleLowerCase();records=records.filter(r=>`${r.title||""} ${r.url||""} ${r.deviceId||""}`.toLocaleLowerCase().includes(needle));}
 const hasMore=(query?result.rowCount===scanLimit:result.rowCount===limit)||records.length>limit;
 res.json({records:records.slice(0,limit),hasMore});
});
app.delete("/api/admin/history/:id",admin,async(req,res)=>{
 await pool.query("DELETE FROM records WHERE record_id=$1",[req.params.id]);
 await pool.query("INSERT INTO audit_logs(action,detail) VALUES('record_deleted',$1)",[JSON.stringify({recordId:req.params.id})]);
 notify({type:"record_deleted",recordId:req.params.id});
 res.json({ok:true});
});
app.delete("/api/admin/history",admin,async(_req,res)=>{
 await pool.query("DELETE FROM records");
 await pool.query("INSERT INTO audit_logs(action) VALUES('all_records_deleted')");
 notify({type:"history_cleared"});
 res.json({ok:true});
});
app.get("/api/admin/export",admin,async(_req,res)=>{
 const q=await pool.query("SELECT record_id,device_id,encrypted,iv,visited_at FROM records ORDER BY visited_at");
 const records=q.rows.map(row=>({...decryptRecord(row),recordId:row.record_id,deviceId:row.device_id}));
 res.setHeader("Content-Type","application/json");
 res.setHeader("Content-Disposition",'attachment; filename="history-backup.json"');
 res.send(JSON.stringify({format:"personal-history-backup-v1",exportedAt:new Date().toISOString(),records},null,2));
});

app.use((err,_req,res,_next)=>{
 console.error("Request failed:",err);
 if(res.headersSent)return;
 res.status(500).json({error:"internal_error"});
});
const port=Number(process.env.PORT||3000);
server.listen(port,()=>console.log(`Listening on ${port}`));
