let token=null, ws=null;
const $=id=>document.getElementById(id);
async function api(path,opts={}){
 const r=await fetch(path,{...opts,headers:{...(opts.headers||{}),Authorization:`Bearer ${token}`}});
 if(!r.ok)throw new Error((await r.json().catch(()=>({}))).error||r.statusText);
 return r;
}
function dateStartIso(value){
 if(!value)return null;
 const [y,m,d]=value.split("-").map(Number);
 return new Date(y,m-1,d,0,0,0,0).toISOString();
}
function dateAfterIso(value){
 if(!value)return null;
 const [y,m,d]=value.split("-").map(Number);
 return new Date(y,m-1,d+1,0,0,0,0).toISOString();
}
function historyQuery(){
 const params=new URLSearchParams({limit:"2000"});
 const from=dateStartIso($("fromDate").value), to=dateAfterIso($("toDate").value);
 const q=$("keyword").value.trim();
 if(from)params.set("from",from);
 if(to)params.set("to",to);
 if(q)params.set("q",q);
 return params.toString();
}
async function load(){
 const [sum,dev,hist]=await Promise.all([
  api("/api/admin/summary").then(r=>r.json()),
  api("/api/admin/devices").then(r=>r.json()),
  api(`/api/admin/history?${historyQuery()}`).then(r=>r.json())
 ]);
 $("devicesCount").textContent=sum.devices;$("recordsCount").textContent=sum.records;
 $("devices").replaceChildren();
 for(const d of dev.devices){
  const tr=document.createElement("tr");
  for(const v of [d.device_id,d.name,new Date(d.created_at).toLocaleString(),d.revoked?"解除済み":"有効"]) {const td=document.createElement("td");td.textContent=v;tr.append(td);}
  const td=document.createElement("td");
  if(!d.revoked){const b=document.createElement("button");b.textContent="接続解除";b.onclick=async()=>{await api(`/api/admin/devices/${encodeURIComponent(d.device_id)}/revoke`,{method:"POST"});await safeLoad();};td.append(b);}
  tr.append(td);$("devices").append(tr);
 }
 $("history").replaceChildren();
 for(const r of hist.records){
  const tr=document.createElement("tr");
  for(const v of [new Date(r.visitedAt).toLocaleString(),r.deviceId,r.title,r.url]){const td=document.createElement("td");td.textContent=v;tr.append(td);}
  const td=document.createElement("td"),b=document.createElement("button");b.textContent="削除";b.onclick=async()=>{await api(`/api/admin/history/${encodeURIComponent(r.recordId)}`,{method:"DELETE"});await safeLoad();};td.append(b);tr.append(td);$("history").append(tr);
 }
 $("historyStatus").textContent=`検索結果 ${hist.records.length}件${hist.hasMore?"（表示上限に達しました。日付範囲を狭めてください）":""}`;
}
async function safeLoad(){
 try{await load();}
 catch(e){$("historyStatus").textContent=`読み込みに失敗しました: ${e.message}`;}
}
async function connectWebSocket(){
 try{
  const {ticket}=await api("/api/admin/ws-ticket",{method:"POST"}).then(r=>r.json());
  const wsUrl=new URL("/ws",location.href);wsUrl.protocol=location.protocol==="https:"?"wss:":"ws:";wsUrl.searchParams.set("ticket",ticket);
  ws=new WebSocket(wsUrl);
  ws.onopen=()=>$("wsState").textContent="WebSocketリアルタイム更新：接続中";
  ws.onmessage=e=>{try{const m=JSON.parse(e.data);if(m.type==="records_updated"||m.type==="record_deleted"||m.type==="history_cleared"||m.type==="device_revoked")safeLoad();}catch{}};
  ws.onclose=()=>$("wsState").textContent="WebSocket切断。更新ボタンで再読込してください。";
  ws.onerror=()=>$("wsState").textContent="WebSocket接続エラー。更新ボタンで再読込してください。";
 }catch{$("wsState").textContent="WebSocketチケットを取得できませんでした。";}
}
$("loginBtn").onclick=async()=>{
 try{
  const r=await fetch("/api/admin/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:$("password").value})});
  const d=await r.json();if(!r.ok)throw new Error(d.error);token=d.token;
  $("password").value="";$("login").classList.add("hidden");$("app").classList.remove("hidden");await safeLoad();await connectWebSocket();
 }catch(e){$("loginMsg").textContent="ログインできませんでした。";}
};
$("refresh").onclick=()=>safeLoad();
$("search").onclick=()=>safeLoad();
$("keyword").addEventListener("keydown",e=>{if(e.key==="Enter")safeLoad();});
$("resetSearch").onclick=()=>{$("fromDate").value="";$("toDate").value="";$("keyword").value="";safeLoad();};
$("export").onclick=async()=>{const r=await api("/api/admin/export");const b=await r.blob();const a=document.createElement("a");const url=URL.createObjectURL(b);a.href=url;a.download="history-backup.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);};
$("exportZip").onclick=async()=>{
 try{
  const p=prompt("ZIP暗号化パスワードを入力してください（12文字以上）。");if(p===null)return;
  if(p.length<12)throw new Error("12文字以上にしてください。");
  const p2=prompt("確認のため同じパスワードをもう一度入力してください。");if(p2===null)return;
  if(p!==p2)throw new Error("パスワードが一致しません。");
  const data=await api("/api/admin/export").then(r=>r.json());
  const blob=await createWinZipAes256(JSON.stringify(data,null,2),p,"history-backup.json");
  const url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="history-backup-aes256.zip";a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
 }catch(e){alert("ZIP書き出しに失敗しました: "+e.message);}
};
$("pairCode").onclick=async()=>{const d=await api("/api/admin/pair-code",{method:"POST"}).then(r=>r.json());$("code").textContent=`ペアリングコード: ${d.code}（10分間有効）`;};
$("clearAll").onclick=async()=>{if(confirm("全履歴を削除しますか？")){await api("/api/admin/history",{method:"DELETE"});await safeLoad();}};
$("logout").onclick=()=>{if(ws)ws.close();token=null;$("app").classList.add("hidden");$("login").classList.remove("hidden");};
