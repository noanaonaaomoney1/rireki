let token=null, ws=null, scannerStream=null, scanActive=false, pendingQr=null;
const $=id=>document.getElementById(id);
// Bind UI events only when the matching control exists. This keeps an older,
// cached admin page from aborting the entire script when QR controls are absent.
function bind(id,event,handler){
 const el=$(id);
 if(!el){console.warn(`[PHB] #${id} が index.html にありません。画面ファイルを更新してください。`);return false;}
 el.addEventListener(event,handler);
 return true;
}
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
  for(const v of [d.device_id,d.name,new Date(d.created_at).toLocaleString(),d.revoked?"解除済み":(d.last_seen_at && Date.now()-new Date(d.last_seen_at).getTime()<5*60*1000?"接続中":"登録済み")]) {const td=document.createElement("td");td.textContent=v;tr.append(td);}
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

function parseQrPayload(raw){
 const data=typeof raw==="string"?JSON.parse(raw):raw;
 if(!data||data.v!==1||typeof data.requestId!=="string"||typeof data.secret!=="string"||typeof data.serverUrl!=="string")
  throw new Error("QRコードの形式が正しくありません。");
 if(data.serverUrl.replace(/\/$/,"")!==location.origin.replace(/\/$/,""))
  throw new Error("別のサーバーのQRコードです。この管理画面のサーバーで発行したQRを読み取ってください。");
 pendingQr=data;
 $("qrDeviceInfo").textContent=`端末名: ${String(data.name||"Chromium device")} / 端末ID: ${data.deviceId}`;
 $("qrApproval").classList.remove("hidden");
 $("scanStatus").textContent="QRを読み取りました。端末情報を確認して接続を承認してください。";
}
async function stopScanner(){
 scanActive=false;
 if(scannerStream){for(const track of scannerStream.getTracks())track.stop();scannerStream=null;}
 $("qrVideo")?.classList.add("hidden");
 if($("stopScanner"))$("stopScanner").disabled=true;
 if($("startScanner"))$("startScanner").disabled=false;
}
async function scanFrame(detector){
 if(!scanActive)return;
 try{
  const video=$("qrVideo");
  if(!video)throw new Error("QR読み取り用の video 要素がありません。管理画面を更新してください。");
  if(video.readyState>=2){
   const codes=await detector.detect(video);
   if(codes.length){parseQrPayload(codes[0].rawValue);await stopScanner();return;}
  }
 }catch(e){if($("scanStatus"))$("scanStatus").textContent=`QR読み取りエラー: ${e.message}`;await stopScanner();return;}
 if(scanActive)setTimeout(()=>scanFrame(detector),180);
}
bind("startScanner","click",async()=>{
 try{
  if(!("BarcodeDetector" in window))throw new Error("このブラウザはQR読み取りに対応していません。下の手動入力を利用してください。");
  const detector=new BarcodeDetector({formats:["qr_code"]});
  scannerStream=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:"environment"}},audio:false});
  const video=$("qrVideo");video.srcObject=scannerStream;video.classList.remove("hidden");
  await video.play();scanActive=true;$("stopScanner").disabled=false;$("startScanner").disabled=true;
  $("scanStatus").textContent="拡張機能側のQRコードをカメラに映してください。";scanFrame(detector);
 }catch(e){if($("scanStatus"))$("scanStatus").textContent=`カメラを開始できません: ${e.message}`;await stopScanner();}
});
bind("stopScanner","click",stopScanner);
bind("readManualQr","click",()=>{try{parseQrPayload($("manualQr").value.trim());}catch(e){$("scanStatus").textContent=e.message;}});
bind("approveQr","click",async()=>{
 if(!pendingQr)return;
 try{
  await api("/api/admin/pairing/approve",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({requestId:pendingQr.requestId,secret:pendingQr.secret,serverUrl:pendingQr.serverUrl})});
  $("scanStatus").textContent="接続を承認しました。拡張機能側で接続完了を確認しています。";
  $("qrApproval").classList.add("hidden");pendingQr=null;$("manualQr").value="";await safeLoad();
 }catch(e){if($("scanStatus"))$("scanStatus").textContent=`接続承認に失敗しました: ${e.message}`;}
});
bind("cancelQr","click",()=>{pendingQr=null;$("qrApproval")?.classList.add("hidden");if($("scanStatus"))$("scanStatus").textContent="接続承認をキャンセルしました。";});

bind("loginBtn","click",async()=>{
 try{
  const r=await fetch("/api/admin/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:$("password").value})});
  const d=await r.json();if(!r.ok)throw new Error(d.error);token=d.token;
  $("password").value="";$("login").classList.add("hidden");$("app").classList.remove("hidden");await safeLoad();await connectWebSocket();
 }catch(e){if($("loginMsg"))$("loginMsg").textContent="ログインできませんでした。";}
});
bind("refresh","click",()=>safeLoad());
bind("search","click",()=>safeLoad());
bind("keyword","keydown",e=>{if(e.key==="Enter")safeLoad();});
bind("resetSearch","click",()=>{$("fromDate").value="";$("toDate").value="";$("keyword").value="";safeLoad();});
bind("export","click",async()=>{const r=await api("/api/admin/export");const b=await r.blob();const a=document.createElement("a");const url=URL.createObjectURL(b);a.href=url;a.download="history-backup.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);});
bind("exportZip","click",async()=>{
 try{
  const p=prompt("ZIP暗号化パスワードを入力してください（12文字以上）。");if(p===null)return;
  if(p.length<12)throw new Error("12文字以上にしてください。");
  const p2=prompt("確認のため同じパスワードをもう一度入力してください。");if(p2===null)return;
  if(p!==p2)throw new Error("パスワードが一致しません。");
  const data=await api("/api/admin/export").then(r=>r.json());
  const blob=await createWinZipAes256(JSON.stringify(data,null,2),p,"history-backup.json");
  const url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="history-backup-aes256.zip";a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
 }catch(e){alert("ZIP書き出しに失敗しました: "+e.message);}
});
bind("clearAll","click",async()=>{if(confirm("全履歴を削除しますか？")){await api("/api/admin/history",{method:"DELETE"});await safeLoad();}});
bind("logout","click",()=>{stopScanner();if(ws)ws.close();token=null;$("app")?.classList.add("hidden");$("login")?.classList.remove("hidden");});
