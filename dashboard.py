#!/usr/bin/env python3
"""Web Dashboard (TV3): tab "Giám sát" (cảnh báo, blacklist) và tab "Quản lý logs"
(tìm kiếm/lọc, thống kê, xuất kèm SHA-256, lưu trữ có kiểm tra toàn vẹn).
Trình duyệt chỉ gọi dashboard này; dashboard gọi Log Server (TV2) và Response API (TV1)
nên RESPONSE_API_KEY không bao giờ lộ ra trình duyệt."""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
from collections import Counter
from datetime import datetime, timezone

import requests
from flask import Flask, Response, jsonify, request

import log_archive
import soar_config as cfg

app = Flask(__name__)
HDR = {"X-API-Key": cfg.RESPONSE_API_KEY}
EXPORT_FIELDS = ["id", "timestamp", "host", "source", "src_ip", "username", "event_type",
                 "http_method", "http_path", "status_code", "raw_log"]


def _get(url: str, **kw):
    try:
        r = requests.get(url, timeout=4, **kw)
        r.raise_for_status()
        return r.json(), None
    except (requests.RequestException, ValueError) as exc:
        return None, str(exc)


@app.get("/api/overview")
def overview():
    stats, e1 = _get(f"{cfg.LOG_SERVER_URL}/api/stats")
    alerts, e2 = _get(f"{cfg.LOG_SERVER_URL}/api/alerts?limit=50")
    logs, e3 = _get(f"{cfg.LOG_SERVER_URL}/api/logs?limit=30")
    blocked, e4 = _get(f"{cfg.TARGET_API_URL}/api/blocked", headers=HDR)
    alert_list = (alerts or {}).get("alerts", [])
    top = Counter(a["src_ip"] for a in alert_list if a.get("src_ip")).most_common(5)
    return jsonify({
        "stats": stats, "alerts": alert_list, "logs": (logs or {}).get("logs", []),
        "blocked": (blocked or {}).get("blocked_ips", []),
        "top_ips": [{"ip": ip, "count": n} for ip, n in top],
        "errors": {"log_server": e1 or e2 or e3, "target_api": e4},
    })


# ---------- Quản lý logs ----------
def _fetch_logs(args):
    try:
        limit = max(1, min(int(args.get("limit", 200)), 500))
    except ValueError:
        limit = 200
    params = {"limit": limit}
    if args.get("source") in ("ssh", "nginx"):
        params["source"] = args["source"]
    data, err = _get(f"{cfg.LOG_SERVER_URL}/api/logs", params=params)
    logs = (data or {}).get("logs", [])
    ip, q = args.get("ip", "").strip(), args.get("q", "").strip().lower()
    if ip:
        logs = [l for l in logs if l.get("src_ip") == ip]
    if q:
        logs = [l for l in logs if q in (l.get("raw_log") or "").lower()]
    return logs, err


@app.get("/api/logmgmt")
def logmgmt():
    logs, err = _fetch_logs(request.args)
    stats, _ = _get(f"{cfg.LOG_SERVER_URL}/api/stats")
    blocked, _ = _get(f"{cfg.TARGET_API_URL}/api/blocked", headers=HDR)
    arch = [e for e in log_archive.verify_all() if e["status"] != "PURGED"]
    return jsonify({"logs": logs, "stats": stats or {}, "blocked": len((blocked or {}).get("blocked_ips", [])),
                    "archives": len(arch), "error": err})


def _csv_safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s   # chống CSV/Excel formula injection


@app.get("/api/export")
def export():
    logs, err = _fetch_logs(request.args)
    if err:
        return jsonify({"status": "error", "detail": err}), 502
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    if request.args.get("format") == "json":
        body, mime, ext = json.dumps(logs, ensure_ascii=False, indent=1), "application/json", "json"
    else:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(EXPORT_FIELDS)
        for l in logs:
            w.writerow([_csv_safe(l.get(k)) for k in EXPORT_FIELDS])
        body, mime, ext = buf.getvalue(), "text/csv", "csv"
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return Response(body, mimetype=mime, headers={
        "Content-Disposition": f"attachment; filename=logs_{stamp}.{ext}",
        "X-Content-SHA256": digest, "X-Log-Count": str(len(logs)),
        "Access-Control-Expose-Headers": "X-Content-SHA256, X-Log-Count"})


@app.get("/api/archive")
def archive_list():
    return jsonify({"entries": log_archive.verify_all(), "retention_days": log_archive.RETENTION_DAYS})


@app.post("/api/archive/run")
def archive_run():
    try:
        return jsonify(log_archive.archive_now())
    except (requests.RequestException, ValueError, OSError) as exc:
        return jsonify({"status": "error", "detail": str(exc)}), 502


def _proxy(action: str):
    body = request.get_json(silent=True) or {}
    ip = str(body.get("ip", "")).strip()
    try:
        if ipaddress.ip_address(ip).version != 4:
            raise ValueError
    except ValueError:
        return jsonify({"status": "error", "detail": "IP không hợp lệ"}), 400
    payload = {"ip": ip}
    if action == "block":
        payload["reason"] = "Manual block from dashboard"
    try:
        r = requests.post(f"{cfg.TARGET_API_URL}/api/{action}", json=payload, headers=HDR, timeout=5)
        return jsonify(r.json()), r.status_code
    except (requests.RequestException, ValueError) as exc:
        return jsonify({"status": "error", "detail": str(exc)}), 502


@app.post("/api/block")
def block():
    return _proxy("block")


@app.post("/api/unblock")
def unblock():
    return _proxy("unblock")


PAGE = r"""<!doctype html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Mini-SIEM Dashboard</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--tx:#e2e8f0;--mut:#94a3b8;--hi:#ef4444;--med:#f59e0b;--ok:#22c55e;--bd:#334155;--ac:#3b82f6}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:14px system-ui,sans-serif;padding:16px}
h1{font-size:20px;margin:0 0 4px}.sub{color:var(--mut);margin-bottom:10px}
.tabs{display:flex;gap:6px;margin-bottom:14px}.tab{background:var(--card);border:1px solid var(--bd);color:var(--mut);padding:7px 14px;border-radius:6px;cursor:pointer}
.tab.on{background:var(--ac);color:#fff;border-color:var(--ac)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:14px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:12px}
.card b{display:block;font-size:26px}.card span{color:var(--mut)}
.grid{display:grid;grid-template-columns:2fr 1fr;gap:14px}@media(max-width:900px){.grid{grid-template-columns:1fr}}
.panel{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:12px;margin-bottom:14px;overflow-x:auto}
.panel h2{font-size:15px;margin:0 0 8px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:5px 6px;border-bottom:1px solid var(--bd);text-align:left;vertical-align:top}
th{color:var(--mut)}td.raw{min-width:260px;max-width:520px;word-break:break-all;font-family:monospace;font-size:12px}
.sev-HIGH{color:var(--hi);font-weight:700}.sev-MEDIUM{color:var(--med);font-weight:700}
.bar{height:10px;background:var(--hi);border-radius:3px;margin-top:3px}.bar.b{background:var(--ac)}
button{background:var(--ac);color:#fff;border:0;border-radius:5px;padding:5px 11px;cursor:pointer}
button.red{background:var(--hi)}button.gray{background:#475569}
input,select{padding:5px;border-radius:5px;border:1px solid var(--bd);background:var(--bg);color:var(--tx)}
#err{color:var(--hi);margin-bottom:8px}.empty{color:var(--mut)}
.pipe{display:flex;gap:6px;align-items:stretch;flex-wrap:wrap;margin-bottom:14px}
.stage{flex:1;min-width:120px;background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:8px;text-align:center}
.stage b{display:block;font-size:20px}.stage span{color:var(--mut);font-size:12px}.arrow{align-self:center;color:var(--mut)}
.vol{display:flex;align-items:flex-end;gap:3px;height:90px}.vol div{flex:1;background:var(--ac);border-radius:2px 2px 0 0;min-height:2px}
.vlab{display:flex;gap:3px;color:var(--mut);font-size:10px}.vlab span{flex:1;text-align:center}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px;align-items:center}
.st-OK{color:var(--ok);font-weight:700}.st-TAMPERED,.st-CHAIN_BROKEN,.st-MISSING{color:var(--hi);font-weight:700}.st-PURGED{color:var(--mut)}
.grid4{display:grid;grid-template-columns:2fr 1fr 1fr 1fr;gap:14px}@media(max-width:900px){.grid4{grid-template-columns:1fr}}
.scroll{max-height:380px;overflow:auto}.scroll th{position:sticky;top:0;background:var(--card)}
code{font-family:monospace;font-size:12px;word-break:break-all}
</style></head><body>
<h1>🛡️ Mini-SIEM &amp; SOAR Dashboard</h1><div class="sub">Tự làm mới · <span id="upd"></span></div>
<div class="tabs"><div class="tab on" id="t1" onclick="tab(1)">Giám sát &amp; Phản ứng</div><div class="tab" id="t2" onclick="tab(2)">Quản lý logs</div></div>
<div id="err"></div>

<div id="tab1">
<div class="cards" id="cards"></div>
<div class="grid"><div>
 <div class="panel"><h2>Cảnh báo mới nhất</h2><table id="alerts"></table></div>
 <div class="panel"><h2>Logs gần đây</h2><table id="logs"></table></div>
</div><div>
 <div class="panel"><h2>Blacklist (IP đang bị chặn)</h2><table id="blk"></table>
  <div style="margin-top:8px"><input id="newip" placeholder="IPv4 cần chặn"> <button class="red" onclick="act('block',document.getElementById('newip').value)">Chặn</button></div></div>
 <div class="panel"><h2>Top IP tấn công</h2><div id="top"></div></div>
 <div class="panel"><h2>Cảnh báo theo loại</h2><div id="bytype"></div></div>
</div></div></div>

<div id="tab2" style="display:none">
 <div class="pipe" id="pipe"></div>
 <div class="panel"><h2>Tìm kiếm &amp; lọc logs</h2>
  <div class="filters">
   <select id="fsrc"><option value="">Mọi nguồn</option><option value="ssh">ssh</option><option value="nginx">nginx</option></select>
   <input id="fip" placeholder="IP nguồn"><input id="fq" placeholder="Từ khóa trong log gốc" size="26">
   <select id="flim"><option>100</option><option selected>200</option><option>500</option></select>
   <button onclick="loadLogs()">Lọc</button>
   <button class="gray" onclick="exportLogs('csv')">Xuất CSV</button><button class="gray" onclick="exportLogs('json')">Xuất JSON</button>
  </div>
  <div id="exinfo" class="empty"></div>
 </div>
 <div class="grid4">
  <div class="panel"><h2>Lưu lượng logs theo phút (20 phút gần nhất)</h2><div class="vol" id="vol"></div><div class="vlab" id="vlab"></div></div>
  <div class="panel"><h2>Theo nguồn</h2><div id="bysrc"></div></div>
  <div class="panel"><h2>Theo loại sự kiện</h2><div id="byevt"></div></div>
  <div class="panel"><h2>Top IP sinh log</h2><div id="byip"></div></div>
 </div>
 <div class="panel"><h2>Kết quả (<span id="cnt">0</span> bản ghi, hiển thị tối đa 100)</h2><div class="scroll"><table id="lt"></table></div></div>
 <div class="panel"><h2>Kho lưu trữ &amp; toàn vẹn (nén, SHA-256, chuỗi băm HMAC)</h2>
  <div class="filters"><button onclick="runArchive()">Lưu trữ logs mới ngay</button><button class="gray" onclick="loadArchive()">Kiểm tra toàn vẹn</button>
   <span class="empty" id="retn"></span></div>
  <div id="amsg" class="empty"></div><table id="arch"></table></div>
</div>

<script>
// Dữ liệu log do kẻ tấn công kiểm soát -> LUÔN dùng textContent, không dùng innerHTML với dữ liệu.
function el(tag,txt,cls){const e=document.createElement(tag);if(txt!==undefined&&txt!==null)e.textContent=txt;if(cls)e.className=cls;return e}
function fill(t,head,rows){t.replaceChildren();const h=el('tr');head.forEach(x=>h.append(el('th',x)));t.append(h);
 if(!rows.length){const r=el('tr');const c=el('td','(trống)','empty');c.colSpan=head.length;r.append(c);t.append(r)}
 rows.forEach(r=>t.append(r))}
function row(cells){const r=el('tr');cells.forEach(c=>{r.append(c instanceof Node?c:el('td',c))});return r}
function fmt(s){return s?s.replace('T',' ').slice(0,19):''}
function bars(div,items,max,blue){div.replaceChildren();if(!items.length){div.append(el('span','(chưa có)','empty'));return}
 items.forEach(([k,v])=>{const w=el('div');w.append(el('span',k+' — '+v));const b=el('div','','bar'+(blue?' b':''));b.style.width=Math.max(4,v/max*100)+'%';w.append(b);w.style.marginBottom='8px';div.append(w)})}
function topn(arr,n){const m={};arr.forEach(x=>{if(x)m[x]=(m[x]||0)+1});return Object.entries(m).sort((a,b)=>b[1]-a[1]).slice(0,n)}
let cur=1;
function tab(n){cur=n;document.getElementById('tab1').style.display=n==1?'':'none';document.getElementById('tab2').style.display=n==2?'':'none';
 document.getElementById('t1').className='tab'+(n==1?' on':'');document.getElementById('t2').className='tab'+(n==2?' on':'');
 if(n==2){loadLogs();loadArchive()}else load()}
async function act(a,ip){ip=(ip||'').trim();if(!ip)return;
 const r=await fetch('/api/'+a,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})});
 const j=await r.json();alert((j.status||'')+': '+(j.detail||ip));load()}
async function load(){
 try{const d=await (await fetch('/api/overview')).json();
  const s=d.stats||{},e=d.errors||{};
  document.getElementById('err').textContent=[e.log_server&&'Log Server: '+e.log_server,e.target_api&&'Target API: '+e.target_api].filter(Boolean).join(' | ');
  const cards=document.getElementById('cards');cards.replaceChildren();
  [['Tổng logs',s.total_logs],['Tổng cảnh báo',s.total_alerts],['SSH thất bại',s.ssh_failed_logs],['IP đang bị chặn',d.blocked.length]].forEach(([k,v])=>{
   const c=el('div','','card');c.append(el('b',v===undefined?'-':v),el('span',k));cards.append(c)});
  fill(document.getElementById('alerts'),['Thời gian','Loại','Mức','IP','Chi tiết'],d.alerts.map(a=>row([fmt(a.created_at),a.alert_type,el('td',a.severity,'sev-'+a.severity),a.src_ip,a.detail])));
  fill(document.getElementById('logs'),['Thời gian','Nguồn','IP','Log gốc'],d.logs.map(l=>row([fmt(l.timestamp),l.source,l.src_ip,el('td',l.raw_log,'raw')])));
  fill(document.getElementById('blk'),['IP',''],d.blocked.map(ip=>{const b=el('button','Gỡ chặn');b.onclick=()=>act('unblock',ip);const c=el('td');c.append(b);return row([ip,c])}));
  bars(document.getElementById('top'),d.top_ips.map(x=>[x.ip,x.count]),Math.max(1,...d.top_ips.map(x=>x.count)));
  const bt=Object.entries(s.alerts_by_type||{});bars(document.getElementById('bytype'),bt,Math.max(1,...bt.map(x=>x[1])));
  document.getElementById('upd').textContent='cập nhật '+new Date().toLocaleTimeString();
 }catch(x){document.getElementById('err').textContent='Không tải được dữ liệu: '+x}}
function qs(){const p=new URLSearchParams({source:document.getElementById('fsrc').value,ip:document.getElementById('fip').value,q:document.getElementById('fq').value,limit:document.getElementById('flim').value});return p.toString()}
async function loadLogs(){
 try{const d=await (await fetch('/api/logmgmt?'+qs())).json();const L=d.logs||[],s=d.stats||{};
  document.getElementById('err').textContent=d.error?'Log Server: '+d.error:'';
  const pipe=document.getElementById('pipe');pipe.replaceChildren();
  [['Agent','đọc log & ký HMAC'],['Server','xác thực HMAC + Regex'],[s.total_logs===undefined?'-':s.total_logs,'logs đã lưu (SQLite)'],[s.total_alerts===undefined?'-':s.total_alerts,'cảnh báo phát hiện'],[d.blocked,'IP bị chặn (SOAR)'],[d.archives,'tệp lưu trữ']].forEach(([a,b],i)=>{
   if(i)pipe.append(el('div','→','arrow'));const c=el('div','','stage');c.append(el('b',a),el('span',b));pipe.append(c)});
  document.getElementById('cnt').textContent=L.length;
  fill(document.getElementById('lt'),['Thời gian','Nguồn','IP','User','Sự kiện','Yêu cầu','Log gốc'],L.slice(0,100).map(l=>row([fmt(l.timestamp),l.source,l.src_ip,l.username,l.event_type,l.http_method?(l.http_method+' '+(l.http_path||'')+' '+(l.status_code||'')):'',el('td',l.raw_log,'raw')])));
  const bs=topn(L.map(l=>l.source),5),be=topn(L.map(l=>l.event_type),6),bi=topn(L.map(l=>l.src_ip),5);
  bars(document.getElementById('bysrc'),bs,Math.max(1,...bs.map(x=>x[1])),true);
  bars(document.getElementById('byevt'),be,Math.max(1,...be.map(x=>x[1])),true);
  bars(document.getElementById('byip'),bi,Math.max(1,...bi.map(x=>x[1])),true);
  const N=20,now=Date.now(),b=new Array(N).fill(0);
  L.forEach(l=>{const t=Date.parse(l.timestamp);if(!isNaN(t)){const k=Math.floor((now-t)/60000);if(k>=0&&k<N)b[N-1-k]++}});
  const mx=Math.max(1,...b),vol=document.getElementById('vol'),vl=document.getElementById('vlab');vol.replaceChildren();vl.replaceChildren();
  b.forEach((v,i)=>{const d1=el('div');d1.style.height=Math.max(2,v/mx*100)+'%';d1.title=v+' logs';vol.append(d1);vl.append(el('span',(i%5==0||i==N-1)?('-'+(N-1-i)+'m'):''))});
  document.getElementById('upd').textContent='cập nhật '+new Date().toLocaleTimeString();
 }catch(x){document.getElementById('err').textContent='Không tải được dữ liệu: '+x}}
async function exportLogs(fmt){
 const r=await fetch('/api/export?format='+fmt+'&'+qs());const info=document.getElementById('exinfo');
 if(!r.ok){info.textContent='Xuất thất bại ('+r.status+')';return}
 const blob=await r.blob(),a=document.createElement('a');a.href=URL.createObjectURL(blob);
 a.download=(r.headers.get('Content-Disposition')||'').split('filename=')[1]||('logs.'+fmt);a.click();
 info.textContent='Đã xuất '+r.headers.get('X-Log-Count')+' bản ghi · SHA-256: '+r.headers.get('X-Content-SHA256')}
async function loadArchive(){
 const d=await (await fetch('/api/archive')).json();
 document.getElementById('retn').textContent='Chính sách lưu giữ: '+d.retention_days+' ngày';
 fill(document.getElementById('arch'),['Tệp','Số log','Tạo lúc','Kích thước','SHA-256','Trạng thái'],d.entries.map(e=>row([e.file,e.count,fmt(e.created_at),e.size+' B',el('td',e.sha256.slice(0,16)+'…'),el('td',e.status+' — '+e.detail,'st-'+e.status)])))}
async function runArchive(){
 const r=await fetch('/api/archive/run',{method:'POST'});const j=await r.json();
 document.getElementById('amsg').textContent=j.status==='archived'?('Đã lưu '+j.count+' logs → '+j.file):(j.status+': '+(j.detail||''));loadArchive()}
load();setInterval(()=>{if(cur==1)load();else loadLogs()},4000);
</script></body></html>"""


@app.get("/")
def index():
    return PAGE


if __name__ == "__main__":
    app.run(host=cfg.DASH_HOST, port=cfg.DASH_PORT, debug=False)
