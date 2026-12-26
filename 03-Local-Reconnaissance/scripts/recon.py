#!/usr/bin/env python3
"""Bounded, read-only reconnaissance for exactly the previously authorized local Juice Shop."""
import argparse, datetime, html, http.client, json, re, subprocess, sys, xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parent.parent
TARGET="127.0.0.1"
PORT=3000
URL=f"http://{TARGET}:{PORT}"
NMAP=["nmap","-sT","-sV","--version-light","-n","-p","3000","--host-timeout","60s","-oX","-",TARGET]
HEADER_NAMES=("Content-Security-Policy","X-Content-Type-Options","X-Frame-Options","Referrer-Policy","Permissions-Policy","Strict-Transport-Security","Cache-Control","Access-Control-Allow-Origin","Server","X-Powered-By","Content-Type")
def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
def tidy(value):
    value=re.sub(r"[\x00-\x1f\x7f]"," ",str(value))
    value=re.sub(r"(?i)nonce-[A-Za-z0-9+/_=-]+","nonce-[REDACTED]",value)
    value=re.sub(r"(?i)(https?://[^\s;?]+)\?[^\s;]+",r"\1?[REDACTED]",value)
    return value[:500]
def local_path(value):
    # Never follow discovered links. Keep only same-origin literal paths; remove all query/fragment values.
    if not value or len(value)>300 or re.search(r"[\x00-\x20\\]",value): return None
    try: p=urlsplit(value)
    except ValueError: return None
    if p.scheme or p.netloc:
        if p.scheme!="http" or p.netloc!="127.0.0.1:3000": return None
    if p.path.startswith("//"): return None
    path=p.path if p.path.startswith("/") else "/"+p.path
    return path if re.fullmatch(r"/[A-Za-z0-9_./~%-]*",path) else None
class Page(HTMLParser):
    def __init__(self):
        super().__init__(); self.items=[]
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag in ("a","script","link","form"):
            attr={"a":"href","link":"href","script":"src","form":"action"}[tag]
            path=local_path(attrs.get(attr))
            if path:
                item={"tag":tag,"path":path}
                if tag=="form": item["method"]=attrs.get("method","GET").upper() if attrs.get("method","GET").upper() in ("GET","POST") else "other"
                if item not in self.items and len(self.items)<100: self.items.append(item)
        elif tag=="input":
            name=attrs.get("name","")
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,60}",name):
                item={"tag":"input","name":name,"kind":tidy(attrs.get("type","text"))}
                if item not in self.items and len(self.items)<100: self.items.append(item)
def cookie_metadata(values):
    result=[]
    for value in values:
        parts=value.split(";"); name=parts[0].split("=",1)[0].strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,60}",name): name="[redacted-name]"
        attrs={p.strip().split("=",1)[0].lower():p.strip().split("=",1)[-1] for p in parts[1:]}
        same=attrs.get("samesite","missing").lower()
        result.append({"name":name,"value":"[REDACTED]","secure":"secure" in attrs,"http_only":"httponly" in attrs,
                       "same_site":same if same in ("lax","strict","none","missing") else "other","lifetime_attribute":bool("expires" in attrs or "max-age" in attrs)})
    return result
def response(path,port=PORT):
    # port override used only for tests; command line has no target or port option.
    c=http.client.HTTPConnection(TARGET,port,timeout=8)
    try:
        c.request("GET",path,headers={"Accept":"text/html,application/json","User-Agent":"EdVyro-Local-Recon/1.0"})
        r=c.getresponse()
        headers={h:tidy(r.getheader(h)) if r.getheader(h) is not None else "missing" for h in HEADER_NAMES}
        cookies=cookie_metadata([v for k,v in r.getheaders() if k.lower()=="set-cookie"])
        body=r.read(524288).decode("utf-8","replace")
        p=Page()
        if "text/html" in headers["Content-Type"].lower(): p.feed(body)
        # Body, Authorization, token values, Location and raw cookie values are discarded.
        return {"time_utc":now(),"path":path,"method":"GET","status":r.status,"headers":headers,"cookies":cookies,"visible_markup":p.items}
    finally: c.close()
def parse_scan(xml):
    root=ET.fromstring(xml); rows=[]
    if root.find("runstats/finished") is None or root.find("runstats/finished").get("exit")!="success": raise ValueError("Nmap scan did not complete successfully")
    hosts=root.findall("host")
    if len(hosts)!=1: raise ValueError("Expected precisely one scan host")
    host=hosts[0]
    addrs=[x.get("addr") for x in host.findall("address") if x.get("addrtype")=="ipv4"]
    if addrs!=[TARGET]: raise ValueError("Unexpected scan target")
    for p in host.findall("ports/port"):
        if p.get("portid")!="3000" or p.get("protocol")!="tcp": raise ValueError("Unexpected scan port")
        st=p.find("state"); svc=p.find("service"); d=svc.attrib if svc is not None else {}
        rows.append({"host":TARGET,"port":PORT,"protocol":"tcp","state":st.get("state") if st is not None else "unknown","service":tidy(d.get("name","unknown")),"product_version":tidy(" ".join(x for x in [d.get("product"),d.get("version")] if x) or "not identified")})
    if len(rows)!=1 or rows[0]["state"]!="open": raise ValueError("Expected local port 3000 open; stop and troubleshoot")
    return rows
def gate():
    p=subprocess.run(["bash",str(ROOT/"scripts/lab.sh"),"verify"],capture_output=True,text=True,timeout=45)
    return p.returncode,p.stdout+p.stderr
def md_escape(value): return str(value).replace("|","\\|").replace("\n"," ")
def write_json(file,data): file.write_text(json.dumps(data,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
def write_map(file,scan,answers):
    s=scan[0]; nodes=[("Kali guest / lab browser","Anonymous only; authenticated cases pending"),("Docker loopback binding",URL+" → container TCP 3000"),("Recorded service",f'{s["service"]} | {s["product_version"]}'),("HTTP response observations",", ".join(a["path"]+" → "+str(a["status"]) for a in answers)),("Manual follow-up","Synthetic accounts, API metadata, source-only routes")]
    boxes=[]; height=90+len(nodes)*105+45
    for i,(a,b) in enumerate(nodes):
        y=83+i*105
        boxes.append(f'<rect x="25" y="{y}" width="870" height="78" rx="9" fill="#fff" stroke="#8da8be"/><text x="44" y="{y+28}" font-size="19" font-weight="bold" fill="#23445c">{html.escape(a)}</text><text x="44" y="{y+54}" font-size="14" fill="#375369">{html.escape(b[:120])}</text>')
        if i<len(nodes)-1: boxes.append(f'<path d="M460 {y+78} V{y+104}" stroke="#336b87" stroke-width="2"/><path d="M455 {y+99} L460 {y+104} L465 {y+99}" fill="none" stroke="#336b87"/>')
    file.write_text(f'<svg xmlns="http://www.w3.org/2000/svg" width="920" height="{height}" viewBox="0 0 920 {height}"><rect width="920" height="{height}" fill="#f4f7fa"/><g font-family="Arial"><text x="25" y="35" font-size="25" font-weight="bold" fill="#233b50">Local attack surface — observed automated subset</text><text x="25" y="60" font-size="13" fill="#516779">UTC {now()} | No claim of full route coverage</text>{"".join(boxes)}</g></svg>',encoding="utf-8")
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--authorized",action="store_true",help="Confirm signed Task 03 scope, disabled VM adapters, and permission to scan only this port")
    args=ap.parse_args()
    if not args.authorized: ap.error("Sign Task 03 scope and manually confirm isolation first; then use --authorized.")
    # Existing directory is never overwritten. Each run has unique timestamp + suffix.
    out=ROOT/"evidence"/("run-"+datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    out.mkdir(parents=True,exist_ok=False)
    log=[]
    def record(cmd,purpose,result):
        log.append({"time_utc":now(),"target":URL,"command":cmd,"purpose":purpose,"result":result})
        write_json(out/"command-log.json",log)
        lines=["# Sanitized command log","Target: "+URL,"","| UTC | Command | Purpose | Result |","|---|---|---|---|"]
        for l in log: lines.append("| "+" | ".join(md_escape(l[k]) for k in ("time_utc","command","purpose","result"))+" |")
        (out/"command-log.md").write_text("\n".join(lines)+"\n")
    def check(label):
        rc,output=gate()
        # Task 02 verifier outputs local binding/image identity and pass/fail, not cookies.
        (out/("isolation-"+label+".txt")).write_text(output,encoding="utf-8")
        record("bash scripts/lab.sh verify","Isolation "+label,f"exit {rc}; see isolation-{label}.txt")
        if rc: raise RuntimeError("Isolation verification failed; do not continue")
    try:
        check("before")
        p=subprocess.run(NMAP,capture_output=True,timeout=90)
        record(" ".join(NMAP),"Single authorized TCP port and version discovery",f"exit {p.returncode}; selected fields in service-inventory.json")
        if p.returncode: raise RuntimeError("Nmap failed; inspect locally, do not fabricate results")
        scan=parse_scan(p.stdout)
        write_json(out/"service-inventory.json",scan)
        check("after-service")
        answers=[]
        for path in ("/","/__edvyro_recon_not_found__"):
            a=response(path); answers.append(a)
            record("HTTP GET "+URL+path,"Read response metadata and passive HTML references",f"HTTP {a['status']}; see http-observations.json")
            write_json(out/"http-observations.json",answers)
        check("after-http")
        write_map(out/"attack-surface.svg",scan,answers)
        report=["# Automated local reconnaissance (partial)","Target: "+URL,"Session: "+now(),"","## Recorded service",f"- {scan[0]['port']}/tcp, {scan[0]['state']}, {md_escape(scan[0]['service'])}, {md_escape(scan[0]['product_version'])}","", "## HTTP observations"]
        for a in answers:
            report.append(f"### GET {a['path']} — {a['status']}")
            report+=["- "+k+": "+v for k,v in a["headers"].items()]
            report+=["- Cookie metadata: "+json.dumps(a["cookies"])," - Passive markup only (not requested or verified routes): "+json.dumps(a["visible_markup"])]
        report+=["","## Pending student work","Authenticated response and API observation, manual browser route/input inventory, matching source review, at least eight evidence-linked hypotheses, final workbook and summary PDF. Do not interpret SPA fallback status as a vulnerability.","Part B is separate; see offline/VIDYALAB-ANALYSIS.md."]
        (out/"automated-summary.md").write_text("\n".join(report)+"\n",encoding="utf-8")
        print("Automated subset complete: "+str(out.relative_to(ROOT)))
        return 0
    except (OSError,ValueError,ET.ParseError,RuntimeError,subprocess.TimeoutExpired,http.client.HTTPException) as e:
        record("STOP","Incomplete run",type(e).__name__+": "+tidy(e))
        print("STOP — incomplete run. See "+str(out.relative_to(ROOT)),file=sys.stderr)
        return 1
if __name__=="__main__": sys.exit(main())
