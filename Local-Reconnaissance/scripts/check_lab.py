"""Local-only validation helpers. No network destinations other than 127.0.0.1."""
import http.client
import json
import re
import sys

NAME = "edvyro-legal-lab"
IMAGE = "bkimminich/juice-shop"
LABEL = "org.edvyro.local-lab"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def routes(data):
    require(isinstance(data,list), "Invalid route inspection")
    require(all(isinstance(r,dict) and isinstance(r.get("dst"),str) and r.get("dst") not in ("default","0.0.0.0/0","::/0") for r in data), "Default route exists; disconnect every VM adapter")

def interfaces(data):
    require(isinstance(data,list) and any(x.get("ifname") == "lo" for x in data), "Loopback interface missing or invalid link inspection")
    for link in data:
        name = link.get("ifname","")
        kind = link.get("linkinfo",{}).get("info_kind")
        if name == "lo":
            require("LOOPBACK" in link.get("flags",[]), "Invalid loopback")
        elif name == "docker0" or re.fullmatch(r"br-[0-9a-f]+",name):
            require(kind == "bridge", "Unexpected bridge interface")
        elif re.fullmatch(r"veth[0-9a-f]+",name):
            require(kind == "veth", "Unexpected virtual interface")
        else:
            raise ValueError("Unexpected active interface; disconnect every VM adapter")

def inspect(data, running=False, cleanup=False):
    require(isinstance(data,list) and len(data)==1, "Expected exactly one container")
    c=data[0]
    require(c.get("Name")=="/"+NAME and (c.get("Config",{}).get("Labels") or {}).get(LABEL)=="task-02", "Container name is occupied by an unmanaged container; do not modify it")
    if cleanup:
        return
    require(c["Config"].get("Image")==IMAGE,"Unexpected configured image")
    h=c["HostConfig"]
    require(h.get("NetworkMode") in ("bridge","default"),"Unexpected network mode")
    require(h.get("PortBindings")=={"3000/tcp":[{"HostIp":"127.0.0.1","HostPort":"3000"}]},"Published port must be exactly 127.0.0.1:3000")
    require(not h.get("PublishAllPorts"),"Publish-all is not permitted")
    require(not h.get("Privileged") and not h.get("Binds") and not h.get("Devices") and not h.get("CapAdd") and not h.get("DeviceRequests") and not h.get("VolumesFrom") and not h.get("SecurityOpt") and not h.get("ExtraHosts") and not h.get("Links") and not h.get("Mounts") and not h.get("Tmpfs"),"Unexpected container privilege, mount or host settings")
    require(not h.get("PidMode") and h.get("IpcMode") not in ("host","container") and not str(h.get("IpcMode","")).startswith("container:") and h.get("UTSMode")!="host","Unexpected shared namespace")
    require(not (c.get("Mounts") or []),"Unexpected container mount")
    require((h.get("RestartPolicy") or {}).get("Name") in ("no",""),"Automatic restart is not permitted")
    require(set((c.get("NetworkSettings",{}).get("Networks") or {}).keys())=={"bridge"},"Container must be attached only to Docker's default bridge")
    if running:
        require(c.get("State",{}).get("Running") is True,"Container is not running")
        require(c["NetworkSettings"].get("Ports")=={"3000/tcp":[{"HostIp":"127.0.0.1","HostPort":"3000"}]},"Unexpected live port mapping")
    print("PASS: managed container configuration" + (" and live mapping" if running else ""))

def homepage(port=3000):
    # port parameter is for isolated loopback unit tests only; CLI always uses port 3000.
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=10)
    try:
        conn.request("GET","/")
        r=conn.getresponse()
        data=r.read(262144).decode("utf-8","replace")
        title=re.search(r"<title[^>]*>(.*?)</title>",data,re.I|re.S)
        print("HTTP status:",r.status)
        require(r.status==200 and title and "juice shop" in title.group(1).lower(),"Homepage identity not confirmed; wait for startup or inspect local logs")
        print("PASS: expected Juice Shop page title")
    finally:
        conn.close()

def main():
    mode=sys.argv[1]
    if mode=="homepage":
        homepage()
    else:
        data=json.load(sys.stdin)
        if mode=="routes": routes(data)
        elif mode=="links": interfaces(data)
        elif mode in ("config","running","cleanup"): inspect(data,running=mode=="running",cleanup=mode=="cleanup")
        else: raise ValueError("Unknown validation mode")
if __name__=="__main__":
    try:
        main()
    except (ValueError,KeyError,TypeError,AttributeError,IndexError,OSError,http.client.HTTPException) as exc:
        print("FAIL:",str(exc),file=sys.stderr)
        sys.exit(1)
