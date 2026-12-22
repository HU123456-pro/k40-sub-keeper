import base64, json, re, sys, urllib.parse, urllib.request, concurrent.futures, socket
SOURCES=[
"https://raw.githubusercontent.com/VPN-Subcription-Links/ClashX-V2Ray-TopFreeProxy/main/combine/v2ray.config.txt",
"https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt",
"https://raw.githubusercontent.com/Leechuihui/FreeHarbor/main/sub/verified.txt",
"https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/clash.yaml",
"https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
"https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt",
"https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
"https://raw.githubusercontent.com/mfuu/FreeProxies/master/sub",
"https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
"https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/merged.txt",
"https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/list.txt",
]
URI_RE=re.compile(r'(?:vmess|vless|trojan|ss)://[^\s"\'<>]+')
def fetch(u):
    try:
        req=urllib.request.Request(u,headers={'User-Agent':'Mozilla/5.0'})
        return urllib.request.urlopen(req,timeout=30).read().decode('utf-8','ignore')
    except Exception as e:
        print('fetch fail',u,e); return ''
def b64d(s):
    s=s.strip().replace('-','+').replace('_','/')
    s+='='*(-len(s)%4)
    return base64.b64decode(s).decode('utf-8','ignore')
uris=[]; seen=set()
for u in SOURCES:
    t=fetch(u); found=URI_RE.findall(t)
    if not found:
        try: found=URI_RE.findall(b64d(t))
        except Exception: pass
    n=0
    for x in found:
        x=x.rstrip('.,;')
        key=x.split('#')[0]
        if key not in seen:
            seen.add(key); uris.append(x); n+=1
    print(u,'new',n)
print('total uris',len(uris))
def parse(uri):
    try:
        if uri.startswith('vmess://'):
            d=json.loads(b64d(uri[8:].split('#')[0]))
            p={'name':d.get('ps') or 'vmess','type':'vmess','server':d['add'],'port':int(d['port']),'uuid':d['id'],'alterId':int(d.get('aid') or 0),'cipher':d.get('scy') or 'auto','udp':True}
            if d.get('tls')=='tls': p['tls']=True; p['servername']=d.get('sni') or d.get('host') or ''
            net=d.get('net')
            if net and net!='tcp':
                p['network']=net
                if net=='ws': p['ws-opts']={'path':d.get('path') or '/','headers':{'Host':d.get('host') or ''}}
                if net=='grpc': p['grpc-opts']={'grpc-service-name':d.get('path') or ''}
            return p
        u=urllib.parse.urlparse(uri); q=dict(urllib.parse.parse_qsl(u.query))
        name=urllib.parse.unquote(u.fragment) or u.scheme
        if u.scheme=='vless':
            p={'name':name,'type':'vless','server':u.hostname,'port':u.port,'uuid':urllib.parse.unquote(u.username),'udp':True}
            if q.get('flow'): p['flow']=q['flow']
            if q.get('security') in ('tls','reality'):
                p['tls']=True; p['servername']=q.get('sni',''); p['client-fingerprint']=q.get('fp','chrome')
                if q['security']=='reality': p['reality-opts']={'public-key':q.get('pbk',''),'short-id':q.get('sid','')}
            net=q.get('type','tcp')
            if net!='tcp':
                p['network']=net
                if net=='ws': p['ws-opts']={'path':q.get('path','/'),'headers':{'Host':q.get('host','')}}
                if net=='grpc': p['grpc-opts']={'grpc-service-name':q.get('serviceName','')}
            return p
        if u.scheme=='trojan':
            p={'name':name,'type':'trojan','server':u.hostname,'port':u.port,'password':urllib.parse.unquote(u.username),'udp':True,'sni':q.get('sni',''),'skip-cert-verify':True}
            return p
        if u.scheme=='ss':
            body=uri[5:].split('#')[0]
            if '@' in body:
                cred,host=body.rsplit('@',1)
                try: cred=b64d(cred)
                except Exception: cred=urllib.parse.unquote(cred)
                method,pw=cred.split(':',1); server,port=host.rsplit(':',1)
            else:
                dec=b64d(body); cred,host=dec.rsplit('@',1); method,pw=cred.split(':',1); server,port=host.rsplit(':',1)
            return {'name':name,'type':'ss','server':server,'port':int(port),'cipher':method,'password':pw,'udp':True}
    except Exception:
        return None
proxies=[]; pseen=set()
for uri in uris:
    p=parse(uri)
    if not p or not p.get('server') or not p.get('port'): continue
    k=(p['type'],p['server'],p['port'],str(p.get('uuid') or p.get('password')))
    if k in pseen: continue
    pseen.add(k); proxies.append((uri,p))
print('parsed proxies',len(proxies))
# TCP alive pre-filter (fast, concurrent)
def tcp_ok(item):
    uri,p=item
    try:
        with socket.create_connection((p['server'],p['port']),timeout=4): return item
    except Exception: return None
alive=[]
with concurrent.futures.ThreadPoolExecutor(200) as ex:
    for r in ex.map(tcp_ok,proxies[:4000]):
        if r: alive.append(r)
print('tcp alive',len(alive))
# mihomo delay test if available
tested=[]
import os, subprocess, time
if os.path.exists('./mihomo') and alive:
    import yaml
    test=alive[:1500]
    names=[]
    for i,(uri,p) in enumerate(test):
        p=dict(p); p['name']=f'T{i}'; names.append(p['name']); test[i]=(uri,p)
    cfg={'mixed-port':7890,'external-controller':'127.0.0.1:9090','mode':'global','proxies':[p for _,p in test]}
    open('test.yaml','w').write(yaml.safe_dump(cfg,allow_unicode=True))
    proc=subprocess.Popen(['./mihomo','-f','test.yaml'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    time.sleep(5)
    def delay(i):
        try:
            url=f'http://127.0.0.1:9090/proxies/T{i}/delay?timeout=5000&url='+urllib.parse.quote('http://www.gstatic.com/generate_204')
            d=json.loads(urllib.request.urlopen(url,timeout=8).read())
            return (d.get('delay',99999),i)
        except Exception: return None
    with concurrent.futures.ThreadPoolExecutor(50) as ex:
        for r in ex.map(delay,range(len(test))):
            if r: tested.append(r)
    proc.terminate()
    tested.sort()
    print('mihomo alive',len(tested))
alive_idx=[i for _,i in tested]
ordered=[]
used=set()
for n,i in enumerate(alive_idx):
    uri,p=alive[i]; p=dict(p); p['name']=f'✅实测{n+1:02d}-{p["name"]}'[:60]
    ordered.append((uri,p)); used.add(i)
for i,(uri,p) in enumerate(alive):
    if i not in used: ordered.append((uri,p))
ordered=ordered[:3000]
# unique names
names=set()
for uri,p in ordered:
    base=p['name'] or 'node'; nm=base; j=2
    while nm in names: nm=f'{base}-{j}'; j+=1
    p['name']=nm; names.add(nm)
import yaml
alive_names=[p['name'] for _,p in ordered[:len(alive_idx)]]
all_names=[p['name'] for _,p in ordered]
cfg={'mixed-port':7890,'allow-lan':False,'mode':'rule','log-level':'info',
 'proxies':[p for _,p in ordered],
 'proxy-groups':[
   {'name':'🚀 节点选择','type':'select','proxies':(['✅实测可用','⚡自动选择']+all_names[:200])},
   {'name':'✅实测可用','type':'url-test','url':'http://www.gstatic.com/generate_204','interval':300,'proxies':alive_names or all_names[:50]},
   {'name':'⚡自动选择','type':'url-test','url':'http://www.gstatic.com/generate_204','interval':300,'proxies':all_names[:600]}],
 'rules':['MATCH,🚀 节点选择']}
open('nodes-auto.yaml','w').write(yaml.safe_dump(cfg,allow_unicode=True,sort_keys=False))
txt='\n'.join(uri for uri,_ in ordered)
open('nodes-auto.txt','w').write(base64.b64encode(txt.encode()).decode())
print('final',len(ordered),'tested-alive',len(alive_idx))
