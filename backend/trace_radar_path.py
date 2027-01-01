# ACTIONS-128: directed, read-only L2 trace, reusing TRACE RADAR ARP SSH.
import portsec_device_profiles as device_profiles
import ipaddress
import re
import sys
import threading
import time
import secrets
from pathlib import Path
from contextlib import contextmanager
import intel_ip_arp_actions89_v6 as intel
from switch_map_discovery import _inventory, _device_identities, _name_matches, _dns_identity

MAC = re.compile(r'(?i)(?<![0-9a-f])(?:[0-9a-f]{4}(?:[.\-][0-9a-f]{4}){2}|[0-9a-f]{2}(?::[0-9a-f]{2}){5})(?![0-9a-f])')
IP = re.compile(r'(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])')
ERR = re.compile(r'(?im)^\s*(?:%\s*(?:invalid|incomplete|ambiguous|authorization|error)|invalid (?:input|command)|unknown command|unrecognized command|error[: ]|permission denied|authorization failed|not authorized|syntax error)')
class Stop(Exception): pass

def ip(value):
    try: return intel.normalize_ipv4(value)
    except (ValueError, intel.IpResolutionError): return ''

def mac(value):
    return re.sub(r'[^0-9a-f]', '', value.lower()) if MAC.fullmatch(value) else ''

def port(value):
    s = re.sub(r'\s+', '', str(value)).lower().rstrip(',')
    for a,b in [('hundredgigabitethernet','hu'),('fortygigabitethernet','fo'),('tengigabitethernet','te'),('gigabitethernet','gi'),('fastethernet','fa'),('xgigabitethernet','xge'),('ethernet','eth'),('port-channel','po'),('eth-trunk','trunk'),('ge','gi')]:
        if s.startswith(a): s=b+s[len(a):]; break
    if re.fullmatch(r'(?:eth|gi|te|fa|fo|hu|po|xge|trunk)\d+(?:/\d+)*|\d+(?::\d+)?',s): return s
    return ''

def arp_rows(raw):
    rows=set()
    for line in raw.splitlines():
        if ERR.search(line) or re.search(r'(?i)incomplete|unresolved|pending',line): continue
        bits=line.split(); m=MAC.search(line)
        if not bits or not m: continue
        a=ip(bits[1] if bits[0].lower()=='internet' and len(bits)>1 else bits[0])
        v=re.search(r'(?i)\bvlan(?:if)?\s*(\d+)\b',line)
        if a and int(mac(m.group()),16)!=0: rows.add((a,mac(m.group()),int(v.group(1)) if v else None))
    return rows

def fdb_ports(raw, target, vlan, vendor):
    result=set()
    for line in raw.splitlines():
        m=MAC.search(line)
        if not m or mac(m.group())!=target: continue
        before=line[:m.start()].split(); after=line[m.end():].split()
        if len(after)<2: continue
        if vendor=='extreme':
            vv=re.search(r'\((\d+)\)$',after[0]); v=int(vv.group(1)) if vv else None
            flags=''.join(after[2:-1]).lower()
            if 'd' not in flags or any(x in flags for x in 'blps'): continue
            p=port(re.sub(r'\([^)]*\)$','',after[-1]))
        elif vendor=='huawei':
            v=after[0].split('/')[0]; v=int(v) if v.isdecimal() else None
            if len(after)<3 or after[2].lower()!='dynamic': continue
            p=port(after[1])
        else:
            v=next((int(x) for x in reversed(before) if x.isdecimal()),None)
            if after[0].lower()!='dynamic': continue
            p=port(after[-1])
        if p and v==vlan: result.add(p)
    return result

def lldp_rows(raw):
    """Cisco NX-OS/IOS and common EXOS/VRP detail formats; never infer ports."""
    rows=[]; cur={}; local=''
    def flush():
        if cur.get('port') and (cur.get('name') or cur.get('chassis') or cur.get('ips')): rows.append(dict(cur))
    for line in raw.splitlines():
        s=line.strip().lstrip('- ')
        h=re.match(r'(?i)LLDP Port\s+(\S+)\s+detected|([A-Za-z-]+\d+(?:/\d+)+)\s+has\s+\d+\s+neighbor',s)
        if h:
            flush(); local=port(h.group(1) or h.group(2)); cur={'port':local}; continue
        if re.match(r'(?i)Neighbor\s*:',s) and local:
            flush(); cur={'port':local}; continue
        h=re.match(r'(?i)(?:Local Intf|Local Interface|Local Port(?: id)?)\s*:\s*(.+)',s)
        if h:
            # Cisco IOS may print local port before chassis or after chassis.
            if cur.get('port'): flush(); cur={}
            cur['port']=port(h.group(1)); continue
        h=re.match(r'(?i)Chassis id\s*:\s*(.+)',s)
        if h:
            if cur.get('chassis') and cur.get('port'): flush(); cur={}
            val=h.group(1).strip('"'); cur['chassis']=mac(val) or val; continue
        h=re.match(r'(?i)System Name\s*:\s*(.+)',s)
        if h: cur['name']=h.group(1).strip('"'); continue
        h=re.match(r'(?i)(?:Port id|Remote port)\s*:\s*(.+)',s)
        if h: cur['remote']=port(h.group(1).strip('"')); continue
        h=re.match(r'(?i)(?:Management Address(?:es| IPv4|\(es\))?|Management IP Address|IP(?:v4)?(?: Address)?)\s*:\s*(.*)',s)
        if h:
            for a in IP.findall(h.group(1)):
                if ip(a): cur['ips']=sorted(set(cur.get('ips',[])+[a]))
        if re.match(r'^={5,}',s): flush();cur={}
    flush(); return rows

def lldp_summary(raw):
    rows=[]; active=False
    for line in raw.splitlines():
        if re.search(r'(?i)device\s+id.*local\s+(?:intf|interface|port)',line): active=True;continue
        b=line.split()
        if active and len(b)>=4 and port(b[1]): rows.append({'port':port(b[1]),'name':b[0],'remote':port(b[-1])})
    return rows

def identities(row):
    n=_dns_identity(row.get('name',''))
    ch=row.get('chassis','')
    return n or (_dns_identity(ch) if ch and not re.fullmatch(r'[0-9a-f]{12}',ch) else '')

def find_next(row, entries, root_rows, root_arp):
    ident=identities(row); ch=row.get('chassis','')
    known=[(e,*_device_identities(e)) for e in entries]
    matched=_name_matches(ident,known) if ident else []
    sources=[]
    direct=set(row.get('ips',[]))
    if direct: sources.append(('LLDP Detail',direct))
    if matched: sources.append(('Inventory',{ip(known[i][0].get('host')) for i in matched}-{''}))
    core=set()
    for n in root_rows:
        if (ident and identities(n)==ident) or (ch and n.get('chassis')==ch): core.update(n.get('ips',[]))
    if core: sources.append(('LLDP ядра',core))
    if re.fullmatch(r'[0-9a-f]{12}',ch):
        ar={a for a,m,v in root_arp if m==ch}
        if ar: sources.append(('ARP ядра',ar))
    if not sources: raise Stop('IP соседа не определён: LLDP / Inventory / данные ядра')
    common=set.intersection(*(x[1] for x in sources))
    if len(common)!=1: raise Stop('IP соседа неоднозначен или источники противоречат друг другу')
    a=next(iter(common)); return a,' + '.join(x[0] for x in sources)

@contextmanager
def open_session(root, device, credentials, core=False):
    """Core uses the actual TRACE RADAR transport, not a copy. Switches reuse
    shared password_ssh and vendor prompt patterns; host-key verification kept."""
    child=None
    try:
        if core:
            child=intel._connect(device,credentials['user'],credentials['password'])
            yield lambda cmd: intel._exchange(child,cmd,timeout=12), None
        else:
            scripts=str(Path(root)/'ansible/scripts')
            if scripts not in sys.path: sys.path.insert(0,scripts)
            from portsec_cli.ssh_transport import password_ssh
            import cisco_legacy_cli, extreme_exos_cli, huawei_vrp_cli
            vendor=device['vendor']; mod={'cisco':cisco_legacy_cli,'extreme':extreme_exos_cli,'huawei':huawei_vrp_cli}[vendor]
            user=credentials['user']; host=ip(device['host'])
            if not host or not re.fullmatch(r'[\w.@-]{1,80}',user) or user.startswith('-'): raise Stop('Некорректный IP/логин Inventory')
            opts=['-o','ConnectTimeout=8','-o','NumberOfPasswordPrompts=1','-o','PreferredAuthentications=password,keyboard-interactive','-o','PubkeyAuthentication=no','-o','StrictHostKeyChecking=accept-new','-o','HostKeyAlgorithms=+ssh-rsa']
            if vendor=='cisco': opts+=['-o','KexAlgorithms=+diffie-hellman-group1-sha1','-o','Ciphers=+aes128-cbc,3des-cbc']
            if vendor=='huawei': opts+=['-o','KexAlgorithms=+diffie-hellman-group14-sha1']
            try:
                if credentials.get('pin'):
                    from nexus_yinyang_ssh import engine
                    child=engine(Path(root)).connect(host,user,credentials['password'],vendor,known_hosts=credentials['pin'],force_pin=credentials['pin'])
                else:child=password_ssh(host,user,credentials['password'],opts,mod.PROMPT,connect_timeout=15,login_timeout=20)
            except Exception as e:
                message=str(e).lower()
                if 'host key' in message or 'remote host identification' in message: reason='проверка ключа SSH'
                elif 'no matching' in message or 'unable to negotiate' in message: reason='несовместимые SSH-алгоритмы'
                elif 'did not request password' in message: reason='отказ до запроса пароля'
                elif 'after password' in message: reason='не получен CLI после пароля'
                else: reason='не удалось подключиться'
                raise Stop('SSH коммутатора: '+reason) from None
            label=re.sub(r'\.\d+$','',str(child.after).strip().strip('* <>#[]\r\n\t'))
            def command(cmd):
                child.sendline(cmd)
                import pexpect
                pieces=[]
                for _ in range(12):
                    state=child.expect([mod.PROMPT,r'(?i)--More--|---- More ----|\(q to quit\)',pexpect.EOF,pexpect.TIMEOUT],timeout=12)
                    pieces.append(child.before or '')
                    if state==0: return ''.join(pieces)
                    if state==1: child.send(' ');continue
                    raise Stop('SSH/CLI: тайм-аут или закрытие соединения')
                raise Stop('CLI: слишком длинный вывод')
            yield command,label
    except intel.IpResolutionError as e:
        raise Stop(str(e)) from None
    finally:
        if child is not None: child.close(force=True)

def trace(root, core, target, entries, core_credential, password_loader, emit, session=open_session, clock=time.monotonic):
    host=ip(core['host']); start=clock(); seen=set(); root_rows=[]; root_arp=set(); target_mac=''; vlan=None; prior=None; switch_password=None
    if not host: raise Stop('Некорректный IP ядра')
    if target==host: raise Stop('Цель совпадает с ядром')
    for hop in range(16):
        if host in seen: raise Stop('Кольцо: повторный IP')
        if clock()-start>150: raise Stop('Лимит времени поиска')
        seen.add(host); is_core=hop==0
        if is_core: device=core; credential=core_credential; vendor='cisco'
        else:
            matches=[e for e in entries if ip(e.get('host'))==host]
            if len(matches)!=1: raise Stop('IP вне Inventory или неоднозначен: '+host+'; нужна отдельная авторизация устройства')
            device=matches[0]; vendor=device['vendor']
            names,_=_device_identities(device); ident=identities(prior or {})
            if ident and not _name_matches(ident,[(device,names,set())]): raise Stop('Имя LLDP противоречит Inventory до SSH')
            try:
                saved=device_profiles.specific(device)
                if saved:pwd,pin=saved
                else:
                    if switch_password is None:
                        emit('Vault',host,'Чтение основного Vault');switch_password=password_loader()
                    pwd,pin=switch_password,None
            except Exception:raise Stop('SSH-профиль коммутатора недоступен') from None
            credential={'user':device['user'],'password':pwd,'pin':pin}
        emit('Узел',host,str(device['name']))
        with session(root,device,credential,is_core) as (command,label):
            emit('SSH',host,'CLI получен')
            def run(cmd,optional=False):
                if clock()-start>150: raise Stop('Лимит времени поиска')
                emit('Команда',host,cmd)
                raw=command(cmd)
                if ERR.search(raw):
                    emit('CLI',host,'Команда отклонена')
                    if optional: return ''
                    raise Stop('CLI отклонил '+cmd)
                return raw
            if not is_core:
                names,_=_device_identities(device); cli=_dns_identity(label or '')
                if not cli or not any(cli==n or ('.' not in cli and cli==n.split('.')[0]) for n in names): raise Stop('Имя CLI не подтверждает Inventory: '+host)
                ident=identities(prior or {})
                if ident and not _name_matches(ident,[(device,names,set())]): raise Stop('Имя LLDP противоречит Inventory')
            run({'cisco':'terminal length 0','extreme':'disable clipaging','huawei':'screen-length 0 temporary'}[vendor],True)
            if is_core:
                for cmd in ('show ip arp '+target,'show ip arp | include '+target):
                    root_arp |= arp_rows(run(cmd,True))
                    if any(a==target for a,m,v in root_arp): break
                a={(m,v) for a,m,v in root_arp if a==target}
                if len(a)!=1 or next(iter(a))[1] is None: raise Stop('ARP: нет однозначного MAC и VLAN цели (L3/VRF не подтверждён)')
                target_mac,vlan=next(iter(a));emit('ARP',host,'MAC '+target_mac+' / VLAN '+str(vlan))
            if host==target:
                raw=run({'cisco':'show ip interface brief','extreme':'show ipconfig','huawei':'display ip interface brief'}[vendor])
                if not any(target in IP.findall(line) and not line.lstrip().startswith(('show ','display ')) for line in raw.splitlines()): raise Stop('IP цели не подтверждён в интерфейсах')
                emit('Цель',host,'IP и идентичность подтверждены; переходов '+str(hop)+'; промежуточных '+str(max(0,hop-1)))
                return True
            dot='.'.join(target_mac[i:i+4] for i in range(0,12,4)); colon=':'.join(target_mac[i:i+2] for i in range(0,12,2)); dash=dot.replace('.','-')
            cmd={'cisco':'show mac address-table address '+dot,'extreme':'show fdb '+colon,'huawei':'display mac-address '+dash}[vendor]
            ports=fdb_ports(run(cmd,True),target_mac,vlan,vendor)
            if not ports: ports=fdb_ports(run({'cisco':'show mac address-table','extreme':'show fdb','huawei':'display mac-address'}[vendor],True),target_mac,vlan,vendor)
            if len(ports)!=1: raise Stop('FDB: нет единственного динамического порта в VLAN цели')
            p=next(iter(ports));emit('FDB',host,'Выходной порт '+p)
            if p.startswith(('po','trunk')): raise Stop('LAG требует отдельного сопоставления физических членов')
            lcmd={'cisco':'show lldp neighbors detail','extreme':'show lldp neighbors detailed','huawei':'display lldp neighbor verbose'}[vendor]
            rows=lldp_rows(run(lcmd,True))
            if not rows and vendor=='cisco': rows=lldp_summary(run('show lldp neighbors',True))
            if is_core: root_rows=rows
            candidates=[n for n in rows if n['port']==p]
            if len(candidates)!=1: raise Stop('LLDP: нет единственного соседа на порту '+p)
            n=candidates[0];emit('LLDP',host,identities(n) or 'Сосед без имени')
            try: new,source=find_next(n,entries,root_rows,root_arp)
            except Stop as e:
                if not re.fullmatch(r'[0-9a-f]{12}',n.get('chassis','')) or not str(e).startswith('IP соседа не определён'): raise
                # Only return to the already configured core; never scan addresses.
                if is_core: root_arp |= arp_rows(run('show ip arp',True))
                else:
                    emit('ARP ядра',core['host'],'Повторный запрос по Chassis ID')
                    with session(root,core,core_credential,True) as (q,_): root_arp |= arp_rows(q('show ip arp'))
                new,source=find_next(n,entries,root_rows,root_arp)
            emit('Следующий IP',host,new+' ['+source+']')
            if new in seen: raise Stop('Следующий IP уже посещён')
            prior=n;host=new
    raise Stop('Лимит 16 устройств')

# ACTIONS-129: one active job, bounded memory; same POST endpoint as normal lookup.
_LOCK=threading.RLock(); _JOBS={}; _TTL=600

def handle_path(load_cores, load_creds, load_password, read_yaml, devices_file, root, no_cache, audit):
    from flask import request, jsonify
    def reply(data,code=200):
        response=jsonify(data); response.status_code=code
        return no_cache(response)
    def error(msg,code=400):
        return reply(dict(status=msg,events=[],running=False,success=False),code)
    def snapshot(token,j):
        with _LOCK:
            return dict(token=token,site=j['site'],target=j['target'],status=j['status'],running=j['running'],success=j['success'],events=list(j['events']))
    if request.headers.get('Sec-Fetch-Site')=='cross-site':
        return error('Межсайтовый запрос отклонён',403)
    if request.method!='POST': return error('Требуется POST',405)
    remote=request.remote_addr or ''
    if request.form.get('trace_path')=='status':
        token=request.form.get('trace_job','')
        with _LOCK:
            j=_JOBS.get(token)
            if not j or j['owner']!=remote or (not j['running'] and time.monotonic()-j['ended']>_TTL):
                return error('Поиск не найден или истёк',404)
            data=snapshot(token,j)
        return reply(data)
    if request.form.get('trace_path')!='1': return error('Неизвестное действие')
    site=request.form.get('site','').strip().upper(); target=ip(request.form.get('mac',''))
    if site not in ('DM','ZH','NR') or not target: return error('Выбери объект и введи IPv4 конечного коммутатора')
    with _LOCK:
        for k in list(_JOBS):
            if not _JOBS[k]['running'] and time.monotonic()-_JOBS[k]['ended']>_TTL: del _JOBS[k]
        if any(j['running'] for j in _JOBS.values()): return error('Другой поиск уже выполняется',409)
        if len(_JOBS)>=30: del _JOBS[next(iter(_JOBS))]
        token=secrets.token_urlsafe(24)
        j=dict(site=site,target=target,status='Поиск выполняется',events=[],running=True,success=False,ended=0,owner=remote)
        _JOBS[token]=j
    def emit(stage,host,detail):
        with _LOCK:
            if len(j['events'])<500: j['events'].append((stage,str(host),str(detail)[:300]))
    def worker():
        status='Путь не определён'; success=False
        try:
            cores=[x for x in load_cores() if x['site']==site]
            if len(cores)!=1: raise Stop('Inventory: ядро объекта не определено однозначно')
            entries=_inventory(read_yaml,devices_file,site)
            try: credential=load_creds().get(site)
            except Exception: raise Stop('Vault ядра не прочитан штатным CORE CONTROL') from None
            if not credential: raise Stop('Vault: нет учётки ядра')
            emit('Vault',cores[0]['host'],'Учётка ядра получена штатным CORE CONTROL')
            success=trace(root,cores[0],target,entries,credential,load_password,emit)
            status='Цель достигнута' if success else status
        except Stop as e: status='Путь не определён: '+str(e)
        except Exception: status='Путь не определён: ошибка Vault/SSH/CLI или формата данных (без вывода секретов)'
        finally:
            try: audit('trace_radar_path','OK' if success else 'STOP',site=site,remote_addr=remote,details={'target':target,'result':status})
            except Exception: pass
            with _LOCK: j.update(status=status,success=success,running=False,ended=time.monotonic())
    try: threading.Thread(target=worker,daemon=True,name='core-control-path').start()
    except Exception:
        with _LOCK: _JOBS.pop(token,None)
        return error('Не удалось запустить поиск на сервере',503)
    return reply(snapshot(token,j),202)
