#!/usr/bin/env python3
"""Read-only CLI capability profiler. ACTIONS-140 R2; no install or mutation."""
import hashlib, ipaddress, json, os, re, subprocess, sys, time
from pathlib import Path
ROOT=Path('/opt/portsec')
HASHES={'switch_map_cli.py':'224a1e6846804c737905b76e9748bdb24973e57bbb97b4a90ec043472ac1eee9','set_sticky_scan.py':'1cc6c55668408a80b40819e30eb3f12e4f176379516c29377a2bc35fcdf17097'}
FIXED={
'cisco':{'identity':['show version'],'ports':['show interfaces status'],'fdb':['show mac address-table','show mac-address-table'],'neighbors':['show lldp neighbors','show lldp neighbors detail'],'config':['show running-config'],'secure_macs':['show port-security address'],'security_overview':['show port-security'],'startup':['show startup-config'],'privilege':['show privilege']},
'huawei':{'identity':['display version'],'ports':['display interface brief'],'fdb':['display mac-address'],'neighbors':['display lldp neighbor brief','display lldp neighbor verbose'],'config':['display current-configuration'],'sticky_macs':['display mac-address sticky'],'sticky_config_macs':['display mac-address sticky-config'],'secure_macs':['display mac-address security'],'configured_secure_macs':['display mac-address sec-config'],'security_overview':['display port-security'],'port_vlan':['display port vlan'],'vlan_membership':['display vlan brief','display vlan'],'startup':['display saved-configuration'],'startup_metadata':['display startup']},
'extreme':{'identity':['show version'],'ports':['show ports configuration no-refresh'],'fdb':['show fdb'],'neighbors':['show lldp neighbors'],'config':['show configuration'],'locking':['show mac-locking','show mac-locking stations'],'lag':['show sharing'],'vlan':['show vlan']}}
PAGING={'cisco':'terminal length 0','huawei':'screen-length 0 temporary','extreme':'disable clipaging'}
REJECT=re.compile(r'(?im)^\s*(?:%\s*)?(?:invalid input|incomplete command|ambiguous command|unknown command|unrecognized command|error:|wrong parameter|too many parameters|command authorization failed|authorization failed|permission denied|access denied|not authorized|insufficient privilege)(?:\b|(?<=:))|^\s*\^\s*$')
PAGER=re.compile(r'(?i)--\s*more\s*--|press (?:any key|space) to continue')
PORTS={'cisco':r'(?:Fa|Gi|Te|Eth|FastEthernet|GigabitEthernet|TenGigabitEthernet|Ethernet)\d+(?:/\d+){0,2}', 'huawei':r'(?:GE|XGE|10GE|25GE|40GE|100GE|Eth|Ethernet|GigabitEthernet|XGigabitEthernet)\d+(?:/\d+){1,3}', 'extreme':r'\d{1,3}(?::\d{1,3})?'}

def commands(vendor,port):
    out={k:list(v) for k,v in FIXED[vendor].items()}
    if port:
        if not re.fullmatch(PORTS[vendor],port,re.I):raise ValueError('Invalid port')
        if vendor=='cisco':out.update(port_config=['show running-config interface '+port],port_security=['show port-security interface '+port],port_mode=['show interfaces '+port+' switchport'])
        elif vendor=='huawei':out.update(port_config=['display current-configuration interface '+port],port_security=['display port-security interface '+port],port_state=['display interface '+port],port_fdb=['display mac-address interface '+port],port_sticky=['display mac-address sticky interface '+port],port_sticky_config=['display mac-address sticky-config interface '+port],port_secure=['display mac-address security interface '+port],port_secure_config=['display mac-address sec-config interface '+port],port_voice=['display voice-vlan status'])
        else:out.update(port_locking=['show mac-locking ports '+port])
    return out

def prompt_pattern(vendor,prompt):
    if vendor=='cisco' and not re.fullmatch(r'[\w.\-]+[>#]',prompt):raise ValueError('Not IOS exec')
    if vendor=='huawei' and not re.fullmatch(r'<[^<>\r\n]+>',prompt):raise ValueError('Not VRP user view')
    if vendor=='extreme':
        m=re.fullmatch(r'\*?\s*([\w.\-]+?)\.(\d+)\s*#',prompt)
        if not m:raise ValueError('Not recognized EXOS exec')
        return r'(?m)^\*?\s*'+re.escape(m[1])+r'\.\d+\s*#[ \t]*\r?$'
    return r'(?m)^'+re.escape(prompt)+r'[ \t]*\r?$'

def classify(lines):
    t='\n'.join(lines)
    if PAGER.search(t):return 'PAGED'
    if REJECT.search(t):return 'REJECTED'
    return 'RESPONSE' if lines else 'EMPTY'

def neighbors_cisco(engine,lines,detail):
    t='\n'.join(lines); counts=re.findall(r'(?im)^\s*Total entries displayed\s*:\s*(\d+)\s*$',t)
    if len(counts)!=1:return None
    if detail:
        rows=[engine.canonical_port(n['local_port']).lower() for n in engine.parse_cisco_lldp(lines)]
    else:
        if not re.search(r'(?im)^\s*Device ID\s+Local Intf\b',t):return None
        rows=[]
        for line in lines:
            m=re.search(r'(?i)(?:^|\s)('+PORTS['cisco']+r')\s+\d+\s+',line)
            if not m:
                m=re.search(r'(?i)(?:^|\s)((?:Fa|Gi|Te|Eth)\s+\d+(?:/\d+){0,2})\s+\d+\s+',line)
            if m:rows.append(engine.canonical_port(m[1].replace(' ','')).lower())
    if len(rows)!=int(counts[0]) or any(not re.fullmatch(PORTS['cisco'],p,re.I) for p in rows):return None
    return tuple(sorted(rows))

def assess(engine,scanner,vendor,group,cmd,lines):
    """Return evidence status, private comparison signature, and safe count."""
    state=classify(lines)
    if state!='RESPONSE':return state,None,None
    t='\n'.join(lines)
    try:
        if group=='ports':
            rows=scanner.status_rows(lines) if vendor=='cisco' else scanner.research_status(vendor,lines)
            if not rows:return 'FORMAT_UNKNOWN',None,None
            return 'PARSED',tuple(sorted(rows if isinstance(rows,dict) else (scanner.key(r[0]) for r in rows))),len(rows)
        if group=='neighbors' and vendor=='cisco':
            sig=neighbors_cisco(engine,lines,cmd.endswith(' detail'))
            return ('PARSED',sig,len(sig)) if sig is not None else ('FORMAT_UNKNOWN',None,None)
        if group=='fdb' and vendor=='cisco':
            if not re.search(r'(?im)^\s*(?:vlan\s+mac\s+address|mac\s+address\s+table|mac\s+address\s+type)',t):return 'FORMAT_UNKNOWN',None,None
            rows=[]
            for line in lines:
                if not engine.MAC_DOT.search(line):continue
                m=re.fullmatch(r'\s*(\S+)\s+([0-9a-f.]{14})\s+(\S+)\s+(\S+)\s*',line,re.I)
                n=re.fullmatch(r'\s*([0-9a-f.]{14})\s+(\S+)\s+(\S+)\s+(\S+)\s*',line,re.I)
                if m:vlan,mac,typ,port=m.groups()
                elif n:mac,typ,vlan,port=n.groups()
                else:return 'FORMAT_UNKNOWN',None,None
                rows.append((vlan.lower(),engine.clean_mac(mac),typ.lower(),engine.canonical_port(port).lower()))
            totals=re.findall(r'(?im)^\s*Total Mac Addresses for this criterion\s*:\s*(\d+)\s*$',t)
            if len(totals)!=1 or int(totals[0])!=len(rows):return 'FORMAT_ONLY',None,len(rows)
            return 'PARSED',tuple(sorted(rows)),len(rows)
        if vendor=='cisco' and group in ('config','startup'):
            cfg=engine.sticky_config(lines);return 'PARSED',tuple(cfg),len(cfg)
        if vendor=='cisco' and group=='port_security':
            names=('Port Security','Port Status','Maximum MAC Addresses','Total MAC Addresses','Configured MAC Addresses','Sticky MAC Addresses')
            fields=tuple(scanner.field(lines,n) for n in names)
            if all(fields) and all(re.fullmatch(r'\d+',x) for x in fields[2:]):return 'PARSED',fields,len(fields)
        if vendor=='cisco' and group=='port_mode':
            names=('Switchport','Administrative Mode','Access Mode VLAN','Voice VLAN');fields=tuple(scanner.field(lines,n) for n in names)
            if all(fields):return 'PARSED',fields,len(fields)
        if vendor=='cisco' and group=='secure_macs':
            totals=re.findall(r'(?im)^\s*Total Addresses\s*:\s*(\d+)\s*$',t)
            rows=[x for x in lines if engine.MAC_DOT.search(x)]
            if re.search(r'(?im)^\s*Vlan\s+Mac Address\s+Type\s+Ports?\b',t) and len(totals)==1 and int(totals[0])==len(rows):return 'PARSED',tuple(sorted(rows)),len(rows)
        if vendor=='cisco' and group=='port_config':
            if lines[-1].strip()=='end' and len([x for x in lines if x.startswith('interface ')])==1:return 'PARSED',tuple(lines),len(lines)
        if vendor=='huawei' and group=='config':
            blocks=scanner.huawei_blocks(lines)
            if lines[-1].strip()=='return' and blocks:return 'PARSED',tuple(lines),len(blocks)
        if vendor=='huawei' and group in ('fdb','sticky_macs','secure_macs','configured_secure_macs','sticky_config_macs','port_fdb','port_sticky','port_sticky_config','port_secure','port_secure_config'):
            if not re.search(r'(?im)^\s*MAC Address\s+(?:VLAN(?:/VSI(?:/BD)?)?|VLAN ID)\b',t):return 'FORMAT_UNKNOWN',None,None
            totals=re.findall(r'(?im)^\s*Total\s+(?:items|mac addresses|entries)\s*[:=]\s*(\d+)\s*$',t)
            rows=[x for x in lines if engine.MAC_DASH.search(x)]
            if len(totals)!=1 or int(totals[0])!=len(rows):return 'FORMAT_ONLY',None,len(rows)
            return 'PARSED',tuple(sorted(' '.join(x.split()) for x in rows)),len(rows)
        if vendor=='extreme' and group=='fdb':
            rows=[x for x in lines if engine.MAC_COLON.search(x)]
            if not re.search(r'(?im)^\s*Mac\s+Vlan\b',t):return 'FORMAT_UNKNOWN',None,None
            totals=re.findall(r'(?im)^\s*(?:Total(?: number of)?(?: FDB)? entries|Total number of MAC addresses)\s*[:=]\s*(\d+)\s*$',t)
            if len(totals)!=1 or int(totals[0])!=len(rows):return 'FORMAT_ONLY',None,len(rows)
            return 'PARSED',tuple(sorted(' '.join(x.split()) for x in rows)),len(rows)
        if group=='privilege':
            m=re.search(r'(?im)^Current privilege level is (\d+)\s*$',t)
            if m:return 'PARSED',(int(m[1]),),int(m[1])
    except (ValueError,KeyError,TypeError,IndexError):return 'FORMAT_UNKNOWN',None,None
    # Other successful responses still require vendor/firmware-specific parser validation.
    return 'UNVERIFIED_RESPONSE',None,len(lines)

def choose(results):
    parsed=[x for x in results if x['status']=='PARSED']
    if not parsed:return None,'NO_VERIFIED_PARSER'
    if any(x['_sig']!=parsed[0]['_sig'] for x in parsed):return None,'DIFFERENT_RESULTS_OR_LIVE_CHANGE'
    # Do not claim optimality based on unparsed alternatives.
    return min(parsed,key=lambda x:x['ms'])['command'],'FASTEST_OBSERVED_PARSED'

def identity(vendor,lines):
    text='\n'.join(lines); model=version=None
    patterns={'cisco':(r'(?im)\b(?:cisco\s+|Model number\s*:\s*)(WS-C[\w-]+|C\d[\w-]+)',r'(?im)\bVersion\s+([0-9][\w.()\-]+)'), 'huawei':(r'(?im)\b((?:S|CE)\d{4}[\w-]*)\b',r'(?im)\b(V\d{3}R\d{3}C\d{2}(?:SPC\d+)?)\b'), 'extreme':(r'(?im)\b(X\d{3}[\w-]*)\b',r'(?im)ExtremeXOS\s+(?:version\s+)?([0-9][\w.\-]+)')}
    for i,p in enumerate(patterns[vendor]):
        m=re.search(p,text)
        if m:
            if i==0:model=m[1]
            else:version=m[1]
    return {'model':model,'version':version}

def huawei_evidence(scanner,group,port,lines):
    t='\n'.join(lines); out={}
    if group=='identity':
        return identity('huawei',lines)
    if group=='ports' and port:
        try:
            rec=scanner.research_status('huawei',lines).get(scanner.vendor_key('huawei',port))
            return {'target_state':rec[1] if rec else 'UNKNOWN'}
        except (ValueError,KeyError,TypeError):return {'target_state':'UNKNOWN'}
    if group=='port_config':
        # Only one exact interface block; accept # or return terminator as shape, not authorization.
        headers=[x.strip()[10:].replace(' ','') for x in lines if x.strip().lower().startswith('interface ')]
        if len(headers)!=1 or scanner.vendor_key('huawei',headers[0])!=scanner.vendor_key('huawei',port) or lines[-1].strip().lower() not in ('#','return'):
            return {'target_config_shape':'UNKNOWN'}
        d=scanner.huawei_details([x.strip().lower() for x in lines])
        out={'target_config_shape':'RECOGNIZED','sticky_learning':d['sticky_learning'],'security_explicit_enabled':d['security']=='enabled','sticky_configured_count':d['sticky_configured'],'maximum_explicit':d['maximum'],'link_type':d['mode'] if d['mode'] in ('access','hybrid','trunk','dot1q-tunnel') else None,'data_vlan_explicit':int(d['vlan']) if d['vlan'].isdigit() and 1<=int(d['vlan'])<=4094 else None}
        # Other VRP variants; preserve uncertainty rather than assume default 1.
        mx=re.findall(r'(?im)^\s*port-security enable maximum (\d+)\s*$',t)
        if len(mx)==1:out['maximum_enable_variant']=int(mx[0]);out['security_explicit_enabled']=True
        out['voice_vlan_config_present']=bool(re.search(r'(?im)^\s*voice-vlan\b',t))
        out['hybrid_config_present']=bool(re.search(r'(?im)^\s*port hybrid\b',t))
        out['lag_config_present']=bool(re.search(r'(?im)^\s*eth-trunk\b',t))
        return out
    if group=='port_security':
        for label,key in [('Port security','security'),('Current learning mode','learning_mode'),('Max secure mac address','maximum'),('Total secure mac address','total')]:
            vals=re.findall(r'(?im)^\s*'+re.escape(label)+r'\s*:\s*([^\r\n]+?)\s*$',t)
            if len(vals)==1:
                val=vals[0].lower()
                if key in ('maximum','total') and val.isdecimal():out[key]=int(val)
                elif key=='security' and val in ('enabled','disabled','enable','disable'):out[key]=val
                elif key=='learning_mode' and val in ('secure-mac-address','sticky-mac-address','normal','sticky','secure'):out[key]=val
        return out or {'recognized_fields':0}
    if group.startswith('port_') and group in ('port_fdb','port_sticky','port_sticky_config','port_secure','port_secure_config'):
        # Positive matches only; zero detected is never a proof of vacancy.
        return {'positive_target_mac_count':scanner.observed_macs(lines,'huawei',port)}
    return out

def load_device(host):
    import yaml
    inv=yaml.safe_load((ROOT/'ansible/inventory/cisco_devices.yml').read_text())['cisco_sites']
    devices=[d for ds in inv.values() for d in ds if isinstance(d,dict) and str(d.get('host','')).strip()==host]
    cores=yaml.safe_load((ROOT/'ansible/inventory/core_devices.yml').read_text())['core_devices']
    if len(devices)!=1 or not isinstance(cores,list) or not cores or any(not isinstance(d,dict) or not d.get('host') or str(d['host']).strip()==host for d in cores):raise ValueError('Unknown, duplicate or core device')
    d=devices[0]; vendor=str(d.get('vendor','cisco')).lower(); user=str(d['user'])
    if vendor not in FIXED or not re.fullmatch(r'[A-Za-z0-9_.@-]+',user) or user.startswith('-'):raise ValueError('Inventory error')
    return vendor,user

def password():
    import yaml
    r=subprocess.run(['/usr/bin/ansible-vault','view','--vault-password-file',str(ROOT/'.vault_pass'),str(ROOT/'ansible/vars/cisco_connection.yml')],stdout=subprocess.PIPE,stderr=subprocess.PIPE,universal_newlines=True,timeout=20)
    if r.returncode:raise ValueError('Vault error')
    v=yaml.safe_load(r.stdout);p=v.get('ansible_password') or v.get('vault_switch_password')
    if not isinstance(p,str) or not p or '\n' in p or '\r' in p:raise ValueError('Vault value error')
    return p

def known_hosts(host):
    for p in (Path('/etc/portsec/sticky-known-hosts'),Path.home()/'.ssh/known_hosts'):
        if p.is_file():
            r=subprocess.run(['/usr/bin/ssh-keygen','-F',host,'-f',str(p)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
            if r.returncode==0:return p
    raise ValueError('No trusted host key')

def profile(engine,scanner,child,vendor,port):
    command_groups=commands(vendor,port); allowed={c for cs in command_groups.values() for c in cs}|{PAGING[vendor]}
    pat=prompt_pattern(vendor,str(child.after).strip()); deadline=time.monotonic()+240
    def run(cmd):
        if cmd not in allowed:raise ValueError('Command not allowed')
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError()
        started=time.monotonic();child.sendline(cmd)
        child.expect(pat,timeout=min(20,remaining));raw=str(child.before or '')
        lines=[x.rstrip() for x in raw.replace('\r','').split('\n') if x.strip() and x.strip()!=cmd]
        return lines,round((time.monotonic()-started)*1000)
    report={'version':'ACTIONS-140 R2 / HUAWEI PROFILE 1','vendor':vendor,'identity':{},'groups':{},'complete':False,'write_tested':False,'applied':False,'selection_scope':'Read-only capabilities; no write eligibility inferred. One timing per command.'}
    try:
        lines,_=run(PAGING[vendor]); st=classify(lines)
        if st not in ('RESPONSE','EMPTY'):raise ValueError('Pagination rejected')
        for group,cs in command_groups.items():
            results=[]
            report['groups'][group]={'candidate':None,'reason':'INCOMPLETE_GROUP','results':[]}
            for cmd in cs:
                print('  > '+cmd,flush=True)
                try:lines,ms=run(cmd)
                except Exception:
                    report['groups'][group]['results'].append({'command':cmd,'status':'TIMEOUT_OR_TRANSPORT','ms':None,'count':None});raise
                status,sig,count=assess(engine,scanner,vendor,group,cmd,lines)
                if group=='identity' and status in ('FORMAT_ONLY','UNVERIFIED_RESPONSE'):report['identity']=identity(vendor,lines)
                evidence=huawei_evidence(scanner,group,port,lines) if vendor=='huawei' and classify(lines)=='RESPONSE' else {}
                if evidence:
                    report.setdefault('evidence',{})[cmd]=evidence
                    print('    EVIDENCE: '+json.dumps(evidence,ensure_ascii=False,sort_keys=True),flush=True)
                result={'command':cmd,'ms':ms,'status':status,'count':count,'_sig':sig};results.append(result)
                report['groups'][group]['results'].append({k:v for k,v in result.items() if k!='_sig'})
                print(f'    {status} | {ms} ms'+(f' | count={count}' if count is not None else ''),flush=True)
                if status=='PAGED':raise ValueError('Pagination incomplete')
            best,why=choose(results)
            report['groups'][group]={'candidate':best,'reason':why,'results':[{k:v for k,v in x.items() if k!='_sig'} for x in results]}
        report['complete']=True
    except (Exception,KeyboardInterrupt):
        report['stop']='CLI timeout, prompt mismatch, pager or interrupted; no further commands'
    return report

def main():
    child=None;stage='Version';os.umask(0o077)
    try:
        if os.geteuid()==0:raise ValueError('Run without sudo')
        src=ROOT/'ansible/scripts'
        for name,digest in HASHES.items():
            if hashlib.sha256((src/name).read_bytes()).hexdigest()!=digest:raise ValueError('Not R2')
        sys.dont_write_bytecode=True;sys.path.insert(0,str(src));import switch_map_cli as engine, set_sticky_scan as scanner
        print('PORTSEC // ASTRA | ACTIONS-140 R2 RECOVERY | HUAWEI | READ ONLY')
        stage='IP / Inventory';host=str(ipaddress.IPv4Address(input('IP коммутатора: ').strip()));vendor,user=load_device(host)
        if vendor!='huawei':raise ValueError('Only Huawei')
        print('Профиль: '+vendor)
        port=input('Физически отключённый тестовый порт (например GE0/0/7): ').strip();
        if not port:raise ValueError('Port required')
        commands(vendor,port)
        stage='Known hosts';kh=known_hosts(host)
        stage='Vault';p=password()
        stage='SSH';child=engine.connect(host,user,p,vendor,known_hosts=kh);del p
        print('SSH OK',flush=True);stage='CLI';report=profile(engine,scanner,child,vendor,port)
        stage='Report';name='PORTSEC_CLI_PROFILE_'+vendor+'_'+time.strftime('%Y%m%d_%H%M%S')+'.json'
        with open(name,'x',encoding='utf-8') as f:json.dump(report,f,ensure_ascii=False,indent=2)
        print('REPORT: '+name);print('COMPLETE' if report['complete'] else 'PARTIAL');print('READ ONLY; PROFILE NOT INSTALLED; WRITE NOT TESTED');return 0 if report['complete'] else 2
    except (Exception,KeyboardInterrupt):
        print('STOP: '+stage+'; секреты и сырой CLI не выводятся; никаких изменений')
        if stage=='Known hosts':print('Нужен заранее проверенный SSH-ключ Huawei в known_hosts пользователя denis. Не отключайте проверку ключа.')
        return 1
    finally:
        if child is not None:
            try:child.close(force=True)
            except Exception:pass
if __name__=='__main__':sys.exit(main())
