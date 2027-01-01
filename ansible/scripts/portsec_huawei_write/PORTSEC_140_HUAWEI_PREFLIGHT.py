#!/usr/bin/env python3
"""Read-only S5720 V200R011C10 pilot; no changes to ASTRA or switch."""
import hashlib, ipaddress, re, secrets, sys, time, os, json
from pathlib import Path
import profile_base as base
MAC=r'[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}'

def port_key(p):
    p=re.sub(r'\s+','',p).lower()
    m=re.fullmatch(r'(ge|gi|gigabitethernet|eth|ethernet)(\d{1,2}/\d{1,2}/\d{1,3})',p)
    if not m:raise ValueError('PORT_FORMAT')
    return ('eth' if m[1] in ('eth','ethernet') else 'ge')+m[2]

def port_name(p, spaced=True):
    key=port_key(p)
    kind,number=('Ethernet',key[3:]) if key.startswith('eth') else ('GigabitEthernet',key[2:])
    return kind+(' ' if spaced else '')+number

def require(cond, reason):
    if not cond:raise ValueError(reason)

def clean(lines):return [x.strip() for x in lines if x.strip()]

def table(lines):
    ls=clean(lines); header=[]; total=[]; rows=[]; unknown=0
    for i,l in enumerate(ls):
        if re.fullmatch(r'-{3,}',l):continue
        if re.fullmatch(r'MAC Address\s+VLAN(?:/VSI(?:/BD)?)?\s+Learned-From\s+Type',l,re.I):header.append(i);continue
        m=re.fullmatch(r'Total items displayed\s*=\s*(\d+)',l,re.I)
        if m:total.append((i,int(m[1])));continue
        m=re.fullmatch(r'('+MAC+r')\s+(\d+)(?:/-){0,2}\s+(\S+)\s+(dynamic|static|sticky|security|sec-config|sticky-config|blackhole)',l,re.I)
        if m:
            a,v,p,t=m.groups()
            if not re.fullmatch(r'(?:GE|Gi|GigabitEthernet|XGE|XGigabitEthernet|Eth|Ethernet|10GE|25GE|40GE|100GE|Eth-Trunk)\d+(?:/\d+){0,3}|-|CPU',p,re.I):unknown+=1;continue
            rows.append((a.lower(),int(v),p.lower(),t.lower(),i));continue
        unknown+=1
    info={'header':len(header),'footer':len(total),'parsed_rows':len(rows),'unknown_lines':unknown,'reported_rows':total[0][1] if len(total)==1 else None}
    ok=(len(header)==len(total)==1 and total[0][1]==len(rows) and not unknown and all(header[0]<r[-1]<total[0][0] for r in rows) and len(set(r[:4] for r in rows))==len(rows) and all(1<=r[1]<=4094 for r in rows))
    return (set(r[:4] for r in rows) if ok else None),info

def lldp(lines):
    ls=clean(lines); head=0; rows=[]; unknown=0
    for l in ls:
        if re.fullmatch(r'-{3,}',l):continue
        if re.fullmatch(r'Local Intf\s+Neighbor Dev\s+Neighbor Intf\s+Exptime(?:\(s\))?',l,re.I):head+=1;continue
        t=l.split()
        if head==1 and len(t)>=4 and re.fullmatch(r'(?:GE|XGE|Eth|Ethernet|10GE|25GE|40GE|100GE|Eth-Trunk|GigabitEthernet|XGigabitEthernet)\d+(?:/\d+){0,3}',t[0],re.I) and t[-1].isdigit():rows.append(t[0].lower());continue
        unknown+=1
    return (set(rows) if head==1 and not unknown else None),{'header':head,'rows':len(rows),'unknown_lines':unknown}

def block(lines,target):
    ls=clean(lines); headers=[i for i,l in enumerate(ls) if l.lower().startswith('interface ')]
    require(len(headers)==1 and port_key(ls[headers[0]][10:])==target,'CONFIG_INTERFACE')
    require(ls[-1].lower() in ('#','return'),'CONFIG_END')
    i=headers[0]; tail=ls[i+1:]; end=next((j for j,l in enumerate(tail) if l.lower() in ('#','return')),None)
    require(end is not None and all(l.lower() in ('#','return') for l in tail[end:]),'CONFIG_BOUNDARY')
    return [l.lower() for l in tail[:end]]

def config_info(cfg):
    def values(p):
        result=[]
        for line in cfg:
            match=re.fullmatch(p,line)
            if match is not None:
                result.append(match.group(1))
        return result
    modes=values(r'port link-type (\S+)'); vlans=values(r'port default vlan (\d+)'); limits=values(r'port-security max-mac-num (\d+)'); entries=[]; unknown=0
    for l in cfg:
        if l in ('port-security mac-address sticky','port-security mac-address sticky enable'):continue
        if l.startswith('port-security mac-address'):
            m=re.fullmatch(r'port-security mac-address sticky ('+MAC+r') vlan (\d+)',l)
            if m:entries.append((m[1],int(m[2])))
            else:unknown+=1
    excluded=any(re.search(r'^(?:shutdown|eth-trunk\b|port hybrid\b|port trunk\b|voice-vlan\b|mac-limit\b|mac-authen\b|dot1x\b|authentication\b|port mux-vlan\b|dhcp snooping\b|port-security aging-time\b|port-security mac-address aging-time\b|port-security mac-address sticky-config\b)',l) or (l.startswith('description ') and re.search(r'uplink|trunk|stack|lag\b|backbone|core\b|reserved|магистрал|резерв|ядро',l,re.I)) for l in cfg)
    ps_unknown=[l for l in cfg if l.startswith('port-security ') and not (l in ('port-security enable','port-security mac-address sticky','port-security mac-address sticky enable') or re.fullmatch(r'port-security (?:max-mac-num \d+|protect-action (?:restrict|protect|shutdown)|mac-address sticky '+MAC+r' vlan \d+)',l))]
    info={'mode':modes[0] if len(modes)==1 and modes[0] in ('access','hybrid','trunk','dot1q-tunnel') else 'unknown/default','data_vlan':int(vlans[0]) if len(vlans)==1 else None,'maximum_explicit':int(limits[0]) if len(limits)==1 else None,'security_enabled':'port-security enable' in cfg,'sticky_learning':any(l in cfg for l in ('port-security mac-address sticky','port-security mac-address sticky enable')),'configured_sticky_count':len(entries),'unknown_mac_config':unknown,'unknown_security_lines':len(ps_unknown),'excluded_features':excluded,'voice_present':any(l.startswith('voice-vlan') for l in cfg),'hybrid_present':any(l.startswith('port hybrid') for l in cfg),'protect_action':next(iter(values(r'port-security protect-action (restrict|protect|shutdown)')),'default/unknown')}
    return info,entries

def detailed_state(lines,target):
    ls=clean(lines); physical=[]; proto=[]; pvid=[]
    for l in ls:
        m=re.fullmatch(r'(\S+) current state\s*:\s*(DOWN|UP|Administratively DOWN)',l,re.I)
        if m:
            try:physical.append((port_key(m[1]),m[2].lower()))
            except ValueError:pass
        m=re.fullmatch(r'Line protocol current state\s*:\s*(DOWN|UP)',l,re.I)
        if m:proto.append(m[1].lower())
        m=re.search(r'\bPVID\s*:\s*(\d+)',l,re.I)
        if m:pvid.append(int(m[1]))
    return {'down':physical==[(target,'down')] and proto==['down'],'pvid':pvid[0] if len(pvid)==1 else None}

def matches_port(row,target):
    try:return port_key(row[2])==target
    except ValueError:return False

def evaluate(scanner,target,res,protected):
    facts={}; reasons=[]; parsed={}
    def check(cond,code):
        if not cond:reasons.append(code)
    def get(name):return res.get(name,[])
    for name in ('fdb','sticky','security','sec_config'):
        parsed[name],facts[name]=table(get(name));check(parsed[name] is not None,name.upper()+'_FORMAT')
        if parsed[name] is not None:facts[name]['target_count']=sum(matches_port(x,target) for x in parsed[name])
    neighbors,facts['lldp']=lldp(get('lldp'));check(neighbors is not None,'LLDP_FORMAT')
    if neighbors is not None:
        found=any(matches_port(('',0,p,''),target) for p in neighbors);facts['lldp']['target_present']=found;check(not found,'LLDP_TARGET')
    try:
        statuses=[scanner.research_status('huawei',get(n)) for n in ('status1','status2')];facts['status']=[s.get(target,('','unknown',''))[1] for s in statuses];check(facts['status']==['notconnect','notconnect'] and set(statuses[0])==set(statuses[1]),'STATUS_NOT_STABLE_DOWN')
    except Exception:check(False,'STATUS_FORMAT')
    facts['detail']=detailed_state(get('detail'),target);check(facts['detail']['down'],'DETAIL_NOT_DOWN')
    check(target not in protected,'PROTECTED_PORT')
    try:
        cfg=block(get('config'),target);facts['config'],entries=config_info(cfg);i=facts['config'];check(i['mode']=='access','ACCESS_NOT_EXPLICIT');check(i['data_vlan'] is not None and 1<=i['data_vlan']<=4094,'DATA_VLAN_UNKNOWN');check(facts['detail']['pvid']==i['data_vlan'],'PVID_MISMATCH_OR_UNKNOWN');check(i['maximum_explicit'] in (1,2),'LIMIT_NOT_EXPLICIT_1_OR_2');check(i['security_enabled'] and i['sticky_learning'],'SECURITY_NOT_CONFIRMED');check(not i['excluded_features'] and not i['unknown_security_lines'] and not i['unknown_mac_config'],'EXCLUDED_OR_UNKNOWN_CONFIG');check(len(entries)==len(set(entries)),'CONFIG_DUPLICATE');check(i['maximum_explicit'] is not None and len(entries)<=i['maximum_explicit'],'CONFIG_LIMIT');check(all(v==i['data_vlan'] for _,v in entries),'EXISTING_VLAN_MISMATCH')
        if all(parsed[n] is not None for n in parsed):
            observed={n:{(a,v,t) for a,v,p,t in rs if matches_port((a,v,p,t),target)} for n,rs in parsed.items()}
            expected={(a,v,'sticky') for a,v in entries};check(observed['sticky']==expected and observed['fdb']==expected,'MAC_CONFIG_TABLE_MISMATCH');check(not observed['security'] and not observed['sec_config'],'OTHER_SECURE_MAC')
    except (ValueError,KeyError,IndexError,TypeError):check(False,'CONFIG_FORMAT');entries=[]
    ident=base.identity('huawei',get('identity'));facts['identity']=ident;check(bool(ident['model'] and ident['model'].startswith('S5720') and ident['version']=='V200R011C10SPC600'),'MODEL_VERSION_NOT_PILOT')
    # Full config is used only for collision screening; no global configuration output.
    full=clean(get('full'));check(bool(full and full[-1]=='return' and len([l for l in full if l.startswith('interface ')])>=2),'FULL_CONFIG_INCOMPLETE')
    try:
        blocks=scanner.huawei_blocks(full);check(bool(blocks and blocks.get(target)==cfg),'FULL_TARGET_CONFIG_MISMATCH')
    except Exception:check(False,'FULL_TARGET_CONFIG_MISMATCH')
    return facts,reasons,entries,parsed

def generate(facts,entries,parsed,full):
    used={a for rows in parsed.values() for a,v,p,t in rows}|set(re.findall(MAC,'\n'.join(full).lower()))
    i=facts['config'];out=[]
    for _ in range(i['maximum_explicit']):
        for attempt in range(100):
            s='02'+secrets.token_hex(5);m='-'.join(s[j:j+4] for j in (0,4,8))
            if m not in used:used.add(m);out.append(m);break
        else:raise ValueError('MAC_GENERATION')
    return out

def inventory_protected(host):
    import yaml
    inv=yaml.safe_load((base.ROOT/'ansible/inventory/cisco_devices.yml').read_text())['cisco_sites']
    d=[d for ds in inv.values() for d in ds if isinstance(d,dict) and str(d.get('host','')).strip()==host][0];raw=d.get('protected_ports',[])
    if isinstance(raw,dict):items=list(raw)
    elif isinstance(raw,list):items=[x if isinstance(x,str) else (x.get('port') or x.get('name') or x.get('interface')) for x in raw]
    else:raise ValueError('PROTECTED_LIST')
    require(all(isinstance(p,str) and p.strip() for p in items),'PROTECTED_LIST')
    # Non-GE protected ports are not equal to a GE target, but malformed GE aliases stop.
    out=set()
    for p in items:
        if re.match(r'(?i)^(?:GE|Gi|GigabitEthernet|Eth(?:ernet)?)(?=\s*\d)',p.strip()):out.add(port_key(p))
        elif not re.fullmatch(r'(?i)(?:XGE|XGigabitEthernet|Eth|Ethernet|10GE|25GE|40GE|100GE|Eth-Trunk)\s*\d+(?:/\d+){0,3}',p.strip()):raise ValueError('PROTECTED_LIST_FORMAT')
    return out

def main():
    child=None;stage='BASELINE';os.umask(0o077);sys.dont_write_bytecode=True
    try:
        require(os.geteuid()!=0,'RUN_WITHOUT_SUDO');src=base.ROOT/'ansible/scripts'
        for name,h in base.HASHES.items():require(hashlib.sha256((src/name).read_bytes()).hexdigest()==h,'BASELINE_MISMATCH')
        sys.path.insert(0,str(src));import switch_map_cli as engine,set_sticky_scan as scanner
        print('PORTSEC // ASTRA | ACTIONS-140 R2 | HUAWEI PREFLIGHT | READ ONLY')
        stage='INVENTORY';host=str(ipaddress.IPv4Address(input('IP Huawei: ').strip()));vendor,user=base.load_device(host);require(vendor=='huawei','NOT_HUAWEI');target=port_key(input('DOWN-порт [GE0/0/7]: ').strip() or 'GE0/0/7');protected=inventory_protected(host)
        stage='SSH';child=engine.connect(host,user,base.password(),vendor,known_hosts=base.known_hosts(host));pat=base.prompt_pattern(vendor,str(child.after).strip());print('SSH OK',flush=True)
        name=port_name(target);commands={'identity':'display version','status1':'display interface brief','config':'display current-configuration interface '+name,'detail':'display interface '+name,'fdb':'display mac-address','sticky':'display mac-address sticky','security':'display mac-address security','sec_config':'display mac-address sec-config','lldp':'display lldp neighbor brief','full':'display current-configuration','status2':'display interface brief'}
        deadline=time.monotonic()+180
        def run(cmd):
            child.sendline(cmd);child.expect(pat,timeout=min(30,max(1,deadline-time.monotonic())));return [x.rstrip() for x in str(child.before or '').replace('\r','').split('\n') if x.strip() and x.strip()!=cmd]
        stage='CLI';require(base.classify(run('screen-length 0 temporary')) in ('RESPONSE','EMPTY'),'PAGING');res={};cmds={}
        for k,cmd in commands.items():
            print(' > '+cmd,flush=True);t=time.monotonic();lines=run(cmd);st=base.classify(lines);cmds[k]={'status':st,'ms':round((time.monotonic()-t)*1000)};print('   '+st,flush=True);require(st!='PAGED','PAGED');res[k]=lines if st=='RESPONSE' else []
        facts,reasons,entries,parsed=evaluate(scanner,target,res,protected);report={'version':'ACTIONS-140 R2 HUAWEI PREFLIGHT','commands':cmds,'facts':facts,'blockers':reasons,'write_tested':False,'installed':False}
        print(json.dumps(facts,ensure_ascii=False,indent=2));print('BLOCKERS: '+(', '.join(reasons) or 'NONE (read-only evidence)'))
        if not reasons:
            macs=generate(facts,entries,parsed,res['full']);v=facts['config']['data_vlan'];print('PLAN ONLY; NOT EXECUTED; no save; recheck port before manual trial')
            plan=['system-view','interface '+name]+[f'undo port-security mac-address sticky {m} vlan {v0}' for m,v0 in entries]+[f'port-security mac-address sticky {m} vlan {v}' for m in macs]+['return','display current-configuration interface '+name,'display mac-address sticky']
            pn='PORTSEC_HUAWEI_PRIVATE_PLAN_'+time.strftime('%Y%m%d_%H%M%S')+'.txt'
            with open(pn,'x',encoding='utf-8') as f:f.write('\n'.join(plan)+'\n')
            print('PRIVATE PLAN: '+pn+'; не присылай и не выполняй до согласования теста.')
        out='PORTSEC_HUAWEI_PREFLIGHT_'+time.strftime('%Y%m%d_%H%M%S')+'.json'
        with open(out,'x',encoding='utf-8') as f:json.dump(report,f,ensure_ascii=False,indent=2)
        print('REPORT: '+out+' | READ ONLY; WRITE NOT TESTED');return 0 if not reasons else 2
    except (Exception,KeyboardInterrupt):print('STOP: '+stage+'; no raw CLI; no changes');return 1
    finally:
        if child is not None:
            try:child.close(force=True)
            except Exception:pass
if __name__=='__main__':sys.exit(main())
