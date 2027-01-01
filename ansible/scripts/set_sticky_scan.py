#!/usr/bin/env python3
"""ACTIONS-135: read-only multi-vendor security research. No configuration commands."""
import argparse
import ipaddress
import json
import re
import sys
import time

PORT = re.compile(r'(?i)(?:Fa|Gi|Te|Eth|FastEthernet|GigabitEthernet|TenGigabitEthernet|Ethernet)\d+(?:/\d+){0,2}\Z')
ERROR = re.compile(r'(?im)^\s*(?:%\s*)?(?:invalid input|incomplete command|ambiguous command|unknown command|authorization failed|permission denied|error:|command authorization failed|access denied|not authorized)|--\s*more\s*--')
RESERVED = re.compile(r'(?i)uplink|trunk|stack|lag\b|port.channel|backbone|core\b|reserved|магистрал|резерв|ядро')


def key(port):
    s = str(port).strip().lower()
    for a,b in [('fastethernet','fa'),('gigabitethernet','gi'),('tengigabitethernet','te'),('ethernet','eth')]:
        if s.startswith(a): return b+s[len(a):]
    return s


def status_rows(lines):
    # Column positions from Cisco header, not words in interface descriptions.
    header = None
    rows = []
    for line in lines:
        if re.match(r'^\s*Port\s+Name\s+Status\s+Vlan\b', line, re.I):
            header = (line.index('Status'), line.index('Vlan')) if 'Status' in line and 'Vlan' in line else None
            continue
        if header is None: continue
        words = line.split()
        if not words or not PORT.fullmatch(words[0]): continue
        a,b = header
        state = line[a:b].strip().lower()
        v = line[b:].split()
        rows.append((words[0],state,v[0] if v else '',line[len(words[0]):a].strip()))
    if header is None or not rows or len({key(x[0]) for x in rows}) != len(rows):
        raise ValueError('Неподдерживаемый или неполный вывод interfaces status')
    return rows


def field(lines, name):
    values = [m.group(1).strip().lower() for x in lines for m in [re.fullmatch(r'\s*'+re.escape(name)+r'\s*:\s*(.*?)\s*',x,re.I)] if m]
    return values[0] if len(values)==1 else ''


def check(port, config, security, mode):
    cfg = [x.strip().lower() for x in config if x.strip()]
    blocks = [x for x in cfg if x.startswith('interface ')]
    if len(blocks)!=1 or key(blocks[0][10:]) != key(port): return 'Нет точного блока интерфейса'
    if 'end' not in cfg: return 'Неполный running-config интерфейса'
    if any(x.startswith(('shutdown','channel-group','switchport voice vlan','switchport trunk','switchport mode trunk','no switchport','switchport port-security aging')) for x in cfg): return 'Исключённая конфигурация'
    if any(RESERVED.search(x) for x in cfg if x.startswith('description ')): return 'Защищённое назначение'
    if 'switchport mode access' not in cfg or field(mode,'Administrative Mode')!='static access' or field(mode,'Switchport')!='enabled': return 'Не подтверждён access'
    if 'switchport port-security' not in cfg or 'switchport port-security mac-address sticky' not in cfg: return 'Sticky learning не настроен'
    if any(x.startswith('switchport port-security mac-address ') and x!='switchport port-security mac-address sticky' for x in cfg): return 'Уже есть MAC или неизвестная строка'
    if field(security,'Port Security')!='enabled' or field(security,'Port Status')!='secure-down': return 'Не подтверждён Secure-down'
    if any(field(security,x)!='0' for x in ('Total MAC Addresses','Configured MAC Addresses','Sticky MAC Addresses')): return 'MAC уже есть или счётчики неизвестны'
    if field(security,'Maximum MAC Addresses')!='1': return 'Лимит MAC не равен 1'
    return ''


def details(port, config, security, mode):
    cfg=[x.strip().lower() for x in config if x.strip()]
    blocks=[x for x in cfg if x.startswith('interface ')]
    valid=len(blocks)==1 and key(blocks[0][10:])==key(port) and 'end' in cfg
    ps=[x for x in cfg if re.match(r'^switchport port-security(?: |$)',x)]
    explicit=[x for x in ps if x.startswith('switchport port-security mac-address sticky ')]
    parsed=[x for x in explicit if re.search(r'(?:^| )[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}(?: |$)',x)]
    def number(name):
        v=field(security,name)
        return int(v) if re.fullmatch(r'[0-9]{1,9}',v) else None
    return {'security_lines':len(ps) if valid else None,
            'sticky_configured':len(parsed) if valid and len(parsed)==len(explicit) else None,
            'sticky_learning':('switchport port-security mac-address sticky' in cfg) if valid else None,
            'security':field(security,'Port Security') or None,
            'secure_status':field(security,'Port Status') or None,
            'maximum':number('Maximum MAC Addresses'), 'total_mac':number('Total MAC Addresses'),
            'configured_mac':number('Configured MAC Addresses'),'sticky_mac':number('Sticky MAC Addresses'),
            'mode':field(mode,'Administrative Mode') or None, 'violation':field(security,'Violation Mode') or None}


def scan(run, protected, deadline, clock=time.monotonic, target=None):
    ready=[]; skipped=[]; examined=0; records=[]; complete=False; reason=''
    def command(text):
        if clock()>=deadline: raise TimeoutError('Лимит времени опроса')
        lines=run(text, max(1,min(8,deadline-clock())))
        if ERROR.search('\n'.join(lines)) or MORE_ERROR.search('\n'.join(lines)): raise ValueError('Команда чтения отклонена')
        return lines
    def report():
        # A partial report cannot grant permission for a future write.
        if not complete:
            for x in records:
                if x['decision']=='candidate': x.update(decision='unverified',reason='Не завершена контрольная проверка')
        verified=[{'port':x['port'],'vlan':x['vlan']} for x in records if x['decision']=='ready']
        return {'complete':complete,'ready':verified,'skipped':skipped,'examined':examined,'ports':records,
                'counts':{'physical':len(records),'down':sum(x['state']=='notconnect' for x in records),
                          'up':sum(x['state']=='connected' for x in records),
                          'other':sum(x['state'] not in ('connected','notconnect') for x in records),
                          'examined':examined,'ready':len(verified),
                          'excluded':sum(x['decision']=='excluded' for x in records),
                          'unverified':sum(x['decision']=='unverified' for x in records)},'reason':reason}
    command('terminal length 0')
    rows=status_rows(command('show interfaces status'))
    all_keys={key(x[0]) for x in rows}
    if target is not None:
        rows=[x for x in rows if key(x[0])==key(target)]
        if len(rows)!=1: raise ValueError('Порт не найден')
    for port,state,vlan,desc in rows:
        x={'port':port,'state':state,'vlan':vlan,'decision':'unverified','reason':'Ещё не проверен'}
        if state!='notconnect': x.update(decision='excluded',reason='Порт не в состоянии notconnect')
        elif key(port) in protected or RESERVED.search(desc) or not vlan.isdecimal():
            x.update(decision='excluded',reason='Защищённый или не access'); skipped.append({'port':port,'reason':x['reason']})
        records.append(x)
    for x in records:
        if x['decision']!='unverified': continue
        port=x['port']
        try:
            config=command('show running-config interface '+port)
            sec=command('show port-security interface '+port)
            mode=command('show interfaces '+port+' switchport')
            x.update(details(port,config,sec,mode)); why=check(port,config,sec,mode); examined+=1
        except (TimeoutError,ValueError,RuntimeError):
            x['reason']='Команда чтения отклонена или истёк лимит';reason='Опрос прерван: команда не поддерживается или истёк лимит';return report()
        if why:
            x.update(decision='excluded',reason=why);skipped.append({'port':port,'reason':why})
        else: x.update(decision='candidate',reason='Ожидает повторной проверки состояния')
    try:
        latest={key(p): (s,v,d) for p,s,v,d in status_rows(command('show interfaces status'))}
    except (TimeoutError,ValueError,RuntimeError):
        reason='Не получена контрольная таблица состояния';return report()
    if set(latest)!=all_keys:
        reason='Состав таблицы портов изменился';return report()
    for x in records:
        if x['decision']!='candidate': continue
        state=latest.get(key(x['port']))
        if state and state[:2]==('notconnect',x['vlan']) and not RESERVED.search(state[2]): x.update(decision='ready',reason='Подходит; повторная проверка DOWN пройдена')
        else:
            x.update(decision='excluded',reason='Состояние изменилось при проверке');skipped.append({'port':x['port'],'reason':x['reason']})
    complete=True
    return report()



# Research-only profiles. No new platform is authorized for writing.
HW_PORT = re.compile(r'(?i)(?:GE|XGE|10GE|25GE|40GE|100GE|GigabitEthernet|XGigabitEthernet|Ethernet|Eth)\d+(?:/\d+){1,3}\Z')
EX_PORT = re.compile(r'\d{1,4}(?::\d{1,4})?\Z')
MAC = re.compile(r'(?i)\b(?:[0-9a-f]{4}(?:[.\-][0-9a-f]{4}){2}|[0-9a-f]{2}(?::[0-9a-f]{2}){5})\b')
MORE_ERROR = re.compile(r'(?im)unrecognized command|wrong parameter|too many parameters|invalid command|unknown keyword|not supported|incomplete command|insufficient privilege|authorization failed|permission denied|\berror\s*:|----\s*more\s*----|PORTSEC_COMMAND_ERROR')


def vendor_key(vendor, port):
    p=str(port).strip().lower()
    if vendor=='huawei':
        p=re.sub(r'^(?:xgigabitethernet|10ge)(?=\d)','xge',p)
        p=re.sub(r'^(?:gigabitethernet|gi)(?=\d)','ge',p)
        p=re.sub(r'^ethernet(?=\d)','eth',p)
    return key(p) if vendor=='cisco' else p


def research_status(vendor, lines):
    text='\n'.join(lines)
    rows={}
    if vendor=='huawei':
        if not re.search(r'(?im)^\s*Interface\s+PHY\s+Protocol\b',text):raise ValueError('Не подтверждён заголовок PHY/Protocol')
        for line in lines:
            t=line.split()
            if not t or not HW_PORT.fullmatch(t[0]):continue
            if len(t)<3:raise ValueError('Неполная строка интерфейса')
            raw=t[1].lower()+'/'+t[2].lower()
            state='connected' if raw=='up/up' else ('notconnect' if raw=='down/down' else 'other')
            k=vendor_key(vendor,t[0]); rec=(t[0],state,raw)
            if k in rows:raise ValueError('Повтор порта')
            rows[k]=rec
    else:
        if not re.search(r'(?im)^\s*Port\s+Virtual\s+Port\s+Link\b',text) or not re.search(r'(?im)^\s*Link State\s*:',text):raise ValueError('Не подтверждена таблица EXOS')
        for line in lines:
            t=line.split()
            if not t or not EX_PORT.fullmatch(t[0]):continue
            if len(t)<4 or not t[1].upper().startswith('VR-'):raise ValueError('Неподдерживаемая строка EXOS')
            admin,link=t[2].upper(),t[3].upper();raw=admin+'/'+link
            state='connected' if raw=='E/A' else ('notconnect' if raw=='E/R' else 'other')
            if t[0] in rows:raise ValueError('Повтор порта')
            rows[t[0]]=(t[0],state,raw)
    if not rows:raise ValueError('Физические порты не распознаны')
    return rows


def huawei_blocks(lines):
    # A terminating return is required. No raw configuration leaves this process.
    if not lines or lines[-1].strip().lower()!='return':return None
    blocks={}; current=None
    for line in lines:
        t=line.strip()
        if t.startswith('interface '):
            p=t[10:].replace(' ','')
            current=vendor_key('huawei',p) if HW_PORT.fullmatch(p) else None
            if current:
                if current in blocks:return None
                blocks[current]=[]
        elif t=='#' or t=='return':current=None
        elif current:blocks[current].append(t.lower())
    return blocks or None


def huawei_details(cfg):
    ps=[x for x in cfg if re.match(r'^port-security(?:\s|$)',x)]
    explicit=[x for x in ps if re.match(r'^port-security mac-address sticky(?:-config)?\s+',x) and x!='port-security mac-address sticky enable']
    macs={m.group(0).lower() for x in explicit for m in MAC.finditer(x)}
    limit=[int(m.group(1)) for x in ps for m in [re.fullmatch(r'port-security max-mac-num (\d+)',x)] if m]
    mode=[x.split()[-1] for x in cfg if x.startswith('port link-type ')]
    vlan=[x.split()[-1] for x in cfg if re.fullmatch(r'port default vlan \d+',x)]
    act=[x.split()[-1] for x in ps if x.startswith('port-security protect-action ')]
    return dict(security_lines=len(ps),sticky_configured=len(macs) if all(MAC.search(x) for x in explicit) else None,sticky_learning=any(x in ps for x in ('port-security mac-address sticky','port-security mac-address sticky enable')),security='enabled' if 'port-security enable' in ps else 'не подтверждён',maximum=limit[0] if len(limit)==1 else None,mode=mode[0] if len(mode)==1 else None,vlan=vlan[0] if len(vlan)==1 else '',violation=act[0] if len(act)==1 else None)


def observed_macs(lines,vendor,port):
    # Report only positively matched rows. No match is not proof of an empty table.
    if lines is None:return None
    hits=set()
    for line in lines:
        m=MAC.search(line)
        if not m:continue
        tokens=[x.strip('(),*') for x in line.split()]
        if vendor=='extreme':
            # EXOS FDB port is the final token (not the VLAN or age).
            matched=bool(tokens and tokens[-1]==port)
        else:matched=any(HW_PORT.fullmatch(x) and vendor_key(vendor,x)==vendor_key(vendor,port) for x in tokens)
        if matched:hits.add(re.sub(r'[^0-9a-f]','',m.group(0).lower()))
    return len(hits) if hits else None


def expand_spec(spec):
    result=set()
    for part in spec.split(','):
        if EX_PORT.fullmatch(part):result.add(part);continue
        m=re.fullmatch(r'(\d{1,4}(?::\d{1,4})?)-(\d{1,4}(?::\d{1,4})?)',part)
        if not m:return None
        a,b=m.groups();pa,_,i=a.rpartition(':');pb,_,j=b.rpartition(':')
        if pa!=pb or not 1<=int(i)<=int(j)<=1024:return None
        result.update((pa+':' if pa else '')+str(n) for n in range(int(i),int(j)+1))
    return result


def exos_details(lines,port):
    # Explicit per-port references only. Other/global syntax is not inferred.
    if lines is None:return {},[]
    vlans=set();tagged=False;ps=0;unknown=False;limits=[];locked=False;static=set();reserved=False;lag=False
    for line in lines:
        s=line.strip()
        l=re.match(r'(?i)^enable sharing (\S+) grouping (\S+)',s)
        if l:
            members=expand_spec(l.group(2))
            lag|=l.group(1)==port or (members is not None and port in members)
        d=re.match(r'(?i)^configure ports? (\S+) (?:description-string|display-string) (.*)',s)
        if d:
            members=expand_spec(d.group(1))
            reserved|=bool(members is not None and port in members and RESERVED.search(d.group(2)))
        m=re.match(r'(?i)^configure vlan ["\']?([A-Za-z0-9_.-]+)["\']? add ports (\S+) (tagged|untagged)\b',s)
        if m:
            v,spec,tag=m.groups();ports=expand_spec(spec)
            if ports is None:unknown=True
            elif port in ports:vlans.add(v);tagged|=tag.lower()=='tagged'
        m=re.match(r'(?i)^configure (?:mac-locking )?ports (\S+)\s+(.+)$',s)
        if m and re.search(r'(?i)limit-learning|lock-learning|mac-locking|unlock-learning',s):
            ports=expand_spec(m.group(1))
            if ports is None:unknown=True
            elif port in ports:
                ps+=1;locked|=bool(re.search(r'(?i)\block-learning\b',m.group(2)))
                n=re.search(r'(?i)\blimit-learning (\d+)\b',m.group(2))
                if n:limits.append(int(n.group(1)))
        m=re.match(r'(?i)^create fdb (\S+) vlan ["\']?[A-Za-z0-9_.-]+["\']? ports (\S+)',s)
        if m:
            ports=expand_spec(m.group(2))
            if ports is None:unknown=True
            elif port in ports and MAC.fullmatch(m.group(1)):ps+=1;static.add(m.group(1).lower())
    return dict(lag=lag,reserved=reserved,security_lines=ps if ps and not unknown else None,static_observed=len(static) if static else None,maximum=limits[0] if len(limits)==1 and not unknown else None,mode='tagged' if tagged else ('untagged' if vlans else None),vlan=', '.join(sorted(vlans)),security='lock-learning' if locked else ('limit-learning' if limits else None)),sorted(vlans)


def research_scan(vendor,run,protected,deadline,clock=time.monotonic,target=None):
    records=[];journal=[];failures=[];complete=False;examined=0
    def cmd(text,optional=False):
        if clock()>=deadline:raise TimeoutError('Лимит времени опроса')
        try:lines=run(text,max(1,min(20,deadline-clock())))
        except Exception:
            journal.append({'command':text,'status':'timeout/transport'});raise RuntimeError('Сессия прервана')
        if ERROR.search('\n'.join(lines)) or MORE_ERROR.search('\n'.join(lines)):
            journal.append({'command':text,'status':'rejected'});failures.append(text)
            if optional:return None
            raise ValueError('Команда отклонена')
        if text.startswith(('show ','display ')) and not any(x.strip() for x in lines):
            journal.append({'command':text,'status':'empty'});failures.append(text)
            if optional:return None
            raise ValueError('Пустой вывод')
        journal.append({'command':text,'status':'ok'})
        return lines
    def report(reason):
        return dict(complete=complete,ready=[],skipped=[{'port':x['port'],'reason':x['reason']} for x in records if x['decision']=='excluded'],examined=examined,ports=records,reason=reason,commands=journal,command_failures=failures,counts=dict(physical=len(records),down=sum(x['state']=='notconnect' for x in records),up=sum(x['state']=='connected' for x in records),other=sum(x['state']=='other' for x in records),examined=examined,ready=0,excluded=sum(x['decision']=='excluded' for x in records),unverified=sum(x['decision']=='unverified' for x in records)))
    try:
        if vendor=='huawei':
            cmd('screen-length 0 temporary');cmd('display version',True);status='display interface brief'
        else:
            cmd('disable clipaging');cmd('show version',True);status='show ports configuration no-refresh'
        before=research_status(vendor,cmd(status));protected={vendor_key(vendor,p) for p in protected}
        if target is not None and vendor_key(vendor,target) not in before: raise ValueError('Порт не найден')
        for k,(port,state,raw) in before.items():
            if target is not None and k!=vendor_key(vendor,target):continue
            excluded=state!='notconnect' or k in protected
            records.append(dict(port=port,state=state,raw_state=raw,vlan='',decision='excluded' if excluded else 'unverified',reason='Не свободен или защищён' if excluded else 'Ожидает исследования'))
        if vendor=='huawei':
            config=huawei_blocks(cmd('display current-configuration',True) or [])
            cmd('display port vlan',True);cmd('display port-security',True)
            fdb=cmd('display mac-address',True);sticky=cmd('display mac-address sticky',True);secure=cmd('display mac-address security',True)
            for x in records:
                if x['decision']=='excluded':continue
                cfg=(config or {}).get(vendor_key(vendor,x['port']))
                if cfg is None:
                    x['reason']='Блок интерфейса не подтверждён';continue
                x.update(huawei_details(cfg));x['total_mac']=observed_macs(fdb,vendor,x['port']);x['sticky_mac']=observed_macs(sticky,vendor,x['port']);x['secure_observed']=observed_macs(secure,vendor,x['port']);examined+=1
                if (x['mode'] in ('trunk','hybrid') or any(s.startswith('eth-trunk ') or s=='shutdown' or (s.startswith('description ') and RESERVED.search(s)) for s in cfg)):
                    x.update(decision='excluded',reason='Trunk/hybrid/LAG или защищённое назначение')
                elif x['sticky_configured'] or x['sticky_mac'] or x['total_mac'] or x['secure_observed']:
                    x.update(decision='excluded',reason='Обнаружены существующие MAC')
                else:x['reason']='VRP: данные собраны; пустота MAC и право записи требуют проверки формата'
        else:
            config=cmd('show configuration',True);cmd('show sharing',True);fdb=cmd('show fdb',True);cmd('show mac-locking stations',True)
            cache={}
            for x in records:
                if x['decision']=='excluded':continue
                info,vlans=exos_details(config,x['port']);x.update(info);x['total_mac']=observed_macs(fdb,vendor,x['port']);examined+=int(config is not None)
                if x.get('lag') or x.get('reserved') or x.get('mode')=='tagged' or len(vlans)>1 or x.get('total_mac') or x.get('static_observed'):
                    x.update(decision='excluded',reason='LAG/резерв/Tagged/несколько VLAN или обнаружены MAC');continue
                if len(vlans)==1:
                    v=vlans[0]
                    if v not in cache:cache[v]=cmd('show vlan '+v+' security',True)
                    if cache[v]:
                        for line in cache[v]:
                            t=line.split()
                            if len(t)==6 and t[0]==x['port'] and all(n.isdecimal() for n in t[3:]):
                                x.update(maximum=int(t[1]) if t[1].isdecimal() else None,secure_status=t[2],learned=int(t[3]),blackholed=int(t[4]),locked=int(t[5]))
                                if any(int(n)>0 for n in t[3:]):x.update(decision='excluded',reason='EXOS: обнаружены learned/blackholed/locked MAC')
                if x['decision']!='excluded':x['reason']='EXOS: отдельная MAC security; sticky Cisco неприменим, нужна валидация'
        after=research_status(vendor,cmd(status))
        if set(after)!=set(before):return report('Состав таблицы портов изменился')
        for x in records:
            if x['decision']=='unverified' and after[vendor_key(vendor,x['port'])][1]!='notconnect':x.update(decision='excluded',reason='Состояние изменилось')
        # Successful status snapshots do not imply full security evidence.
        complete=not failures and all(x['decision']!='unverified' or (x.get('security_lines') is not None and x.get('mode') is not None) for x in records)
        return report('Исследование завершено; запись запрещена' if complete else 'Часть команд/данных не подтверждена; запись запрещена')
    except (ValueError,RuntimeError,TimeoutError):return report('Неполный опрос; запись запрещена')


def main():
    # Compatibility entry point; all live checks now use the unified engine.
    from switch_map_cli import security_main
    return security_main(['--security-check'] + sys.argv[1:])

if __name__=='__main__': sys.exit(main())

# ACTIONS-140 r2: command construction only. Never use unvalidated CLI tokens.
def sticky_plan(vendor, port, vlan, mac):
    if vendor not in ('cisco','huawei','extreme'):
        raise ValueError('Unknown vendor')
    if vendor=='huawei' and isinstance(port,str): port=re.sub(r'^Gi(?=\d)','GigabitEthernet',port,flags=re.I)
    if not isinstance(port,str) or not {'cisco':PORT,'huawei':HW_PORT,'extreme':EX_PORT}[vendor].fullmatch(port):
        raise ValueError('Invalid port')
    if not isinstance(mac,str) or not re.fullmatch(r'02[0-9a-f]{2}\.[0-9a-f]{4}\.[0-9a-f]{4}',mac):
        raise ValueError('Invalid locally administered MAC')
    if vendor != 'extreme' and (not re.fullmatch(r'[0-9]{1,4}',str(vlan)) or not 1<=int(vlan)<=4094):
        raise ValueError('Invalid VLAN')
    if vendor=='cisco':
        return {'kind':'sticky','write':['configure terminal','interface '+port,'switchport port-security mac-address sticky '+mac,'end'],'save':['write memory']}
    if vendor=='huawei':
        # Gi is the existing normalized SWITCH MAP port name.
        port=re.sub(r'^GE','GigabitEthernet',port,flags=re.I)
        return {'kind':'sticky','write':['system-view','interface '+port,'port-security mac-address sticky '+mac.replace('.','-')+' vlan '+str(vlan),'return'],'save':['save']}
    if not isinstance(vlan,str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,63}',vlan):
        raise ValueError('EXOS requires exact VLAN name, not VID')
    return {'kind':'static (not sticky)','write':['create fdb '+':'.join(re.findall('..',mac.replace('.','')))+' vlan '+vlan+' ports '+port],'save':['save configuration']}
