#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ACTIONS-124: read-only plain LLDP query (no detail, CDP or SNMP).

No arbitrary commands. One bounded SSH login, one show command, JSON only.
The password is supplied over stdin and is never printed or stored.
"""
import portsec_profile_pin
import argparse
import ipaddress
import json
import re
import sys
import time

COMMANDS = ('show lldp neighbors',)
PROMPT = r'(?m)^[\r\t ]*(?:[A-Za-z0-9][A-Za-z0-9_.:/()@-]{0,126}[>#]|<[A-Za-z0-9_.:/()@-]{1,126}>)[ \t]*\r?$'
SSH_FAIL = r'(?i)(?:permission denied|authentication failed|connection refused|no route to host|host key verification failed|connection timed out|no matching |connection closed)'
CLI_ERROR = re.compile(r'(?i)(?:%\s*(?:invalid|incomplete|ambiguous|authorization)|invalid input|unrecognized command|unknown command|not authorized|not enabled|not configured)')
IP_RE = re.compile(r'(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)')
INTERFACE = re.compile(r'(?i)(?:Ethernet|Eth|Te|Twe|Gi|GigabitEthernet|Fo|Hu|Po|Port-channel|Fa|FastEthernet|e\d|ge-|xe-)\S*')


def clean(value, limit=120):
    return re.sub(r'[\x00-\x1f\x7f]', ' ', str(value or '')).strip()[:limit]


def ip_from(value):
    for token in IP_RE.findall(value or ''):
        try:
            v = ipaddress.ip_address(token)
            if v.version == 4:
                return str(v)
        except ValueError:
            pass
    return ''


def parse_cdp(text):
    """Parse both NX-OS and IOS 'show cdp neighbors detail'."""
    records, current = [], {}
    def flush():
        if current.get('local_port') and (current.get('name') or current.get('management_ip')):
            records.append(dict(current, protocol='CDP'))
    for raw in text.replace('\r','').splitlines():
        line = raw.strip()
        d = re.match(r'(?i)^Device\s+ID\s*:\s*(.*)$',line)
        if d:
            flush();current={'name':clean(d.group(1))};continue
        if not current:continue
        m = re.search(r'(?i)^(?:Interface|Local Interface)\s*:\s*([^,]+?)(?:,\s*Port ID\s*\(outgoing port\)\s*:\s*(.+))?$',line)
        if m:
            current['local_port']=clean(m.group(1),80)
            if m.group(2):current['remote_port']=clean(m.group(2),80)
        m = re.search(r'(?i)^Port ID\s*\(outgoing port\)\s*:\s*(.+)$',line)
        if m:current['remote_port']=clean(m.group(1),80)
        m = re.search(r'(?i)^IP(?:v4)?\s+address\s*:\s*(.*)$',line)
        if m:
            ip=ip_from(m.group(1))
            if ip:current['management_ip']=ip
    flush()
    return records


def parse_lldp(text):
    """Parse common NX-OS / IOS per-neighbor LLDP detail blocks."""
    records,cur=[],{}
    def flush():
        if cur.get('local_port') and (cur.get('name') or cur.get('management_ip')):
            records.append(dict(cur, protocol='LLDP'))
    for raw in text.replace('\r','').splitlines():
        line=raw.strip()
        if re.match(r'(?i)^(?:Chassis id|Local Intf|Local Port id|Local Interface)\s*:',line):
            is_start=bool(re.match(r'(?i)^Chassis id\s*:',line))
            if is_start and cur.get('local_port'):
                flush();cur={}
            if is_start:
                cur['name']=clean(line.split(':',1)[1])
        m=re.match(r'(?i)^(?:Local Port id|Local Intf|Local Interface|Local Port)\s*:\s*(.+)$',line)
        if m:
            # A new local port after an existing completed neighbor means next record.
            if cur.get('local_port') and (cur.get('name') or cur.get('remote_port')):
                flush();cur={}
            cur['local_port']=clean(m.group(1),80);continue
        m=re.match(r'(?i)^System Name\s*:\s*(.+)$',line)
        if m:cur['name']=clean(m.group(1));continue
        m=re.match(r'(?i)^Port id\s*:\s*(.+)$',line)
        if m:cur['remote_port']=clean(m.group(1),80);continue
        m=re.match(r'(?i)^(?:Management Address|Management address|IPv4 Address|IP address|IP)\s*:\s*(.*)$',line)
        if m:
            ip=ip_from(m.group(1))
            if ip:cur['management_ip']=ip
        if not cur.get('management_ip') and re.match(r'(?i)^IP(?:v4)?\s*:\s*',line):
            ip=ip_from(line)
            if ip:cur['management_ip']=ip
    flush()
    return records


def merge(*sets):
    result=[];seen={}
    for records in sets:
        for entry in records:
            if not entry.get('local_port'):continue
            key=(entry['local_port'].lower(), (entry.get('management_ip') or entry.get('name','')).lower(),entry.get('remote_port','').lower())
            if key in seen:
                prior=result[seen[key]]
                if not prior.get('management_ip') and entry.get('management_ip'):prior['management_ip']=entry['management_ip']
                continue
            seen[key]=len(result);result.append(entry)
    return result[:400]



# CLI summary output is not a detailed LLDP record; management IP and sometimes
# the remote interface simply are not present. We never invent those fields.
_PORT = re.compile(r'(?i)^(?:Ethernet|Eth|GigabitEthernet|Gi|TenGigabitEthernet|Te|Twe|FortyGig|Fo|HundredGig|Hu|FastEthernet|Fa|Port-channel|Po|XGigabitEthernet|XGi|GE|XGE|40GE|100GE)[0-9][0-9/.:_-]*$')
_SUMMARY_HEADER = re.compile(r'(?i)(?:Device\s+ID|System\s+Name|Neighbor\s+(?:Device|Dev)|Local\s+(?:Intf|Interface|Port)|Port\s+ID)')


def parse_lldp_basic(text):
    """Conservatively parse common Cisco IOS/NX-OS LLDP summary tables.

    If there aren't two identifiable physical-interface columns, don't guess.
    Huawei/Extreme may use different formats; unknown columns remain unknown.
    """
    found=[];seen=set();in_table=False;pending=''
    for raw in str(text or '').replace('\r','').splitlines():
        line=raw.strip()
        if not line or len(line)>400:
            continue
        if _SUMMARY_HEADER.search(line) and ('Local' in line or 'LOCAL' in line or 'local' in line):
            in_table=True;pending='';continue
        if not in_table:
            continue
        if re.search(r'(?i)(?:total\s+(?:entries|neighbors)|capability\s+codes|^device\s+id|^system\s+name|^-{3,}$)',line):
            continue
        bits=line.split()
        indices=[i for i,token in enumerate(bits) if _PORT.fullmatch(token)]
        if len(indices)==1 and indices[0]<len(bits)-1 and re.fullmatch(r'(?i)(?:\d+(?::\d+)?|[0-9a-f]{12}|[0-9a-f]{4}(?:[.:-][0-9a-f]{4}){2}|[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})',bits[-1]) and len(bits)>=4:
            indices.append(len(bits)-1)
        if len(indices)<2:
            # Some IOS devices print long device names on a dedicated row.
            if len(bits)==1 and not _PORT.fullmatch(bits[0]) and not re.search(r'[#:<>]',bits[0]):
                pending=bits[0][:120]
            continue
        a,b=indices[0],indices[-1]
        if a==b or a>2 or b-a<1:
            continue
        if a==0:
            # Some vendor layouts start with local port followed by neighbor name.
            if pending:
                device=pending
            elif b>=2 and not _PORT.fullmatch(bits[1]) and not re.fullmatch(r'\d+', bits[1]):
                device=bits[1]
            else:
                continue
        else:
            device=bits[0] if a>0 else pending
        if not device and pending:
            device=pending
        if not device or re.fullmatch(r'(?i)(?:device|system|local|remote)',device):
            continue
        local,remote=bits[a],bits[b]
        key=(local.casefold(),device.casefold(),remote.casefold())
        if key in seen:
            continue
        seen.add(key)
        found.append({'name':clean(device),'local_port':clean(local,80),
                      'remote_port':clean(remote,80),'management_ip':'','protocol':'LLDP'})
        pending=''
    return found[:400]


class ProbeFailure(RuntimeError):
    def __init__(self, code):
        self.code=code
        super().__init__(code)


def _vendor_command(vendor):
    if vendor=='huawei':
        return 'display lldp neighbor brief'
    # Not all Extreme families implement this exact show form; on failure the
    # backend reports it rather than inferring a link.
    return 'show lldp neighbors'


def query(host,user,vendor,password,route_mode=False,deadline=None):
    import pexpect
    options=['-tt','-o','ConnectTimeout=8','-o','PreferredAuthentications=password,keyboard-interactive',
             '-o','PubkeyAuthentication=no','-o','StrictHostKeyChecking=no',
             '-o','UserKnownHostsFile=/dev/null','-o','LogLevel=ERROR',
             '-o','NumberOfPasswordPrompts=1','-o','HostKeyAlgorithms=+ssh-rsa']
    if vendor=='cisco_ios_core':
        options+=['-o','KexAlgorithms=+diffie-hellman-group1-sha1','-o','Ciphers=+aes128-cbc']
    options.append(user+'@'+host)
    child=portsec_profile_pin.spawn(pexpect, '/usr/bin/ssh',options,encoding='utf-8',codec_errors='replace',timeout=25)
    child.delaybeforesend=0.02
    try:
        n=child.expect([r'(?i)(?:password|passphrase):\s*',SSH_FAIL,pexpect.EOF,pexpect.TIMEOUT],timeout=15)
        if n!=0:
            raise ProbeFailure('SSH_UNAVAILABLE' if n!=3 else 'TIMEOUT')
        child.sendline(password)
        n=child.expect([PROMPT,SSH_FAIL,pexpect.EOF,pexpect.TIMEOUT],timeout=25)
        if n==3:
            child.sendline('')
            n=child.expect([PROMPT,SSH_FAIL,pexpect.EOF,pexpect.TIMEOUT],timeout=12)
        if n!=0:
            raise ProbeFailure('SSH_AUTH' if n==1 else 'SSH_UNAVAILABLE')
        # Paging setting can be RBAC-denied: tolerate it if prompt returns.
        if vendor=='huawei':
            paging='screen-length 0 temporary'
        else:
            paging='terminal length 0'
        child.sendline(paging)
        n=child.expect([PROMPT,pexpect.EOF,pexpect.TIMEOUT],timeout=10)
        if n!=0:
            raise ProbeFailure('PAGING')
        child.sendline(_vendor_command(vendor))
        parts=[]
        for _ in range(20):
            n=child.expect([PROMPT,r'(?i)(?:--More--|--- More ---)',pexpect.EOF,pexpect.TIMEOUT],timeout=22)
            parts.append(child.before or '')
            if n==0:break
            if n==1:
                child.send(' ')
                continue
            raise ProbeFailure('TIMEOUT' if n==3 else 'SSH_UNAVAILABLE')
        else:
            raise ProbeFailure('TIMEOUT')
        raw=''.join(parts)[:1000000]
        if re.search(r'(?i)(?:permission denied for the role|not authorized|authorization failed|access denied|permission denied)',raw):
            raise ProbeFailure('RBAC')
        if CLI_ERROR.search(raw) or re.search(r'(?i)(?:lldp.*(?:disabled|not enabled)|unknown command|error:.*command)',raw):
            raise ProbeFailure('LLDP_UNAVAILABLE')
        neighbors=parse_lldp_basic(raw)
        reported=re.search(r'(?i)total\s+(?:entries\s+displayed|neighbors|entries)\s*:\s*(\d+)',raw)
        if not neighbors and (reported and int(reported.group(1))>0):
            raise ProbeFailure('PARSE_FORMAT')
        if not neighbors and not (reported and int(reported.group(1))==0) and not re.search(r'(?i)\bno (?:lldp )?neighbors?\b',raw):
            raise ProbeFailure('PARSE_FORMAT')
        partial=not reported or int(reported.group(1))!=len(neighbors)
        meta={}
        if route_mode and (deadline is None or deadline-time.monotonic()>12):
            # Keep the working core summary even if detail is unavailable.
            child.sendline('show lldp neighbors detail');parts=[]
            n=3
            for _ in range(20):
                if deadline is not None and deadline-time.monotonic()<11:n=3;break
                n=child.expect([PROMPT,r'(?i)(?:--More--|--- More ---)',pexpect.EOF,pexpect.TIMEOUT],timeout=10)
                parts.append(child.before or '')
                if n==0:break
                if n==1:child.send(' ');continue
                break
            if n==0:
                try:
                    detail=parse_detail('cisco',''.join(parts)[:1000000]);neighbors=merge_core_details(neighbors,detail);partial=partial or any(not r.get('local_port') for r in detail)
                except ParseError:partial=True
            else:partial=True
            if n==0:
                def run_meta(cmd):
                    child.sendline(cmd);state=child.expect([PROMPT,pexpect.EOF,pexpect.TIMEOUT],timeout=6)
                    if state!=0:raise ProbeFailure('TIMEOUT')
                    return (child.before or '').splitlines()
                meta=read_route_meta(vendor,run_meta,deadline)
        return {'ok':True, 'neighbors':neighbors, 'protocols':['LLDP'],'partial':partial,'route_meta':meta}
    finally:
        if child.isalive():
            try:
                child.sendline('exit');child.close(force=True)
            except Exception:
                child.close(force=True)



# LLDP_ENGINE_R1: access platform parsers from verified anonymized samples.
"""Pure parsing of observed IOS, VRP and EXOS LLDP layouts. No I/O or SSH."""
import re, ipaddress
from collections import Counter

class ParseError(ValueError):
    pass

VENDORS = {
    'cisco': r'\bcisco\s+(?:ios|nx-os)|\bnx-os\b',
    'huawei': r'\bhuawei\s+versatile routing platform|\bvrp\s+version|\bhuawei\b',
    'extreme': r'\bextremexos\b|\bextreme networks\b',
}
MAC = re.compile(r'(?i)^(?:[0-9a-f]{12}|[0-9a-f]{4}(?:[.:-][0-9a-f]{4}){2}|[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})$')
HEADER = {
 'huawei': re.compile(r'^\s*(\S+)\s+has\s+(\d+)\s+neighbor(?:\(s\)|s)?\s*:\s*$', re.I),
 'extreme': re.compile(r'^\s*LLDP Port (\S+) detected (\d+) neighbors?\s*$', re.I),
}
FIELDS = {'chassis id':'chassis','chassis type':'chassis_type','chassis id type':'chassis_type','port id':'remote_port','port id type':'port_type','port description':'port_description','local intf':'local_port','local interface':'local_port','local port':'local_port','local port id':'local_port','system name':'name','system description':'description','system capabilities':'supported','system capabilities supported':'supported','enabled capabilities':'enabled','system capabilities enabled':'enabled','management address type':'address_type','management address subtype':'address_type','management address value':'management','management address':'management','management addresses':'management','ip':'management','ipv4':'management','ipv6':'management','port vlan id(pvid)':'vlan','vlan id':'vlan','pvid':'vlan'}
PORTS = [('XGigabitEthernet','XGE'),('TenGigabitEthernet','Te'),('FortyGigabitEthernet','Fo'),('HundredGigabitEthernet','Hu'),('GigabitEthernet','Gi'),('FastEthernet','Fa'),('Ethernet','Eth'),('Port-channel','Po')]

def value(v):
    s=v.strip().strip('"').strip()
    return '' if not s or s.startswith('[MASKED') or s.lower() in ('not advertised','not-advertised','not available','n/a','none','-') else s

def mac(v):
    return re.sub(r'[^0-9a-f]','',v.lower()) if MAC.fullmatch(v) else ''

def norm_id(v):
    return mac(v) or v.casefold().rstrip('.')

def norm_port(v,vendor):
    v=v.strip(); m=mac(v)
    if m:return m
    for long, short in PORTS:
        if re.match(re.escape(long)+r'(?=\s*\d)',v,re.I):
            v=short+v[len(long):].strip();break
    if vendor=='huawei':
        v=re.sub(r'^Gi(?=\d)','GE',v,flags=re.I)
    return v.replace(' ','').casefold()

def vendor_hint(text):
    hits=[k for k,p in VENDORS.items() if re.search(p,text,re.I)]
    return hits[0] if len(hits)==1 else ''

def capabilities(s):
    d={'b':'bridge','r':'router','t':'telephone','w':'wlan','s':'station','p':'repeater','o':'other','c':'docsis'}
    return sorted(set(d.get(x,x) for x in re.findall(r'[a-z]+',s.casefold())))

def addr(s):
    try:
        return str(ipaddress.ip_address(s.strip()))
    except ValueError:return ''

def new_record(port=''):
    return {'local_port':port,'chassis':'','remote_port':'','port_description':'','name':'','description':'','supported':'','enabled':'','management_ips':[],'vlans':[]}

def enrich(r):
    r['management_ips']=sorted(set(r['management_ips']))
    r['supported']=capabilities(r['supported']);r['enabled']=capabilities(r['enabled'])
    r['vendor_hint']=vendor_hint(r['description'])
    caps=set(r['supported']+r['enabled'])
    if caps.intersection({'telephone','wlan','station'}) or re.search(r'\b(?:telephone|ip phone|wireless access point)\b',r['description'],re.I):
        r['device_class']='endpoint'
    elif r['vendor_hint'] and caps.intersection({'bridge','router'}):
        r['device_class']='network_candidate'
    else:r['device_class']='unclassified'
    # LLDP is untrusted. Never equate a vendor hint with authenticated switch identity.
    r['ssh_verified']=False;r['auto_add_allowed']=False
    r['port_evidence']='detail' if r['local_port'] else 'unresolved'
    return r

def parse_detail(vendor,text):
    if vendor not in ('cisco','huawei','extreme'):raise ParseError('unsupported vendor')
    if len(text)>2_000_000:raise ParseError('output too large')
    records=[]; cur=None; port=''; count=None; group_expected=None; group_start=0; section=''; declared=False
    def flush():
        nonlocal cur
        if cur is not None:
            if not cur['chassis'] or not cur['remote_port']:raise ParseError('incomplete detail record')
            records.append(enrich(cur));cur=None
    def check_group():
        if group_expected is not None and len(records)-group_start!=group_expected:raise ParseError('per-port neighbor count mismatch')
    for raw in text.splitlines():
        s=raw.strip(); m=HEADER[vendor].fullmatch(s) if vendor in HEADER else None
        if m:
            flush();check_group();port=m.group(1);group_expected=int(m.group(2));group_start=len(records);declared=True;section='';continue
        total=re.fullmatch(r'Total entries displayed\s*:\s*(\d+)',s,re.I)
        if total:
            flush();count=int(total.group(1));declared=True;section='';continue
        if vendor=='huawei' and re.fullmatch(r'Neighbor index\s*:\s*\d+',s,re.I) or vendor=='extreme' and re.match(r'^Neighbor:\s*.+,\s*age\s+\d+\s+seconds?$',s,re.I):
            flush();cur=new_record(port);section='';continue
        if re.fullmatch(r'[-=]{3,}',s):
            flush();section='';continue
        s=re.sub(r'^-\s+','',s); m=re.match(r'^([^:]{1,70}):\s*(.*)$',s)
        if m:
            key=re.sub(r'\s+',' ',m.group(1)).strip().casefold(); k=FIELDS.get(key); v=value(m.group(2))
            if vendor=='cisco' and k in ('chassis','local_port'):
                if cur is None:cur=new_record()
                elif k=='chassis' and cur['chassis']:
                    flush();cur=new_record()
                elif k=='local_port' and cur['local_port']:
                    flush();cur=new_record()
            if cur is None:continue
            if k=='management':
                if key not in ('ip','ipv4','ipv6') or section=='management':
                    if addr(v):cur['management_ips'].append(addr(v))
                    section='management'
                else:section=''
            elif k=='address_type':section='management'
            elif k=='description':cur['description']=v;section='description'
            elif k=='vlan':
                if v:cur['vlans'].append(v)
                section=''
            elif k:
                cur[k]=v;section=''
            elif section=='description' and vendor_hint(s):cur['description']+=' '+s
            else:section=''
        elif cur is not None and section=='description' and value(s):cur['description']+=' '+s
        elif cur is not None and section=='management' and addr(s):cur['management_ips'].append(addr(s))
    flush();check_group()
    if count is not None and count!=len(records):raise ParseError('detail total mismatch')
    if not records and not declared:raise ParseError('unrecognized or empty output, not proof of no neighbors')
    if vendor=='cisco' and records and count is None:raise ParseError('missing IOS completion counter')
    return records

def parse_summary(vendor,text):
    if vendor not in ('cisco','huawei'):raise ParseError('summary unsupported')
    active=False;rows=[];total=None
    for s in text.splitlines():
        if re.search(r'Device ID\s+Local Intf\s+Hold-time\s+Capability\s+Port ID' if vendor=='cisco' else r'Local Intf\s+Neighbor Dev\s+Neighbor Intf\s+Exptime\(s\)',s,re.I):active=True;continue
        if not active:continue
        m=re.fullmatch(r'\s*Total entries displayed\s*:\s*(\d+)\s*',s,re.I)
        if m:total=int(m.group(1));break
        if not s.strip() or s.strip().startswith('[MASKED'):continue
        a=s.split()
        if vendor=='cisco' and len(a) in (4,5) and a[2].isdigit():name,local,remote=a[0],a[1],a[-1]
        elif vendor=='huawei' and len(a)==4 and a[3].isdigit():local,name,remote=a[:3]
        else:raise ParseError('unrecognized summary row')
        rows.append({'name':name,'local_port':local,'remote_port':remote})
    if not active:raise ParseError('missing summary header')
    if vendor=='cisco' and total!=len(rows):raise ParseError('summary total mismatch')
    return rows

def merge_access(vendor,records,summary):
    used=set();proposals={}
    for i,r in enumerate(records):
        ids={norm_id(x) for x in (r['name'],r['chassis']) if x}
        p=norm_port(r['remote_port'],vendor)
        matches=[j for j,s in enumerate(summary) if norm_port(s['remote_port'],vendor)==p and norm_id(s['name']) in ids and (not r['local_port'] or norm_port(r['local_port'],vendor)==norm_port(s['local_port'],vendor))]
        if len(matches)==1:proposals[i]=matches[0]
    counts=Counter(proposals.values())
    for i,r in enumerate(records):
        j=proposals.get(i)
        if j is not None and counts[j]==1:
            used.add(j)
            if not r['local_port']:r['local_port']=summary[j]['local_port']
            r['port_evidence']='detail_and_summary' if vendor=='huawei' else 'matched_summary'
        elif not r['local_port']:
            candidates=[s['local_port'] for s in summary if norm_port(s['remote_port'],vendor)==norm_port(r['remote_port'],vendor)]
            r['port_candidates']=sorted(set(candidates));r['port_evidence']='identity_conflict' if candidates else 'unresolved'
    return {'records':records,'unmatched_summary':[s for j,s in enumerate(summary) if j not in used]}

def parse(vendor,detail,summary=None):
    records=parse_detail(vendor,detail)
    result=merge_access(vendor,records,parse_summary(vendor,summary)) if summary is not None else {'records':records,'unmatched_summary':[]}
    result['counts']={'records':len(records),'local_port_resolved':sum(bool(r['local_port']) for r in records),'classes':dict(Counter(r['device_class'] for r in records)),'management_ip':sum(bool(r['management_ips']) for r in records)}
    return result


_ACCESS_COMMANDS={
 'cisco':('terminal length 0','show lldp neighbors detail','show lldp neighbors'),
 'huawei':('screen-length 0 temporary','display lldp neighbor','display lldp neighbor brief'),
 'extreme':('disable clipaging','show lldp neighbors detailed',None),
}

def _access_status(lines):
    text='\n'.join(lines)
    if not text.strip():return 'NO_DATA'
    if re.search(r'(?i)permission denied|not authorized|authorization failed|insufficient privilege|no permission',text):return 'RBAC'
    if CLI_ERROR.search(text) or re.search(r'(?i)lldp.{0,60}(?:disabled|not enabled|not running)|please enable lldp|wrong parameter|too many parameters',text):return 'LLDP_UNAVAILABLE'
    return 'OK'

def access_query(host,user,vendor,password,verify_switch=False,route_mode=False,deadline=None):
    import switch_map_cli as cli
    import os
    pin=portsec_profile_pin.selected(host)
    if verify_switch and not pin:raise ProbeFailure('SSH_UNAVAILABLE')
    child=None
    try:
        try:child=cli.connect(host,user,password,vendor,known_hosts=pin,force_pin=pin)
        except Exception as exc:
            # Never include raw login output in JSON; conservatively back off on uncertain auth.
            detail=str(exc)
            if 'before password' in detail:raise ProbeFailure('SSH_UNAVAILABLE') from None
            raise ProbeFailure('SSH_AUTH') from None
        setup,detail_cmd,summary_cmd=_ACCESS_COMMANDS[vendor]
        cli.run_command(child,setup,timeout=8)
        if verify_switch:
            ver=cli.run_command(child,'display version' if vendor=='huawei' else 'show version',timeout=12)
            if vendor_hint('\n'.join(ver))!=vendor:raise ProbeFailure('VENDOR_UNCONFIRMED')
        detail=cli.run_command(child,detail_cmd,timeout=18)
        status=_access_status(detail)
        if vendor=='huawei' and status in ('LLDP_UNAVAILABLE','NO_DATA'):
            detail=cli.run_command(child,'display lldp neighbor verbose',timeout=18);status=_access_status(detail)
        if status!='OK':raise ProbeFailure(status)
        try:records=parse_detail(vendor,'\n'.join(detail))
        except ParseError:raise ProbeFailure('PARSE_FORMAT') from None
        unresolved=0;summary_failed=False
        if summary_cmd:
            summary=cli.run_command(child,summary_cmd,timeout=16)
            try:
                if _access_status(summary)!='OK':raise ParseError('summary unavailable')
                combined=merge_access(vendor,records,parse_summary(vendor,'\n'.join(summary)))
                unresolved=len(combined['unmatched_summary'])
            except ParseError:summary_failed=True
        neighbors=[];missing_ports=0
        for row in records:
            if not row['local_port']:
                missing_ports+=1
            # Endpoint sightings remain visible, but cannot create a switch graph edge.
            ips=[x for x in row['management_ips'] if ipaddress.ip_address(x).version==4]
            neighbors.append({'local_port':row['local_port'],'remote_port':route_remote(row) if route_mode else row['remote_port'],
              'name':row['name'] or row['chassis'],'management_ip':ips[0] if len(ips)==1 else '',
              'ambiguous_ip':len(ips)>1,'device_class':row['device_class'],'vendor_hint':row['vendor_hint'],
              'chassis':row['chassis'],'protocol':'LLDP'})
        # Never output description or terminal transcript; remove any accidentally echoed secret.
        def redact(v):
            if isinstance(v,str):return v.replace(password,'[REDACTED]')
            if isinstance(v,list):return [redact(x) for x in v]
            if isinstance(v,dict):return {k:redact(x) for k,x in v.items()}
            return v
        return {'ok':True,'neighbors':redact(neighbors),'protocols':['LLDP'],
                'partial':bool(missing_ports or unresolved or summary_failed),'unresolved_ports':missing_ports,
                'unmatched_summary':unresolved,'summary_failed':summary_failed, 'verified_vendor':vendor if verify_switch else '',
                'route_meta':read_route_meta(vendor,lambda cmd:cli.run_command(child,cmd,timeout=6),deadline) if route_mode else {}}
    except ProbeFailure:raise
    except Exception:raise ProbeFailure('NO_DATA') from None
    finally:
        if child is not None:
            try:child.close(force=True)
            except Exception:pass


# Read-only, bounded operational metadata. Never use LLDP data as CLI syntax.
_PORT_TOKEN=r'(?:Eth(?:ernet)?|Gi(?:gabitEthernet)?|Fa(?:stEthernet)?|Te(?:nGigabitEthernet)?|XGE|XGigabitEthernet|GE|10GE|25GE|40GE|100GE|Fo|Hu|Twe|Po|Port-channel|Eth-Trunk)\s*\d+(?:/\d+){0,3}'
def meta_port(p):
    p=str(p).strip()
    if not re.fullmatch(r'(?i)(?:'+_PORT_TOKEN+r'|\d+(?::\d+)?)',p):return ''
    return norm_port(p,'cisco').replace('ge','gi',1) if re.match(r'^GE\d',p,re.I) else norm_port(p,'cisco')

def lag_table(vendor,text):
    result={};bad=False;group='';header=False;groups=set()
    def put(member,master):
        nonlocal bad
        p=meta_port(member);g=meta_port(master)
        if not p or not g:bad=True;return
        if p in result and result[p]!=master:bad=True;return
        result[p]=master
    if vendor in ('cisco','nxos','cisco_ios_core'):
        header=bool(re.search(r'(?i)Group\s+Port-channel\s+(?:Type\s+)?Protocol\s+(?:Member )?Ports',text))
        for line in text.splitlines():
            m=re.match(r'^\s*\d+\s+((?:Po|Port-channel)\d+)\([A-Za-z]+\)\s+(.+)$',line,re.I)
            if m:group=m.group(1);groups.add(group);rest=m.group(2);put(group,group)
            elif group and re.match(r'^\s+(?:'+_PORT_TOKEN+r')\([A-Za-z]+\)',line,re.I):rest=line
            else:continue
            for member in re.findall(r'('+_PORT_TOKEN+r')\([A-Za-z]+\)',rest,re.I):put(member,group)
        n=re.search(r'(?i)Number of channel-groups in use:\s*(\d+)',text)
        if n and int(n.group(1))!=len(groups):bad=True
        return ({} if bad else result),bool(not bad and (header or n and int(n.group(1))==0))
    if vendor=='huawei':
        for line in text.splitlines():
            m=re.match(r"^\s*(Eth-Trunk\d+)(?:'s)?\s+state information\s*(?:is)?\s*:",line,re.I)
            if m:group=m.group(1);put(group,group);continue
            if group and re.match(r'^\s*PortName\s+Status\s+Weight',line,re.I):header=True;continue
            if group and header:
                m=re.match(r'^\s*('+_PORT_TOKEN+r')\s+(?:Up|Down|Selected|Unselected)\s+\d+\s*$',line,re.I)
                if m:put(m.group(1),group)
        return ({} if bad else result),bool(not bad and (header or re.search(r'(?i)\bno eth-trunk',text)))
    if vendor=='extreme':
        # EXOS sharing columns have fixed column headers and continuation rows.
        lines=text.splitlines();start=None;master_col=None;member_col=None
        for i,line in enumerate(lines[:-1]):
            if re.search(r'Config\s+Current\s+Agg',line,re.I) and re.search(r'Master\s+Master\s+Control',lines[i+1],re.I):
                master_col=lines[i+1].lower().index('master');gm=re.search(r'\bGroup\b',lines[i+1],re.I)
                if gm:member_col=gm.start();start=i+2
                break
        if start is not None:
            for line in lines[start:]:
                if re.match(r'\s*(?:Number of|Link Status|Load Sharing Algorithm|Default algorithm)',line,re.I):break
                if not line.strip() or re.fullmatch(r'[\s=\-]+',line):continue
                # The member column is the token whose character span covers the
                # fixed header column. Reject ambiguous / shifted rows.
                toks=list(re.finditer(r'\S+',line));m=[t.group() for t in toks if t.start()<=member_col+2 and t.end()>=member_col-2 and re.fullmatch(r'\d+(?::\d+)?',t.group())]
                first=re.match(r'^\s*(\d+(?::\d+)?)\s+\S+\s+(?:LACP|Static|Health)',line,re.I)
                if first:group=first.group(1);put(group,group)
                if group and len(m)==1:put(m[0],group)
                else:bad=True
            header=True
        zero=bool(re.search(r'(?i)Number of load sharing trunks:\s*0\b|\bno load sharing groups\b',text))
        return ({} if bad else result),bool(not bad and (header or zero))
    return {},False

def current_modes(vendor,text):
    modes={}
    for line in text.splitlines():
        a=line.split()
        if not a:continue
        p=meta_port(a[0]);low=[x.casefold() for x in a]
        if not p:continue
        if vendor in ('cisco','nxos','cisco_ios_core'):
            for i,x in enumerate(low):
                if x in ('connected','notconnect','disabled','err-disabled','inactive','suspended') and i+1<len(low):
                    modes[p]='down' if x!='connected' else 'trunk' if low[i+1]=='trunk' else 'access' if low[i+1].isdigit() else 'other';break
        elif vendor=='huawei':
            if len(low)>1 and low[1] in ('trunk','hybrid','access'):modes[p]=low[1]
    if vendor=='extreme':
        try:
            import switch_map_cli as cli
            ports={};cli.parse_extreme_vlan(text.splitlines(),ports);cli.finalize_extreme_vlans(ports)
            for p,d in ports.items():
                # Explicit tagged membership only; never infer access by absence.
                m=d.get('_extreme_vlan_membership') or {};key=meta_port(p)
                if key and any(str(x).lower() in ('tagged','t') for x in m.values()):modes[key]='tagged'
                elif key and str(d.get('mode','')).lower() in ('trunk','tagged','hybrid'):modes[key]='tagged'
        except Exception:pass
    return modes

def current_stp(text):
    states={}
    for line in text.splitlines():
        a=line.split()
        if len(a)<3:continue
        # IOS/NX-OS port-role-state; VRP instance/port/role/state;
        # EXOS port/mode/state. Require explicit known state token.
        offset=1 if a[0].isdigit() and len(a)>3 and meta_port(a[1]) and not a[1].isdigit() else 0
        p=meta_port(a[offset]);status=a[offset+2].upper() if len(a)>offset+2 else ''
        if p and status in ('FWD','FORWARDING','BLK','BLOCKING','DISCARDING','DIS','DISABLED','LIS','LRN','LEARNING'):
            states.setdefault(p,set()).add('forwarding' if status in ('FWD','FORWARDING') else 'not_forwarding')
    return {p:sorted(v) for p,v in states.items()}

_META_COMMANDS={
 'nxos':('show port-channel summary','show interface status','show spanning-tree'),
 'cisco_ios_core':('show etherchannel summary','show interfaces status','show spanning-tree'),
 'cisco':('show etherchannel summary','show interfaces status','show spanning-tree'),
 'huawei':('display eth-trunk','display port vlan','display stp brief'),
 'extreme':('show ports sharing','show vlan detail','show stpd s0 ports'),
}

def read_route_meta(vendor,run,deadline=None):
    results=[]
    for command in _META_COMMANDS[vendor]:
        if deadline is not None and deadline-time.monotonic()<7:break
        try:
            lines=run(command)
            if _access_status(lines)!='OK':results.append('');continue
            results.append('\n'.join(lines)[:1000000])
        except Exception:
            # After timeout do not issue commands against an uncertain prompt.
            break
    results+=['']*(3-len(results));lag,checked=lag_table(vendor,results[0])
    return {'lag':lag,'lag_checked':checked,'modes':current_modes(vendor,results[1]),'stp':current_stp(results[2])}

def route_remote(row):
    p=row['remote_port'];description=row.get('port_description','')
    if mac(p) and meta_port(description):return description
    return p

def merge_core_details(summary,records):
    out=[];used=set()
    for r in records:
        if not r['local_port']:continue
        ips=[x for x in r['management_ips'] if ipaddress.ip_address(x).version==4]
        row={'name':r['name'] or r['chassis'],'local_port':r['local_port'],'remote_port':route_remote(r),
             'management_ip':ips[0] if len(ips)==1 else '', 'ambiguous_ip':len(ips)>1,
             'vendor_hint':r['vendor_hint'],'device_class':r['device_class'],'protocol':'LLDP'}
        out.append(row)
        # Never retain a contradictory summary row for a local port already covered by detail.
        used.add(norm_port(r['local_port'],'cisco'))
    out.extend(r for r in summary if norm_port(r['local_port'],'cisco') not in used)
    return out

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--host',required=True)
    p.add_argument('--user',required=True)
    p.add_argument('--vendor',required=True,choices=['nxos','cisco_ios_core','cisco','huawei','extreme'])
    p.add_argument('--verify-switch',action='store_true');p.add_argument('--route-mode',action='store_true');p.add_argument('--budget',type=int,default=80)
    a=p.parse_args();deadline=time.monotonic()+max(1,min(85,a.budget))
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.@-]{0,59}',a.user) or ip_from(a.host)!=a.host:
        print(json.dumps({'ok':False,'error_code':'NO_DATA'}));return 2
    password=sys.stdin.readline().rstrip('\r\n')
    if not password:
        print(json.dumps({'ok':False,'error_code':'SSH_AUTH'}));return 2
    try:
        result=access_query(a.host,a.user,a.vendor,password,verify_switch=a.verify_switch,route_mode=a.route_mode,deadline=deadline) if a.vendor in _ACCESS_COMMANDS else query(a.host,a.user,a.vendor,password,route_mode=a.route_mode,deadline=deadline)
        print(json.dumps(result,ensure_ascii=False));return 0
    except ProbeFailure as exc:
        print(json.dumps({'ok':False,'error_code':exc.code}));return 2
    except Exception:
        print(json.dumps({'ok':False,'error_code':'NO_DATA'}));return 2

if __name__=='__main__':sys.exit(main())
