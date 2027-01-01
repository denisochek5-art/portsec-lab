#!/usr/bin/env python3
"""Standalone Huawei pilot, no changes to PORTSEC or startup-config."""
import argparse, hashlib, ipaddress, json, os, re, sys, time, secrets, tempfile
from pathlib import Path
import PORTSEC_140_HUAWEI_PREFLIGHT as old
import profile_base as base

MAC=old.MAC
ENTRY=re.compile(r'port-security mac-address sticky ('+MAC+r') vlan (\d+)')

def policy(cfg):
    # Whitelist the exact simple client profiles, not arbitrary hybrid/trunk ports.
    facts, entries=old.config_info(cfg)
    def one(pattern):
        xs=[re.fullmatch(pattern,l) for l in cfg];xs=[m for m in xs if m]
        return int(xs[0][1]) if len(xs)==1 else None
    mode=facts['mode']; limit=facts['maximum_explicit']; data=facts['data_vlan']; voice=None
    allowed=[r'port link-type (?:access|hybrid)',r'port-security enable',r'port-security max-mac-num [123]',r'port-security mac-address sticky(?: enable)?',r'port-security protect-action (?:protect|restrict|shutdown)',ENTRY.pattern,r'description .+']
    if mode=='hybrid':
        data=one(r'port hybrid pvid vlan (\d+)');voice=one(r'voice-vlan (\d+) enable(?: include-untagged)?')
        tagged=one(r'port hybrid tagged vlan (\d+)');untagged=one(r'port hybrid untagged vlan (\d+)')
        tagged_lines=[l for l in cfg if l.startswith('port hybrid tagged vlan ')]
        voice_lines=[l for l in cfg if l.startswith('voice-vlan ')]
        # An omitted max-mac-num on VRP means one, not three. Preserve it.
        if limit is None and not any(l.startswith('port-security max-mac-num ') for l in cfg):limit=1
        def hybrid_require(cond,code):
            if not cond:raise ValueError('HYBRID_VLAN_OR_LIMIT, '+code)
        hybrid_require(data is not None and untagged==data,'HYBRID_DATA_MEMBERSHIP')
        hybrid_require(limit in (1,2,3),'HYBRID_MAC_LIMIT')
        if not tagged_lines and not voice_lines:
            voice=None
        else:
            hybrid_require(voice is not None and voice!=data and tagged==voice,'HYBRID_VOICE_MEMBERSHIP')
            hybrid_require(limit in (2,3),'HYBRID_VOICE_LIMIT')
        allowed += [r'port hybrid pvid vlan \d+',r'port hybrid tagged vlan \d+',r'port hybrid untagged vlan \d+',r'undo port hybrid vlan 1',r'voice-vlan \d+ enable(?: include-untagged)?',r'lldp tlv-enable med-tlv network-policy voice-vlan vlan '+str(voice)+r' cos [0-7] dscp (?:[0-5]?\d|6[0-3])']
    elif mode=='access':
        old.require(not facts['voice_present'] and limit in (1,2,3),'ACCESS_VOICE_OR_LIMIT')
        allowed += [r'port default vlan \d+']
    else:raise ValueError('PORT_MODE')
    old.require(data is not None and 1<=data<=4094 and (voice is None or 1<=voice<=4094),'VLAN_UNKNOWN')
    old.require(facts['security_enabled'] and facts['sticky_learning'] and not facts['unknown_mac_config'] and not facts['unknown_security_lines'],'PORT_SECURITY')
    old.require(all(any(re.fullmatch(p,l) for p in allowed) for l in cfg),'OTHER_PORT_FEATURE')
    old.require(not any(re.search(r'uplink|trunk|stack|lag\b|backbone|core\b|reserved|магистрал|резерв|ядро',l,re.I) for l in cfg if l.startswith('description ')),'PROTECTED_DESCRIPTION')
    old.require(len(cfg)==len(set(cfg)) and len(entries)==len(set(entries)),'DUPLICATE_CONFIG')
    slots=[data]*limit if voice is None else [data]*(limit-1)+[voice]
    return {'mode':mode,'data_vlan':data,'voice_vlan':voice,'maximum':limit,'slots':slots},set(entries)

def evaluate(scanner,target,res,protected):
    # Preserve all proven table/status/identity/full-config checks, replace only the old access-only policy.
    facts,errors,_,parsed=old.evaluate(scanner,target,res,protected)
    replaced={'ACCESS_NOT_EXPLICIT','DATA_VLAN_UNKNOWN','PVID_MISMATCH_OR_UNKNOWN','LIMIT_NOT_EXPLICIT_1_OR_2','EXCLUDED_OR_UNKNOWN_CONFIG','EXISTING_VLAN_MISMATCH','MAC_CONFIG_TABLE_MISMATCH','CONFIG_LIMIT'}
    ident=facts.get('identity',{})
    # A recognized VRP identity is a candidate, not proof of write compatibility.
    if ident.get('model') and ident.get('version'):replaced.add('MODEL_VERSION_NOT_PILOT')
    errors=[x for x in errors if x not in replaced]; existing=set(); config=set(); p={}
    try:
        cfg=old.block(res['config'],target);p,config=policy(cfg)
        old.require(facts['detail']['pvid']==p['data_vlan'],'PVID_MISMATCH')
        old.require(all(parsed.get(n) is not None for n in ('fdb','sticky','security','sec_config')),'MAC_TABLE_INCOMPLETE')
        obs={n:{(a,v,t) for a,v,port,t in rows if old.matches_port((a,v,port,t),target)} for n,rows in parsed.items()}
        old.require(obs['fdb']==obs['sticky'] and all(t=='sticky' for a,v,t in obs['sticky']),'NON_STICKY_OR_MISMATCH')
        existing={(a,v) for a,v,t in obs['sticky']}
        old.require(config<=existing,'CONFIG_MAC_NOT_IN_TABLE')
        old.require(not obs['security'] and not obs['sec_config'],'OTHER_SECURE_MAC')
        old.require(len(existing)<=p['maximum'] and all(v in p['slots'] for a,v in existing),'EXISTING_SLOT_MISMATCH')
        # A learned entry may not be in current-config. Check uniqueness of MAC+VLAN before any exact deletion.
        for a,v in existing:
            old.require(all(old.matches_port(row,target) for rows in parsed.values() for row in rows if row[:2]==(a,v)),'MAC_OTHER_PORT')
        facts['policy']=p;facts['existing_sticky_count']=len(existing);facts['configured_sticky_count']=len(config);facts['learned_only_count']=len(existing-config)
    except (ValueError,KeyError,IndexError,TypeError) as exc:
        errors.extend(str(exc).split(', ') if isinstance(exc,ValueError) and re.fullmatch(r'[A-Z_]+(?:, [A-Z_]+)*',str(exc)) else ['POLICY_FORMAT'])
    return facts,errors,existing,config,parsed

def plan(facts, existing, configured, parsed, full):
    p=facts['policy'];used={a for rows in parsed.values() for a,v,port,t in rows}|set(re.findall(MAC,'\n'.join(full).lower()))
    new=[]
    for v in p['slots']:
        for _ in range(100):
            s='1211'+secrets.token_hex(4);m='-'.join(s[i:i+4] for i in (0,4,8))
            if m not in used:used.add(m);new.append((m,v));break
        else:raise ValueError('MAC_GENERATION')
    return {'old':sorted(existing),'configured':sorted(configured),'new':new}

def read_snapshot(run,target):
    name=old.port_name(target)
    commands=[('identity','display version'),('status1','display interface brief'),('config','display current-configuration interface '+name),('detail','display interface '+name),('fdb','display mac-address'),('sticky','display mac-address sticky'),('security','display mac-address security'),('sec_config','display mac-address sec-config'),('lldp','display lldp neighbor brief'),('full','display current-configuration'),('status2','display interface brief')]
    return {k:run(c) for k,c in commands}

def private_plan(target,p):
    name=old.port_name(target)
    lines=['# PRIVATE; candidate only; do not paste as a batch.', 'system-view']
    if p['configured']:
        lines.append('interface '+name)
        for a,v in p['configured']:lines.append('undo port-security mac-address sticky %s vlan %d'%(a,v))
        lines.append('quit')
    if set(p['old'])-set(p['configured']):lines.append('undo mac-address sticky '+name)
    lines.append('interface '+name)
    for a,v in p['new']:lines.append('port-security mac-address sticky %s vlan %d'%(a,v))
    lines += ['return','display mac-address sticky','display current-configuration interface '+name, '# No save. Review verification before saving.']
    return '\n'.join(lines)+'\n'

def main():
    child=None;stage='BASELINE';os.umask(0o077);sys.dont_write_bytecode=True
    try:
        old.require(os.geteuid()!=0,'RUN_WITHOUT_SUDO');src=base.ROOT/'ansible/scripts'
        for name,h in base.HASHES.items():old.require(hashlib.sha256((src/name).read_bytes()).hexdigest()==h,'BASELINE_MISMATCH')
        sys.path.insert(0,str(src));import switch_map_cli as engine,set_sticky_scan as scanner
        print('PORTSEC / ACTIONS-140 R2 / HUAWEI REPLACE / READ ONLY')
        stage='INVENTORY';host=str(ipaddress.IPv4Address(input('IP Huawei: ').strip()));vendor,user=base.load_device(host);old.require(vendor=='huawei','NOT_HUAWEI');target=old.port_key(input('DOWN-порт [GE0/0/7]: ').strip() or 'GE0/0/7');protected=old.inventory_protected(host)
        stage='SSH';child=engine.connect(host,user,base.password(),vendor,known_hosts=base.known_hosts(host));pat=base.prompt_pattern(vendor,str(child.after).strip());print('SSH OK',flush=True)
        deadline=time.monotonic()+180
        def run(cmd):
            print(' > '+cmd,flush=True);remain=deadline-time.monotonic();old.require(remain>0,'TIMEOUT');child.sendline(cmd);child.expect(pat,timeout=min(30,remain));lines=[x.rstrip() for x in str(child.before or '').replace('\r','').split('\n') if x.strip() and x.strip()!=cmd];st=base.classify(lines);old.require(st=='RESPONSE' or (cmd=='screen-length 0 temporary' and st=='EMPTY'),'CLI_RESPONSE');return lines
        stage='CLI';run('screen-length 0 temporary');res=read_snapshot(run,target);facts,errors,existing,configured,parsed=evaluate(scanner,target,res,protected)
        if not errors:
            # A second snapshot checks the selected port and old addresses before planning.
            res2=read_snapshot(run,target);f2,e2,x2,c2,p2=evaluate(scanner,target,res2,protected)
            errors.extend(e2)
            if not errors and (f2['policy']!=facts['policy'] or x2!=existing or c2!=configured or old.block(res2['config'],target)!=old.block(res['config'],target)):errors.append('PORT_CHANGED')
            if not errors:
                facts=f2;p=plan(facts,existing,configured,p2,res2['full'])
                fd,pn=tempfile.mkstemp(prefix='PORTSEC_HUAWEI_PRIVATE_PLAN_',suffix='.txt',dir='.')
                with os.fdopen(fd,'w',encoding='utf-8') as f:f.write(private_plan(target,p))
                print('PRIVATE PLAN LOCAL; DO NOT SEND: '+Path(pn).name)
        print('BLOCKERS: '+(', '.join(errors) or 'NONE (read-only policy)'))
        print(json.dumps(facts,ensure_ascii=False,indent=2));report={'facts':facts,'blockers':errors,'write_tested':False,'installed':False}
        fd,pn=tempfile.mkstemp(prefix='PORTSEC_HUAWEI_REPLACE_',suffix='.json',dir='.')
        with os.fdopen(fd,'w',encoding='utf-8') as f:json.dump(report,f,ensure_ascii=False,indent=2)
        print('REPORT: '+Path(pn).name+'; NO WRITE; NO SAVE; CISCO UNCHANGED');return 2 if errors else 0
    except (Exception,KeyboardInterrupt) as exc:
        detail=str(exc) if isinstance(exc,ValueError) and re.fullmatch(r'[A-Z_]+',str(exc)) else ''
        print('STOP: '+stage+' '+detail+'; no changes');return 1
    finally:
        if child is not None:
            try:child.close(force=True)
            except Exception:pass
if __name__=='__main__':sys.exit(main())
