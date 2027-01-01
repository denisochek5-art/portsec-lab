#!/usr/bin/env python3
"""Noninteractive adapter for the tested R3 writer; password only on stdin."""
import argparse, contextlib, hashlib, io, ipaddress, json, os, re, sys, tempfile, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
import switch_map_cli as engine, set_sticky_scan as scanner
import PORTSEC_140_HUAWEI_WRITE as w
import PORTSEC_140_HUAWEI_REPLACE as p
import PORTSEC_140_HUAWEI_PREFLIGHT as old

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False).encode()).hexdigest()

def full(lines):
    ls=old.clean(lines);old.require(bool(ls and ls[-1]=='return'),'FULL_CONFIG_INCOMPLETE');return ls

ENABLE_SECURITY=('port-security enable','port-security max-mac-num 3','port-security mac-address sticky')

def enable_security(cli,child,target,protected,read,journal):
    # Separate operation: never create or delete MAC entries.
    before=read();cfg=old.block(before['config'],target)
    facts,errors,_,_=old.evaluate(scanner,target,before,protected)
    ident=facts['identity']
    old.require(bool(re.fullmatch(r'S(?:2720|5720)(?:[-\w]*)?',(ident.get('model') or ''),re.I)) and ident.get('version')=='V200R011C10SPC600','HUAWEI_ENABLE_PROFILE_REQUIRED')
    # Verify live safety, config boundaries, complete tables and absence of existing MACs.
    acceptable={'ACCESS_NOT_EXPLICIT','DATA_VLAN_UNKNOWN','PVID_MISMATCH_OR_UNKNOWN','LIMIT_NOT_EXPLICIT_1_OR_2','SECURITY_NOT_CONFIRMED','EXCLUDED_OR_UNKNOWN_CONFIG','CONFIG_LIMIT','MODEL_VERSION_NOT_PILOT'}
    old.require(not (set(errors)-acceptable),'ENABLE_PREFLIGHT_BLOCKED')
    old.require(all(facts[n]['target_count']==0 for n in ('fdb','sticky','security','sec_config')),'TARGET_MAC_NOT_EMPTY')
    old.require(not any(l.startswith(('port-security','undo port-security')) for l in cfg),'SECURITY_ALREADY_OR_PARTIALLY_CONFIGURED')
    expected=cfg+list(ENABLE_SECURITY)
    policy,entries=p.policy(expected)
    old.require(not entries and policy['data_vlan']==facts['detail']['pvid'],'VLAN_POLICY_MISMATCH')
    def steps():
        for cmd in ENABLE_SECURITY:
            journal('INTENT',{'op':cmd,'view':'interface'})
            yield 'interface',cmd
    cli.mutate_many(steps())
    after=read();verified,existing,configured,_=w.checked(scanner,target,protected,after)
    actual=old.block(after['config'],target)
    old.require(sorted(actual)==sorted(expected) and verified['policy']==policy and not existing and not configured,'ENABLE_VERIFY_FAILED')
    # Ensure there were no changes outside the selected interface during the operation.
    def without_target(snapshot):
        lines=full(snapshot['full']);out=[];inside=False
        for line in lines:
            if line.startswith('interface '):
                try:inside=old.port_key(line[10:])==target
                except ValueError:inside=False
            if not inside or line in ('#','return'):out.append(line)
            if line in ('#','return'):inside=False
        return out
    old.require(without_target(before)==without_target(after),'OTHER_CONFIG_CHANGED')
    journal('VERIFIED',{'op':'enable-security'})
    journal('INTENT',{'op':'save','view':'user'});cli.stage='SAVE_CONFIRM';child.sendline('save')
    child.expect(r'(?i)\[Y/N\]\s*:?\s*$',timeout=30);child.sendline('y')
    cli.stage='SAVE_RESULT';child.expect(r'(?m)^'+re.escape(cli.user)+r'[ \t]*\r?$',timeout=180)
    old.require(bool(re.search(r'(?i)save the configuration successfully|configuration (?:has been )?saved successfully',str(child.before))),'SAVE_NOT_CONFIRMED')
    saved=full(cli.read('display saved-configuration'));blocks=scanner.huawei_blocks(saved)
    old.require(bool(blocks) and sorted(blocks.get(target,[]))==sorted(expected),'PERSISTENCE_NOT_CONFIRMED')
    current=old.block(cli.read('display current-configuration interface '+old.port_name(target)),target)
    old.require(sorted(current)==sorted(expected),'STATE_CHANGED_AFTER_SAVE')
    return {'ok':True,'enabled':True,'saved':True,'maximum':3}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--sticky-write',choices=['write','save','save-current','enable-security'],required=True)
    for name in ('host','user','port','protected','known-hosts'):parser.add_argument('--'+name,required=True)
    for name in ('mac','digest','startup-digest','before-digest'):parser.add_argument('--'+name)
    parser.add_argument('--allow-existing',action='store_true');parser.add_argument('--replace-macs',default='[]');a=parser.parse_args()
    child=None;changed=False;log=None;commands=[];cli=None;stage="SSH_CONNECT"
    try:
        ipaddress.IPv4Address(a.host);old.require(bool(re.fullmatch(r'[A-Za-z0-9_.@-]{1,128}',a.user)) and not a.user.startswith('-'),'USER_FORMAT')
        target=old.port_key(a.port);raw=json.loads(a.protected);old.require(isinstance(raw,list) and all(isinstance(x,str) for x in raw),'PROTECTED_FORMAT')
        protected=set()
        for x in raw:
            try:protected.add(old.port_key(x))
            except ValueError:
                if re.match(r'(?i)^(?:ge|gi|gigabitethernet|eth(?:ernet)?)(?!-trunk)',x):raise
        password=sys.stdin.readline().rstrip('\r\n');old.require(bool(password),'VAULT_EMPTY')
        directory=Path(__file__).resolve().parents[3]/'runtime'/'sticky-write-locks';fd,path=tempfile.mkstemp(prefix='PORTSEC_HUAWEI_WRITE_',suffix='.jsonl',dir=directory);log=os.fdopen(fd,'w')
        def journal(event,data):
            nonlocal changed
            if event=='INTENT':changed=True;commands.append(data['op'])
            log.write(json.dumps({'event':event,'host':a.host,'port':target,'time':time.time(),**data},ensure_ascii=False)+'\n');log.flush();os.fsync(log.fileno())
        child=engine.connect(a.host,a.user,password,'huawei',known_hosts=a.known_hosts);child.delaybeforesend=0;cli=w.CLI(child,target,journal);cli.command('screen-length 0 temporary',cli.user)
        read=lambda:p.read_snapshot(cli.read,target)
        def capture(snap=None):
            if snap is None:snap=read()
            facts,existing,configured,tables=w.checked(scanner,target,protected,snap)
            state=digest([full(snap['full']),sorted(existing),facts['policy'],facts['identity']]);return snap,facts,existing,state
        if a.sticky_write=='enable-security':
            result=enable_security(cli,child,target,protected,read,journal);result['commands']=commands;return result
        if a.sticky_write=='write':
            before,facts,existing,_=capture();startup=full(cli.read('display saved-configuration'))
            selected=json.loads(a.replace_macs);old.require(selected is None or (isinstance(selected,list) and sorted(selected)==sorted(x.replace('-','.') for x,v in existing)),'OLD_SELECTION_CHANGED')
            def approve(f,plan):
                return f['policy']==facts['policy'] and set(map(tuple,plan['old']))==existing
            verified=[]
            with contextlib.redirect_stdout(io.StringIO()):
                result=w.execute(scanner,target,protected,read,cli.mutate,approve,journal,probe=getattr(cli,'probe',None),fast=True,initial=before,mutate_many=cli.mutate_many,final_snapshot=lambda snap:verified.append(snap))
            old.require(result=='WRITE_VERIFIED','WRITE_NOT_VERIFIED')
            after,facts,entries,state=capture(verified[-1]);old.require(len(entries)==facts['policy']['maximum'] and all(x.startswith('1211-') for x,v in entries),'FINAL_MISMATCH')
            old.require(full(cli.read('display saved-configuration'))==startup,'STARTUP_CHANGED')
            macs=[{'mac':x.replace('-','.'),'vlan':v} for x,v in sorted(entries)]
            return {'ok':True,'written':True,'saved':False,'mac':','.join(x['mac'] for x in macs),'macs':macs,'digest':state,'startup_digest':digest(startup),'before_digest':digest(full(before['full'])),'save_blocked':full(before['full'])!=startup,'commands':commands}
        snap,facts,entries,state=capture()
        if a.sticky_write!='save-current':
            startup=full(cli.read('display saved-configuration'))
            old.require(state==a.digest and digest(startup)==a.startup_digest,'CONFIG_CHANGED')
            old.require(sorted(a.mac.split(','))==sorted(x.replace('-','.') for x,v in entries),'MAC_CHANGED')
            old.require(a.allow_existing or a.before_digest==digest(startup),'FULL_SAVE_NOT_APPROVED')
        # Save only from user view; require explicit confirmation prompt and success text.
        changed=True;commands.append('save');cli.stage='SAVE_CONFIRM';child.sendline('save')
        child.expect(r'(?i)\[Y/N\]\s*:?\s*$',timeout=30);child.sendline('y')
        cli.stage='SAVE_RESULT';child.expect(r'(?m)^'+re.escape(cli.user)+r'[ \t]*\r?$',timeout=180)
        old.require(bool(re.search(r'(?i)save the configuration successfully|configuration (?:has been )?saved successfully',str(child.before))),'SAVE_NOT_CONFIRMED')
        saved=full(cli.read('display saved-configuration'));after,_,actual,state2=capture()
        old.require(state2==state and actual==entries,'STATE_CHANGED_AFTER_SAVE')
        # Table-only addresses must be proven in the saved interface configuration.
        blocks=scanner.huawei_blocks(saved);cfg=blocks.get(target,[])
        old.require(all(any(re.fullmatch(r'port-security mac-address sticky '+re.escape(x)+r' vlan '+str(v),l.strip(),re.I) for l in cfg) for x,v in entries),'PERSISTENCE_NOT_CONFIRMED')
        return {'ok':True,'saved':True,'mac':','.join(sorted(x.replace('-','.') for x,v in entries)),'commands':commands}
    except Exception as exc:
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch(r'[A-Z_, :]+',str(exc)) else type(exc).__name__
        if reason=='TIMEOUT':
            reason='TIMEOUT: '+(cli.stage if cli is not None else stage)
        if log is not None:
            log.write(json.dumps({'event':'STOP','host':a.host,'port':target,'reason':reason,'uncertain':changed,'time':time.time()})+'\n');log.flush()
        return {'ok':False,'reason':reason,'uncertain':changed,'commands':commands}
    finally:
        if child is not None:child.close(force=True)
        if log:log.close()
if __name__=='__main__':
    # Adapter's JSON protocol must not contain interactive pilot diagnostics.
    with contextlib.redirect_stdout(io.StringIO()):result=main()
    print(json.dumps(result,ensure_ascii=False));sys.exit(0 if result['ok'] else 1)
