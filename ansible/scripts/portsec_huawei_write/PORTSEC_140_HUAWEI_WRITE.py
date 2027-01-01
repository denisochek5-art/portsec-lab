#!/usr/bin/env python3
"""ACTIONS-140 R2: isolated write pilot, no installation, no save."""
import hashlib, ipaddress, json, os, re, sys, tempfile, time, fcntl
from pathlib import Path
import PORTSEC_140_HUAWEI_REPLACE as p
import PORTSEC_140_HUAWEI_PREFLIGHT as old
import profile_base as base


def checked(scanner, target, protected, snapshot):
    facts, errors, existing, config, parsed = p.evaluate(scanner,target,snapshot,protected)
    if errors: raise ValueError('BLOCKERS: '+', '.join(errors))
    return facts, existing, config, parsed


def nonsticky(snapshot,target):
    return [l for l in old.block(snapshot['config'],target) if not p.ENTRY.fullmatch(l)]


def outside_sticky(parsed,target):
    return {r for r in parsed['sticky'] if not old.matches_port(r,target)}


def resume_plan(previous, facts, existing, config, parsed, full, target):
    # Resume an interrupted fill (including replacement after old entries are gone); never delete from an old plan.
    if not previous or previous.get('policy') != facts['policy'] or not existing or not config<=existing:
        return None
    try:
        new=[tuple(x) for x in previous['new']]
        if len(new)!=len(facts['policy']['slots']) or sorted(v for a,v in new)!=sorted(facts['policy']['slots']):return None
        if len({a for a,v in new})!=len(new) or not all(re.fullmatch(r'1211-[0-9a-f]{4}-[0-9a-f]{4}',a) for a,v in new):return None
        prior_old={tuple(x) for x in previous['old']}; prior_config={tuple(x) for x in previous['configured']}
        if not prior_config<=prior_old:return None
        if previous.get('resume') is True:
            if not prior_old<=existing:return None
        elif prior_old & set(new):return None
        if not existing < set(new):return None
        used={a for rows in parsed.values() for a,v,port,typ in rows if not old.matches_port((a,v,port,typ),target)}
        if {a for a,v in new}&used:return None
        full_used=set(re.findall(p.MAC,'\n'.join(full).lower()))
        if {a for a,v in set(new)-existing}&full_used:return None
        return {'old':sorted(existing),'configured':sorted(config),'new':new,'resume':True}
    except (KeyError,ValueError,TypeError):return None


def previous_plan(lockdir,host,target,current_path):
    # Only the most recent journal for this host/port; completed/cancelled plans are ineligible.
    for candidate in sorted(lockdir.glob('PORTSEC_HUAWEI_WRITE_*.jsonl'),key=lambda x:x.stat().st_mtime,reverse=True):
        if candidate==Path(current_path) or candidate.is_symlink():continue
        try:
            if candidate.stat().st_size>1000000:continue
            events=[json.loads(line) for line in candidate.read_text(encoding='utf-8').splitlines()]
            if not events or any(not isinstance(e,dict) or e.get('host')!=host or e.get('port')!=target for e in events):continue
            plans=[e for e in events if e.get('event')=='PLAN']
            if len(plans)!=1 or any(e.get('event')=='WRITE_VERIFIED' for e in events) or not any(e.get('event')=='INTENT' for e in events):return None
            return plans[0]
        except (OSError,ValueError,TypeError):return None
    return None


def execute(scanner,target,protected,read,mutate,approve,journal,previous=None,probe=None, *, fast=False, initial=None, mutate_many=None, final_snapshot=None):
    before=read() if initial is None else initial; facts, existing, config, parsed=checked(scanner,target,protected,before)
    plan=resume_plan(previous,facts,existing,config,parsed,before['full'],target) or p.plan(facts,existing,config,parsed,before['full'])
    resume=plan.get('resume',False)
    desired=set(map(tuple,plan['new'])); baseline=nonsticky(before,target); other=outside_sticky(parsed,target)
    journal('PLAN',{'old':plan['old'],'configured':plan['configured'],'new':plan['new'],'policy':facts['policy'],'resume':resume})
    if not approve(facts,plan):return 'CANCELLED'
    ident=facts['identity']
    if not (ident['model'].startswith(('S5720','S2720')) and ident['version']=='V200R011C10SPC600'):
        old.require(probe is not None,'UNVERIFIED_VRP_COMMAND_PROFILE')
        if not resume:
            for a,v in sorted(config):probe('interface','undo port-security mac-address sticky %s vlan %d'%(a,v))
            if existing-config:probe('system','undo mac-address sticky '+old.port_name(target))
        for a,v in plan['new']:
            if not resume or (a,v) not in existing:probe('interface','port-security mac-address sticky %s vlan %d'%(a,v))
    def verify(want, *, check_new=False):
        # VRP may keep manually added sticky entries only in the MAC tables.
        # evaluate() still demands agreement between FDB and sticky table,
        # and rejects any configured entry absent from the observed table.
        for attempt in range(3):
            snap=read(); f,e,c,t=checked(scanner,target,protected,snap)
            old.require(f['identity']==facts['identity'] and f['policy']==facts['policy'] and nonsticky(snap,target)==baseline,'PORT_POLICY_CHANGED')
            old.require(outside_sticky(t,target)==other,'OTHER_STICKY_CHANGED')
            if e==want and c<=want:break
            journal('STATE_MISMATCH',{'expected':sorted(want),'existing':sorted(e),'configured':sorted(c),'attempt':attempt+1})
            # Retry only a missing entry, never an unexpected extra entry.
            if not e<=want or attempt==2:
                print('VERIFY: EXPECTED:',len(want),'OBSERVED:',len(e),'CONFIG:',len(c),'MISSING:',len(want-e),'UNEXPECTED:',len(e-want))
                raise ValueError('STICKY_STATE_MISMATCH')
            time.sleep(0.5)
        if check_new:
            used={a for rows in t.values() for a,v,port,typ in rows}|set(re.findall(p.MAC,'\n'.join(snap['full']).lower()))
            old.require(not ({a for a,v in desired-(existing if resume else set())}&used),'NEW_MAC_COLLISION')
            old.require(c==config,'CONFIG_CHANGED_BEFORE_WRITE')
        journal('VERIFIED',{'existing':sorted(e),'configured':sorted(c)})
        if final_snapshot is not None:final_snapshot(snap)
        return c
    config=verify(existing,check_new=True)
    if fast:
        # CLI replies are checked one at a time; only expensive full snapshots
        # are batched. Never add until both removal phases are verified.
        def apply(items):
            def steps():
                for view,cmd,event in items:
                    journal('INTENT',event)
                    yield view,cmd
            if mutate_many is not None:mutate_many(steps())
            else:
                for view,cmd in steps():mutate(view,cmd)
        if config and not resume:
            apply([('interface','undo port-security mac-address sticky %s vlan %d'%(a,v),{'op':'remove_configured','mac':a,'vlan':v}) for a,v in sorted(config)])
            existing=existing-config
            config=verify(existing)
        if existing and not resume:
            apply([('system','undo mac-address sticky '+old.port_name(target),{'op':'remove_learned','port':target})])
            existing=set();config=verify(existing)
        additions=[(a,v) for a,v in plan['new'] if not resume or (a,v) not in existing]
        if additions:
            apply([('interface','port-security mac-address sticky %s vlan %d'%(a,v),{'op':'add','mac':a,'vlan':v}) for a,v in additions])
        config=verify(desired)
        journal('WRITE_VERIFIED',{'count':len(desired),'saved':False})
        return 'WRITE_VERIFIED'
    # Explicit configuration, if present, is removed one entry at a time.
    for a,v in ([] if resume else sorted(config)):
        journal('INTENT',{'op':'remove_configured','mac':a,'vlan':v})
        mutate('interface','undo port-security mac-address sticky %s vlan %d'%(a,v))
        existing=existing-{(a,v)}
        config=verify(existing)
    if existing and not resume:
        journal('INTENT',{'op':'remove_learned','port':target})
        mutate('system','undo mac-address sticky '+old.port_name(target))
        existing=set(); config=verify(existing)
    for a,v in plan['new']:
        if resume and (a,v) in existing:continue
        journal('INTENT',{'op':'add','mac':a,'vlan':v})
        mutate('interface','port-security mac-address sticky %s vlan %d'%(a,v))
        existing=existing|{(a,v)}
        config=verify(existing)
    old.require(existing==desired and config<=desired,'FINAL_MISMATCH')
    config=verify(desired)
    print('VERIFY: STICKY:',len(desired),'CONFIG:',len(config),'TABLE_ONLY:',len(desired-config))
    journal('WRITE_VERIFIED',{'count':len(desired),'saved':False})
    return 'WRITE_VERIFIED'


class CLI:
    def __init__(self,child,target,journal=None):
        self.child=child; self.target=target; self.journal=journal; self.user=str(child.after).strip()
        base.prompt_pattern('huawei',self.user)
        self.system='['+self.user[1:-1]+']'; self.interface='['+self.user[1:-1]+'-'+old.port_name(target,False)+']'
        self.deadline=time.monotonic()+900; self.stage='READY'
    def command(self,cmd,prompt,read=False):
        self.stage=('READ_'+cmd.split()[1].upper().replace('-','_') if read else 'ADD_STICKY' if cmd.startswith('port-security mac-address sticky ') else 'REMOVE_STICKY' if cmd.startswith('undo ') else 'NAVIGATION')
        if read:
            for prefix,label in [('display current-configuration interface','READ_PORT_CONFIG'),('display current-configuration','READ_FULL_CONFIG'),('display saved-configuration','READ_STARTUP_CONFIG'),('display interface brief','READ_PORT_STATUS'),('display interface ','READ_PORT_DETAIL'),('display mac-address sticky','READ_STICKY'),('display mac-address security','READ_SECURITY'),('display mac-address sec-config','READ_SEC_CONFIG'),('display mac-address','READ_FDB')]:
                if cmd.startswith(prefix):self.stage=label;break
        remaining=self.deadline-time.monotonic(); old.require(remaining>0,'TIMEOUT')
        self.child.sendline(cmd); self.child.expect(r'(?m)^'+re.escape(prompt)+r'[ \t]*\r?$',timeout=min(90 if read else 45,remaining))
        lines=[x.rstrip() for x in str(self.child.before or '').replace('\r','').split('\n') if x.strip() and x.strip()!=cmd]
        state=base.classify(lines)
        if read:
            old.require(state=='RESPONSE','CLI_READ_RESPONSE')
        else:
            # A prompt and non-error informational output are not proof of success.
            # execute() immediately verifies the exact state before any further mutation.
            if state!='EMPTY':
                stage='ADD' if cmd.startswith('port-security mac-address sticky ') else 'REMOVE' if cmd.startswith('undo ') else 'NAVIGATION'
                if self.journal:self.journal('CLI_OUTPUT',{'stage':stage,'command':cmd,'state':state,'lines':lines})
                if stage!='NAVIGATION' or state in ('REJECTED','PAGED'):
                    print('CLI STAGE:',stage,'STATE:',state)
                    for line in lines[:8]:
                        print('CLI:',re.sub(r'(?i)\b[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}\b|\b(?:\d{1,3}\.){3}\d{1,3}\b','[redacted]',line))
                if state in ('REJECTED','PAGED'):raise ValueError('CLI_REJECT_OR_PAGED')
        return lines
    def read(self,cmd):return self.command(cmd,self.user,True)
    def mutate(self,view,cmd):
        self.enter_system()
        prompt=self.system
        if view=='interface':
            self.command('interface '+old.port_name(self.target),self.interface);prompt=self.interface
        self.command(cmd,prompt)
        self.command('return',self.user)
    def mutate_many(self,steps):
        # Consecutive commands in one view share navigation; stop on first reject.
        current=None
        for view,cmd in steps:
            if view!=current:
                if current is not None:self.command('return',self.user)
                self.enter_system()
                if view=='interface':self.command('interface '+old.port_name(self.target),self.interface)
                current=view
            self.command(cmd,self.interface if view=='interface' else self.system)
        if current is not None:self.command('return',self.user)
    def probe(self,view,cmd):
        # Context-sensitive help only: never send Enter on a candidate mutation.
        self.enter_system();prompt=self.system
        if view=='interface':
            self.command('interface '+old.port_name(self.target),self.interface);prompt=self.interface
        self.stage='CLI_HELP';self.child.send(cmd+' ?')
        try:
            match=self.child.expect([r'(?im)^\s*<cr>\s*$',r'(?i)unrecognized command|wrong parameter|incomplete command|ambiguous command|error:'],timeout=12)
            old.require(match==0,'VRP_HELP_NOT_CONFIRMED')
            self.child.expect(r'(?m)^'+re.escape(prompt)+r'\s*'+re.escape(cmd)+r'[ \t]*$',timeout=12)
        finally:
            self.child.sendcontrol('c')
        # No newline or further command until a clean prompt is confirmed.
        self.child.expect(r'(?m)^'+re.escape(prompt)+r'[ \t]*\r?$',timeout=12)
        self.command('return',self.user)
        if self.journal:self.journal('CLI_HELP_VERIFIED',{'view':view,'command':cmd})
    def enter_system(self):
        # VRP emits a documented informational banner on entering system view.
        self.stage='ENTER_SYSTEM';remaining=self.deadline-time.monotonic();old.require(remaining>0,'TIMEOUT')
        self.child.sendline('system-view');self.child.expect(r'(?m)^'+re.escape(self.system)+r'[ \t]*\r?$',timeout=min(45,remaining))
        lines=[x.strip() for x in str(self.child.before or '').replace('\r','').split('\n') if x.strip() and x.strip()!='system-view']
        old.require(all(re.fullmatch(r'Enter system view, return user view with Ctrl\+Z\.',x,re.I) for x in lines),'SYSTEM_VIEW_RESPONSE')


def main():
    os.umask(0o077);sys.dont_write_bytecode=True; child=None; changed=False; log=None
    try:
        old.require(os.geteuid()!=0,'RUN_WITHOUT_SUDO')
        src=base.ROOT/'ansible/scripts'
        for name,h in base.HASHES.items():old.require(hashlib.sha256((src/name).read_bytes()).hexdigest()==h,'BASELINE_MISMATCH')
        sys.path.insert(0,str(src));import switch_map_cli as engine,set_sticky_scan as scanner
        host=str(ipaddress.IPv4Address(input('IP Huawei: ').strip()));vendor,user=base.load_device(host);old.require(vendor=='huawei','NOT_HUAWEI')
        target=old.port_key(input('DOWN-порт [GE0/0/7]: ').strip() or 'GE0/0/7');old.require(target=='ge0/0/7','PILOT_PORT_ONLY');protected=old.inventory_protected(host)
        # Local per-device exclusion for this pilot; does not lock external CLI/web clients.
        lockdir=Path.home()/'.portsec-huawei-pilot';lockdir.mkdir(mode=0o700,exist_ok=True)
        lock=open(lockdir/(host+'.lock'),'a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        fd,path=tempfile.mkstemp(prefix='PORTSEC_HUAWEI_WRITE_',suffix='.jsonl',dir=str(lockdir));log=os.fdopen(fd,'w',encoding='utf-8')
        def journal(event,data):
            nonlocal changed
            if event=='INTENT':changed=True
            log.write(json.dumps({'event':event,'host':host,'port':target,'time':time.time(),**data},ensure_ascii=False)+'\n');log.flush();os.fsync(log.fileno())
        print('PORTSEC ACTIONS-140 R2 / HUAWEI WRITE PILOT R3 / 1211 / NO SAVE')
        child=engine.connect(host,user,base.password(),vendor,known_hosts=base.known_hosts(host));cli=CLI(child,target,journal)
        cli.command('screen-length 0 temporary',cli.user)
        def approve(facts,plan):
            print('MODE:', 'RESUME (keep already recorded MAC)' if plan.get('resume') else 'REPLACE/INITIAL')
            print('BLOCKERS: NONE; OLD:',len(plan['old']),'NEW:',len(plan['new']),'VLAN:',facts['policy']['slots'])
            print('Запись/замена только на физически отключённом порту; save отдельно.')
            return input('Для записи введи WRITE: ').strip()=='WRITE'
        result=execute(scanner,target,protected,lambda:p.read_snapshot(cli.read,target),cli.mutate,approve,journal,previous_plan(lockdir,host,target,path))
        print(result+'; NO SAVE; CISCO UNCHANGED');print('PRIVATE JOURNAL:',path);return 0 if result=='WRITE_VERIFIED' else 2
    except (Exception,KeyboardInterrupt) as exc:
        # No blind replay or rollback after uncertain CLI outcome.
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch(r'[A-Z_, :]+',str(exc)) else type(exc).__name__
        print('STOP:',reason,'; PARTIAL OR UNCERTAIN, DO NOT SAVE' if changed else '; NO WRITE')
        if log:print('PRIVATE JOURNAL:',path)
        return 1
    finally:
        if child is not None:child.close(force=True)
        if log:log.close()
if __name__=='__main__':sys.exit(main())
