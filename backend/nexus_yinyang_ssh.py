"""Read-only enrollment using the installed ATLAS SSH and Vault callbacks."""
import contextlib, fcntl, importlib.util, inspect, ipaddress, os, re, stat, time
from pathlib import Path
import yinyang_multi_auth as multi_auth

PROFILES={
 'cisco':('terminal length 0','show version','show interfaces status','parse_cisco_status',r'(?i)Cisco IOS|Cisco Internetwork|Cisco IOS XE'),
 'huawei':('screen-length 0 temporary','display version','display interface brief','parse_huawei_interfaces',r'(?i)Huawei|VRP \(R\)|Versatile Routing Platform'),
 'extreme':('disable clipaging','show version','show ports configuration no-refresh','parse_extreme_ports',r'(?i)ExtremeXOS|Extreme Networks|EXOS')}

def choices(raw,site,vendor):
    candidates=lambda devices:sorted({str(d.get('user','')) for d in devices if isinstance(d,dict) and str(d.get('vendor','cisco')).lower()==vendor and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.@-]{0,59}',str(d.get('user','')))})
    return candidates(raw.get(site,[])) or candidates([d for ds in raw.values() for d in (ds or [])])

def callbacks(app):
    # Use the already registered ATLAS view's actual Vault callback, not a second implementation.
    view=app.view_functions.get('actions140_port_inspection') or app.view_functions.get('actions60_switch_map_refresh')
    if view:
        env=inspect.getclosurevars(view).nonlocals
        if callable(env.get('load_password')) and callable(env.get('read_yaml')):return env['load_password'],env['read_yaml']
    for name,view in app.view_functions.items():
        if name.startswith('actions') and 'switch_map' in name:
            env=inspect.getclosurevars(view).nonlocals
            if callable(env.get('load_password')) and callable(env.get('read_yaml')):return env['load_password'],env['read_yaml']
    raise ValueError('Рабочий Vault-адаптер ATLAS не найден')

def engine(root):
    path=root/'ansible/scripts/switch_map_cli.py'
    import sys
    if str(path.parent) not in sys.path:sys.path.insert(0,str(path.parent))
    spec=importlib.util.spec_from_file_location('_nexus_atlas_ssh',str(path))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod

def validate_manual_password(password):
    if not isinstance(password,str) or len(password)>512 or any(ord(c)<32 or ord(c)==127 for c in password):
        raise ValueError('Недопустимый формат SSH-пароля')
    return password or None

def probe(app,root,host,user,vendor,manual_password=None,force_pin=None,credential_pairs=None):
    load_password,read_yaml=callbacks(app)
    core=read_yaml(root/'ansible/inventory/core_devices.yml').get('core_devices')
    if not isinstance(core,list) or not core or any(not isinstance(x,dict) or not x.get('host') for x in core):raise ValueError('Не подтверждён список ядра')
    if host in {str(x['host']).strip() for x in core}:raise ValueError('Устройство ядра нельзя добавить как клиентский коммутатор')
    lockdir=root/'runtime/sticky-write-locks';lockdir.mkdir(mode=0o700,parents=True,exist_ok=True)
    st=lockdir.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise ValueError('Небезопасный каталог SSH')
    def fd_for(p):
        fd=os.open(p,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:
            os.close(fd);raise ValueError('Небезопасный файл SSH')
        return fd
    with os.fdopen(fd_for(lockdir/(host+'.lock')),'a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('Коммутатор занят другой операцией')
        if manual_password is not None or credential_pairs is not None:
            with os.fdopen(fd_for(lockdir/(host+'.enroll-attempt')),'r+b') as attempt:
                stamp=attempt.read(64)
                delay=60 if credential_pairs is not None and len(credential_pairs)>1 else 15
                if stamp:
                    previous=float(stamp);now=time.time()
                    if not 0<=previous<=now or now-previous<delay:raise ValueError('Повторная SSH-проверка не ранее чем через {} секунд'.format(delay))
                attempt.seek(0);attempt.truncate();attempt.write(str(time.time()).encode('ascii'));attempt.flush();os.fsync(attempt.fileno())
        os.close(fd_for(lockdir/(host+'.known-hosts')))
        if credential_pairs is not None:
            if not credential_pairs or not force_pin:raise ValueError('Доверенный SSH-профиль не подтверждён')
            user,password=credential_pairs[0]
        elif manual_password is None:
            try:password=load_password()
            except Exception:raise ValueError('Vault недоступен') from None
        else:password=validate_manual_password(manual_password)
        if not isinstance(password,str) or not password or '\n' in password or '\r' in password:raise ValueError('Vault недоступен')
        e=engine(root);child=None
        try:
            if credential_pairs is not None:
                child,user,password=multi_auth.connect(e,host,vendor,force_pin,credential_pairs)
            else:
                child=e.connect(host,user,password,vendor,known_hosts=lockdir/(host+'.known-hosts'),force_pin=force_pin)
            paging,version,port_cmd,parser,signature=PROFILES[vendor]
            e.safe_run(child,paging,8)
            lines=e.safe_run(child,version,20)
            joined='\n'.join(lines)
            if e.command_error(lines) or 'PORTSEC_COMMAND_ERROR:' in joined or not re.search(signature,joined):raise ValueError('Производитель не подтверждён ответом CLI')
            rows=e.safe_run(child,port_cmd,25);ports={}
            if e.command_error(rows) or any('PORTSEC_COMMAND_ERROR:' in x for x in rows):raise ValueError('Не удалось определить порты')
            getattr(e,parser)(rows,ports)
            ports={k:v for k,v in ports.items() if re.fullmatch(r'(?i)(?:Fa|Gi|Te|Twe|Fo|Eth|XGE|GE)\d+(?:/\d+){0,3}|\d+(?::\d+)?',k)}
            if not ports:raise ValueError('CLI не вернул физические порты')
            # Return only recognized descriptive lines; no running config or credentials.
            hints=[x.strip().replace(password,'[REDACTED]')[:200] for x in lines if re.search(r'(?i)\b(version|model|switch|platform|S[25]\d{3}|Catalyst|X\d{3}|WS-C)\b',x)]
            models=re.findall(r'(?i)\b(?:S[23567]\d{3}[A-Z0-9-]*|WS-C[0-9][A-Z0-9-]*|C(?:29|35|36|37|38|92|93|94|95)\d{2}[A-Z0-9-]*|X[23456789]\d{2}[A-Z0-9-]*)\b',joined.replace(password,'[REDACTED]'))
            info={'vendor':vendor,'model':(models[0] if models else None),'port_count':len(ports),'version_info':hints[:8]}
            if credential_pairs is not None:
                for _,secret in credential_pairs:
                    info['version_info']=__import__('portsec_device_profiles').redact(info['version_info'],secret)
                    info['model']=__import__('portsec_device_profiles').redact(info['model'],secret)
                return info,user,password
            return info
        except ValueError as exc:
            raise ValueError(str(exc).replace(password,'[REDACTED]')) from None
        except Exception:raise ValueError('SSH-подключение или опрос не выполнены') from None
        finally:
            if child is not None:
                with contextlib.suppress(Exception):child.close(force=True)
