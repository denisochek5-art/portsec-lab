"""Per-device strict SSH options; legacy calls are unchanged."""
import os,re,stat

HOST_VAR='PORTSEC_DEVICE_PROFILE_HOST'
PIN_VAR='PORTSEC_DEVICE_PROFILE_PIN'
CONTROLLED={'stricthostkeychecking','userknownhostsfile','globalknownhostsfile','updatehostkeys','numberofpasswordprompts','controlmaster','controlpath','controlpersist','identityagent','proxycommand','proxyjump','knownhostscommand','verifyhostkeydns','checkhostip','pubkeyauthentication','preferredauthentications','hostkeyalias','canonicalizehostname','passwordauthentication','kbdinteractiveauthentication','batchmode','gssapiauthentication','forwardagent','forwardx11','forwardx11trusted','clearallforwardings','permitlocalcommand','localcommand','escapechar','remotecommand','sessiontype'}

def selected(host, explicit=None):
    p=os.environ.get(PIN_VAR); h=os.environ.get(HOST_VAR)
    if p or h:
        if not p or h!=str(host) or (explicit and os.fspath(explicit)!=p):
            raise ValueError('PROFILE_PIN_TARGET')
        explicit=p
    if not explicit:return None
    path=os.fspath(explicit)
    if not os.path.isabs(path) or any(c.isspace() for c in path) or not re.fullmatch(r'[0-9.]+',str(host)):
        raise ValueError('PROFILE_PIN_PATH')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_nlink!=1 or not 1<=st.st_size<=131072:raise ValueError('PROFILE_PIN_PERMISSIONS')
    finally:os.close(fd)
    return path

def options(args,host,pin):
    pin=selected(host,pin)
    if not pin:return list(args)
    args=list(args)
    if not args or args[-1].rsplit('@',1)[-1]!=str(host) or '@' not in args[-1]:raise ValueError('PROFILE_PIN_DESTINATION')
    out=['-F','/dev/null']
    i=0
    while i<len(args)-1:
        a=args[i]
        if a=='-o':
            if i+1>=len(args)-1:raise ValueError('PROFILE_SSH_OPTIONS')
            opt=args[i+1];i+=2
            if opt.split('=',1)[0].split()[0].lower() not in CONTROLLED:out.extend(['-o',opt])
        elif a in ('-tt','-t','-T','-4','-6'):
            out.append(a);i+=1
        else:raise ValueError('PROFILE_SSH_OPTION_UNSUPPORTED')
    for value in ('StrictHostKeyChecking=yes','UserKnownHostsFile='+pin,'GlobalKnownHostsFile=/dev/null','UpdateHostKeys=no','NumberOfPasswordPrompts=1','ControlMaster=no','ControlPath=none','IdentityAgent=none','ProxyCommand=none','ProxyJump=none','VerifyHostKeyDNS=no','CheckHostIP=no','PubkeyAuthentication=no','PreferredAuthentications=password,keyboard-interactive','GSSAPIAuthentication=no','ForwardAgent=no','ForwardX11=no','ClearAllForwardings=yes','PermitLocalCommand=no','EscapeChar=none'):
        out.extend(['-o',value])
    return out+[args[-1]]

def require_legacy(host):
    import yaml
    inv=os.environ.get('NEXUS_CONTROL_INVENTORY','/opt/portsec/ansible/inventory/cisco_devices.yml')
    with open(inv,'rb') as f:raw=yaml.safe_load(f)
    if any('ssh_profile_id' in d for ds in raw['cisco_sites'].values() for d in ds if isinstance(d,dict) and str(d.get('host','')).strip()==str(host)):
        raise ValueError('PROFILE_REQUIRED_OR_WRITE_NOT_VERIFIED')

def spawn(pexpect,binary,args,*a,**kw):
    explicit=kw.pop('profile_pin',None)
    host=kw.pop('profile_host',None)
    if not explicit and not os.environ.get(PIN_VAR) and not os.environ.get(HOST_VAR):
        require_legacy(str(args[-1]).rsplit('@',1)[-1])
        return pexpect.spawn(binary,args,*a,**kw)
    if host is None:host=str(args[-1]).rsplit('@',1)[-1]
    pin=selected(host,explicit)
    if not pin:raise ValueError('PROFILE_PIN_MISSING')
    return pexpect.spawn('/usr/bin/ssh',options(args,host,pin),*a,**kw)


def require_write(host):
    if os.environ.get(PIN_VAR) or os.environ.get(HOST_VAR):
        if not selected(host):raise ValueError('PROFILE_PIN_MISSING')
    else:require_legacy(host)


def nested_spawn(pexpect,binary,args,*a,**kw):
    # Shared package keeps original legacy behavior outside pinned Port Shield operations.
    if os.environ.get(PIN_VAR) or os.environ.get(HOST_VAR):return spawn(pexpect,binary,args,*a,**kw)
    return pexpect.spawn(binary,args,*a,**kw)
