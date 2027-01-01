"""Immutable per-device AES-GCM credentials, bound to live inventory and pinned SSH keys."""
import base64,contextlib,fcntl,hashlib,hmac,ipaddress,json,os,re,secrets,stat,subprocess,tempfile,threading
from pathlib import Path
import yaml
ROOT=Path('/opt/portsec')
BASE=Path(os.environ.get('NEXUS_CONTROL_CONFIG_DIR',str(ROOT/'config/nexus_control')))/'device_ssh_profiles_v1'
INVENTORY=Path(os.environ.get('NEXUS_CONTROL_INVENTORY',str(ROOT/'ansible/inventory/cisco_devices.yml')))
FIELD='ssh_profile_id'
ID_RE=re.compile(r'[0-9a-f]{32}\Z')
AAD=b'PORTSEC_DEVICE_PROFILE_V1'
class ProfileError(ValueError):pass
class MissingTrustedPin(ProfileError):pass

def _error():return ProfileError('Индивидуальный SSH-профиль недоступен или не совпадает с Inventory')

def _directory(path,create=False):
    path=Path(path)
    if create:path.mkdir(mode=0o700,parents=False,exist_ok=True)
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:raise _error()
    return path

def _open(path,flags=os.O_RDONLY):
    fd=os.open(str(path),flags|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    st=os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_nlink!=1:
        os.close(fd);raise _error()
    return fd

def _read(path,limit=131072):
    with os.fdopen(_open(path),'rb') as f:data=f.read(limit+1)
    if len(data)>limit:raise _error()
    return data

def _fsync_dir(path):
    fd=os.open(str(path),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def _new(path,data):
    with os.fdopen(_open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL),'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())

def _cipher(create=False):
    parent=BASE.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid not in (0,os.geteuid()) or parent.st_mode&0o022:raise _error()
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _directory(BASE,create)
    with os.fdopen(_open(BASE/'.lock',os.O_RDWR|os.O_CREAT),'r+b') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        try:key=_read(BASE/'key',32)
        except FileNotFoundError:
            if not create or any(ID_RE.fullmatch(x.name) or x.name=='universal.enc' for x in BASE.iterdir()):raise _error()
            key=secrets.token_bytes(32);_new(BASE/'key',key);_fsync_dir(BASE)
        if len(key)!=32:raise _error()
        return AESGCM(key)

def _identity(device):
    host=str(device['host']).strip();user=str(device['user']);vendor=str(device.get('vendor','cisco')).lower()
    if str(ipaddress.IPv4Address(host))!=host or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.@-]{0,59}',user) or vendor not in ('cisco','huawei','extreme'):raise _error()
    return [host,user,vendor]

def _password(value):
    if not isinstance(value,str) or not 1<=len(value)<=512 or any(ord(c)<32 or ord(c)==127 for c in value):raise _error()
    return value

def _pins(host,root):
    # The enrollment connection used these exact host-key stores. Only matched
    # public records are copied; never trust a fresh keyscan after authentication.
    paths=[Path(root)/'runtime/sticky-write-locks'/(host+'.known-hosts'),Path('/etc/portsec/sticky-production-known-hosts')]
    keys={}
    for path in paths:
        if not os.path.lexists(str(path)):continue
        if path.is_symlink() or not path.is_file():raise _error()
        r=subprocess.run(['/usr/bin/ssh-keygen','-F',host,'-f',str(path)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8,check=False)
        if r.returncode not in (0,1) or r.stderr.strip() or (r.returncode==1 and r.stdout.strip()):raise _error()
        for line in r.stdout.decode('utf-8','strict').splitlines():
            if not line or line.startswith('#'):continue
            fields=line.split()
            if len(fields)<3 or fields[0].startswith('@'):raise _error()
            typ,key=fields[1:3]
            if not re.fullmatch(r'(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-dss)',typ):raise _error()
            decoded=base64.b64decode(key,validate=True)
            if not decoded or len(decoded)>16384:raise _error()
            if typ in keys and keys[typ]!=key:raise _error()
            keys[typ]=key
    if not keys:raise MissingTrustedPin('SSH-ключ после проверки не найден; добавление отменено')
    return ''.join(host+' '+t+' '+k+'\n' for t,k in sorted(keys.items())).encode('ascii')

def prepare():
    try:
        c=_cipher(True);n=secrets.token_bytes(12)
        if c.decrypt(n,c.encrypt(n,b'check',AAD),AAD)!=b'check':raise _error()
    except Exception:raise ProfileError('Защищённое хранилище SSH недоступно') from None

def _rebind_pins(pins,old_host,new_host):
    result=[]
    for line in pins.decode('ascii').splitlines():
        fields=line.split()
        if len(fields)!=3 or fields[0]!=old_host or not re.fullmatch(r'(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-dss)',fields[1]):raise _error()
        decoded=base64.b64decode(fields[2],validate=True)
        if not decoded or len(decoded)>16384:raise _error()
        result.append(new_host+' '+fields[1]+' '+fields[2]+'\n')
    if not result:raise _error()
    return ''.join(result).encode('ascii')

@contextlib.contextmanager
def edit_pin(old,record,root=ROOT):
    old_host=_identity(old)[0];new_host=_identity(record)[0]
    if FIELD in old:
        _,path=load_record(old);pins=_read(Path(path))
    else:
        try:pins=_pins(old_host,root)
        except ProfileError as exc:
            if str(exc)!='SSH-ключ после проверки не найден; добавление отменено':raise
            # No previous trusted identity. Operator explicitly approves TOFU.
            yield None;return
    pins=_rebind_pins(pins,old_host,new_host)
    _directory(BASE)
    with tempfile.TemporaryDirectory(prefix='.edit-',dir=str(BASE)) as folder:
        path=Path(folder)/'hostkeys';_new(path,pins)
        yield str(path)

def save_verified(device,password,root=ROOT,verified_pins=None,shared=False):
    try:
        identity=_identity(device);password=_password(password)
        pins=_pins(identity[0],root) if verified_pins is None else _rebind_pins(verified_pins,identity[0],identity[0]);cipher=_cipher(True)
        pid=secrets.token_hex(16);folder=BASE/pid;folder.mkdir(mode=0o700)
        _new(folder/'hostkeys',pins)
        if shared and universal()!=(identity[1],password):raise _error()
        data=json.dumps({'id':pid,'identity':identity,'password':password,'shared':bool(shared),'pin_sha256':hashlib.sha256(pins).hexdigest()},ensure_ascii=False).encode('utf-8')
        nonce=secrets.token_bytes(12);_new(folder/'secret.enc',nonce+cipher.encrypt(nonce,data,AAD+pid.encode('ascii')))
        _fsync_dir(folder);_fsync_dir(BASE)
        load_record(dict(device,**{FIELD:pid}))
        return pid
    except ProfileError:raise
    except Exception:raise _error() from None

def load_record(device):
    try:
        pid=device[FIELD]
        if not isinstance(pid,str) or not ID_RE.fullmatch(pid):raise _error()
        _directory(BASE);folder=_directory(BASE/pid)
        pins=_read(folder/'hostkeys');raw=_read(folder/'secret.enc');identity=_identity(device)
        data=json.loads(_cipher(False).decrypt(raw[:12],raw[12:],AAD+pid.encode('ascii')))
        if data['id']!=pid or data['identity']!=identity or not hmac.compare_digest(data['pin_sha256'],hashlib.sha256(pins).hexdigest()) or not pins:raise _error()
        if data.get('shared') is True:
            u,p=universal()
            if u!=identity[1]:raise _error()
            return p,str(folder/'hostkeys')
        return _password(data['password']),str(folder/'hostkeys')
    except Exception:raise _error() from None

_cache_lock=threading.RLock()
_cache_sig=None
_cache_devices=None

def _live_index():
    global _cache_sig,_cache_devices
    with _cache_lock:
        s=INVENTORY.stat();sig=(str(INVENTORY),s.st_ino,s.st_mtime_ns,s.st_size)
        if _cache_devices is not None and sig==_cache_sig:return _cache_devices
        with INVENTORY.open('rb') as f:raw=yaml.safe_load(f)
        t=INVENTORY.stat()
        if (str(INVENTORY),t.st_ino,t.st_mtime_ns,t.st_size)!=sig:raise _error()
        index={}
        for ds in raw['cisco_sites'].values():
            for d in ds:
                if isinstance(d,dict):index.setdefault(str(d.get('host','')).strip(),[]).append(d)
        _cache_sig,_cache_devices=sig,index
        return index

def live(device):
    # Revalidate against live inventory, including old action tokens after deletion.
    try:
        host=str(device['host']).strip();user=str(device['user']);vendor=str(device.get('vendor','cisco')).lower()
        matches=_live_index().get(host,[])
        if not matches or (len(matches)!=1 and (FIELD in device or any(FIELD in d for d in matches))):raise _error()
        same=[d for d in matches if str(d.get('user',''))==user and str(d.get('vendor','cisco')).lower()==vendor]
        if not same:raise _error()
        d=same[0]
        if str(d.get('user',''))!=user or str(d.get('vendor','cisco')).lower()!=vendor:raise _error()
        if FIELD in device and device[FIELD]!=d.get(FIELD):raise _error()
        return d
    except Exception:raise _error() from None

def specific(device):
    d=live(device)
    return load_record(d) if FIELD in d else None

def resolve(device,fallback):
    saved=specific(device)
    if saved is not None:return saved
    value=fallback() if callable(fallback) else fallback
    if not isinstance(value,str) or not value:raise ProfileError('Общий SSH Vault недоступен')
    return value,None

def legacy_only(device,fallback):
    if FIELD in live(device):raise ProfileError('Действие для индивидуального SSH-профиля пока заблокировано: управляющий SSH-адаптер не проверен')
    return resolve(device,fallback)[0]

def batch(devices,loader):
    if not any(FIELD not in d for d in devices):return None
    try:return loader()
    except Exception:return None

def env(device,pin):
    e=dict(os.environ);e.pop('PORTSEC_DEVICE_PROFILE_HOST',None);e.pop('PORTSEC_DEVICE_PROFILE_PIN',None)
    if pin:e.update(PORTSEC_DEVICE_PROFILE_HOST=str(device['host']).strip(),PORTSEC_DEVICE_PROFILE_PIN=str(pin))
    return e

def redact(value,password):
    if isinstance(value,str):return value.replace(password,'[REDACTED]')
    if isinstance(value,list):return [redact(v,password) for v in value]
    if isinstance(value,dict):return {k:redact(v,password) for k,v in value.items() if str(k).lower() not in ('password','ssh_password','ssh_credentials','secret')}
    return value

# PORTSEC_UNIFIED_SSH_R1: encrypted default, separate from the core Vault.
UNIVERSAL_AAD=b'PORTSEC_UNIVERSAL_SSH_R1'
def _universal_user(user):
    if not isinstance(user,str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.@-]{0,59}',user):raise ProfileError('Недопустимый SSH-логин')
    return user

def universal():
    try:
        _directory(BASE);raw=_read(BASE/'universal.enc');d=json.loads(_cipher(False).decrypt(raw[:12],raw[12:],UNIVERSAL_AAD))
        return _universal_user(d['user']),_password(d['password'])
    except Exception:raise ProfileError('Универсальный SSH-профиль недоступен') from None

def configure_universal(user,password):
    # CLI installer only. No HTTP endpoint accepts this secret.
    user=_universal_user(user);password=_password(password);c=_cipher(True)
    if (BASE/'universal.enc').exists():raise ProfileError('Универсальный профиль уже существует; требуется отдельная ротация')
    nonce=secrets.token_bytes(12);data=json.dumps({'user':user,'password':password},ensure_ascii=False).encode('utf-8')
    _new(BASE/'universal.enc',nonce+c.encrypt(nonce,data,UNIVERSAL_AAD));_fsync_dir(BASE)
    if universal()!=(user,password):raise _error()

def trusted_pin(host):
    # Reuse only independently established local trust. No keyscan or TOFU here.
    try:
        if str(ipaddress.IPv4Address(host))!=host:raise _error()
        pins=_pins(host,ROOT);_directory(BASE)
        folder=_directory(BASE/'universal-pins',True)
        digest=hashlib.sha256(pins).hexdigest();p=folder/(host+'-'+digest)
        try:_new(p,pins);_fsync_dir(folder)
        except FileExistsError:pass
        if _read(p)!=pins:raise _error()
        return str(p)
    except MissingTrustedPin:raise
    except Exception:raise ProfileError('Нет подтверждённого SSH-ключа для универсального профиля') from None

def shield_credentials(device,fallback):
    # Preserve the inventory username in signed UI tokens; only CLI argv uses effective user.
    d=live(device)
    if FIELD in d:
        password,pin=load_record(d)
        return str(d['user']),password,pin
    # An absent default (e.g. old setup) can use legacy Vault, but an invalid default cannot.
    if not (BASE/'universal.enc').exists() and not (BASE/'universal.enc').is_symlink():
        password,pin=resolve(d,fallback);return str(d['user']),password,pin
    user,password=universal()
    try:pin=trusted_pin(str(d['host']).strip())
    except MissingTrustedPin:
        # Only an existing legacy inventory record with genuinely absent keys.
        # Never pass the new universal password through the old SSH transport.
        old_password,old_pin=resolve(d,fallback)
        return str(d['user']),old_password,old_pin
    return user,password,pin

def shield_batch(devices,loader):
    # Legacy password is loaded once per mixed batch; pinned devices ignore it.
    return batch(devices,loader)

def is_shared(device):
    # The flag is authenticated by AES-GCM; validate the original binding first.
    load_record(device);pid=device[FIELD];raw=_read(BASE/pid/'secret.enc')
    data=json.loads(_cipher(False).decrypt(raw[:12],raw[12:],AAD+pid.encode('ascii')))
    return data.get('shared') is True

# PORTSEC_YINYANG_AUTOPIN_V1: first-connect key capture for unpinned hosts; existing pins stay strict.
@contextlib.contextmanager
def enroll_pin(host,vendor,user="probe",root=ROOT,existing_pin=None):
    if existing_pin:
        yield existing_pin,False
        return
    try:
        yield trusted_pin(host),False
        return
    except MissingTrustedPin:
        pass
    if str(ipaddress.IPv4Address(host))!=host:raise _error()
    vendor=str(vendor or "cisco").lower()
    if vendor not in ("cisco","huawei","extreme"):raise _error()
    u=user if (isinstance(user,str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.@-]{0,59}",user)) else "probe"
    _directory(BASE)
    with tempfile.TemporaryDirectory(prefix=".tofu-",dir=str(BASE)) as folder:
        scan_path=Path(folder)/"scan.known-hosts"
        _new(scan_path,b"")
        args=["/usr/bin/ssh","-F","/dev/null","-n","-T","-o","BatchMode=yes","-o","ConnectTimeout=6","-o","ConnectionAttempts=1","-o","PubkeyAuthentication=no","-o","PasswordAuthentication=no","-o","KbdInteractiveAuthentication=no","-o","GSSAPIAuthentication=no","-o","StrictHostKeyChecking=accept-new","-o","HashKnownHosts=no","-o","UpdateHostKeys=no","-o","VerifyHostKeyDNS=no","-o","ControlMaster=no","-o","ControlPath=none","-o","IdentityAgent=none","-o","ProxyCommand=none","-o","ProxyJump=none","-o","GlobalKnownHostsFile=/dev/null","-o","UserKnownHostsFile="+str(scan_path),"-o","LogLevel=ERROR"]
        if vendor=="cisco":args+=["-o","KexAlgorithms=+diffie-hellman-group1-sha1","-o","HostKeyAlgorithms=+ssh-rsa","-o","Ciphers=+aes128-cbc,3des-cbc"]
        else:args+=["-o","KexAlgorithms=+diffie-hellman-group14-sha1","-o","HostKeyAlgorithms=+ssh-rsa"]
        args.append("{}@{}".format(u,host))
        try:subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12,check=False)
        except Exception:raise MissingTrustedPin("Не удалось получить SSH-ключ коммутатора; проверь доступность по SSH") from None
        raw=_read(scan_path)
        seen=set();cleaned=[]
        for ln in raw.decode("ascii","ignore").splitlines():
            ln=ln.strip()
            if not ln or ln.startswith("#") or ln in seen:continue
            seen.add(ln);cleaned.append(ln+"\n")
        if not cleaned:raise MissingTrustedPin("SSH-ключ коммутатора не получен; проверь доступность и SSH-параметры устройства")
        pins=_rebind_pins("".join(cleaned).encode("ascii"),host,host)
        pin_path=Path(folder)/"hostkeys"
        _new(pin_path,pins)
        with contextlib.suppress(OSError):os.unlink(str(scan_path))
        yield str(pin_path),True

def commit_tofu_pin(host,pins,root=ROOT):
    if str(ipaddress.IPv4Address(host))!=host:raise _error()
    pins=_rebind_pins(pins,host,host)
    lockdir=Path(root)/"runtime"/"sticky-write-locks"
    lockdir.mkdir(mode=0o700,parents=True,exist_ok=True)
    dst=lockdir/(host+".known-hosts")
    fd=os.open(str(dst),os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:raise _error()
        if st.st_size==0:
            os.write(fd,pins)
            os.fsync(fd)
    finally:os.close(fd)
