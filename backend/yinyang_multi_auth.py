"""Yin-Yang enrollment only: authenticated supplementary universal pairs."""
import contextlib
import json
import os
import re
import secrets
import tempfile
import fcntl
import sys
import portsec_device_profiles as profiles

AAD = b'PORTSEC_YINYANG_EXTRA_R2'
MAX_EXTRA = 6
class AuthRejected(ValueError):
    pass

def validate(extra, primary):
    if not isinstance(extra, list) or len(extra) > MAX_EXTRA:
        raise ValueError('Допустимо не более двух дополнительных пар')
    seen = {primary[0]}
    result = []
    for row in extra:
        if not isinstance(row, dict) or set(row) != {'user','password'}:
            raise ValueError('Некорректная дополнительная пара')
        u = profiles._universal_user(row['user'])
        p = profiles._password(row['password'])
        if u in seen:
            raise ValueError('Логины должны различаться для ограничения риска блокировки')
        seen.add(u)
        result.append((u,p))
    return result

def path():
    return profiles.BASE/'yinyang_extra_r2.enc'

def read_extra(primary):
    p = path()
    if not os.path.lexists(str(p)):
        return []
    try:
        raw = profiles._read(p)
        data = json.loads(profiles._cipher(False).decrypt(raw[:12],raw[12:],AAD))
        if data['version'] != 1 or data['primary_user'] != primary[0]:
            raise ValueError()
        return validate(data['extra'],primary)
    except Exception:
        raise ValueError('Дополнительный SSH-профиль недоступен или изменился основной логин') from None

def candidates(preferred=None):
    try:
        primary = profiles.universal()
    except profiles.ProfileError:
        if preferred is not None:return [preferred]
        raise
    pairs = [primary] + read_extra(primary)
    if preferred is None:
        return pairs
    if preferred not in pairs:
        # An independently assigned device credential is not overridden.
        return [preferred]
    return [preferred] + [p for p in pairs if p != preferred]

def configure(extra):
    primary = profiles.universal()
    validate(extra,primary)
    profiles._directory(profiles.BASE)
    p=path()
    with os.fdopen(profiles._open(profiles.BASE/'.yinyang-extra.lock',os.O_RDWR|os.O_CREAT),'r+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        prev = profiles._read(p) if os.path.lexists(str(p)) else None
        if prev is not None:
            read_extra(primary)
        payload=json.dumps({'version':1,'primary_user':primary[0],'extra':extra},ensure_ascii=False).encode('utf-8')
        n=secrets.token_bytes(12)
        encrypted=n+profiles._cipher(False).encrypt(n,payload,AAD)
        fd,tmp=tempfile.mkstemp(prefix='.yy-extra-',dir=str(profiles.BASE))
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(encrypted);f.flush();os.fsync(f.fileno())
            # Preserve encrypted predecessor before changing the profile.
            if prev is not None:
                profiles._new(profiles.BASE/('yinyang-extra-backup-'+secrets.token_hex(12)+'.enc'),prev)
            if profiles.universal()!=primary:
                raise ValueError('Основной профиль изменился')
            # Verify ciphertext before publishing, then atomically replace.
            if profiles._cipher(False).decrypt(encrypted[:12],encrypted[12:],AAD)!=payload:
                raise ValueError('Проверка шифрования не пройдена')
            os.replace(tmp,str(p));profiles._fsync_dir(profiles.BASE)
        finally:
            with contextlib.suppress(FileNotFoundError):os.unlink(tmp)
    return len(extra)

def connect_once(e,host,user,password,vendor,pin):
    if not pin:
        raise ValueError('Для перебора нужен доверенный SSH-ключ')
    args=['-tt','-o','ConnectTimeout=6','-o','ConnectionAttempts=1','-o','LogLevel=ERROR']
    if vendor=='cisco':
        args+=['-o','KexAlgorithms=+diffie-hellman-group1-sha1','-o','HostKeyAlgorithms=+ssh-rsa','-o','Ciphers=+aes128-cbc,3des-cbc']
    else:
        args+=['-o','KexAlgorithms=+diffie-hellman-group14-sha1','-o','HostKeyAlgorithms=+ssh-rsa']
    args.append('{}@{}'.format(user,host))
    child=None;success=False
    try:
        # Reuse the installed strict pin adapter and its SSH security options.
        child=e.portsec_profile_pin.spawn(e.pexpect,'/usr/bin/ssh',args,encoding='utf-8',codec_errors='replace',timeout=30,profile_pin=pin,profile_host=host)
        child.delaybeforesend=0.04
        state=child.expect([r'(?i)password:\s*',e.pexpect.EOF,e.pexpect.TIMEOUT],timeout=20)
        if state!=0:raise ValueError('SSH: запрос пароля не подтверждён')
        child.sendline(password)
        # Accept only explicit OpenSSH rejection after submitting the password.
        state=child.expect([r'(?im)^(?:[^\s\r\n]+@[^\s\r\n]+:\s*)?Permission denied(?:, please try again\.|\s*\([^\r\n]*\)\.?|\.)\s*$',e.PROMPT,r'(?i)password:\s*',e.pexpect.EOF,e.pexpect.TIMEOUT],timeout=25)
        # YINYANG_KBDINT_RETRY_V1
        if state==0:raise AuthRejected('SSH: отказ авторизации')
        if state==2 and not re.search(r'(?i)\b(?:new|old|current|enable|retype|confirm)\b',child.before or ''):raise AuthRejected('SSH: auth rejected')
        if state!=1:raise ValueError('SSH: вход не подтверждён')
        success=True
        return child
    except AuthRejected:raise
    except Exception:raise ValueError('SSH: ошибка соединения, ключа или входа; перебор остановлен') from None
    finally:
        if child is not None and not success:
            with contextlib.suppress(Exception):child.close(force=True)

def connect(e,host,vendor,pin,pairs):
    if not 1<=len(pairs)<=MAX_EXTRA+1:raise ValueError('Недопустимое число SSH-попыток')
    for u,p in pairs:
        try:return connect_once(e,host,u,p,vendor,pin),u,p
        except AuthRejected:continue
    raise ValueError('SSH: все разрешённые пары отклонены')

def snapshot():
    primary=profiles.universal();read_extra(primary)
    p=path()
    return profiles._read(p) if os.path.lexists(str(p)) else b''

def restore_snapshot(raw):
    # Restoring ciphertext runs with the same unprivileged account as the service.
    profiles._directory(profiles.BASE)
    p=path()
    with os.fdopen(profiles._open(profiles.BASE/'.yinyang-extra.lock',os.O_RDWR|os.O_CREAT),'r+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if not raw:
            if os.path.lexists(str(p)):
                profiles._read(p);p.unlink();profiles._fsync_dir(profiles.BASE)
            return
        primary=profiles.universal()
        d=json.loads(profiles._cipher(False).decrypt(raw[:12],raw[12:],AAD))
        if d['version']!=1 or d['primary_user']!=primary[0]:raise ValueError('Несовместимый снимок')
        validate(d['extra'],primary)
        fd,tmp=tempfile.mkstemp(prefix='.yy-restore-',dir=str(profiles.BASE))
        try:
            with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
            os.replace(tmp,str(p));profiles._fsync_dir(profiles.BASE)
        finally:
            with contextlib.suppress(FileNotFoundError):os.unlink(tmp)

def main():
    # Invoked locally as the service account, not through an HTTP endpoint.
    try:
        if sys.argv[1:]==['--check']:
            primary=profiles.universal();read_extra(primary);print('PROFILE_READ_OK');return
        if sys.argv[1:]==['--snapshot']:
            sys.stdout.buffer.write(snapshot());return
        if sys.argv[1:]==['--restore']:
            raw=sys.stdin.buffer.read(131073)
            if len(raw)>131072:raise ValueError()
            restore_snapshot(raw);print('PROFILE_RESTORE_OK');return
        if sys.argv[1:]!=['--configure']:raise ValueError()
        extra=json.loads(sys.stdin.buffer.read(16385).decode('utf-8'))
        count=configure(extra)
        print('EXTRA_PAIRS='+str(count))
    except Exception:
        print('SSH_PROFILE_CONFIG_ERROR',file=sys.stderr);sys.exit(1)

if __name__=='__main__':main()
