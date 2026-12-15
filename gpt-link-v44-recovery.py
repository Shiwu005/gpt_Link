#!/usr/bin/python3
import hashlib, json, pathlib, resource, shutil, sqlite3, subprocess, sys, tarfile, tempfile, os
def load(p,default):
    try: return json.loads(p.read_text())
    except FileNotFoundError: return default
def safe_path(name):
    p=pathlib.PurePosixPath(name)
    return bool(not p.is_absolute() and '..' not in p.parts and all(part not in ('','.') for part in p.parts))
def verify_archive(archive,identity,dest):
    if not shutil.which('age'): raise ValueError('需要age')
    if dest.exists() or dest.is_symlink(): raise ValueError('恢复目录必须尚不存在')
    if not archive.is_file() or archive.stat().st_size>256*1024*1024: raise ValueError('归档无效或过大')
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.restore-',dir=dest.parent) as td:
        temp=pathlib.Path(td); tar=temp/'archive.tar'; tree=temp/'tree'; tree.mkdir(mode=0o700)
        def limit(): resource.setrlimit(resource.RLIMIT_FSIZE,(256*1024*1024,256*1024*1024))
        subprocess.run(['age','-d','-i',str(identity),'-o',str(tar),str(archive)],check=True,timeout=120,stdout=subprocess.DEVNULL,preexec_fn=limit)
        if tar.stat().st_size>256*1024*1024: raise ValueError('解密归档过大')
        total=0; seen=set()
        with tarfile.open(tar,'r:') as f:
            for m in f:
                if m.name in ('.','./'): continue
                n=m.name.removeprefix('./')
                if not safe_path(n) or n in seen or not (m.isdir() or m.isfile()): raise ValueError('不安全的归档路径或文件类型')
                seen.add(n)
                if len(seen)>512: raise ValueError('归档文件数量超限')
                p=tree/n
                if m.isdir(): p.mkdir(parents=True,exist_ok=True); continue
                total+=m.size
                if total>256*1024*1024 or m.size>32*1024*1024: raise ValueError('归档大小超限')
                p.parent.mkdir(parents=True,exist_ok=True)
                with f.extractfile(m) as src,p.open('xb') as out: shutil.copyfileobj(src,out)
                p.chmod(0o600)
        man=load(tree/'manifest.json',None)
        if not isinstance(man,dict) or man.get('schema')!=1: raise ValueError('备份版本不支持')
        actual={str(p.relative_to(tree)) for p in tree.rglob('*') if p.is_file()}-{'manifest.json'}
        if actual!=set(man['files']): raise ValueError('归档清单不一致')
        for n,meta in man['files'].items():
            p=tree/n
            if p.stat().st_size!=meta['size'] or hashlib.sha256(p.read_bytes()).hexdigest()!=meta['sha256']: raise ValueError('备份完整性校验失败')
        db=sqlite3.connect('file:'+str(tree/'var/lib/gpt-link/accounts.sqlite3')+'?mode=ro',uri=True)
        try:
            if db.execute('PRAGMA quick_check').fetchone()[0]!='ok': raise ValueError('恢复数据库校验失败')
        finally: db.close()
        os.replace(tree,dest)
    print('已解密并校验到独立目录：'+str(dest)+'；没有覆盖任何在线服务。')

if __name__=='__main__':
    if len(sys.argv)!=4:
        print('Usage: python3 gpt-link-v44-recovery.py ARCHIVE IDENTITY NEW_DIRECTORY',file=sys.stderr); sys.exit(2)
    try: verify_archive(*map(pathlib.Path,sys.argv[1:]))
    except Exception as e:
        print('Recovery verification failed: '+type(e).__name__,file=sys.stderr); sys.exit(1)
