"""Run the native Zword x86-64 graph analyzer on LeanNative's assembly list.

Build zword first with 'cargo build --locked --bin zword' in the repo root.
A lift status is a statement from the IR builder, not an execution check.
"""
from pathlib import Path
from collections import Counter
import tempfile, subprocess, json, urllib.request, hashlib
from lean_native import URL, REV

def fetch(name):
    with urllib.request.urlopen(URL+name,timeout=40) as f:
        return f.read().decode()

def test():
    text=fetch("list.txt")
    decoded=[line.split("\t") for line in fetch("dec.txt").splitlines()]
    items=[line.split(" ",1) for line in text.splitlines()]
    assert len(items)==len(decoded)==126
    assert all(a==b[:2] for a,b in zip(items,decoded))
    deps=Path("target/debug/deps")
    lib=max(deps.glob("libzword-*.rlib"),key=lambda p:p.stat().st_mtime_ns)
    with tempfile.TemporaryDirectory() as tmp:
        td=Path(tmp)
        src=Path(__file__).with_name("native_probe.rs")
        subprocess.run(["rustc","--edition=2024","-L",f"dependency={deps}","--extern",f"zword={lib}",src,
                        "-o",td/"probe"],check=True)
        code=['.text','.globl _start','_start:']
        for i,(_,instruction) in enumerate(items):
            code.extend([f'probe{i}:',instruction,f'.size probe{i},.-probe{i}','ret',f'.org {(i+1)*512},0x90'])
        (td/'ops.s').write_text('\n'.join(code)+'\n')
        subprocess.run(["as","--64","ops.s","-o","ops.o"],cwd=td,check=True)
        subprocess.run(["ld","-Ttext=0x400000","ops.o","-o","ops"],cwd=td,check=True)
        nm=subprocess.check_output(["nm","-S","ops"],cwd=td,text=True)
        sizes={row[3]:int(row[1],16) for row in (l.split() for l in nm.splitlines()) if len(row)==4}
        out=subprocess.check_output([td/"probe",td/"ops",str(len(items))],text=True)
        stats=[]
        for line in out.splitlines():
            index,n,status=line.split()
            i=int(index)
            assert i==len(stats)
            stats.append({'index':i,'kind':items[i][0],'mnemonic':items[i][1].split()[0],
                          'bytes':int(n),'size_match':int(n)==sizes['probe'+index],
                          'native_ir':status,'lean_decoded':decoded[i][-1]=='true'})
        assert len(stats)==len(items)
        print(json.dumps({'upstream':REV,'list_sha256':hashlib.sha256(text.encode()).hexdigest(),
                          'rows':len(stats),'lean_decoded':sum(x['lean_decoded'] for x in stats),
                          'size_match':sum(x['size_match'] for x in stats),
                          'ir':Counter(x['native_ir'] for x in stats),'details':stats},indent=2))
if __name__=="__main__":
    test()
