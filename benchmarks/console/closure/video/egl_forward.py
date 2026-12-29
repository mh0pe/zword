# Forward official EGL 1.x functions, except eglGetProcAddress.
from pathlib import Path
import re,sys
hdr=Path(sys.argv[1]).read_text()
for m in re.finditer(r'(?m)^EGLAPI\s+([^\n;]+?)\s*EGLAPIENTRY\s+(egl\w+)\s*\(([^;]+)\);', hdr):
    typ,name,args=m.groups()
    if name=='eglGetProcAddress':continue
    values=','.join(re.search(r'(\w+)$',a.strip())[1] for a in args.split(',') if a.strip()!='void')
    print(f'{typ} {name}({args})'+'{ return ((__typeof__(&'+name+')) dlsym(egl,"'+name+'"))('+values+'); }')
