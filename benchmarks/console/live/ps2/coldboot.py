"""Full Dungeon Game EE dispatch and evidence checks for boundary.py."""
from pathlib import Path
import hashlib
import struct
import subprocess

HERE = Path(__file__).resolve().parent
TEXT = (0x100000, 0x135de0)
ENTRY = 0x1000d8

DISPATCH = """
    if (m_category==BLOCK_CATEGORY_PS2_EE && std::getenv("USE_ZWORD") &&
        m_begin < image_end && m_end >= image_first) {
        if(!in_image(m_begin) || !in_image(m_end))fail("straddling image",m_begin);
"""
ENTRY_CHECK = r"""
    if(!cold_first){
        cold_first=entry;
        if(cold_first!=image_entry)fail("wrong entry",entry);
        check_code(entry,cpu);
        std::fprintf(stderr,"entry_checked %08x\n",entry);
    }
"""
COUNTS = r"""
    if(cold_first){
        unsigned unique=0;
        for(auto n:cold_hits)unique+=n!=0;
        std::fprintf(stderr,"cold entry=%08x unique=%u syscalls=%llu cache=%llu aliases=%llu vector=%llu\n",
            cold_first,unique,(unsigned long long)cold_syscalls,(unsigned long long)cold_cache,
            (unsigned long long)cold_translated,(unsigned long long)cold_status);
        for(auto pc:{@SITES@})
            std::fprintf(stderr,"coldsite %08x %llu\n",pc,
                         (unsigned long long)cold_hits[(pc-image_first)/4]);
    }
"""


def prepare(bridge, replay, replace, sites):
    """Extend the previous mixed bridge without duplicating its register ABI."""
    dispatch = '    if (m_category==BLOCK_CATEGORY_PS2_EE && application(m_begin) && std::getenv("USE_ZWORD")) {'
    # The legacy dispatcher returns before Play!'s draw_prim_end workaround.
    # Apply the same scoped rounding as the matching reference block.
    body = replace(replay.DISPATCH,dispatch,DISPATCH)
    body = replace(body, 'jitter->PushCtx();', """if(m_begin==0x12c468)
            jitter->FP_SetRoundingMode(Jitter::CJitter::ROUND_NEAREST);
        jitter->PushCtx();""")
    replay.DISPATCH = replace(body,'jitter->MarkLastBlockLabel();',"""if(m_begin==0x12c468)
            jitter->FP_SetRoundingMode(Jitter::CJitter::ROUND_TRUNCATE);
        jitter->MarkLastBlockLabel();""")
    replay.REPORT += COUNTS.replace('@SITES@', ','.join(hex(a) for a in sorted(sites)))
    anchor = 'static thread_local CMIPS* host;'
    source = replace((HERE/'cold.inc').read_text(),'#include "vu_status.h"',
                     (HERE/'vu_status.h').read_text())
    bridge = replace(bridge,anchor,anchor+'\n'+source)
    bridge = replace(bridge,'return (a>=0x10000000','return kernel_ram(a) || (a>=0x10000000')
    bridge = replace(bridge,'return a>=0x20000000&&a<0x32000000 ? (a&0x1ffffff):a;',
                     'return physical(a);')
    bridge = replace(bridge,'s.service=ee_service;', 's.service=kernel_service;')
    bridge = replace(bridge,'if(!application(entry)||end<entry',
                     ENTRY_CHECK+'    if(!in_image(entry)||!in_image(end)||end<entry')
    bridge = replace(bridge,'int rc=module->step(&s,&depth,&budget);',
                     '''if(!in_image(pc) || pc&3)fail("invalid generated PC",pc);
        ++cold_hits[(pc-image_first)/4];
        int rc=module->step(&s,&depth,&budget);''')
    # Preserve the existing update counter and report entry verification separately.
    bridge = replace(bridge,'++text_checks;', 'if(pc!=image_entry)++text_checks;')
    return bridge


def linked_module(module):
    """Reject a reused host that was built against a different guest module."""
    deps = subprocess.check_output(['readelf', '-dW', 'play'], text=True)
    guest = [row.split('[', 1)[1].split(']', 1)[0] for row in deps.splitlines()
             if '(NEEDED)' in row and '/guest.so]' in row]
    if len(guest) != 1 or not (module/'guest.so').samefile(guest[0]):
        raise ValueError('wrong guest.so in Play! host')
    return {name: hashlib.sha256(path.read_bytes()).hexdigest()
            for name, path in [('guest', module/'guest.so'), ('host', Path('play')),
                               ('header', module/'replay.h'), ('graph', module.parent/'ps2.graph')]}


def check(folder, elf, run, sites):
    if struct.unpack_from('<I',elf.read_bytes(),24)[0] != ENTRY:
        raise ValueError('incorrect ELF entry')
    lines = (folder/'events.log').read_text().splitlines()
    if lines.count(f'entry_checked {ENTRY:08x}')!=1:
        raise ValueError('entry was not verified')
    summary, = [s for s in lines if s.startswith('cold ')]
    counts = dict((k,int(v,16 if k=='entry' else 10))
                  for k,v in (field.split('=') for field in summary.split()[1:]))
    if counts['entry']!=ENTRY or not all(counts[k]>0 for k in ('unique','syscalls','cache','aliases','vector')):
        raise ValueError('incomplete startup evidence')
    if run.text_checks != 780 or run.cpc.get(0x123000) != 779:
        raise ValueError('incomplete draw or text checks')
    if run.generated != run.all:
        raise ValueError('Play! executed guest transfers')
    if not {(0x100190,0x126ec0),(0x1001a8,0x135d98)} <= run.generated.keys():
        raise ValueError('missing constructors')
    values = [row.split() for row in lines if row.startswith('coldsite ')]
    checked = {int(site,16):int(n) for _,site,n in values}
    if len(values)!=48 or checked.keys()!=sites or any(checked.values()):
        raise ValueError('callback evidence changed, inspect actual PC and operand')
    return dict(entry=hex(ENTRY), text_checks=run.text_checks, draws=run.cpc[0x123000],
                unique_step_pcs=counts['unique'], steps=run.z['steps'],
                blocks=run.z['calls'], syscalls=counts['syscalls'], cache=counts['cache'],
                cache_aliases=counts['aliases'], vector_reads=counts['vector'], seconds=run.seconds,
                checked_sites={hex(k):checked[k] for k in sorted(checked)})


def frames(mode, play_seconds):
    """Compare all fixed-interval RGBA captures, including the startup period."""
    blocks = hashlib.sha256()
    indices = [1,2,3,4,*range(30,781,30)]
    for frame in indices:
        name = f'f{frame:04d}.640x448.rgba'
        generated = (Path('c-'+mode)/name).read_bytes()
        oracle = (Path('play-'+mode)/name).read_bytes()
        if generated!=oracle or len(generated)!=640*448*4:
            raise ValueError(f'{mode} video callback {frame} differs')
        blocks.update(generated)
    return dict(matched_frames=len(indices), rgba_sha256=blocks.hexdigest(),
                reference_seconds=play_seconds)
