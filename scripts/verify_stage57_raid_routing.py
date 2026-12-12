#!/usr/bin/env python3
"""Trace RAID name dispatch, Create Array form links and bounded working-field decisions.

Pinned PSCN24WW only. No services, command submissions or firmware are run.
"""
import argparse
from itertools import product
import json
from pathlib import Path
import re
from struct import unpack_from
import subprocess

from verify_stage57_raid import (DB, DIGEST, GUI, MODULE, VIRT, audit_catalog,
                                 read, sha, unique, u16)
from verify_setup_map import decode_windows, require

WINDOWS = [
    (0xb020, 0xb0b1), (0x11c94, 0x11e1d), (0x179ba, 0x179ef), (0x17ef4, 0x18018),
    (0x194f0, 0x197e5), (0x197e8, 0x19a3f), (0x19a40, 0x19c12), (0x19c8e, 0x19cab),
    (0x19d35, 0x19d3c), (0x19f3d, 0x19f90), (0x19fd3, 0x1a055), (0x1a168, 0x1a1b0),
    (0x1a1fa, 0x1a22c), (0x1a360, 0x1a368), (0x1a418, 0x1a459), (0x1a519, 0x1a527),
    (0x1af76, 0x1aff6), (0x1b53d, 0x1b568), (0x1b658, 0x1b68e),
    (0x1edf4, 0x1ef3e), (0x24e1c, 0x24e8b),
    (0x35670, 0x3572c), (0x357fc, 0x358d6), (0x358d8, 0x359e6),
]
CALLS = {
    0x195f6:0x358d8, 0x19613:0x3604c, 0x1962e:0x358d8, 0x1964c:0x11c94,
    0x1966c:0x358d8, 0x196b2:0x3604c, 0x196f2:0x358d8, 0x1971e:0x358d8,
    0x19738:0x358d8, 0x1976d:0x358d8, 0x19795:0x358d8, 0x19859:0x357fc,
    0x1989e:0x34f94, 0x19911:0x36458, 0x1995c:0x11c94,
    0x19982:0x35670, 0x19996:0x35670, 0x199aa:0x35670, 0x199be:0x35670, 0x199d2:0x35670,
    0x19c8e:0x11e20, 0x19f75:0x121cc, 0x19f7a:0x123ac, 0x19f81:0x12bec, 0x19f86:0x13b00,
    0x1af85:0x17ef4, 0x17f79:0x13044, 0x17f81:0x9a6c, 0x1afe2:0xb020,
    0xb04b:0x1edf4, 0x1ee3b:0x1e620, 0x1afe7:0x24e1c, 0x1afec:0x120e8,
    0x24e59:0x221e4, 0x24e71:0x23d30,
}
NAMES = {0x3bfb8:'MyRCGuiConfig', 0x3bfd8:'MyRCPhysDisks', 0x3bff8:'MyRCVirtDisks',
         0x3d810:'MyRCStrings', 0x3d828:'MyRCDellModalFormData'}
WORDS = {0x3d738:'GUID=', 0x3d748:'NAME=', 0x3d758:'PATH=', 0x3d768:'OFFSET=', 0x3d778:'WIDTH='}
TARGETS = {0x340f:0x1a023, 0x3411:0x1af76, 0x3415:0x1af76, 0x3416:0x19fa3,
           0x341d:0x1a168, 0x341e:0x1a18c, 0x341f:0x19fd3}


def native(work, lib, module, pe):
    require(all(a < b and (not i or WINDOWS[i-1][1] <= a)
                for i, (a,b) in enumerate(WINDOWS)), 'window overlap')
    test = {'id':'S57-RAID-ROUTING', 'locations':[{'module':MODULE, 'windows':WINDOWS}],
            'call_checks':[{'module':MODULE, 'rva':p, 'target_rva':t} for p,t in CALLS.items()],
            'data_checks':[{'module':MODULE, 'rva':p, 'utf16':v} for p,v in {**NAMES, **WORDS}.items()]}
    test['data_checks'].append({'module':MODULE, 'rva':0x51c00,
                                'guid':'587e72d7-cc50-4f79-8209-ca291fc1a10f'})
    audit, = decode_windows(work, [test], {MODULE:module}, lib)
    ranges = audit['locations'][0]['ranges']
    require(all(r['rva'][0] == r['pe_offset'] for r in ranges), 'RVA mapping')
    path = work / 'inventory/local-only/pe' / (DIGEST+'.efi')
    text = subprocess.run(['objdump', '-dw', '-Mintel', str(path)], text=True,
                          check=True, capture_output=True, timeout=60).stdout
    code = {}
    for line in text.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2} )+)\s+(.*)$', line)
        if not m:
            continue
        pc = int(m[1],16)
        if not any(a <= pc < b for a,b in WINDOWS):
            continue
        raw = bytes.fromhex(m[2])
        end = pc + len(raw)
        op = ' '.join(m[3].split('#')[0].split())
        require(raw == pe[pc:end] and pc not in code, 'code extent')
        if op.startswith('j') and ' 0x' in op:
            disp = int.from_bytes(raw[-1 if len(raw)==2 else -4:], 'little', signed=True)
            require(end + disp == int(op.split()[1],16), 'branch displacement')
        code[pc] = (end, op)
    for r in ranges:
        pc, stop = r['rva']
        for _ in range(r['instruction_count']):
            pc = code[pc][0]
        require(pc == stop, 'incomplete decoding')
    return code, ranges


def check(code, pc, instruction):
    require(code[pc][1] == instruction, f'changed operation at {pc:#x}')


def rip(code, pe, pc):
    end, op = code[pc]
    require('[rip+' in op and end-pc == 7, 'unsupported relative operand')
    return end + unpack_from('<i', pe, end-4)[0]


def imm(code, pc, prefix):
    op = code[pc][1]
    require(op.startswith(prefix + '0x'), 'expected immediate at ' + hex(pc))
    return int(op[len(prefix):],16)


def names(code, pe):
    require([rip(code,pe,p) for p in (0x1b548,0x1b552,0x1b55d)] ==
            [0x194f0,0x197e8,0x19a40], 'Config Access members')
    require([WORDS[rip(code,pe,p)] for p in (0x195ec,0x19624,0x19662,0x19714,0x1972e,0x1984c)]
            == ['GUID=','NAME=','PATH=','OFFSET=','WIDTH=','NAME='], 'header fields')
    require(rip(code,pe,0x1b65f)==0x51c00 and
            all(rip(code,pe,p)==0x5a508 for p in (0x19558,0x197ac,0x1b658,0x19bbd)),
            'routing interface identity')
    for pc,op in {
        0x1b671:'add r8,0x20', 0x1b67c:'call QWORD PTR [rax+0x140]',
        0x1b688:'js 0x1b5f0', 0x19567:'mov rcx,QWORD PTR [rax+0x20]',
        0x197c0:'mov r10,QWORD PTR [rax+0x20]',
        0x1b53d:'lea rdx,[rcx+0x30]', 0x1b54f:'mov QWORD PTR [rdx],rax',
        0x1b559:'mov QWORD PTR [rcx+0x38],rax', 0x1b564:'mov QWORD PTR [rcx+0x40],rax',
        0x1951e:'je 0x1952d', 0x19523:'je 0x1952d', 0x1952a:'mov QWORD PTR [r8],r13',
        0x19570:'cmp QWORD PTR [rcx+0x18],r13', 0x196e9:'mov r8d,ebx',
        0x196fa:'jne 0x1975e', 0x19709:'jmp 0x197ac', 0x19775:'jne 0x19786',
        0x19784:'jmp 0x197ac', 0x1975e:'mov r8,rbx', 0x19786:'mov r8,rbx', 0x1979d:'jne 0x197cb',
        0x197c7:'call QWORD PTR [r10+0x18]', 0x197de:'xor eax,eax', 0x197e0:'jmp 0x19537',
        0x19853:'mov QWORD PTR [rbx],rdi', 0x19864:'jne 0x19897', 0x19892:'jmp 0x19a22',
        0x1998a:'je 0x199fa', 0x1999e:'je 0x199fa', 0x199b2:'je 0x199fa',
        0x199c6:'je 0x199fa', 0x199da:'je 0x199fa', 0x19a0c:'xor eax,eax', 0x359af:'cmp rdi,0x1',
        0x359b3:'jbe 0x359c8', 0x356fe:'cmp cx,WORD PTR [rbx]', 0x35711:'jne 0x356fb',
    }.items():
        check(code,pc,op)
    require([p for p,(_,op) in code.items() if 0x197e8 <= p < 0x19a3f and op.startswith('call ')]
            == [0x19835,0x19859,0x1987a,0x1989e,0x198b8,0x198e5,0x19911,0x1995c,0x19973,
                0x19982,0x19996,0x199aa,0x199be,0x199d2], 'route calls')
    status = [imm(code,p,'movabs rax,') for p in (0x1952d,0x19a22,0x198fc,0x199ee)]
    require(status == [(1<<63)+e for e in (2,2,9,14)], 'EFI errors')
    limit = imm(code,0x196e0,'mov ebx,')
    stores = [(NAMES[rip(code,pe,n)], rip(code,pe,b), imm(code,size,'mov r9d,'))
              for n,b,size in [(0x196d2,0x196fc,0x19703),(0x19761,0x19777,0x1977e),
                               (0x19789,0x1979f,0x197a6)]]
    accepted = [NAMES[rip(code,pe,n)] for n in (0x19978,0x1998c,0x199a0,0x199b4,0x199c8)]
    require(limit == 13 and stores == list(zip(list(NAMES.values())[:3],
            [0x5a500,0x5a510,0x5a4e0],[231,3412,6372])) and accepted == list(NAMES.values()),
            'name dispatch')
    # Only decoded, terminated names. Each store is checked against a separate table.
    candidates = {'Other'} | {name[:i] for name in accepted for i in range(len(name)+1)}
    candidates.update(name+tail for name in accepted for tail in ('X','0'))
    for name in accepted:
        for i in range(len(name)):
            candidates.add(name[:i] + '_' + name[i+1:])
    for name in sorted(candidates):
        match = next((s[1] for s in stores if name[:limit] == s[0]), None)
        expected = [p for n,p in zip(list(NAMES.values()),[0x5a500,0x5a510,0x5a4e0])
                    if name.startswith(n)]
        route = next((i for i,n in enumerate(accepted) if n==name), None)
        full_name = name in ('MyRCGuiConfig','MyRCPhysDisks','MyRCVirtDisks',
                             'MyRCStrings','MyRCDellModalFormData')
        require(([match] if match else []) == expected and (route is not None) == full_name,
                'name case')
    return {'extract_prefix_units':limit, 'extract_stores':stores, 'route_exact_names':accepted,
            'synthetic_decoded_names':len(candidates)}


def catalog(pe, qs, conds):
    targets = {}
    for n in range(0x3400,0x3429):
        index = pe[0x1b3e4+n-0x3400]
        require(index < 20, 'jump index')
        targets[n] = unpack_from('<I',pe,0x1b394+4*index)[0]
    require(all(targets[n]==t for n,t in TARGETS.items()) and
            [n for n,t in targets.items() if t==0x1af76]==[0x3411,0x3415], 'dispatch')
    for n,loc in {0x6d:(GUI,68),0x76:(GUI,77),0x79:(GUI,80),0x109:(VIRT,3),
                  0x341f:(VIRT,14),0x340f:(VIRT,15),0x341d:(VIRT,16),0x341e:(VIRT,17)}.items():
        require((qs[n]['varstore'],qs[n]['varstore_info']) == loc, 'binding')
    for n,options in {0x340f:[1,2,3],0x341f:[0,1,2,3],0x341d:[2,1],0x341e:[4,3]}.items():
        require([o['value'] for o in qs[n]['options']] == options, 'policy options')
    for n in (0x3411,0x3415,9):
        q = qs[n]
        pos = q['offset']-0xe06440
        flags, target = (0,0x215) if n == 9 else (4,0x200)
        require(q['kind']=='Ref' and q['prompt']=='Create Array' and q['length']==15
                and q['reference']['form_id']==u16(pe,pos+13)==target
                and q['question_flags']==pe[pos+12]==flags, 'reference identity')

    def presentation(n, values):
        status = 'usable'
        for cid in qs[n]['conditions']:
            c = conds[cid]
            ops = [t[1:] for t in c['expression']]
            require(ops[0][0]=='EqIdVal' and c['kind'] in ('SuppressIf','GrayOutIf'),
                    'unexpected condition')
            ref, expected = ops[0][1]
            yes = values[ref]==expected
            if len(ops)>1:
                require(ops[1:]==[['Not',None],['End',None]], 'unsupported expression')
                yes = not yes
            if yes:
                if c['kind']=='SuppressIf':
                    return 'hidden'
                status = 'gray'
        return status

    counts = {}
    for enabled,alternate,flag,level in product((0,1),(0,1,2),(0,1),(0,2,3)):
        values = {0x76:enabled,0x79:alternate,0x6d:flag,0x109:level}
        for n in (0x3411,0x3415,9,0x341f,0x340f):
            hide = not enabled or (n!=0x3411 and level==3)
            if n in (0x341f,0x340f):
                hide |= bool(flag) == (n==0x341f)
            else:
                hide |= (alternate==1) != (n==9)
            expected = 'hidden' if hide else 'gray' if not flag and n in (0x3411,0x3415,9) else 'usable'
            require(presentation(n,values)==expected, 'IFR decision')
            counts[expected] = counts.get(expected,0)+1
    return counts


def policies(code, pe):
    for pc, expected in {
        0x19a7d:'mov rbx,rdx', 0x19a88:'movzx esi,r8w', 0x19bf2:'mov rdx,rsi',
        0x19f3d:'add edx,0xffffcc00', 0x19f43:'cmp edx,0x28', 0x19f46:'ja 0x19c69',
        0x19f56:'movzx eax,BYTE PTR [r14+rax*1+0x1b3e4]',
        0x19f5f:'mov edx,DWORD PTR [r14+rax*4+0x1b394]', 0x19f6a:'jmp rdx',
        0x1af7c:'test rbx,rbx', 0x1afde:'lea rcx,[rbp+0x6f]', 0xb032:'test rcx,rcx',
        0xb035:'jne 0xb046', 0xb048:'mov rdx,rbx', 0xb089:'movzx eax,WORD PTR [rbx]',
        0xb0a6:'cmp WORD PTR [rdx+rcx*1+0x8],ax', 0xb0ab:'je 0xb16f', 0x1af7f:'jne 0x19c8e', 0x1aff1:'jmp 0x19f75',
        0x17f2c:'xor edi,edi', 0x17f35:'mov rcx,QWORD PTR [rax+0x398]',
        0x17f3c:'mov WORD PTR [rcx+0x26],di', 0x17f44:'jne 0x17f59', 0x17f5d:'jne 0x17f72',
        0x17f7e:'mov BYTE PTR [rbx+0x44],al', 0x17f86:'movzx r11d,al', 0x17f91:'cmp r11d,DWORD PTR [rax+0x338]',
        0x17f98:'jb 0x17fa0', 0x17f9a:'mov BYTE PTR [rbx+0x44],dil',
        0x17fa0:'cmp BYTE PTR [rbx+0x44],dil', 0x17fa4:'jne 0x17feb',
        0x1af9f:'movzx edx,BYTE PTR [rax+0xe]', 0x1afaa:'mov rcx,QWORD PTR [rax+0x398]',
        0x1afb1:'mov WORD PTR [rcx+0x24],dx', 0x19d35:'mov BYTE PTR [rdi],al',
        0xb055:'cmp ax,bp', 0xb058:'je 0xb089', 0xb050:'mov ebp,0x1',
        0xb07a:'movabs rax,0x8000000000000007', 0xb0a1:'mov eax,0x1bfd',
        0x1ee20:'mov r8d,0x1bfd', 0x1ee32:'cmp WORD PTR [rax+0x8],r8w',
        0x1ee37:'jne 0x1ee45', 0x1ee40:'jmp 0x20900', 0x1eebd:'jae 0x208c5',
        0x1ef26:'mov rax,QWORD PTR [rdx+0x398]', 0x179e0:'mov eax,0x1bfd',
        0x179e5:'mov WORD PTR [rcx+0x8],ax', 0x179e9:'mov BYTE PTR [rdx+0x3],0x3',
        0x19bed:'mov ecx,0x3450', 0x1a220:'cmp edx,0x3442', 0x1a226:'ja 0x1a360',
        0x1a360:'cmp edx,ecx', 0x1a362:'je 0x1a418', 0x1a450:'cmp si,ax',
        0x1a453:'jne 0x19c8e', 0x1a519:'mov BYTE PTR [rax+0x1],0xf',
        0x24e53:'jne 0x2538b', 0x24e61:'je 0x2538b', 0x24e76:'cmp ax,r12w',
        0x24e7a:'je 0x24e84',
    }.items():
        check(code,pc,expected)
    for p in (0x19fd3,0x1a023,0x1a168,0x1a18c,0x17f2e,0x1af8a):
        require(rip(code,pe,p)==0x5a4e0, 'virtual store root')
    require(rip(code,pe,0x17f72)==0x5a500 and
            all(rip(code,pe,p)==0x5a4a0 for p in (0x17f25,0x1afa3,0x1ee16)),
            'working roots')

    # Four call-free paths, from the load of V to the first logging or common exit.
    def project(qid, action, value):
        pc = TARGETS[qid]
        cells = [8,9,10,11]
        al = None
        for _ in range(16):
            if pc in (0x19ff2,0x1a043,0x19c8e):
                return cells, value
            end, op = code[pc]
            if pc == TARGETS[qid]:
                reg = 'r8' if qid == 0x341f else 'rcx'
                require(op.startswith('mov ' + reg + ',QWORD PTR [rip+'), 'missing V')
            elif op.startswith('cmp rbx,'):
                operand = int(op.split(',')[1],16)
            elif op.startswith(('ja ','jne ','jmp ')):
                condition, target = op.split()
                if condition=='jmp' or (action>operand if condition=='ja' else action!=operand):
                    end = int(target,16)
            elif op=='mov al,BYTE PTR [rdi]':
                al = value
            elif op=='mov BYTE PTR [rdi],al':
                value = al
            else:
                match = re.fullmatch(r'mov (al,)?BYTE PTR \[(?:rcx|r8)\+0x([a-f0-9]+)\](,al)?',op)
                require(match and bool(match[1]) != bool(match[3]), 'unrecognized policy operation')
                require('[' + reg + '+' in op, 'wrong V register')
                slot = int(match[2],16)-14
                require(0 <= slot <= 3, 'policy slot')
                if match[1]:
                    al = cells[slot]
                else:
                    cells[slot] = al
            pc = end
        raise ValueError('policy path did not reach its exit')

    field_cases = 0
    for n,slot in ((0x341f,0),(0x340f,1),(0x341d,2),(0x341e,3)):
        for action,value in product(range(3),range(256)):
            after = [8,9,10,11]
            if action in (0,1):
                after[slot] = value
                if n==0x340f:
                    after[0] = value
            require(project(n,action,value) == (after,after[slot] if action==2 else value),
                    'policy transfer')
            field_cases += 1

    # Read the two comparisons and masks from the checked, contiguous helper.
    read_value = imm(code,0x17f40,'cmp BYTE PTR [rdx+0x10],')
    write_value = imm(code,0x17f59,'cmp BYTE PTR [rdx+0x11],')
    read_mask = imm(code,0x17f54,'or WORD PTR [rcx+0x26],')
    write_mask = imm(code,0x17f6d,'or WORD PTR [rcx+0x26],')
    histogram = {}
    for r,w in product(range(256),repeat=2):
        flags = read_mask if r == read_value else 0
        if w == write_value:
            flags |= write_mask
        expected = {(1,3):0, (2,3):8, (1,4):4, (2,4):12}[(2 if r==2 else 1,4 if w==4 else 3)]
        require(flags == expected, 'cache flags')
        histogram[flags] = histogram.get(flags,0)+1
    return {'transfer_cases':field_cases,'cache_mask_histogram':dict(sorted(histogram.items()))}


def overlap(code, pe):
    prior = read(Path(__file__).resolve().parents[1] / 'verification/stage57-raid-selectors.json')
    require(prior['sha256']==DIGEST and prior['module']==MODULE, 'previous input')
    shared = set()
    previous = prior['native']['ranges']
    for row in previous:
        a, b = row['rva']
        require(sha(pe[a:b])==row['sha256'] and row['pe_offset']==a, 'previous window')
        for pc, (end, _) in code.items():
            if a < end and pc < b:
                require(a <= pc < end <= b, 'split boundary')
                shared.add(pc)
    require(all(l['rva'][1] <= r['rva'][0] for l,r in zip(previous,previous[1:])),
            'historical overlap')
    before = sum(r['instruction_count'] for r in previous)
    require(before==prior['native']['instructions']==1794, 'prior count')
    return {'previous':before, 'shared':len(shared), 'additional':len(code)-len(shared),
            'union':before+len(code)-len(shared)}


def inputs(work):
    path = work / 'inventory/local-only/pe' / (DIGEST+'.efi')
    pe = path.read_bytes()
    require(sha(pe)==DIGEST, 'wrong RAID module')
    tables = {name: unique(read(DB / (name+'.json')), 'id') for name in
              ('modules','packages','formsets','varstores','questions','conditions')}
    module = tables['modules'][MODULE]
    require(module['sha256']==DIGEST and module['offset']==0xe06440, 'module identity')
    qs, conds, _ = audit_catalog(tables,pe)
    return module, pe, qs, conds


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work',type=Path)
    parser.add_argument('--llvm-library',type=Path,required=True)
    args = parser.parse_args()
    module, pe, qs, conds = inputs(args.work)
    code, ranges = native(args.work,args.llvm_library,module,pe)
    result = {'status':'OFFLINE_TESTED', 'interpretation':'NEEDS_REVIEW', 'module':MODULE,
              'sha256':DIGEST, 'ranges':ranges, 'direct_calls':len(CALLS),
              'instructions':sum(r['instruction_count'] for r in ranges),
              'overlap_with_selectors':overlap(code,pe),
              'config':names(code,pe), 'ifr_presentations':catalog(pe,qs,conds),
              'policies':policies(code,pe), 'dispatch':{hex(k):hex(v) for k,v in TARGETS.items()},
              'scope':'Static paths and bounded projections only. No service or device execution.'}
    print(json.dumps(result,indent=2))


if __name__ == '__main__':
    main()
