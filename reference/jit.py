#!/usr/bin/env python3
"""Reference oracle for JIT Liar: eBPF subset interpreter, virtual target T86, JIT rules, mutants."""
import json,copy
M64=(1<<64)-1
def sx(v,b): v&=(1<<b)-1; return v-(1<<b) if v>>(b-1) else v
ALU="add sub mul div sdiv mod smod or and xor lsh rsh arsh neg mov".split()
MOVSX={"movsx8":(8,64),"movsx16":(16,64),"movsx32":(32,64),"movsx8_32":(8,32),"movsx16_32":(16,32)}
# ---------------- BPF ----------------
def parse(src):
    out=[]
    for l in src.split(';'):
        l=l.strip()
        if not l: continue
        op,*a=l.replace(',',' ').split()
        if op=="exit": break
        d=int(a[0][1:])
        assert 0<=d<=9, "r10 is read-only"
        if op=="lddw": out.append(("lddw",64,d,None,int(a[1],0)&M64)); continue
        if op in MOVSX:
            s,w=MOVSX[op]; out.append((op,w,d,int(a[1][1:]),None)); continue
        w=64
        if op.endswith("32"): op,w=op[:-2],32
        assert op in ALU
        if op=="neg": out.append((op,w,d,None,None)); continue
        if a[1].startswith('r'): out.append((op,w,d,int(a[1][1:]),None))
        else:
            v=int(a[1],0); assert -2**31<=v<2**31; out.append((op,w,d,None,v))
    return out

def interp(prog,regs):
    r=list(regs)
    for op,w,d,s,imm in prog:
        if op=="lddw": r[d]=imm; continue
        m=(1<<w)-1
        src=(r[s] if s is not None else (imm or 0)&M64)&m
        x=r[d]&m
        if op in MOVSX: v=sx(src,MOVSX[op][0])
        elif op=="add": v=x+src
        elif op=="sub": v=x-src
        elif op=="mul": v=x*src
        elif op=="div": v=x//src if src else 0
        elif op=="mod": v=x%src if src else x
        elif op in("sdiv","smod"):
            a,b=sx(x,w),sx(src,w)
            if b==0: v=0 if op=="sdiv" else x
            else:
                q=abs(a)//abs(b); q=-q if (a<0)!=(b<0) else q      # truncate toward zero
                v=q if op=="sdiv" else a-b*q
        elif op=="or": v=x|src
        elif op=="and": v=x&src
        elif op=="xor": v=x^src
        elif op=="lsh": v=x<<(src&(w-1))
        elif op=="rsh": v=x>>(src&(w-1))
        elif op=="arsh": v=sx(x,w)>>(src&(w-1))
        elif op=="neg": v=-x
        elif op=="mov": v=src
        r[d]=v&m                                   # 32-bit results are zero-extended
    return r
# ---------------- T86 ----------------
RAX,RCX,RDX,RBX,RBP,RSI,RDI,R8,R9,R10,R11,R13,R14,R15=range(14)
TNAMES="rax rcx rdx rbx rbp rsi rdi r8 r9 r10 r11 r13 r14 r15".split()
BPF2T=[RAX,RDI,RSI,RDX,RCX,R8,RBX,R13,R14,R15,RBP]
SCRATCH=[R9,R10,R11]; POISON=0xDEADBEEFCAFEF00D
class Trap(Exception): pass

# ---------------- JIT rules (data, editable by the player) ----------------
def divrule(W,signed,rem):
    ext=["cqo" if W==64 else "cdq"] if signed else ["movi64 rdx, 0"]
    div=("idiv" if signed else "div")+str(W)
    body=["mov64 r9, rax","mov64 r11, rdx","mov64 rax, {dst}",*ext,f"{div} r10",
          "mov64 r10, "+("rdx" if rem else "rax"),"mov64 rax, r9","mov64 rdx, r11",f"mov{W} {{dst}}, r10"]
    zero=[f"mov{W} {{dst}}, {{dst}}"] if rem else ["movi64 {dst}, 0"]
    p=["mov64 r10, {src}",f"cmpi{W} r10, 0","jne NZ",*zero,"jmp END","NZ:"]
    if signed:
        minus1=["movi64 {dst}, 0"] if rem else [f"neg{W} {{dst}}"]
        p+=[f"cmpi{W} r10, -1","jne GO",*minus1,"jmp END","GO:"]
    return p+body+["END:"]
def shiftrule(W,t):
    return ["mov64 r10, {src}","mov64 r9, rcx","mov64 r11, {dst}","mov64 rcx, r10",
            f"{t}{W} r11","mov64 rcx, r9","mov64 {dst}, r11"]
def rules():
    R={}
    for W in(64,32):
        for op in("add","sub","mul","or","and","xor","mov"): R[f"{op}.{W}"]=[f"{op}{W} {{dst}}, {{src}}"]
        R[f"neg.{W}"]=[f"neg{W} {{dst}}"]
        for op,t in(("lsh","shl"),("rsh","shr"),("arsh","sar")): R[f"{op}.{W}"]=shiftrule(W,t)
        R[f"div.{W}"]=divrule(W,False,False); R[f"mod.{W}"]=divrule(W,False,True)
        R[f"sdiv.{W}"]=divrule(W,True,False); R[f"smod.{W}"]=divrule(W,True,True)
    for name,(s,w) in MOVSX.items(): R[f"{name}.{w}"]=[f"movsx{s}_{w} {{dst}}, {{src}}"]
    return R

def lower(prog,R):
    """BPF -> list of T86 tuples. Labels are local to one BPF instruction."""
    out=[]; reg={n:i for i,n in enumerate(TNAMES)}
    for k,(op,w,d,s,imm) in enumerate(prog):
        if op=="lddw": out.append(("movi64",BPF2T[d],imm)); continue
        if op!="neg" and s is None: out.append(("movi64",R11,imm&M64)); src="r11"
        else: src=TNAMES[BPF2T[s]] if s is not None else None
        lines=[l.replace("{dst}",TNAMES[BPF2T[d]]).replace("{src}",src or "?") for l in R[f"{op}.{w}"]]
        base=len(out); labels={}; body=[]
        for l in lines:
            if l.endswith(':'): labels[l[:-1]]=base+len(body)
            else: body.append(l.replace(',',' ').split())
        for t,*a in body:
            if t[0]=='j': out.append((t,labels[a[0]]))
            else: out.append((t,*[reg[x] if x in reg else int(x,0) for x in a]))
    return out

def execute(code,regs):
    """regs: 11 BPF values. Returns 11 BPF values or raises Trap."""
    t=[POISON]*14
    for i,v in enumerate(regs): t[BPF2T[i]]=v
    pc=0; zf=False; steps=0
    while pc<len(code):
        steps+=1
        if steps>10000: raise Trap("HANG")
        ins=code[pc]; o=ins[0]; pc+=1
        if o=="jne": pc=pc if zf else ins[1]; continue
        if o=="jeq": pc=ins[1] if zf else pc; continue
        if o=="jmp": pc=ins[1]; continue
        if o=="cqo": t[RDX]=M64 if t[RAX]>>63 else 0; continue
        if o=="cdq": t[RDX]=0xFFFFFFFF if (t[RAX]>>31)&1 else 0; continue
        if o=="trap": raise Trap("TRAP")
        W=32 if o.endswith("32") else 64; m=(1<<W)-1; a=ins[1]
        if o.startswith("movsx"):
            s,w=map(int,o[5:].split('_')); t[a]=sx(t[ins[2]],s)&((1<<w)-1); continue
        b=o[:-2]
        if b=="mov": t[a]=t[ins[2]]&m
        elif b=="movi": t[a]=ins[2]&m
        elif b=="add": t[a]=(t[a]+t[ins[2]])&m
        elif b=="sub": t[a]=(t[a]-t[ins[2]])&m
        elif b=="mul": t[a]=(t[a]*t[ins[2]])&m
        elif b=="or": t[a]=(t[a]|t[ins[2]])&m
        elif b=="and": t[a]=(t[a]&t[ins[2]])&m
        elif b=="xor": t[a]=(t[a]^t[ins[2]])&m
        elif b=="neg": t[a]=(-t[a])&m
        elif b=="shl": t[a]=(t[a]<<(t[RCX]&(W-1)))&m
        elif b=="shr": t[a]=(t[a]&m)>>(t[RCX]&(W-1))
        elif b=="sar": t[a]=(sx(t[a],W)>>(t[RCX]&(W-1)))&m
        elif b=="cmpi": zf=(t[a]&m)==(ins[2]&m)
        elif b in("div","idiv"):
            d=t[a]&m; n=((t[RDX]&m)<<W)|(t[RAX]&m)
            if d==0: raise Trap("DE")
            if b=="idiv":
                n=sx(n,2*W); d=sx(d,W)
                q=abs(n)//abs(d); q=-q if (n<0)!=(d<0) else q
                if not -(1<<(W-1))<=q<(1<<(W-1)): raise Trap("DE")
            else:
                q=n//d
                if q>m: raise Trap("DE")
            t[RAX]=q&m; t[RDX]=(n-q*d)&m
        else: raise Trap("BADOP "+o)
    return [t[BPF2T[i]] for i in range(11)]

# ---------------- levels: one mutated rule each ----------------
def shift_bug32():
    r=shiftrule(32,"sar"); r[4]="sar64 r11"; r[6]="mov32 {dst}, r11"; return r
def no_rdx_save():
    return [l for l in divrule(64,False,False) if l not in("mov64 r11, rdx","mov64 rdx, r11")]
def bad_mod32():
    return [l for l in divrule(32,False,True) if l!="mov32 {dst}, {dst}"]
def bad_div32():
    return [l.replace("cmpi32 r10, 0","cmpi64 r10, 0") for l in divrule(32,False,False)]
def no_m1():
    r=divrule(64,True,False); i=r.index("cmpi64 r10, -1"); j=r.index("GO:"); return r[:i]+r[j+1:]
MUTANTS=[
 ("L1","mov.32",["mov64 {dst}, {src}"],"mov32 r0, -1"),
 ("L2","arsh.32",shift_bug32(),"mov32 r0, -2147483648; arsh32 r0, 1"),
 ("L3","lsh.64",["mov64 rcx, {src}","shl64 {dst}"],"mov r1, 1; mov r2, 3; mov r4, 7; lsh r1, r2"),
 ("L4","div.64",no_rdx_save(),"mov r3, 99; mov r0, 10; mov r1, 2; div r0, r1"),
 ("L5","mod.32",bad_mod32(),"lddw r0, 0x100000005; mov r1, 0; mod32 r0, r1"),
 ("L6","movsx8_32.32",["movsx8_64 {dst}, {src}"],"mov r1, 0x80; movsx8_32 r0, r1"),
 ("L7","div.32",bad_div32(),"lddw r1, 0x100000000; mov r0, 7; div32 r0, r1"),
 ("L8","sdiv.64",no_m1(),"lddw r0, 0x8000000000000000; mov r1, -1; sdiv r0, r1"),
]
INIT=[0x1111111111111111*(i+1)&M64 for i in range(10)]+[0x7FFF0000]

def outcome(prog,R,regs=INIT):
    a=interp(prog,regs)
    try: b=execute(lower(prog,R),regs)
    except Trap as e: return a,str(e)
    return a,b

VALS=[0,1,2,3,7,31,32,33,63,64,0x7F,0x80,0xFF,0x7FFF,0x8000,0x7FFFFFFF,0x80000000,0xFFFFFFFF,
      0x100000000,0x100000005,0x7FFFFFFFFFFFFFFF,0x8000000000000000,0xFFFFFFFF80000000,M64]
IMMS=[0,1,-1,31,32,63,64,0x7FFFFFFF,-0x80000000,0x80,0x8000]
def cases(op,w):
    """Deterministic corpus for one rule: yields (prog, regs)."""
    movsx=op in MOVSX
    for d in range(10):
        if op=="neg":
            for x in VALS:
                g=list(INIT); g[d]=x; yield [(op,w,d,None,None)],g
            continue
        for s in range(10):
            prog=[(op,w,d,s,None)]
            for x in VALS:
                for y in ([x] if d==s else VALS):
                    g=list(INIT); g[d]=x; g[s]=y; yield prog,g
        if not movsx:
            for imm in IMMS:
                prog=[(op,w,d,None,imm)]
                for x in VALS:
                    g=list(INIT); g[d]=x; yield prog,g

def check_rule(key,R,stop_first=False):
    op,w=key.rsplit('.',1); total=bad=0; first=None
    for prog,g in cases(op,int(w)):
        total+=1; a,b=outcome(prog,R,g)
        if a!=b:
            bad+=1; first=first or (prog,g)
            if stop_first: break
    return total,bad,first

def show(x): return x if isinstance(x,str) else "r0=0x%016x"%x[0]
if __name__=="__main__":
    import sys
    good=rules(); print("rules:",len(good))
    for lid,key,rule,wit in MUTANTS:
        R=dict(good); R[key]=rule; p=parse(wit)
        a,b=outcome(p,good); assert a==b, (lid,"correct JIT diverges on witness")
        a,b=outcome(p,R); assert a!=b,(lid,"witness does not diverge")
        diff=[i for i in range(11) if not isinstance(b,str) and a[i]!=b[i]]
        t,n,_=check_rule(key,R)
        print(lid,key,"interp",show(a),"jit",show(b),"diff_regs",diff,"corpus",t,"failing",n)
    total=0
    for key in good:
        t,n,f=check_rule(key,good,True); total+=t
        assert n==0,(key,f)
    print("correct JIT: all rules pass, total cases =",total)
    json.dump({"rules":good,"mutants":{l:{"rule":k,"body":r,"witness":w} for l,k,r,w in MUTANTS}},open("jit_rules.json","w"),indent=1)
