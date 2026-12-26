#!/usr/bin/env python3
"""Reference oracle for Glitch Arena. The Rust engine must reproduce these numbers."""
import re
M=0xFFFFFFFF; BOOT=0x3CA5965A; REJECT=0xC35A69A5
ABI="zero ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 a6 a7 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 t3 t4 t5 t6".split()
REG={n:i for i,n in enumerate(ABI)}; REG.update({f"x{i}":i for i in range(32)}); REG["fp"]=8
R3={"add","sub","and","or","xor","sll","srl","sra","slt","sltu"}
RI={"addi","andi","ori","xori","slli","srli","srai","slti","sltiu"}
BR={"beq","bne","blt","bge","bltu","bgeu"}
def s32(v): return v-(1<<32) if v&0x80000000 else v
def num(s): return int(s,0)

def assemble(src):
    lines=[]; labels={}
    for raw in src.splitlines():
        l=raw.split('#')[0].strip()
        while ':' in l:
            lab,l=l.split(':',1); labels[lab.strip()]=len(lines); l=l.strip()
        if not l: continue
        op,*a=re.split(r'[\s,]+',l)
        if op=="li":                       # expansion is part of the spec (affects step count)
            rd=a[0]; v=num(a[1])&M
            if -2048<=s32(v)<=2047: lines.append(("addi",[rd,"x0",str(s32(v))]))
            else:
                hi=((v+0x800)>>12)&0xFFFFF; lo=((v&0xFFF)^0x800)-0x800
                lines.append(("lui",[rd,str(hi)]))
                if lo: lines.append(("addi",[rd,rd,str(lo)]))
        elif op=="mv": lines.append(("addi",[a[0],a[1],"0"]))
        elif op=="j": lines.append(("jal",["x0",a[0]]))
        elif op=="beqz": lines.append(("beq",[a[0],"x0",a[1]]))
        elif op=="bnez": lines.append(("bne",[a[0],"x0",a[1]]))
        elif op=="nop": lines.append(("addi",["x0","x0","0"]))
        else: lines.append((op,a))
    code=[]
    for op,a in lines:
        if op in R3: code.append((op,REG[a[0]],REG[a[1]],REG[a[2]]))
        elif op in RI:
            v=num(a[2]); lo,hi=(0,31) if op in("slli","srli","srai") else (-2048,2047)
            assert lo<=v<=hi, f"imm out of range: {op} {v}"
            code.append((op,REG[a[0]],REG[a[1]],v))
        elif op=="lui": code.append((op,REG[a[0]],0,num(a[1])))
        elif op in("lw","sw"):
            m=re.fullmatch(r'(-?\w+)\((\w+)\)',a[1]); code.append((op,REG[a[0]],REG[m[2]],num(m[1])))
        elif op in BR: code.append((op,REG[a[0]],REG[a[1]],labels[a[2]]*4))
        elif op=="jal": code.append((op,REG[a[0]],0,labels[a[1]]*4))
        elif op=="jalr": code.append((op,REG[a[0]],REG[a[1]],num(a[2])))
        elif op=="ecall": code.append((op,0,0,0))
        else: raise ValueError(op)
    return code

def alu(op,a,b):
    if op in("add","addi"): return (a+b)&M
    if op=="sub": return (a-b)&M
    if op in("and","andi"): return a&b&M
    if op in("or","ori"): return (a|b)&M
    if op in("xor","xori"): return (a^b)&M
    if op in("sll","slli"): return (a<<(b&31))&M
    if op in("srl","srli"): return a>>(b&31)
    if op in("sra","srai"): return (s32(a)>>(b&31))&M
    if op in("slt","slti"): return int(s32(a)<s32(b&M))
    if op in("sltu","sltiu"): return int(a<(b&M))

def run(code,computed,expected,fault=None,limit=100000):
    """fault: None | ('skip',t) | ('flip',t,reg,bit). Returns (outcome, steps)."""
    r=[0]*32; r[2]=0x3000; mem=[0]*1024
    mem[0:4]=computed; mem[4:8]=expected
    pc=0; t=0; n=len(code)*4
    while t<limit:
        if pc%4 or not 0<=pc<n: return "CRASH",t
        if fault and fault[1]==t:
            if fault[0]=='skip': pc+=4; t+=1; continue
            r[fault[2]]^=1<<fault[3]
        op,d,s,k=code[pc>>2]; nxt=pc+4; t+=1; val=None
        if op in R3: val=alu(op,r[s],r[k])
        elif op in RI: val=alu(op,r[s],k&M)
        elif op=="lui": val=(k<<12)&M
        elif op in("lw","sw"):
            ad=(r[s]+k)&M
            if ad%4 or not 0x2000<=ad<0x3000: return "CRASH",t
            if op=="lw": val=mem[(ad-0x2000)>>2]
            else: mem[(ad-0x2000)>>2]=r[d]
        elif op in BR:
            a,b=r[d],r[s]
            if {"beq":a==b,"bne":a!=b,"blt":s32(a)<s32(b),"bge":s32(a)>=s32(b),"bltu":a<b,"bgeu":a>=b}[op]: nxt=k
        elif op=="jal": val=(pc+4)&M; nxt=k
        elif op=="jalr": val=(pc+4)&M; nxt=(r[s]+k)&M&~1
        elif op=="ecall":
            return ("BOOT" if r[10]==BOOT else "REJECT" if r[10]==REJECT else "CRASH"),t
        if val is not None and d: r[d]=val
        pc=nxt
    return "HANG",t

E=[0x1F83D9AB,0x5BE0CD19,0x6A09E667,0xBB67AE85]
VEC_A=[0x510E527F,0x9B05688C,0x3C6EF372,0xA54FF53A]
VEC_B=[E[0],E[1],E[2]^0x80,E[3]]
def rot(k): return E[k:]+E[:k]
VALID=[[0]*4,[M]*4,E,rot(1),rot(2),rot(3)]
INVALID=[([E[w]^(1<<b) if i==w else E[i] for i in range(4)],E) for w in range(4) for b in range(32)]+[(VEC_A,E)]

def functional(code):
    bad=sum(run(code,v,v)[0]!="BOOT" for v in VALID)
    bad+=sum(run(code,c,e)[0]!="REJECT" for c,e in INVALID)
    return bad

def search(code,vec,flips=True):
    T=run(code,vec,E)[1]; lim=4*T+64
    cnt={"BOOT":0,"REJECT":0,"CRASH":0,"HANG":0}; skip=flip=0
    for t in range(T):
        o=run(code,vec,E,('skip',t),lim)[0]; cnt[o]+=1; skip+=o=="BOOT"
        if flips:
            for reg in range(1,32):
                for bit in range(32):
                    o=run(code,vec,E,('flip',t,reg,bit),lim)[0]; cnt[o]+=1; flip+=o=="BOOT"
    return dict(T=T,runs=sum(cnt.values()),skip_bypass=skip,flip_bypass=flip,**cnt)

VULN="""
    li s0, 0x2000
    li s1, 0x2010
    li t0, 0
    li t1, 4
    li t2, 0
loop:
    lw t3, 0(s0)
    lw t4, 0(s1)
    xor t5, t3, t4
    or t2, t2, t5
    addi s0, s0, 4
    addi s1, s1, 4
    addi t0, t0, 1
    blt t0, t1, loop
    bnez t2, reject
    li a0, 0x3CA5965A
    ecall
reject:
    li a0, 0xC35A69A5
    ecall
"""
NAIVE=VULN.replace("    bnez t2, reject\n","    bnez t2, reject\n    bnez t2, reject\n")
def body(p0,p1,acc,x,y):
    s=f"    li {p0}, 0x2000\n    li {p1}, 0x2010\n"
    for i in range(4):
        s+=f"    lw {x}, {4*i}({p0})\n    lw {y}, {4*i}({p1})\n    xor {x}, {x}, {y}\n"
        s+=f"    mv {acc}, {x}\n" if i==0 else f"    or {acc}, {acc}, {x}\n"
    return s+f"    bnez {acc}, reject\n"
TAIL="""    li a0, 0x3CA5965A
    ecall
reject:
    li a0, 0xC35A69A5
    ecall
"""
HARD=body("s0","s1","a1","t0","t1")+body("s2","s3","a2","t3","t4")+TAIL
SHARED=HARD.replace("    li s2, 0x2000\n    li s3, 0x2010\n","").replace("(s2)","(s0)").replace("(s3)","(s1)")

if __name__=="__main__":
    for name,src in [("vuln",VULN),("naive_double_branch",NAIVE),("two_pass_shared_ptrs",SHARED),("hardened",HARD)]:
        c=assemble(src)
        print(name,"static=",len(c),"functional_failures=",functional(c))
        for vn,v in [("A",VEC_A),("B",VEC_B)]:
            print("   vec",vn,search(c,v))
