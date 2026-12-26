#!/usr/bin/env python3
"""Reference oracle for Barrier Golf: exhaustive explorer for SC / TSO / WEAK."""
import itertools
# op forms: ('ld',reg,addr,acq) ('st',addr,value,rel) ('f',kind) ('req',reg,cmp,operand)
def LD(r,a,acq=False): return ('ld',r,a,acq)
def ST(a,v,rel=False): return ('st',a,v,rel)
def F(k): return ('f',k)
def REQ(r,c,x): return ('req',r,c,x)

def reads(o):
    if o[0]=='st' and isinstance(o[2],str): return {o[2]}
    if o[0]=='req': return {o[1]}|({o[3]} if isinstance(o[3],str) else set())
    return set()
def writes(o): return {o[1]} if o[0]=='ld' else set()

def ordered(model,i,j):
    """May j (later in program order) execute only after i?  True = yes, must wait."""
    if model=='SC': return True
    ki,kj=i[0],j[0]
    if model=='TSO':                      # only store -> later load (other address) may reorder
        if (ki=='f' and i[1]!='sy') or (kj=='f' and j[1]!='sy'): return False   # only mfence exists
        return not(ki=='st' and kj=='ld' and i[1]!=j[2])
    # WEAK
    ai=i[2] if ki=='ld' else i[1] if ki=='st' else None
    aj=j[2] if kj=='ld' else j[1] if kj=='st' else None
    if ai is not None and ai==aj: return True             # same location
    if writes(i)&(reads(j)|writes(j)): return True        # register dependency
    if reads(i)&writes(j): return True
    if ki=='req' and kj in('st','req'): return True       # control dependency -> stores only
    if ki=='f':
        if i[1]=='sy': return True
        if i[1]=='st': return kj=='st' or (kj=='f' and j[1]=='sy')
        if i[1]=='ld': return kj in('ld','st') or (kj=='f' and j[1]=='sy')
    if kj=='f':
        if j[1]=='sy': return True
        if j[1]=='st': return ki=='st'
        if j[1]=='ld': return ki=='ld'
    if ki=='ld' and i[3]: return True                     # acquire
    if kj=='st' and j[3]: return True                     # release
    if ki=='st' and i[3] and kj=='ld' and j[3]: return True  # STLR -> LDAR
    return False

CMP={'==':lambda a,b:a==b,'!=':lambda a,b:a!=b,'>=':lambda a,b:a>=b,'even':lambda a,b:a%2==0}

def explore(model,threads,init):
    """All outcomes. cut[t] = index of the failed require, or len(prog) if the thread was not aborted.
    Only ops AFTER a failed require are cancelled; earlier ones must still execute."""
    n=len(threads)
    need=[[sum(1<<i for i in range(j) if ordered(model,t[i],t[j])) for j in range(len(t))] for t in threads]
    addrs=sorted(init); seen=set(); finals={}
    start=((0,)*n,tuple(len(t) for t in threads),tuple(),tuple(init[a] for a in addrs))
    stack=[(start,())]
    while stack:
        st,trace=stack.pop()
        if st in seen: continue
        seen.add(st); done,cut,regs,mem=st; R=dict(regs); moved=False
        for t,prog in enumerate(threads):
            for j,o in enumerate(prog):
                if j>cut[t] or done[t]>>j&1 or (need[t][j]&~done[t]): continue
                moved=True
                R2=dict(R); m=list(mem); c=list(cut); d=list(done); d[t]|=1<<j
                if o[0]=='ld': R2[(t,o[1])]=m[addrs.index(o[2])]
                elif o[0]=='st': m[addrs.index(o[1])]=R2[(t,o[2])] if isinstance(o[2],str) else o[2]
                elif o[0]=='req':
                    x=R2[(t,o[3])] if isinstance(o[3],str) else o[3]
                    if not CMP[o[2]](R2[(t,o[1])],x): c[t]=min(c[t],j)
                stack.append(((tuple(d),tuple(c),tuple(sorted(R2.items())),tuple(m)),trace+((t,j),)))
        if not moved:                      # canonical outcome: registers of aborted threads are dropped
            ab=tuple(cut[t]<len(threads[t]) for t in range(n))
            key=(ab,tuple((k,v) for k,v in regs if not ab[k[0]]),mem)
            finals.setdefault(key,trace)
    return finals,len(seen)

def passed(dead,t): return not dead[t]
LEVELS={
 'MP':dict(init={'data':0,'flag':0},threads=[
    [ST('data',42),ST('flag',1)],
    [LD('r1','flag'),REQ('r1','==',1),LD('r2','data')]],
    bad=lambda d,R:passed(d,1) and R[(1,'r2')]!=42),
 'SB':dict(init={'x':0,'y':0},threads=[
    [ST('x',1),LD('r1','y'),REQ('r1','==',0)],
    [ST('y',1),LD('r1','x'),REQ('r1','==',0)]],
    bad=lambda d,R:passed(d,0) and passed(d,1)),
 'RING':dict(init={'buf':0,'head':0,'tail':0},threads=[
    [ST('buf',1),ST('head',1),LD('r1','tail'),REQ('r1','==',1),ST('buf',2),ST('head',2)],
    [LD('r2','head'),REQ('r2','==',1),LD('r3','buf'),ST('tail',1)]],
    bad=lambda d,R:passed(d,1) and R[(1,'r3')]!=1),
 'SEQLOCK':dict(init={'seq':0,'d1':0,'d2':0},threads=[
    [ST('seq',1),ST('d1',1),ST('d2',1),ST('seq',2)],
    [LD('r1','seq'),REQ('r1','even',0),LD('r2','d1'),LD('r3','d2'),LD('r4','seq'),REQ('r4','==','r1')]],
    bad=lambda d,R:passed(d,1) and not((R[(1,'r1')]==0 and R[(1,'r2')]==0 and R[(1,'r3')]==0) or (R[(1,'r1')]==2 and R[(1,'r2')]==1 and R[(1,'r3')]==1))),
}
COST={'st':3,'ld':3,'sy':6,'acq':2,'rel':2}

def check(model,level,threads=None):
    L=LEVELS[level]; finals,states=explore(model,threads or L['threads'],L['init'])
    bad=[tr for (d,regs,m),tr in finals.items() if L['bad'](d,dict(regs))]
    ok=all(any(not d[t] for (d,_,_) in finals) for t in range(len(L['threads'])))
    return dict(violated=bool(bad),outcomes=len(finals),each_thread_can_pass=ok,
                trace=min(bad,key=len) if bad else None)

def variants(prog):
    """Every annotation of one thread: (cost, new_prog, description)."""
    mem=[i for i,o in enumerate(prog) if o[0] in('ld','st')]
    gaps=range(1,len(prog))
    for fences in itertools.product([None,'st','ld','sy'],repeat=len(gaps)):
        fc=sum(COST[f] for f in fences if f)
        for ann in itertools.product([False,True],repeat=len(mem)):
            p=list(prog); desc=[]
            for i,a in zip(mem,ann):
                if a:
                    p[i]=p[i][:3]+(True,); desc.append(('ldar' if p[i][0]=='ld' else 'stlr')+f"@{i}")
            out=[]
            for i,o in enumerate(p):
                if i and fences[i-1]: out.append(F(fences[i-1])); desc.append(f"dmb.{fences[i-1]}<{i}")
                out.append(o)
            yield fc+2*sum(ann),out,tuple(sorted(desc))

def par(level,model='WEAK',limit=14):
    L=LEVELS[level]
    per=[sorted((v for v in variants(t) if v[0]<=limit),key=lambda v:v[0]) for t in L['threads']]
    combos=sorted(((a[0]+b[0],i,j) for i,a in enumerate(per[0]) for j,b in enumerate(per[1]) if a[0]+b[0]<=limit))
    best=None; sols=[]
    for c,i,j in combos:
        if best is not None and c>best: break
        if not check(model,level,[per[0][i][1],per[1][j][1]])['violated']:
            best=c; sols.append((per[0][i][2],per[1][j][2]))
    return best,sols

if __name__=="__main__":
    for name in LEVELS:
        for m in('SC','TSO','WEAK'):
            r=check(m,name); r.pop('trace'); print(name,m,r)
        for m in('TSO','WEAK'):
            b,s=par(name,m); print(name,m,'PAR=',b,'solutions=',len(s))
            for x in s[:12]: print('      T0',x[0],' T1',x[1])
