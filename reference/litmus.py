#!/usr/bin/env python3
"""Sanity tests of the memory model against well-known litmus verdicts (A=allowed, F=forbidden)."""
from barrier import LD,ST,F,REQ,explore
def reach(model,threads,addrs,pred):
    finals,_=explore(model,threads,{a:0 for a in addrs})
    return any(not any(ab) and pred(dict(R),dict(zip(sorted(addrs),m))) for (ab,R,m) in finals)

def mp(wf=None,rf=None,rel=False,acq=False,ctrl=False):
    t0=[ST('x',1)]+([F(wf)] if wf else [])+[ST('y',1,rel)]
    t1=[LD('a','y',acq)]+([REQ('a','==',1)] if ctrl else [])+([F(rf)] if rf else [])+[LD('b','x')]
    return [t0,t1],['x','y'],lambda R,m:R[(1,'a')]==1 and R[(1,'b')]==0
def sb(f=None,ra=False):
    mk=lambda w,r:[ST(w,1,ra)]+([F(f)] if f else [])+[LD('a',r,ra)]
    return [mk('x','y'),mk('y','x')],['x','y'],lambda R,m:R[(0,'a')]==0 and R[(1,'a')]==0
def lb(ctrl=False):
    mk=lambda r,w:[LD('a',r)]+([REQ('a','==',1)] if ctrl else [])+[ST(w,1)]
    return [mk('x','y'),mk('y','x')],['x','y'],lambda R,m:R[(0,'a')]==1 and R[(1,'a')]==1
def w22(f=None):
    mk=lambda p,q:[ST(p,1)]+([F(f)] if f else [])+[ST(q,2)]
    return [mk('x','y'),mk('y','x')],['x','y'],lambda R,m:m['x']==1 and m['y']==1
def corr():
    return [[ST('x',1)],[LD('a','x'),LD('b','x')]],['x'],lambda R,m:R[(1,'a')]==1 and R[(1,'b')]==0
def iriw(acq=False):
    rd=lambda p,q:[LD('a',p,acq),LD('b',q)]
    return [[ST('x',1)],[ST('y',1)],rd('x','y'),rd('y','x')],['x','y'],\
        lambda R,m:(R[(2,'a')],R[(2,'b')],R[(3,'a')],R[(3,'b')])==(1,0,1,0)

# name, program, expected (SC, TSO, WEAK)
T=[("MP",mp(),"FFA"),("MP+dmb.st+ctrl",mp(wf='st',ctrl=True),"FFA"),("MP+dmb.st+dmb.ld",mp(wf='st',rf='ld'),"FFF"),
   ("MP+stlr+ldar",mp(rel=True,acq=True),"FFF"),("SB",sb(),"FAA"),("SB+dmb.sy",sb('sy'),"FFF"),
   ("SB+dmb.st",sb('st'),"FAA"),("SB+dmb.ld",sb('ld'),"FAA"),("SB+stlr+ldar(TSO ignores)",sb(ra=True),"FAF"),
   ("LB",lb(),"FFA"),("LB+ctrl",lb(True),"FFF"),("2+2W",w22(),"FFA"),("2+2W+dmb.st",w22('st'),"FFF"),
   ("CoRR",corr(),"FFF"),("IRIW",iriw(),"FFA"),("IRIW+ldar",iriw(True),"FFF")]
if __name__=="__main__":
    fail=0
    for name,(th,ad,pred),exp in T:
        got="".join("A" if reach(m,th,ad,pred) else "F" for m in("SC","TSO","WEAK"))
        fail+=got!=exp; print(f"{name:28} expected {exp} got {got} {'OK' if got==exp else 'FAIL'}")
    print("failures:",fail)
