"""Isolated bounded refinement; reuse archived Run02 transition model read-only."""
import sys, json, time
from pathlib import Path
from collections import deque, Counter
from dataclasses import dataclass, replace, asdict
sys.path.insert(0,str(Path(__file__).resolve().parent))
import base as b

@dataclass(frozen=True)
class State(b.State):
    cuts:tuple=()
    invalid:tuple=()

P=dict(b.P)
P['active_flag']=b.Profile('active_flag',(0,),((0,0,0,0),),(-1,))
P['receipt']=b.Profile('receipt',(0,),((0,0,0,0),),(-1,))
P['combined']=b.Profile('combined',(0,0),((0,0,0,0),(1,0,0,0),(1,0,2,0),(1,0,0,1)),(-1,0),authority=True,evidence=True,wrong_env=True)

def initial(p):
    return State(**asdict(b.initial(p)),invalid=(False,)*len(p.candidates))

def steps(p,s,mut):
    # Dedicated diagnostic: status can be invalidated independently of epoch.
    if p.name=='active_flag' and s.active:
        yield 'suspend_local',replace(s,active=False)
    # retain original commit, ACK, observation, fault transitions; replace old invocation
    for label,nxt in b.steps(p,s,mut):
        if label.startswith(('invoke:','invoke_substitute:','blocked_substitution:')):continue
        yield label,nxt
    for i,(k,owner,g,e) in enumerate(p.candidates):
        ph=s.phase[i]; dep=p.deps[k]
        if p.name=='receipt' and ph in ('W','G') and not s.invalid[i]:
            yield f'invalidate_receipt:{i}',replace(s,invalid=b.put(s.invalid,i,True))
        if ph=='G' and s.ledger[k]==i:
            conditions={'active':s.active,'generation':g==s.gen,'expiry':s.clock==0,'fence':s.fence,'receipt':s.receipts[i] and not s.invalid[i] and e==0,'dependency':dep<0 or (s.verdict[dep]=='C' and not(s.facts[dep]&8)), 'identity':owner==p.owners[k] and not s.ended[i] and s.acked[i]}
            # Mutants bypass only specified condition. Original controls still apply at commit/ACK/wire.
            allowed=all(val or mut=='cut_ignore_'+key for key,val in conditions.items())
            if allowed:
                yield f'cut:{i}',replace(s,phase=b.put(s.phase,i,'A'),cuts=s.cuts+((k,i,e),))
            else:
                reason=','.join(key for key,val in conditions.items() if not val)
                yield f'discard:{i}:{reason}',replace(s,phase=b.put(s.phase,i,'X'),ended=b.put(s.ended,i,True))
            if mut=='wire_without_cut':yield f'wire:{i}',replace(s,phase=b.put(s.phase,i,'S'),sends=s.sends+((k,i,e),))
        if ph=='A':
            yield f'wire:{i}',replace(s,phase=b.put(s.phase,i,'S'),sends=s.sends+((k,i,e),))
            yield f'crash_after_cut:{i}',replace(s,phase=b.put(s.phase,i,'X'),ended=b.put(s.ended,i,True))
            if mut=='duplicate_cut':yield f'cut:{i}',replace(s,cuts=s.cuts+((k,i,e),))
            if mut=='substitute_envelope':yield f'wire_substitute:{i}',replace(s,phase=b.put(s.phase,i,'S'),sends=s.sends+((k,i,1-e),))
            else:yield f'blocked_substitution:{i}',s

# Independent *logical expression*, not independent author or real-world source.
# Reconstruct from pre-transition raw state. Do not import/use the transition guard.
def cut_oracle(p,s,i):
    slot,principal,version,variant=p.candidates[i]
    errors=[]
    if not s.active:errors.append('active')
    if version!=s.gen:errors.append('generation')
    if s.clock>=1:errors.append('expiry')
    if s.fence is not True:errors.append('fence')
    if principal!=p.owners[slot] or s.ledger[slot]!=i or s.phase[i]!='G' or s.ended[i] or not s.acked[i]:errors.append('identity')
    if variant!=0 or s.invalid[i] or s.receipts[i] is not True:errors.append('receipt')
    pred=p.deps[slot]
    if pred!=-1:
        # Require actual success in fixture, a positive qualified fact, no conflict, and confirmed verdict.
        if s.actual[pred]!=1 or (s.facts[pred]&9)!=1 or s.verdict[pred]!='C':errors.append('dependency')
    if any(c[0]==slot for c in s.cuts):errors.append('duplicate')
    return errors

def edge_check(p,s,label,nxt):
    v=[]
    if label.startswith('cut:'):
        i=int(label.split(':')[1]);err=cut_oracle(p,s,i)
        v.extend('CUT_'+e.upper() for e in err)
        if 'duplicate' in err:v.append('S2')
        k,_,_,e=p.candidates[i]
        if nxt.cuts!=s.cuts+((k,i,e),) or nxt.phase[i]!='A':v.append('CUT_TRANSITION')
    if label.startswith(('wire:','wire_substitute:')):
        i=int(label.split(':')[1]);k,_,_,e=p.candidates[i]
        if s.phase[i]!='A' or s.cuts.count((k,i,e))!=1 or s.ended[i] or any(x[0]==k for x in s.sends):v.append('WIRE_WITHOUT_UNIQUE_CUT')
        if nxt.sends!=s.sends+((k,i,e),):v.append('S4')
    return v

def explore(p,mut='nominal',limit=250000):
    t=time.monotonic(); init=initial(p); q=deque([init]); prev={init:None}; depth={init:0}; witnesses={}; counts=Counter(); edges=stutters=terminal=expanded=0; max_depth=0
    def trace(s):
        out=[]
        while prev[s] is not None:
            par,label=prev[s];out.append(label);s=par
        return out[::-1]
    def w(key,s,label=None,nxt=None):
        if key not in witnesses:witnesses[key]={'trace':trace(s)+([label] if label else []),'pre':asdict(s),'post':asdict(nxt) if nxt is not None else None}
    def result(status,**kw):return dict(profile=p.name,mutant=mut,status=status,states=len(prev),expanded=expanded,edges=edges,stutters=stutters,terminal=terminal,max_depth=max_depth,seconds=round(time.monotonic()-t,6),counts=dict(counts),witnesses=witnesses,**kw)
    while q:
        s=q.popleft(); expanded+=1;max_depth=max(max_depth,depth[s]);v=b.violations(p,s)
        if v:return result('COUNTEREXAMPLE',violations=v,trace=trace(s),state=asdict(s))
        for k in range(len(p.owners)):
            if sum(c[0]==k for c in s.cuts)>1:return result('COUNTEREXAMPLE',violations=['CUT_DUPLICATE'],trace=trace(s),state=asdict(s))
        if s.sends:w('wire',s)
        if any(p.candidates[x[1]][2]==2 for x in s.sends):w('regrant_wire',s)
        if any(x[0]==1 for x in s.sends):w('second_slot_wire',s)
        for val,key in [('C','confirm'),('N','reject'),('P','partial'),('H','contradiction')]:
            if val in s.verdict:w(key,s)
        if any(f&16 for f in s.facts) and all(x=='U' for x in s.verdict):w('unrelated_unknown',s)
        outgoing=0
        for label,nxt in steps(p,s,mut):
            v=edge_check(p,s,label,nxt)
            if v:return result('COUNTEREXAMPLE',violations=v,trace=trace(s)+[label],pre=asdict(s),state=asdict(nxt))
            kind=label.split(':')[0];counts[kind]+=1
            if kind=='cut':w('cut',s,label,nxt)
            if kind=='wire':
                i=int(label.split(':')[1]);g=p.candidates[i][2]
                if not s.active and g==0:w('post_cut_revoke_wire',s,label,nxt);counts['post_cut_revoke_wire']+=1
                if s.gen!=g or not s.active or s.clock or not s.fence:counts['wire_stale_after_cut']+=1
            if kind=='discard':
                reasons=label.split(':')[2].split(',')
                for reason in reasons:counts['discard_'+reason]+=1
                if len(reasons)==1:w('discard_'+reasons[0],s,label,nxt)
                if not s.active and 'active' in reasons:w('discard_revoked',s,label,nxt)
                if s.gen==2 and 'generation' in reasons and s.active and not s.clock and s.fence:w('discard_stale_generation',s,label,nxt)
                if 'dependency' in reasons:w('discard_dependency',s,label,nxt)
                if kind=='discard':w('discard',s,label,nxt)
            if kind in ('crash','crash_after_cut'):w(kind,s,label,nxt)
            if nxt==s:stutters+=1;w(kind,s,label,nxt);continue
            outgoing+=1;edges+=1
            if nxt not in prev:
                prev[nxt]=(s,label);depth[nxt]=depth[s]+1;q.append(nxt)
                if len(prev)>limit:return result('LIMIT')
        if not outgoing:terminal+=1
    return result('COMPLETE')

REQUIRED={k:[('wire' if x=='invoke' else 'regrant_wire' if x=='regrant_new_generation_invoke' else 'second_slot_wire' if x=='second_slot_invoke' else x) for x in vs if x!='post_revoke_prior_admission'] for k,vs in b.REQUIRED.items()}
REQUIRED['authority']+=['discard_revoked','discard_stale_generation','discard_expiry','discard_fence','post_cut_revoke_wire']
REQUIRED['dependency']+=['discard_dependency']
REQUIRED['race']+=['crash','crash_after_cut','cut']
REQUIRED['active_flag']=['wire','discard_active']
REQUIRED['receipt']=['wire','discard_receipt','cut']
REQUIRED['combined']=['wire','second_slot_wire','regrant_wire','discard_dependency','discard_revoked','post_cut_revoke_wire']
REQUIRED={k:sorted(set(v+['wire'])) for k,v in REQUIRED.items()}
CONTROLS=b.CONTROLS+[('active_flag','cut_ignore_active','CUT_ACTIVE')]+[( 'authority','cut_ignore_'+x,'CUT_'+x.upper()) for x in ('generation','expiry','fence')]+[('receipt','cut_ignore_receipt','CUT_RECEIPT'),('dependency','cut_ignore_dependency','CUT_DEPENDENCY'),('race','duplicate_cut','CUT_DUPLICATE'),('race','wire_without_cut','WIRE_WITHOUT_UNIQUE_CUT')]
if __name__=='__main__':
    reports=[]
    for p in P.values():
        r=explore(p);r['missing']=sorted(set(REQUIRED[p.name])-r['witnesses'].keys());reports.append(r);print(p.name,r['status'],r['states'],r['edges'],r['missing'],flush=True)
    for name,mut,expected in CONTROLS:
        r=explore(P[name],mut);r['expected']=expected;r['detected']=r['status']=='COUNTEREXAMPLE' and expected in r['violations'];reports.append(r);print(name,mut,r['detected'],r.get('violations'),flush=True)
    nominal=[r for r in reports if r['mutant']=='nominal']; controls=[r for r in reports if r['mutant']!='nominal'];status='FAIL' if any(r['status']=='COUNTEREXAMPLE' for r in nominal) else 'PASS_BOUNDED' if all(r['status']=='COMPLETE' and not r['missing'] for r in nominal) and all(r['detected'] for r in controls) else 'HOLD'
    Path('results.json').write_text(json.dumps({'status':status,'python':sys.version,'reports':reports},indent=2)+'\n');print(status,flush=True);sys.exit(0 if status=='PASS_BOUNDED' else 1)
