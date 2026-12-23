"""Finite, isolated reference-model explorer. No product code or external dependencies."""
from dataclasses import dataclass, replace, asdict
from collections import deque
import json, sys, time, platform
from pathlib import Path

# inv=(slot, tenant, generation, envelope variant); slot owner implicit in profile
@dataclass(frozen=True)
class Profile:
    name:str; owners:tuple; candidates:tuple; deps:tuple
    authority:bool=False; evidence:bool=False; wrong_env:bool=False; successor:bool=False

P={p.name:p for p in (
    Profile('race',(0,),((0,0,0,0),(0,0,0,0),(0,0,0,0)),(-1,),successor=True),
    Profile('authority',(0,),((0,0,0,0),(0,0,1,0),(0,0,2,0)),(-1,),authority=True),
    Profile('envelope',(0,),((0,0,0,0),(0,0,0,1)),(-1,),wrong_env=True),
    Profile('evidence',(0,),((0,0,0,0),),(-1,),evidence=True),
    Profile('dependency',(0,0),((0,0,0,0),(1,0,0,0)),(-1,0),evidence=True),
    Profile('tenant',(0,1),((0,0,0,0),(1,1,0,0),(1,0,0,0)),(-1,-1)),
)}
# phases R=ready W=waiting acknowledgement G=right S=spent X=closed/dead
# ledger owner -1 absent; histories record actual observed cut predicates, not guard outputs
# provider 0 pending, 1 success, 2 reject, 3 partial. facts bits success=1 reject=2 partial=4 conflict=8 unrelated=16
# outcome U unknown C confirmed N rejected P partial H contradictory
@dataclass(frozen=True)
class State:
    phase:tuple; ledger:tuple; commits:tuple; sends:tuple; receipts:tuple
    gen:int=0; active:bool=True; clock:int=0; fence:bool=True
    actual:tuple=(); facts:tuple=(); verdict:tuple=(); ended:tuple=(); acked:tuple=()

def put(t,i,x): return t[:i]+(x,)+t[i+1:]
def initial(p):
    n=len(p.owners);return State(('R',)*len(p.candidates),(-1,)*n,(),(),(False,)*len(p.candidates),actual=(0,)*n,facts=(0,)*n,verdict=('U',)*n,ended=(False,)*len(p.candidates),acked=(False,)*len(p.candidates))

def expected(f):
    if f&8:return 'H'
    if f&1:return 'C'
    if f&2:return 'N'
    if f&4:return 'P'
    return 'U'

def violations(p,s):
    v=set()
    for k in range(len(p.owners)):
        hist=[c for c in s.commits if c[0]==k]
        ss=[x for x in s.sends if x[0]==k]
        if len(hist)>1 or (hist and s.ledger[k]!=hist[0][1]) or (not hist and s.ledger[k]!=-1): v.add('S1')
        rights=[i for i,c in enumerate(p.candidates) if c[0]==k and s.phase[i]=='G']
        if len(ss)>1 or len(rights)>1 or any(i!=s.ledger[k] or s.ended[i] or not s.acked[i] for i in rights) or any(x[1]!=s.ledger[k] or not s.acked[x[1]] for x in ss):v.add('S2')
        for c in hist:
            if not c[2]:v.add('S3')
            if not c[3]:v.add('S4')
        for _,i,variant in ss:
            if not hist or i!=hist[0][1] or variant!=p.candidates[hist[0][1]][3]:v.add('S4')
        f=s.facts[k]; a=s.actual[k]; o=s.verdict[k]
        if o=='C' and (not ss or a!=1 or not(f&1) or f&8):v.add('S5')
        if o=='N' and (not ss or a!=2 or not(f&2) or f&8):v.add('S5')
        if o=='P' and (not ss or a!=3 or not(f&4) or f&8):v.add('S5')
        if f&8 and o!='H':v.add('S5')
    return sorted(v)

def steps(p,s,mut):
    # Return transitions including explicit stutters for blocked-action witnesses.
    if p.authority:
        if s.gen==0:yield 'revoke',replace(s,gen=1,active=False)
        if s.gen==1 and not s.active:yield 'regrant_at_new_generation',replace(s,gen=2,active=True)
        if not s.clock:yield 'expire',replace(s,clock=1)
        if s.fence:yield 'fence_restore',replace(s,fence=False)
    for i,(k,owner,g,e) in enumerate(p.candidates):
        phase=s.phase[i]; win=s.ledger[k]; dep=p.deps[k]
        if p.successor and i==2 and s.phase[0]!='X':continue
        if phase=='R':
            if not s.receipts[i] and e==0:
                # receipt for exact candidate (stricter than sharing same-envelope receipt)
                yield f'verify:{i}',replace(s,receipts=put(s.receipts,i,True))
            auth=(owner==p.owners[k] and s.active and g==s.gen and s.clock==0 and s.fence)
            proof=s.receipts[i] and e==0 and (dep<0 or s.verdict[dep]=='C' and not(s.facts[dep]&8))
            # Mutants modify transition guard only; ghost cut uses unchanged predicates.
            guard_auth=auth or (mut=='ignore_authority' and owner==p.owners[k]) or (mut=='wrong_tenant' and s.active and g==s.gen and not s.clock and s.fence)
            guard_proof=proof or (mut=='missing_dependency' and s.receipts[i] and e==0)
            if guard_auth and guard_proof and (win==-1 or mut=='duplicate_commit'):
                yield f'commit:{i}',replace(s,phase=put(s.phase,i,'W'),ledger=put(s.ledger,k,i),commits=s.commits+((k,i,auth,proof),))
            else:
                if s.receipts[i] and not auth:
                    yield f'blocked_authority:{i}',s
                    if not s.active and g==0:yield f'blocked_revoked:{i}',s
                    if s.active and s.gen==2 and g==0:yield f'blocked_stale_after_regrant:{i}',s
                    if s.active and g==s.gen and s.clock==1 and s.fence:yield f'blocked_expiry:{i}',s
                    if s.active and g==s.gen and s.clock==0 and not s.fence:yield f'blocked_fence:{i}',s
                if s.receipts[i] and win!=-1:
                    yield f'blocked_competitor:{i}',s
                    if p.successor and i==2:yield f'blocked_successor:{i}',s
                if s.receipts[i] and dep>=0 and not proof:yield f'blocked_dependency:{i}',s
            yield f'rollback_or_close:{i}',replace(s,phase=put(s.phase,i,'X'),ended=put(s.ended,i,True))
        if win!=-1:
            if phase=='W' and win==i:
                yield f'ack:{i}',replace(s,phase=put(s.phase,i,'G'),acked=put(s.acked,i,True))
                if mut=='wrong_commit_ack':yield f'wrong_commit_ack_granted:{i}',replace(s,phase=put(s.phase,i,'G'))
                else:yield f'ignored_wrong_commit_ack:{i}',s
            elif mut=='wrong_ack' and phase in ('R','W','X') and win!=i:
                yield f'wrong_ack_granted:{i}',replace(s,phase=put(s.phase,i,'G'))
            elif mut=='duplicate_ack' and phase=='S' and win==i:
                yield f'duplicate_ack_granted:{i}',replace(s,phase=put(s.phase,i,'G'))
            elif phase=='S' and win==i:yield f'ignored_duplicate_ack:{i}',s
            elif phase=='X' and win==i:
                if mut=='dead_original_ack':yield f'dead_original_ack_granted:{i}',replace(s,phase=put(s.phase,i,'G'),acked=put(s.acked,i,True))
                else:yield f'ignored_late_ack:{i}',s
            elif win!=i:yield f'ignored_wrong_ack:{i}',s
        if phase in ('W','G'):
            yield f'crash:{i}',replace(s,phase=put(s.phase,i,'X'),ended=put(s.ended,i,True))
        if phase=='G':
            # nominal owner must match; wrong ACK mutant already violates right invariant
            if win==i:
                yield f'invoke:{i}',replace(s,phase=put(s.phase,i,'S'),sends=s.sends+((k,i,e),))
                if mut=='substitute_envelope':yield f'invoke_substitute:{i}',replace(s,phase=put(s.phase,i,'S'),sends=s.sends+((k,i,1-e),))
                else:yield f'blocked_substitution:{i}',s
    if p.evidence:
        for k in range(len(p.owners)):
            invoked=any(x[0]==k for x in s.sends);a=s.actual[k]; f=s.facts[k]
            if invoked and not a:
                for aa in (1,2,3):yield f'provider:{k}:{aa}',replace(s,actual=put(s.actual,k,aa))
                yield f'timeout_unknown:{k}',s
            if invoked and mut=='http_confirm' and s.verdict[k]=='U':yield f'http_only_confirm:{k}',replace(s,verdict=put(s.verdict,k,'C'))
            if invoked and a:
                bit=1<<(a-1)
                if not f&bit:
                    ff=f|bit;yield f'qualified_fact:{k}:{a}',replace(s,facts=put(s.facts,k,ff),verdict=put(s.verdict,k,expected(ff)))
                if f&7 and not f&8:
                    ff=f|8;yield f'contradiction:{k}',replace(s,facts=put(s.facts,k,ff),verdict=put(s.verdict,k,s.verdict[k] if mut=='ignore_contradiction' else 'H'))
            if not f&16:
                yield f'unrelated_fact:{k}',replace(s,facts=put(s.facts,k,f|16))

def explore(p,mut='nominal',limit=250000):
    start=time.monotonic(); init=initial(p); queue=deque([init]); prev={init:None}; witnesses={}; edges=stutters=terminal=expanded=0; max_depth=0; depth={init:0}
    def trace(s):
        out=[]
        while prev[s] is not None:
            par,label=prev[s];out.append(label);s=par
        return out[::-1]
    def witness(key,s,step=None):
        if key not in witnesses:witnesses[key]=trace(s)+([step] if step else [])
    def result(status,**kw):return dict(profile=p.name,mutant=mut,status=status,states_discovered=len(prev),expanded=expanded,edges=edges,stutters=stutters,terminal_states=terminal,max_depth=max_depth,seconds=round(time.monotonic()-start,6),witnesses=witnesses,**kw)
    while queue:
        s=queue.popleft(); expanded+=1; max_depth=max(max_depth,depth[s]);v=violations(p,s)
        if v:return result('COUNTEREXAMPLE',violations=v,trace=trace(s),state=asdict(s))
        if s.sends:witness('invoke',s)
        if p.authority and any(p.candidates[x[1]][2]==2 for x in s.sends):witness('regrant_new_generation_invoke',s)
        if 'C' in s.verdict:witness('confirm',s)
        if 'N' in s.verdict:witness('reject',s)
        if 'P' in s.verdict:witness('partial',s)
        if 'H' in s.verdict:witness('contradiction',s)
        if any(f&16 for f in s.facts) and all(x=='U' for x in s.verdict):witness('unrelated_unknown',s)
        if s.gen and any(c[2] for c in s.commits) and any(p.candidates[x[1]][2]==0 for x in s.sends):witness('post_revoke_prior_admission',s)
        if len(p.owners)>1 and any(x[0]==1 for x in s.sends):witness('second_slot_invoke',s)
        outgoing=0
        for label,nxt in steps(p,s,mut):
            if nxt==s:
                stutters+=1;witness(label.split(':')[0],s,label);continue
            outgoing+=1;edges+=1
            if nxt not in prev:
                prev[nxt]=(s,label);depth[nxt]=depth[s]+1;queue.append(nxt)
                if len(prev)>limit:return result('LIMIT')
        if not outgoing:terminal+=1
    return result('COMPLETE')

CONTROLS=[('race','duplicate_commit','S1'),('race','wrong_ack','S2'),('race','duplicate_ack','S2'),('authority','ignore_authority','S3'),('envelope','substitute_envelope','S4'),('evidence','http_confirm','S5'),('tenant','wrong_tenant','S3'),('dependency','missing_dependency','S4'),('evidence','ignore_contradiction','S5'),('race','dead_original_ack','S2'),('race','wrong_commit_ack','S2')]
REQUIRED={'race':['invoke','blocked_competitor','ignored_late_ack','ignored_duplicate_ack','ignored_wrong_ack','blocked_successor','ignored_wrong_commit_ack'], 'authority':['invoke','blocked_authority','post_revoke_prior_admission','blocked_revoked','blocked_stale_after_regrant','blocked_expiry','blocked_fence','regrant_new_generation_invoke'], 'envelope':['invoke','blocked_substitution'], 'evidence':['invoke','confirm','reject','partial','contradiction','unrelated_unknown','timeout_unknown'], 'dependency':['blocked_dependency','second_slot_invoke','confirm','contradiction'], 'tenant':['blocked_authority','second_slot_invoke']}
if __name__=='__main__':
    reports=[]
    for p in P.values():
        r=explore(p);r['missing_witnesses']=sorted(set(REQUIRED[p.name])-r['witnesses'].keys()); reports.append(r);print(p.name,r['status'],r['states_discovered'],r['missing_witnesses'],flush=True)
    for prof,mut,expected_v in CONTROLS:
        r=explore(P[prof],mut);r['expected_violation']=expected_v;r['control_detected']=r['status']=='COUNTEREXAMPLE' and expected_v in r['violations'];reports.append(r);print(mut,r['status'],r.get('violations'),r['control_detected'],flush=True)
    overall=all((r['status']=='COMPLETE' and not r['missing_witnesses']) if r['mutant']=='nominal' else r['control_detected'] for r in reports)
    out={'python':sys.version,'platform':platform.platform(),'scope':'separate finite profiles, not full cross-product; no product conformance','harness_criteria_met':overall,'reports':reports}
    Path('results.json').write_text(json.dumps(out,indent=2)+'\n')
    print('HARNESS_CRITERIA_MET',overall,flush=True)
    sys.exit(0 if overall else 1)
