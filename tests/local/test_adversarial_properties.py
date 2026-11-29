"""Batched adversarial receipts and permission invariants (fake SDK, no chain)."""
import json
import random
import pytest
from test_license_ledger import A,B,C,D,USE,POLICY,DIGEST,FakeUserError,register,request,get,approved,env

@pytest.mark.parametrize('seed',list(range(10)))
def test_random_license_use_sequences_never_exceed_granted_quota(env,seed):
    _,_,o,clock,actor,answer=env
    register(o)
    rng=random.Random(seed)
    actor(B);answer('PERMITTED');request(o,'grant_'+str(seed))
    quota=rng.randint(1,3)
    days=rng.randint(1,14)
    actor(A);o.approve_request('work_1',B,'grant_'+str(seed),quota,days,
                             'Owner explicitly authorizes these quoted uses.')
    for i in range(quota):
        actor(B)
        with pytest.raises(FakeUserError):
            o.record_use(A,'work_1','grant_'+str(seed),i+1,'bad_nonce_'+str(i),
                         'Stale or future use nonce must be rejected.')
        if rng.random()<0.4:
            actor(C)
            with pytest.raises(FakeUserError):
                o.record_use(A,'work_1','grant_'+str(seed),i,'bad_sender_'+str(i),
                             'No third party may consume this permission.')
        actor(B)
        o.record_use(A,'work_1','grant_'+str(seed),i,'use_'+str(i),
                     'Authorized educational quotation was logged.')
        req=get(o,'grant_'+str(seed))
        assert req['used']==i+1 and req['next_nonce']==i+1
        assert 0<=req['used']<=req['max_uses']==quota
        if i+1<quota:assert req['status']=='ACTIVE'
    assert get(o,'grant_'+str(seed))['status']=='EXHAUSTED'
    actor(B)
    with pytest.raises(FakeUserError):
        o.record_use(A,'work_1','grant_'+str(seed),quota,'after_quota',
                     'Another use after exhaustion must fail.')
    assert get(o,'grant_'+str(seed))['used']==quota


def test_pending_isolation_between_two_requesters(env):
    _,_,o,clock,actor,answer=env
    register(o)
    for user in (B,C):
        actor(user)
        for i in range(2):
            answer('PERMITTED');request(o,'grant_'+str(i))
    assert o.get_pending_count(A,'work_1',B)==2
    assert o.get_pending_count(A,'work_1',C)==2
    actor(B);o.withdraw_request(A,'work_1','grant_0')
    assert o.get_pending_count(A,'work_1',B)==1
    assert o.get_pending_count(A,'work_1',C)==2
    actor(A);o.decline_request('work_1',C,'grant_0','Owner rejects this separately scoped request.')
    assert o.get_pending_count(A,'work_1',C)==1


def test_work_namespaced_same_slug_without_owner_overlap(env):
    _,_,o,clock,actor,answer=env
    for user in (A,C,D):
        actor(user);register(o)
    assert o.get_work_count()==3
    assert len(set(o.work_ids))==3
    actor(B)
    for owner in (A,C,D):
        answer('PERMITTED');o.request_license(owner,'work_1','license_1',USE,1,1)
    assert len(set(o.request_ids))==3
    for owner in (A,C,D):
        assert json.loads(o.get_request(owner,'work_1',B,'license_1'))['owner']==owner


def test_expiry_quota_nonzero_and_no_revoke_after_completed(env):
    _,_,o,clock,actor,answer=env
    approved(env)
    actor(B)
    o.record_use(A,'work_1','grant_1',0,'usage_0','First permitted use of classroom rights.')
    o.record_use(A,'work_1','grant_1',1,'usage_1','Second permitted use of classroom rights.')
    actor(A)
    with pytest.raises(FakeUserError):
        o.revoke_license('work_1',B,'grant_1','Cannot change terminal exhaustion history.')
    assert get(o)['status']=='EXHAUSTED'


def test_malformed_request_ids_and_content_spoofing(env):
    _,_,o,_,actor,answer=env
    register(o)
    actor(B)
    for id in ('bad/id','a','a:b:c','abc\u200dxyz','a'*80,'has spaces'):
        with pytest.raises(FakeUserError):
            o.request_license(A,'work_1',id,USE,1,2)
    assert o.get_request_count()==0
    with pytest.raises(FakeUserError):
        o.request_license(A,'work_1','valid_id','\u202e'+USE,1,2)
    assert o.get_request_count()==0
