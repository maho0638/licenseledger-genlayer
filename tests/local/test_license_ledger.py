"""LOCAL logic checks with a fake SDK, not an on-chain or GenVM test."""
import json
from pathlib import Path
import hashlib
import pytest
from sdk_stub import install_and_load, TreeMap, DynArray, FakeUserError, FakeConsensusError

ROOT = Path(__file__).resolve().parents[2]
A='0x'+'1'*40
B='0x'+'2'*40
C='0x'+'3'*40
D='0x'+'4'*40
POLICY=('The registered work may be quoted for educational nonprofit classroom teaching '
        'with clear attribution. Commercial resale, advertising and redistribution '
        'of the full original file are expressly forbidden.')
USE=('I will quote two short paragraphs in a nonprofit classroom presentation, '
     'credit the creator, link back to the original, and never sell or redistribute the work.')
DIGEST=hashlib.sha256(b'work bytes').hexdigest()

@pytest.fixture
def env(monkeypatch):
    sdk,mod=install_and_load('lledger_local',str(ROOT/'contracts/license_ledger.py'))
    obj=mod.LicenseLedger.__new__(mod.LicenseLedger)
    for field in ['works','requests','use_records','operations','works_per_period',
                  'requester_rate','pending_by_requester_work']:
        setattr(obj,field,TreeMap())
    obj.work_ids=DynArray();obj.request_ids=DynArray()
    obj.__init__()
    clock=[1700000000]
    monkeypatch.setattr(obj,'_now',lambda:clock[0])
    def actor(w):sdk.message.sender_address=w
    def answer(v):sdk.nondet.answers.extend([{'verdict':v},{'verdict':v}])
    actor(A)
    return sdk,mod,obj,clock,actor,answer

def register(o,id='work_1'):
    o.register_work(id,'Reproducible digital classroom guide',DIGEST,POLICY,True)

def request(o,id='grant_1',use=USE):
    o.request_license(A,'work_1',id,use,3,14)

def get(o,id='grant_1',requester=B):
    return json.loads(o.get_request(A,'work_1',requester,id))

def approved(env,id='grant_1'):
    _,_,o,_,actor,answer=env
    register(o)
    actor(B);answer('PERMITTED');request(o,id)
    actor(A);o.approve_request('work_1',B,id,2,7,'I authorize two credited classroom uses only.')
    return o

def test_full_permission_receipt_nonce_quota_and_nontransferability(env):
    _,mod,o,_,actor,_=env
    approved(env)
    r=get(o)
    assert r['status']=='ACTIVE' and r['max_uses']==2 and r['used']==0
    assert r['policy_sha256']==mod._sha(POLICY)
    actor(C)
    with pytest.raises(FakeUserError):o.record_use(A,'work_1','grant_1',0,'use_one','Classroom use with creator attribution recorded.')
    actor(B)
    o.record_use(A,'work_1','grant_1',0,'use_one','Classroom use with creator attribution recorded.')
    assert get(o)['used']==1 and get(o)['status']=='ACTIVE'
    with pytest.raises(FakeUserError,match='Stale use nonce'):
        o.record_use(A,'work_1','grant_1',0,'use_one','Cannot record the same usage again here.')
    with pytest.raises(FakeUserError,match='Duplicate operation'):
        o.record_use(A,'work_1','grant_1',1,'use_one','Cannot duplicate even with changed nonce.')
    o.record_use(A,'work_1','grant_1',1,'use_two','Second classroom quote usage was logged.')
    assert get(o)['status']=='EXHAUSTED' and get(o)['used']==2
    assert json.loads(o.get_use(A,'work_1',B,'grant_1',1))['nonce']==1
    assert o.get_use(A,'work_1',B,'grant_1',0).find('Classroom use with creator')<0
    with pytest.raises(FakeUserError):o.record_use(A,'work_1','grant_1',2,'use_three','Out of quota use is not permitted.')

def test_ai_not_permission_and_fail_closed(env):
    sdk,_,o,_,actor,answer=env
    register(o)
    actor(B);answer('PERMITTED');request(o)
    assert get(o)['status']=='PENDING_OWNER'
    with pytest.raises(FakeUserError,match='License not active'):
        o.record_use(A,'work_1','grant_1',0,'use_one','No use before owner authorization allowed.')
    actor(A);o.decline_request('work_1',B,'grant_1','No permission despite textual AI alignment.')
    assert get(o)['status']=='DECLINED'
    actor(B);answer('PROHIBITED');request(o,'grant_2')
    assert get(o,'grant_2')['status']=='PROHIBITED'
    actor(A)
    with pytest.raises(FakeUserError):o.approve_request('work_1',B,'grant_2',1,3,'This must not be accepted ever.')
    actor(B);answer('UNCERTAIN');request(o,'grant_3')
    assert get(o,'grant_3')['status']=='UNCERTAIN'

def test_validator_disagreement_does_not_create_request(env):
    sdk,_,o,_,actor,_=env
    register(o);actor(B)
    sdk.nondet.answers.extend([{'verdict':'PERMITTED'},{'verdict':'PROHIBITED'}])
    with pytest.raises(FakeConsensusError):request(o)
    assert o.get_request_count()==0
    assert o.get_pending_count(A,'work_1',B)==0

def test_malformed_ai_fails_closed(env):
    sdk,_,o,_,actor,_=env
    register(o);actor(B)
    sdk.nondet.answers.extend([{'verdict':True},{'verdict':True}])
    request(o)
    assert get(o)['status']=='UNCERTAIN' and o.get_pending_count(A,'work_1',B)==0

def test_owner_permission_requires_exact_auth_and_bounds(env):
    _,_,o,_,actor,answer=env
    register(o);actor(B);answer('PERMITTED');request(o)
    actor(C)
    with pytest.raises(FakeUserError):o.approve_request('work_1',B,'grant_1',1,7,'Not the work owner may approve this.')
    actor(A)
    with pytest.raises(FakeUserError):o.approve_request('work_1',B,'grant_1',4,7,'Too many rights requested by requester.')
    with pytest.raises(FakeUserError):o.approve_request('work_1',B,'grant_1',2,15,'More validity than originally requested.')
    with pytest.raises(FakeUserError):o.approve_request('work_1',B,'grant_1',True,7,'Boolean cannot become quota accidentally.')
    assert get(o)['status']=='PENDING_OWNER' and o.get_pending_count(A,'work_1',B)==1
    o.approve_request('work_1',B,'grant_1',1,1,'One-day limited educational quote authorized.')
    assert o.get_pending_count(A,'work_1',B)==0
    with pytest.raises(FakeUserError):o.approve_request('work_1',B,'grant_1',1,1,'Repeat approval should not succeed.')

def test_revocation_and_expiry_enforced(env):
    _,_,o,clock,actor,_=env
    approved(env)
    actor(C)
    with pytest.raises(FakeUserError):o.revoke_license('work_1',B,'grant_1','Not rightsholder cannot revoke the grant.')
    actor(A);o.revoke_license('work_1',B,'grant_1','Rights withdrawn under the original conditions.')
    assert get(o)['status']=='REVOKED'
    actor(B)
    with pytest.raises(FakeUserError):o.record_use(A,'work_1','grant_1',0,'op_1','Revoked grant cannot be used anymore.')
    # A new request can be granted, then neutral expiry enforces deadline.
    answer=lambda v:None
    sdk,_,_,_,_,answer=env
    answer('PERMITTED');request(o,'grant_2')
    actor(A);o.approve_request('work_1',B,'grant_2',1,1,'One day only classroom usage allowed.')
    actor(B);clock[0]+=24*3600
    with pytest.raises(FakeUserError,match='expired'):
        o.record_use(A,'work_1','grant_2',0,'op_2','Too late for the granted use.')
    actor(C);o.expire_license(A,'work_1',B,'grant_2')
    assert get(o,'grant_2')['status']=='EXPIRED'

def test_pending_limit_and_withdraw_release(env):
    _,_,o,_,actor,answer=env
    register(o);actor(B)
    for n in (1,2):
        answer('PERMITTED');request(o,'request_'+str(n))
    assert o.get_pending_count(A,'work_1',B)==2
    with pytest.raises(FakeUserError,match='Too many pending'):
        request(o,'request_3')
    o.withdraw_request(A,'work_1','request_1')
    assert o.get_pending_count(A,'work_1',B)==1
    answer('PERMITTED');request(o,'request_3')
    assert o.get_pending_count(A,'work_1',B)==2

def test_expiration_permissionless_releases_and_no_double(env):
    _,_,o,clock,actor,answer=env
    register(o);actor(B);answer('PERMITTED');request(o)
    actor(C)
    with pytest.raises(FakeUserError):o.expire_request(A,'work_1',B,'grant_1')
    clock[0]+=7*24*3600
    o.expire_request(A,'work_1',B,'grant_1')
    assert get(o)['status']=='EXPIRED' and o.get_pending_count(A,'work_1',B)==0
    with pytest.raises(FakeUserError):o.expire_request(A,'work_1',B,'grant_1')

def test_owner_namespace_isolation_and_duplicate_request_protection(env):
    _,_,o,_,actor,answer=env
    register(o)
    actor(C);register(o)
    assert o.get_work(A,'work_1')!=o.get_work(C,'work_1')
    actor(B);answer('PERMITTED');request(o)
    with pytest.raises(FakeUserError,match='Duplicate license'):
        request(o)
    assert get(o)['owner']==A.lower()
    assert o.get_request(C,'work_1',B,'grant_1')==''

def test_grantee_spoofing_and_license_attestation(env):
    _,_,o,_,actor,_=env
    with pytest.raises(FakeUserError,match='self-attestation'):
        o.register_work('work_1','Reproducible digital classroom guide',DIGEST,POLICY,False)
    with pytest.raises(FakeUserError,match='Content'):
        o.register_work('work_1','Reproducible digital classroom guide','bad_hash',POLICY,True)
    register(o)
    actor(A)
    with pytest.raises(FakeUserError,match='Owner cannot'):
        request(o)
    actor(B)
    with pytest.raises(FakeUserError):
        o.request_license(A,'work_1','grant_1','Short',2,7)
    with pytest.raises(FakeUserError):
        o.request_license(A,'work_1','grant_1',USE,0,7)

def test_rate_limit_recovered_next_week_and_index(env):
    _,_,o,clock,actor,answer=env
    for i in range(5):register(o,'work_'+str(i))
    with pytest.raises(FakeUserError,match='Weekly registration'):
        register(o,'work_5')
    clock[0]+=8*24*3600
    register(o,'work_5')
    assert o.get_work_count()==6
    assert o.get_work_key(0)==A.lower()+':work_0'
    with pytest.raises(FakeUserError):o.get_work_key(8)
    actor(B)
    for i in range(4):
        answer('PROHIBITED');o.request_license(A,'work_0','grant_'+str(i),USE,1,5)
    with pytest.raises(FakeUserError,match='Weekly license'):
        o.request_license(A,'work_0','grant_extra',USE,1,5)
    clock[0]+=8*24*3600
    answer('PROHIBITED');o.request_license(A,'work_0','grant_extra',USE,1,5)
    assert o.get_request_count()==5
