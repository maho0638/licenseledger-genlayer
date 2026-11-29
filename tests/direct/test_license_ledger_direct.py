"""OFFICIAL GenLayer Direct Mode tests; must be validated in SDK-backed CI."""
import json
import hashlib

POLICY = ('Noncommercial nonprofit classroom quotations are permitted only with creator '
          'attribution and a source link. Commercial resale and full-file redistribution '
          'are explicitly prohibited.')
USE = ('I will quote a short excerpt in a nonprofit classroom lesson, identify the creator '
       'and link to the source, without commercial resale or full-file redistribution.')
HASH = hashlib.sha256(b'digital work example').hexdigest()


def address(w):
    return '0x'+w.hex()


def deploy(direct_vm,direct_deploy,direct_alice):
    direct_vm.sender=direct_alice
    c=direct_deploy('contracts/license_ledger.py', sdk_version='v0.2.16')
    c.register_work('direct_work','Teaching resource',HASH,POLICY,True)
    return c


def test_direct_licensing_requires_signed_owner_consent(direct_vm,direct_deploy,direct_alice,direct_bob,direct_charlie):
    c=deploy(direct_vm,direct_deploy,direct_alice)
    direct_vm.sender=direct_bob
    direct_vm.mock_llm(r'(?s).*compare a license POLICY.*',json.dumps({'verdict':'PERMITTED'}))
    c.request_license(address(direct_alice),'direct_work','direct_grant',USE,2,7)
    assert json.loads(c.get_request(address(direct_alice),'direct_work',address(direct_bob),'direct_grant'))['status']=='PENDING_OWNER'
    assert direct_vm.run_validator() is True
    with direct_vm.expect_revert('License not active'):
        c.record_use(address(direct_alice),'direct_work','direct_grant',0,'first_use','Not authorized until owner signs approval.')
    direct_vm.sender=direct_charlie
    with direct_vm.expect_revert('License request not found'):
        c.approve_request('direct_work',address(direct_bob),'direct_grant',1,5,'Unauthorized reviewer should fail here.')
    direct_vm.sender=direct_alice
    c.approve_request('direct_work',address(direct_bob),'direct_grant',2,5,'Owner authorizes two educational uses.')
    direct_vm.sender=direct_bob
    c.record_use(address(direct_alice),'direct_work','direct_grant',0,'first_use','One approved classroom use recorded.')
    with direct_vm.expect_revert('Stale use nonce'):
        c.record_use(address(direct_alice),'direct_work','direct_grant',0,'first_use','Replayed identical usage must not pass.')
    c.record_use(address(direct_alice),'direct_work','direct_grant',1,'second_use','Second approved classroom use recorded.')
    assert json.loads(c.get_request(address(direct_alice),'direct_work',address(direct_bob),'direct_grant'))['status']=='EXHAUSTED'


def test_direct_ai_disagreement(direct_vm,direct_deploy,direct_alice,direct_bob):
    c=deploy(direct_vm,direct_deploy,direct_alice)
    direct_vm.sender=direct_bob
    direct_vm.mock_llm(r'(?s).*compare a license POLICY.*',json.dumps({'verdict':'PERMITTED'}))
    c.request_license(address(direct_alice),'direct_work','direct_grant',USE,1,5)
    direct_vm.clear_mocks()
    direct_vm.mock_llm(r'(?s).*compare a license POLICY.*',json.dumps({'verdict':'PROHIBITED'}))
    assert direct_vm.run_validator() is False


def test_direct_prohibition_is_never_approved(direct_vm,direct_deploy,direct_alice,direct_bob):
    c=deploy(direct_vm,direct_deploy,direct_alice)
    direct_vm.sender=direct_bob
    direct_vm.mock_llm(r'(?s).*compare a license POLICY.*',json.dumps({'verdict':'PROHIBITED'}))
    c.request_license(address(direct_alice),'direct_work','direct_grant',USE,1,5)
    p=json.loads(c.get_request(address(direct_alice),'direct_work',address(direct_bob),'direct_grant'))
    assert p['status']=='PROHIBITED'
    direct_vm.sender=direct_alice
    with direct_vm.expect_revert('Request cannot be approved'):
        c.approve_request('direct_work',address(direct_bob),'direct_grant',1,5,'Never approve an AI-prohibited request.')


def test_direct_revocation_blocks_future_usage(direct_vm,direct_deploy,direct_alice,direct_bob):
    c=deploy(direct_vm,direct_deploy,direct_alice)
    direct_vm.sender=direct_bob
    direct_vm.mock_llm(r'(?s).*compare a license POLICY.*',json.dumps({'verdict':'PERMITTED'}))
    c.request_license(address(direct_alice),'direct_work','direct_grant',USE,2,7)
    direct_vm.sender=direct_alice
    c.approve_request('direct_work',address(direct_bob),'direct_grant',2,7,'A limited license is now authorized.')
    c.revoke_license('direct_work',address(direct_bob),'direct_grant','Rights withdrawn by original registering owner.')
    direct_vm.sender=direct_bob
    with direct_vm.expect_revert('License not active'):
        c.record_use(address(direct_alice),'direct_work','direct_grant',0,'first_use','Revoked rights cannot be used again.')


def test_direct_permissionless_expiration(direct_vm,direct_deploy,direct_alice,direct_bob,direct_charlie):
    direct_vm.warp('2026-11-01T00:00:00Z')
    c=deploy(direct_vm,direct_deploy,direct_alice)
    direct_vm.sender=direct_bob
    direct_vm.mock_llm(r'(?s).*compare a license POLICY.*',json.dumps({'verdict':'PERMITTED'}))
    c.request_license(address(direct_alice),'direct_work','direct_grant',USE,1,1)
    direct_vm.warp('2026-11-08T00:00:00Z')
    direct_vm.sender=direct_alice
    with direct_vm.expect_revert('Request approval expired'):
        c.approve_request('direct_work',address(direct_bob),'direct_grant',1,1,'Too late to approve the request.')
    direct_vm.sender=direct_charlie
    c.expire_request(address(direct_alice),'direct_work',address(direct_bob),'direct_grant')
    p=json.loads(c.get_request(address(direct_alice),'direct_work',address(direct_bob),'direct_grant'))
    assert p['status']=='EXPIRED'
    assert c.get_pending_count(address(direct_alice),'direct_work',address(direct_bob))==0


def test_direct_work_owner_namespacing(direct_vm,direct_deploy,direct_alice,direct_bob):
    c=deploy(direct_vm,direct_deploy,direct_alice)
    direct_vm.sender=direct_bob
    c.register_work('direct_work',"Another owner's copy",HASH,POLICY,True)
    assert json.loads(c.get_work(address(direct_bob),'direct_work'))['owner']==address(direct_bob).lower()
    assert json.loads(c.get_work(address(direct_alice),'direct_work'))['owner']==address(direct_alice).lower()
