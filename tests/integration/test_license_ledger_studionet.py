import hashlib
import json
import re
import urllib.request
from pathlib import Path

import pytest
from gltest import get_contract_factory
from gltest.assertions import tx_execution_succeeded
from gltest.types import TransactionStatus
from gltest.utils import extract_contract_address
from gltest_cli.config.general import get_general_config

RPC = "https://studio.genlayer.com/api"
CHAIN_ID = 61999
WAIT = dict(wait_interval=10000, wait_retries=180, wait_transaction_status=TransactionStatus.FINALIZED, consensus_max_rotations=4)

def rpc(method, params):
    req = urllib.request.Request(RPC, data=json.dumps({"jsonrpc":"2.0","method":method,"params":params,"id":1}).encode(), headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(req, timeout=40) as response:
        doc = json.load(response)
    if "error" in doc:
        raise RuntimeError(f"{method}: {doc['error']}")
    return doc["result"]

def preflight(accounts, count):
    assert get_general_config().get_network_name() == "studionet"
    assert not get_general_config().get_leader_only(), "Leader-only is not real consensus"
    chain = rpc("eth_chainId", [])
    assert int(chain, 16) == CHAIN_ID
    assert len(accounts) >= count
    selected = accounts[:count]
    assert len({str(a.address).lower() for a in selected}) == count
    return selected

def verify_receipt(label, receipt, semantic=False):
    h = str(receipt.get("hash") or receipt.get("transaction_hash") or "")
    assert re.fullmatch(r"0x[0-9a-fA-F]{64}", h), "Missing hash"
    print(f"TX_{label}={h}", flush=True)
    assert tx_execution_succeeded(receipt), f"{label}: unsuccessful execution"
    tx = rpc("eth_getTransactionByHash", [h])
    assert isinstance(tx, dict)
    status = tx.get("status")
    assert str(status).upper() in ("FINALIZED", "7"), f"Not finalized: {status}"
    votes = (tx.get("consensus_data") or {}).get("votes") or {}
    counts = {}
    for vote in votes.values():
        key = str(vote).lower()
        counts[key] = counts.get(key, 0) + 1
    if semantic:
        assert counts.get("agree", 0) >= 3, f"Missing validator majority: {counts}"
    entry = {"tx_hash": h, "status": status, "validator_votes": counts, "semantic": semantic}
    with Path("studionet-proof.jsonl").open("a") as f:
        f.write(json.dumps({"label":label, **entry})+"\n")
    print("FINALIZED_"+label+"="+json.dumps(entry), flush=True)
    return h

def deploy(stem, account):
    path = Path(f"contracts/{stem}.py")
    factory = get_contract_factory(contract_file_path=path)
    receipt = factory.deploy_contract_tx(account=account, **WAIT)
    verify_receipt("DEPLOY", receipt)
    address = extract_contract_address(receipt)
    print("CONTRACT="+str(address), flush=True)
    with Path("studionet-proof.jsonl").open("a") as f:
        f.write(json.dumps({"contract":str(address),"source_sha256":hashlib.sha256(path.read_bytes()).hexdigest(),"chain_id":CHAIN_ID})+"\n")
    return factory.build_contract(contract_address=address, account=account)

def write(contract, method, args, semantic=False):
    result = getattr(contract, method)(args=args).transact(**WAIT)
    return verify_receipt(method.upper(), result, semantic)

@pytest.mark.integration
def test_licenseledger_studionet(accounts):
    owner, requester = preflight(accounts, 2)
    c = deploy("license_ledger", owner)
    r = c.connect(account=requester)
    a, b = str(owner.address), str(requester.address)
    work, grant = "live_work_v1", "live_grant_v1"
    policy = "Noncommercial nonprofit classroom quotations are permitted only with creator attribution and a source link. Commercial resale and full-file redistribution are explicitly prohibited."
    intended = "I will quote a short excerpt in a nonprofit classroom lesson, identify the creator and link to the source, without commercial resale or full-file redistribution."
    state = lambda: json.loads(c.get_request(args=[a,work,b,grant]).call())
    write(c,"register_work",[work,"Synthetic teaching resource",hashlib.sha256(b"synthetic test work").hexdigest(),policy,True])
    write(r,"request_license",[a,work,grant,intended,2,7],semantic=True)
    assert state()["status"] == "PENDING_OWNER" and state()["ai_verdict"] == "PERMITTED", state()
    write(c,"approve_request",[work,b,grant,2,5,"Test owner authorizes two educational quotations."])
    assert state()["status"] == "ACTIVE"
    write(r,"record_use",[a,work,grant,0,"first_use","First approved classroom use recorded."])
    assert state()["used"] == 1
    write(r,"record_use",[a,work,grant,1,"second_use","Second approved classroom use recorded."])
    assert state()["status"] == "EXHAUSTED" and state()["used"] == 2
    print("LIVE_PROOF=EXHAUSTED", flush=True)
