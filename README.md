# LicenseLedger — AI-Assisted Nontransferable License Receipts (GenLayer)

**A standalone Python GenLayer Intelligent Contract.** LicenseLedger records a creator's self-asserted work, an immutable natural-language use policy, AI/validator textual classification of requested use, and **separately signed owner authorization** of limited, expiring use receipts.

## Purpose and novelty

LicenseLedger is a distinct state machine from CharterCycle's founder voting, QuestForge's strategy game, and MilestoneProof's deliverable attestation. It combines owner-namespaced work identity, explicit creator consent, a finite nonce-driven usage allowance, expiry and revocation.

**Crucial scope boundary:** Registering a work is *self-attestation* by a wallet, **not external verification of authorship/copyright ownership**. The contract is a public audit trail for consent statements, not legal rights enforcement over material outside the blockchain. An AI result can never independently issue a license.

## State machine

```text
Owner registers work + frozen policy + content SHA256.
Requester proposes intended use (1–10 uses, 1–30 days).
AI/validators classify the requested use against immutable policy:
  PROHIBITED -> PROHIBITED (terminal; cannot approve)
  UNCERTAIN  -> UNCERTAIN (terminal; cannot approve)
  PERMITTED  -> PENDING_OWNER

PENDING_OWNER -- owner signs narrower/equal quota and days --> ACTIVE
              -- owner declines --> DECLINED
              -- requester withdraws --> WITHDRAWN
              -- 7-day timeout --> EXPIRED

ACTIVE -- rightful grantee records nonce-protected use --> ACTIVE or EXHAUSTED
       -- owner revokes --> REVOKED
       -- deadline cleanup --> EXPIRED
```

- **Frozen scope:** `content_sha256` and license-policy SHA-256 are permanently attached to a work. Changing conditions requires a new owner-namespaced work ID.
- **No owner self-licensing:** requester must be different from the registering owner.
- **Consensus checks:** semantic classification only inside a nondeterministic GenVM block; validator independently compares a closed set of labels; malformed AI output becomes `UNCERTAIN`.
- **Separate owner signature:** only work owner's wallet can activate a `PERMITTED` request; can grant **no more** uses or validity than requested. `PERMITTED` is a text-compatibility label, never proof of legal rights.
- **Nontransferability:** the granted requester alone can consume; no grant transfer or delegation method.
- **Replay resistance:** monotonic expected nonce and once-only operation IDs; each use audit record stores SHA-256 of the note, not raw usage text.
- **Expiry and revocation:** 7-day pending window, max 30-day active window; owner may revoke anytime while active. Expiry does not automatically recognize a new owner/grantee.
- **Per-participant capacity:** up to 5 works per owner per weekly epoch, 4 requests per requester/work/epoch and 2 concurrently pending requests per requester/work. No attacker-controlled per-work global cap.
- **No cash, royalties, NFT transfers or externally enforced DRM.**

## Contract API

Write actions:

```python
register_work(work_id: str, title: str, content_sha256: str,
              license_policy: str, rights_attested: bool)
request_license(owner: str, work_id: str, request_id: str,
                intended_use: str, requested_uses: u32, requested_days: u32)
approve_request(work_id: str, requester: str, request_id: str,
                approved_uses: u32, approved_days: u32, owner_note: str)
decline_request(work_id: str, requester: str, request_id: str, reason: str)
withdraw_request(owner: str, work_id: str, request_id: str)
expire_request(owner: str, work_id: str, requester: str, request_id: str)
record_use(owner: str, work_id: str, request_id: str,
           expected_nonce: u32, operation_id: str, note: str)
revoke_license(work_id: str, requester: str, request_id: str, reason: str)
expire_license(owner: str, work_id: str, requester: str, request_id: str)
```

Read-only: `get_schema_version`, `get_work`, `get_request`, `get_use`, `get_pending_count`, `get_work_count`, `get_work_key`, `get_request_count`, `get_request_key`. Work identity is owner address **plus** work ID; request identity also includes requester and request ID.

## Example operation (not a chain receipt)

1. Owner calls `register_work("guide_2026", "Guide ...", sha256hex, policy, True)`.
2. Requester calls `request_license(owner, "guide_2026", "school_01", intended_use, 2, 7)`.
3. On `PERMITTED` classification, status becomes `PENDING_OWNER` with **zero** granted uses.
4. Owner explicitly signs `approve_request("guide_2026", requester, "school_01", 2, 7, note)`.
5. Only requester may call `record_use(owner, ..., 0, "class_a", note)` then nonce 1 with a distinct operation ID. After 2 uses the receipt is `EXHAUSTED`.

## Reproducibility

- Source: [`contracts/license_ledger.py`](contracts/license_ledger.py)
- Security model: [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md)
- Testing status: [`docs/QA_STATUS.md`](docs/QA_STATUS.md)
- Non-deploy CI: [`.github/workflows/contract-quality.yml`](.github/workflows/contract-quality.yml)

```bash
python -m pip install -r requirements.txt
PYTHONPATH=tests/local python -m pytest tests/local -v
python -m pytest tests/direct -v
genvm-lint check contracts/license_ledger.py
python scripts/static_contract_audit.py contracts/license_ledger.py
```

**Release status:** Offline fake-SDK tests passed. Official Direct Mode, GenVM validator and real Studionet execution remain unverified in this offline workspace; no claim of live chain deployment or FINALIZED transaction is made. Neither repo nor chain was modified by this package.

## Official technical references

- https://docs.genlayer.com/developers/intelligent-contracts/first-contract
- https://docs.genlayer.com/developers/intelligent-contracts/features/non-determinism
- https://docs.genlayer.com/developers/intelligent-contracts/testing
- https://docs.genlayer.com/developers/intelligent-contracts/security-and-best-practices/prompt-injection
- https://docs.genlayer.com/developers/intelligent-contracts/when-to-use-genlayer
