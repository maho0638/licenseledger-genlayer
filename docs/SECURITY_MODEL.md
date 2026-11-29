# LicenseLedger — Threat Model and Invariants

## Trust boundary

A registering address explicitly **claims** it is the rights holder. LicenseLedger does not verify external copyright, identity, legal jurisdiction, actual downstream consumption or compliance with approved scope. No assertion of real-world intellectual-property ownership, legal enforceability or digital-rights management is made. The records prove **which wallet made which onchain statements**, once finalized by GenLayer consensus.

## AI and authorization separation

- AI only classifies textual compatibility of `INTENDED_USE` with a frozen `POLICY`.
- Validator independently recomputes an enumerated `PERMITTED`, `PROHIBITED` or `UNCERTAIN` label. Invalid output fails closed.
- On `PERMITTED`, status becomes `PENDING_OWNER`; **no grant exists** until the owner signs a valid `approve_request` onchain.
- Only a registering owner can approve, decline or revoke their own grant. A requester cannot grant themselves permissions.
- Granted quota and duration must be **at most** the requested values; no enlargement is permitted during approval.

## Storage and replay invariants

1. Work keys are namespace-qualified by registering owner's canonical 20-byte address plus ASCII work ID; separate owners can use identical local IDs without collision.
2. License request keys include owner, work ID, requester wallet and request ID; duplicate requests within that namespace are prohibited.
3. Policies and content digest are **immutable** after registration. New conditions require a new work ID. No external owner handoff/upgrade function exists.
4. Only the same requester can call `record_use`, and only while status `ACTIVE` and before `expires_at`.
5. Each recorded use requires `expected_nonce == next_nonce` plus a unique operation ID in that grant namespace. `used` never exceeds `max_uses`, capped at 10. `EXHAUSTED`, `REVOKED` and `EXPIRED` are terminal.
6. Expiry of `PENDING_OWNER` is neutral and permissionless at exactly 7 days; it cannot be auto-approved. Pending count can be released by owner decision, requester withdrawal or expiry, exactly once.
7. Request counts are bounded per requester/work (4 weekly; 2 pending); an attacker cannot use a shared per-work cap to deny all other requesters.
8. All review and use texts have bounded lengths and exclude common spoofing/control characters; stored notes are SHA-256 digests. This does not make transactions or LLM prompts confidential.
9. No delegated usage, secondary market, transfer, escrow, royalty payment, NFT, or other custody functions.

## Known risks and limitations

- **Fake ownership claims:** Any address may attest to rights over arbitrary bytes; this is not verified. Clients should independently establish real ownership before treating the receipt as contractual permission.
- **Self-reported usage:** The grantee records a usage note and consumes the quota. Contract cannot prevent actual unlogged use, nor check whether the note truthfully describes an offline act.
- **External copyright/licensing law:** This is not a substitute for an enforceable license agreement. The legal meaning depends on external terms and jurisdiction.
- **Potential policy inconsistency:** The AI can overestimate permission. Even with validator agreement, the owner must explicitly approve. Prompt injection may influence AI labels; deny-by-default on uncertainty and owner consent contain damage but cannot guarantee truth.
- **No secret data:** Transaction calldata may expose intended use; hashes in storage are not cryptographic confidentiality.
- **Network/runtime compatibility and fee policy:** Finalize only after actual GenVM Direct Mode and multi-validator network testing; no claim of live FINALIZED transactions.

## Test mapping

| Threat | Coverage |
|---|---|
| Owner authorization and request scope | `test_owner_permission_requires_exact_auth_and_bounds`, `test_ai_not_permission_and_fail_closed` |
| Replay/nonce/quota | `test_full_permission_receipt_nonce_quota_and_nontransferability`, `test_random_license_use_sequences_never_exceed_granted_quota` |
| Disagreement/malformed model output | `test_validator_disagreement_does_not_create_request`, `test_malformed_ai_fails_closed` |
| Expiry/revocation | `test_revocation_and_expiry_enforced`, `test_expiration_permissionless_releases_and_no_double` |
| Namespace isolation | `test_owner_namespace_isolation_and_duplicate_request_protection`, `test_work_namespaced_same_slug_without_owner_overlap` |
| Capacity recovery/rate limits | `test_rate_limit_recovered_next_week_and_index`, `test_pending_limit_and_withdraw_release` |
| Official SDK / GenVM runtime | `tests/direct/` — **pending in this offline environment** |
