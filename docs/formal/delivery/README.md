# Lean 4 delivery protocol models

**English** · [日本語](README-ja.md)

These executable specifications model selected invariants of the Sorane Send
working prototype. The proofs apply to the models and their assumptions.
Cryptographic implementations, runtime refinement, providers, and operational
load require separate validation. [Project validation status](../../../README.md#validation-status)

| Module | Scope | Selected theorems |
| --- | --- | --- |
| [Basic.lean](DeliverySpec/Basic.lean) | Core types and state | — |
| [Crypto.lean](DeliverySpec/Crypto.lean) | Algorithm selection, mixing prevention, and recipient binding | `selectWrapKeys_hndl_exclusive`, `selectWrapKeys_no_mixed_classical_and_pqc`, `alg_confusion_rejected`, `openEnvelope_recipient_binding` |
| [Directory.lean](DeliverySpec/Directory.lean) | Directory ownership, trust, and blind lookup | `putManifest_seq_monotonic`, `reserved_prefix_rejects_self_asserted`, `vc_attested_cannot_takeover_other_did`, `deleteAlias_only_owner`, `blind_resolve_no_existence_oracle` |
| [Bcp.lean](DeliverySpec/Bcp.lean) | Failure tolerance, thread convergence, and blob quotas | `bcp_deliverable_if_one_relay_up`, `collectInbox_complete_under_outage`, `submission_after_clarification_is_resubmitted`, `mergeThreadSummary_idempotent`, `mergeThreadSummary_assoc`, `mergeThreadSummary_preserves_max_timestamp`, `addParticipant_preserves_cap`, `putBlob_exclusive_ownership`, `putBlob_preserves_quota`, `canDeleteBlob_authorized` |
| [Trace.lean](DeliverySpec/Trace.lean) | TOFU, delivery traces, acknowledgements, and revocation | `tofu_did_immutable`, `tofu_seq_no_rollback`, `tofu_no_equivocation`, `e2e_survivable_delivery`, `e2e_confidentiality_recipient_isolation`, `e2e_ack_removes_from_up_relays`, `zombie_tombstone_at_most_once`, `drop_createOnly_preserves_existing`, `subkey_revocation_preserves_bucket` |
| [Concurrency.lean](DeliverySpec/Concurrency.lean) | Concurrency invariants | `concurrent_blob_quota_invariant`, `concurrent_thread_cap_invariant`, `concurrent_tofu_did_invariant` |
| [Adversary.lean](DeliverySpec/Adversary.lean) | Symbolic impersonation and misdelivery | `dolev_yao_no_impersonation`, `dolev_yao_no_misdelivery` |
| [Refinement.lean](DeliverySpec/Refinement.lean) | State refinement, succession, PoP, and recipient ACLs | `statusJoin_assoc`, `expired_subkey_rejected`, `revoked_subkey_rejected`, `succession_requires_both_signatures`, `pop_jwt_no_replay`, `pop_jwt_bounded_lifetime`, `cc_unread_recipient_blob_preserved` |
| [DataPlaneAndAuthz.lean](DeliverySpec/DataPlaneAndAuthz.lean) | AEAD framing, quarantine, identity authorization, and relay defenses | `empty_stream_rejected`, `chunk_reorder_rejected`, `truncated_stream_rejected`, `quarantine_blocks_unverified_autofetch`, `oid4vp_no_replay`, `oid4vp_no_cross_verifier_replay`, `oid4vp_requires_key_binding`, `webrtc_expired_signal_rejected`, `webrtc_cross_call_rejected`, `submit_envelope_hash_mismatch_rejected`, `notification_ssrf_blocked`, `notification_cap_enforced`, `fallback_blob_get_requires_authz`, `ws_query_token_forbidden` |
| [Delegation.lean](DeliverySpec/Delegation.lean) | Delegation, countersignatures, revocation, audit chains, and OID4VP guards | `delegation_no_privilege_escalation`, `chain_attenuation_monotonic`, `delegation_revoked_by_manifest_seq`, `agent_cannot_impersonate_principal`, `hitl_countersign_required_enforced`, `root_only_ops_reject_delegation`, `audit_chain_tamper_evident`, `oid4vp_individual_number_requires_signed_statutory_and_grant`, `oid4vp_no_excess_claim_disclosure`, `oid4vp_session_one_time_holder_bound` |
| [CustomStorage.lean](DeliverySpec/CustomStorage.lean) | Storage ownership, capacity, scoped grants, retries, and bytes | `custom_selection_requires_owner`, `explicit_invalid_does_not_fallback`, `custom_limits_enforced`, `download_keeps_original_storage`, `part_grant_is_scoped`, `retry_cannot_replace_part`, `reservation_preserves_capacity`, `ciphertext_byte_count`, `empty_ciphertext_has_tag` |
| [SocialGraph.lean](DeliverySpec/SocialGraph.lean) | Pairwise DID anti-spam, Invite/Knock establishment & multi-use upgrade, endorsement signatures, role-scoped keys, push privacy, 5-state sync lattice + LWW mute, and unified Profile E delegation integration | `invite_bounded_uses`, `invite_single_use_no_replay`, `invite_expired_rejected`, `anchor_bound_invite_requires_verified_anchor`, `endorsement_requires_active_introducer`, `endorsement_requires_valid_signature`, `multi_use_invite_upgrades_to_distinct_channel`, `knock_upgrade_binds_responder_to_target_anchor`, `knock_upgrade_binds_session_and_peer`, `sensitive_knock_rejects_self_asserted_target`, `endorsement_no_trust_escalation`, `role_restricted_thread_excludes_other_roles`, `high_privacy_tier_no_shared_push_endpoint`, `revoke_channel_isolates_blast_radius`, `terminated_channel_rejects_delivery`, `channelStatusJoin_idempotent`, `channelStatusJoin_comm`, `channelStatusJoin_assoc`, `channel_sync_revocation_wins`, `channel_sync_archived_cannot_reopen_to_active`, `mute_toggle_reversible_on_active`, `proxy_establish_requires_target_and_scope`, `delegate_cannot_perform_channel_root_op`, `principal_only_notification_excludes_delegate`, `removed_delegate_excluded_from_future_wraps` |
| [CryptoAgility.lean](DeliverySpec/CryptoAgility.lean) | Full-stack 4-stage lifecycle, transitive family kill switches, AES→Camellia failover, ES256 verify-only Fire Drill, `TaggedDigest`, and cross-epoch audit chain transitions | `selectBest_never_mints_restricted`, `selectBest_prefers_preferred`, `sha2_kill_switch_excludes_all_sha2_dependents`, `aes_kill_switch_selects_camellia`, `cascade_survives_single_family_break`, `es256_verify_only_fire_drill`, `tagged_digest_alg_confusion_rejected`, `audit_chain_epoch_transition_valid`, `audit_chain_epoch_transition_tamper_evident` |
| [KvsStateless.lean](DeliverySpec/KvsStateless.lean) | Multi-cloud KVS backend read-time TTL, CAS monotonicity, at-most-once challenge consume, bounded counters, Claim Check offload integrity, per-bucket CC dedup, and TEE `report_data` binding | `kvGet_never_returns_expired`, `kvGet_invariant_under_physical_ttl_gc`, `kvPutIfAbsent_respects_liveness`, `kvCas_strictly_monotone_rev`, `kvCas_prevents_concurrent_lost_update`, `kvGetAndDelete_at_most_once`, `kvAtomicAddBounded_preserves_bounds`, `submitClaimCheck_preserves_invariant`, `submitClaimCheck_recovers_exact_payload`, `cc_envelope_same_id_distinct_buckets_no_collision`, `tee_report_data_binds_issuer_and_nonce` |

## Build

```sh
cd docs/formal/delivery
lake build
```

The toolchain is pinned in `lean-toolchain`. The models have no external Lean
dependencies. [Protocol design](../../design/distributed-document-delivery.md) ·
[Storage design](../../design/custom-s3-storage.md)
