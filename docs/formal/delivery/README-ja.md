# Distributed Document Delivery v2 — Lean 4 Formal Specification

[English reference](README.md) · 日本語

このディレクトリは [Distributed Document Delivery 設計書](../../design/distributed-document-delivery.md) および [DID 名前解決設計書](../../design/did-name-resolution.md) の主要なプロトコル不変条件を Lean 4（`v4.36.0`、外部依存なし）で形式化し、機械的に検証するための仕様スイートです。

定理はモデルとその前提に対する保証を与える。暗号プリミティブの強度、SDK とモデルの一致、S3 や外部認証との相互運用、実負荷は別の検証対象となる。[プロトタイプの検証範囲](../../../README.md#validation-status)

## モジュール構成と検証済み定理

| モジュール | 検証内容 | 主な定理 |
| :--- | :--- | :--- |
| [Basic.lean](DeliverySpec/Basic.lean) | コア型定義（DID、暗号スイート、AliasKind、RelayProvider、ThreadStatus） | — |
| [Crypto.lean](DeliverySpec/Crypto.lean) | 暗号アジリティー・HNDL 耐性・宛先バインディング | `selectWrapKeys_hndl_exclusive`, `selectWrapKeys_no_mixed_classical_and_pqc`, `alg_confusion_rejected`, `openEnvelope_recipient_binding` |
| [Directory.lean](DeliverySpec/Directory.lean) | ディレクトリーサービス不変条件・存在オラクル非干渉 | `putManifest_seq_monotonic`, `reserved_prefix_rejects_self_asserted`, `vc_attested_cannot_takeover_other_did`, `deleteAlias_only_owner`, `blind_resolve_no_existence_oracle` |
| [Bcp.lean](DeliverySpec/Bcp.lean) | BCP マルチリレー配信・DTN 回収・スレッド状態マージ・Blob 容量/所有権 | `bcp_deliverable_if_one_relay_up`, `collectInbox_complete_under_outage`, `submission_after_clarification_is_resubmitted`, `accepted_is_terminal`, `clarification_after_resubmitted`, `mergeThreadSummary_idempotent`, `mergeThreadSummary_assoc`, `mergeThreadSummary_preserves_max_timestamp`, `addParticipant_preserves_cap`, `putBlob_exclusive_ownership`, `putBlob_preserves_quota`, `canDeleteBlob_authorized` |
| [Trace.lean](DeliverySpec/Trace.lean) | TOFU Vault 状態遷移・End-to-End 配送トレース精査・Tombstone/Drop/サブ鍵失効 | `tofu_did_immutable`, `tofu_seq_no_rollback`, `tofu_no_equivocation`, `e2e_survivable_delivery`, `e2e_confidentiality_recipient_isolation`, `e2e_ack_removes_from_up_relays`, `zombie_tombstone_at_most_once`, `drop_createOnly_preserves_existing`, `subkey_revocation_preserves_bucket` |
| [Concurrency.lean](DeliverySpec/Concurrency.lean) | アトミック遷移の並行インターリーブ不変条件および分割フェーズ TOCTOU 解析 | `concurrent_blob_quota_invariant`, `concurrent_thread_cap_invariant`, `concurrent_tofu_did_invariant`, `unguarded_toctou_can_violate_quota`, `cas_guarded_split_put_preserves_quota` |
| [Adversary.lean](DeliverySpec/Adversary.lean) | Dolev-Yao 能動的攻撃者モデル（なりすまし・取り違え防止） | `dolev_yao_no_impersonation`, `dolev_yao_no_misdelivery` |
| [Refinement.lean](DeliverySpec/Refinement.lean) | 時刻付きスレッド Lattice 収束・サブ鍵/継承・PoP JWT 境界・CC Blob 保護 | `statusJoin_idempotent`, `statusJoin_comm`, `statusJoin_assoc`, `statusJoin_accepted_absorbing`, `statusJoin_preserves_reclarification`, `expired_subkey_rejected`, `revoked_subkey_rejected`, `succession_requires_both_signatures`, `pop_jwt_no_replay`, `pop_jwt_bounded_lifetime`, `cc_unread_recipient_blob_preserved` |
| [DataPlaneAndAuthz.lean](DeliverySpec/DataPlaneAndAuthz.lean) | チャンク AEAD・Pull 検疫・OID4VP 認可・WebRTC シグナリング・リレー受付防御 | `empty_stream_rejected`, `chunk_reorder_rejected`, `chunk_reorder_anywhere_rejected`, `chunk_midstream_swap_rejected`, `truncated_stream_rejected`, `quarantine_blocks_unverified_autofetch`, `oid4vp_no_replay`, `oid4vp_no_cross_verifier_replay`, `oid4vp_requires_key_binding`, `webrtc_expired_signal_rejected`, `webrtc_cross_call_rejected`, `submit_envelope_hash_mismatch_rejected`, `notification_ssrf_blocked`, `notification_cap_enforced`, `fallback_blob_get_requires_authz`, `ws_query_token_forbidden` |
| [Delegation.lean](DeliverySpec/Delegation.lean) | AI エージェント代理委任・再委任縮小・Manifest 即時失効・主体非偽装・HITL 承認・ルート専用操作防御・監査チェーン改ざん検知・OID4VP 最小開示/法定ガード | `effectiveScopes_mem_iff`, `delegation_no_privilege_escalation`, `chain_attenuation_monotonic`, `delegation_revoked_by_manifest_seq`, `verifyEnvelopeActor_rejects_invalid_sig`, `verifyEnvelopeActor_rejects_missing_scope`, `agent_cannot_impersonate_principal`, `hitl_countersign_required_enforced`, `root_only_ops_reject_delegation`, `audit_chain_tamper_evident`, `oid4vp_individual_number_requires_signed_statutory_and_grant`, `oid4vp_no_excess_claim_disclosure`, `oid4vp_session_one_time_holder_bound` |
| [CustomStorage.lean](DeliverySpec/CustomStorage.lean) | 利用者別 S3 保存先の選択、容量、転送専用の認可、同一パート再試行 | `custom_selection_requires_owner`, `explicit_invalid_does_not_fallback`, `custom_limits_enforced`, `download_keeps_original_storage`, `part_grant_is_scoped`, `retry_cannot_replace_part`, `reservation_preserves_capacity`, `ciphertext_byte_count`, `empty_ciphertext_has_tag` |
| [SocialGraph.lean](DeliverySpec/SocialGraph.lean) | Pairwise DID スパム対策・Invite/Knock 確立＆複数回昇格・紹介署名検証・ロール限定鍵・高秘匿 Push 非共有・5 状態同期 Lattice＆LWW ミュート・Profile E 代理統合 | `invite_bounded_uses`, `invite_single_use_no_replay`, `invite_expired_rejected`, `anchor_bound_invite_requires_verified_anchor`, `endorsement_requires_active_introducer`, `endorsement_requires_valid_signature`, `multi_use_invite_upgrades_to_distinct_channel`, `knock_upgrade_binds_responder_to_target_anchor`, `knock_upgrade_binds_session_and_peer`, `sensitive_knock_rejects_self_asserted_target`, `endorsement_no_trust_escalation`, `role_restricted_thread_excludes_other_roles`, `high_privacy_tier_no_shared_push_endpoint`, `revoke_channel_isolates_blast_radius`, `terminated_channel_rejects_delivery`, `channelStatusJoin_idempotent`, `channelStatusJoin_comm`, `channelStatusJoin_assoc`, `channel_sync_revocation_wins`, `channel_sync_archived_cannot_reopen_to_active`, `mute_toggle_reversible_on_active`, `proxy_establish_requires_target_and_scope`, `delegate_cannot_perform_channel_root_op`, `principal_only_notification_excludes_delegate`, `removed_delegate_excluded_from_future_wraps` |
| [CryptoAgility.lean](DeliverySpec/CryptoAgility.lean) | 全層 4 段階ライフサイクル・ファミリー依存キルスイッチ・AES→Camellia フェイルオーバー・ES256 `verify-only` 予行演習・`TaggedDigest`・監査チェーンエポック遷移 | `selectBest_never_mints_restricted`, `selectBest_prefers_preferred`, `sha2_kill_switch_excludes_all_sha2_dependents`, `aes_kill_switch_selects_camellia`, `cascade_survives_single_family_break`, `es256_verify_only_fire_drill`, `tagged_digest_alg_confusion_rejected`, `audit_chain_epoch_transition_valid`, `audit_chain_epoch_transition_tamper_evident` |
| [KvsStateless.lean](DeliverySpec/KvsStateless.lean) | 5 クラウド共通 KVS 読み出し時 TTL 安全性・CAS 競合ロストアップデート防止・チャレンジ一回消費・境界カウンタ・Claim Check 参照整合性・バケット別 CC 重複排除・区切り文字認識 `Digest32` / TEE `report_data` 結合 | `kvGet_never_returns_expired`, `kvGet_invariant_under_physical_ttl_gc`, `kvPutIfAbsent_respects_liveness`, `kvCas_strictly_monotone_rev`, `kvCas_prevents_concurrent_lost_update`, `kvGetAndDelete_at_most_once`, `kvAtomicAddBounded_preserves_bounds`, `submitClaimCheck_preserves_invariant`, `submitClaimCheck_recovers_exact_payload`, `cc_envelope_same_id_distinct_buckets_no_collision`, `envelopeObjectKeyBytes_injective`, `tee_report_data_binds_issuer_and_nonce` |

## 検証コマンド

```sh
cd docs/formal/delivery
lake build
```


通知と ACK のモデルでは、許可リスト外の宛先とリダイレクトを拒否し、今回削除された封筒で受領者が一致するときだけ引渡証明の対象になることを示す。URL パーサー、DNS、発行者検証、永続ストレージの実装は別途テストする。
