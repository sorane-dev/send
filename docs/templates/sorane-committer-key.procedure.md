---
schema: sorane.procedure.template.v1
id: sorane-committer-key-v1
version: "1.0.0"
title: Sorane コミッタ権限・リリース署名鍵の登録申請
category: oss_governance
issuer_role: sorane_release_security

applicant_guide:
  overview: 承認済みの Sorane Contributor 証明書（VC）を添付して、リポジトリのコミッタ権限やリリース署名鍵の登録を申請します。
  purpose: 対象リポジトリの保護ブランチ・署名検証・SLSA Build L3 リリース運用の公開鍵ピン登録に使います。
  instructions: ウォレットに保管された Sorane Contributor 証明書（VC）を添付すると、実名を再提出せずに参加資格と GitHub ハンドルを最小開示で証明できます。
  documents: Sorane Contributor 証明書（VC）および登録する公開鍵（秘密鍵は絶対に入力しないでください）
  contact: Sorane Project リリース・セキュリティ担当（https://github.com/sorane-dev/sorane）

intake_fields:
  - id: contributor_vc
    label: Sorane Contributor 証明書（VC）
    type: file
    required: true
    accept: [application/json, application/pdf]
    max_file_bytes: 262144
    input_help: ウォレット内の Contributor 証明書（VC）を最小開示で添付できます。
    accept_credentials:
      - label: Sorane Contributor 証明書（VC）
        formats: [dc+sd-jwt, mso_mdoc]
        vct: https://send.sorane.dev/vct/sorane-contributor/v1
        doctype: dev.sorane.contributor.1
        required_claims: [github_login, role]
        optional_claims: [admitted_at, target_repos]
  - id: github_handle
    label: GitHub アカウント名
    type: text
    required: true
    dedup_key: true
    input_help: "@ なしの GitHub ユーザー名を入力してください。"
  - id: target_repo
    label: 担当対象リポジトリ
    type: select
    options: [sorane, trust, pdf, xml, mark, typeset, send, faq, sites, mikaki, moji, docs]
    required: true
  - id: key_kind
    label: 登録する鍵の種類
    type: select
    options: [SSH (ed25519 / sk-ed25519), ML-DSA-87 / PQC リリース鍵, "did:jwk (soraneSend Anchor DID)"]
    required: true
  - id: signing_public_key
    label: 署名用公開鍵
    type: textarea
    required: true
    input_help: 公開鍵のみ貼り付けてください（秘密鍵は絶対に貼り付けないでください）。
  - id: justification
    label: 申請理由・実績メモ（任意）
    type: textarea
    required: false
    input_help: 対象リポジトリでの PR・レビュー実績や利用目的を記入してください（任意）。

review_fields:
  - id: key_fingerprint
    label: 検証済み公開鍵フィンガープリント
    type: text
    required: true
  - id: approved_scope
    label: 承認スコープ
    type: select
    options: [triage, maintainer, release_signer]
    required: true

workflow:
  initial_status: pending
  issue_allowed_statuses: [active]
  auto_revoke_on_statuses: [removed]
  require_hitl_for_issue: true
  allow_reinspection_supersede: false
---

# Sorane コミッタ権限・リリース署名鍵の登録申請

交付済みの `sorane-contributor-v1` VC をウォレットから最小開示で添付し、実名を再提出せずにコミッタ権限およびリリース署名鍵（SSH / ML-DSA-87 / `did:jwk`）の登録を申請するテンプレートです。
