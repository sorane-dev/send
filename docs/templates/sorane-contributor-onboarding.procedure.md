---
schema: sorane.procedure.template.v1
id: sorane-contributor-onboarding-v1
version: "1.0.0"
title: Sorane Project 参加登録・本人確認（GitHub 連携）
category: oss_governance
issuer_role: sorane_membership_office

identity_verification:
  required: true
  accepted_documents: [my_number_card, iso_mdl]
  require_identity_match: true
  claims:
    - id: full_name
      doctype: org.iso.18013.5.1.mDL
      namespace: org.iso.18013.5.1
      element: family_name
      required: true
    - id: birth_date
      doctype: org.iso.18013.5.1.mDL
      namespace: org.iso.18013.5.1
      element: birth_date
      required: true

applicant_guide:
  overview: Sorane Project へ参加・コントリビュートするための初回登録です。マイナンバーカード等の最小属性による本人確認と GitHub アカウントの申告を受け付けます。
  purpose: なりすまし防止のための本人確認と GitHub ハンドルの紐付け確認、および Sorane Contributor 証明書（VC）の発行に使います。12桁の個人番号は収集しません。
  instructions: 氏名・生年月日はウォレットから引き出せます。実名情報は本人確認担当鍵のみで暗号化され、公開の場や VC には GitHub ハンドルのみが出ます。
  documents: マイナンバーカードまたは OS ウォレット（氏名・生年月日の最小開示のみ。個人番号は不要）
  contact: Sorane Project 運営事務局（https://github.com/sorane-dev/sorane）
  faq:
    - question: マイナンバーカードの個人番号（12桁）は収集しますか？
      answer: いいえ。OSS 参加には番号法上の利用目的がないため、12桁の個人番号は一切要求・収集しません。氏名と生年月日の最小属性のみ確認します。
    - question: 実名が GitHub や公開リポジトリに表示されますか？
      answer: いいえ。氏名と生年月日は membership_officer 専用の鍵で個別に暗号化され、発行される Contributor VC にも GitHub ハンドルと承認ロールのみが含まれます。

intake_fields:
  - id: full_name
    label: 氏名（本人確認用・担当限定）
    type: text
    required: true
    sensitivity: restricted
    allowed_roles: [membership_officer]
    dedup_key: true
    export_mask: omit
    from_id_claim: full_name
    input_hint: name
    input_help: 本人確認担当（membership_officer）のみ復号可能な暗号化で保護されます。
  - id: birth_date
    label: 生年月日（本人確認用・担当限定）
    type: date
    required: true
    sensitivity: restricted
    allowed_roles: [membership_officer]
    dedup_key: true
    export_mask: omit
    from_id_claim: birth_date
    input_help: 本人確認担当（membership_officer）のみ復号可能な暗号化で保護されます。
  - id: github_handle
    label: GitHub アカウント名
    type: text
    required: true
    dedup_key: true
    export_mask: none
    input_help: "@ なしの GitHub ユーザー名を入力してください（例: octocat）。"
  - id: github_ownership_proof
    label: GitHub 所有証明（OAuth PKCE・任意）
    type: file
    required: false
    accept: [application/json]
    max_file_bytes: 262144
    input_help: チャット内の「GitHub で所有を確認する」から発行した idp_verified 署名を添付できます（トークンは保存・送信されません）。
    accept_credentials:
      - label: GitHub アカウント所有証明（idp_verified）
        formats: [dc+sd-jwt]
        vct: https://send.sorane.dev/vct/github-ownership/v1
        required_claims: [github_login, alias_key, trust_level]
        optional_claims: [github_user_id]
  - id: contribution_roles
    label: 希望する関わり方
    type: multiselect
    options: [コード・PR 貢献, ドキュメント・翻訳, セキュリティ検証・レビュー, 設計・ADR 議論, フォント・文字（moji）]
    required: true
    export_mask: none
  - id: target_repos
    label: 興味のあるリポジトリ
    type: multiselect
    options: [sorane, trust / pdf / xml, mark / typeset / font, send, faq / sites, mikaki / moji, docs]
    required: true
    export_mask: none
  - id: agree_license_cleanroom
    label: ライセンス・Clean-room 方針への同意
    type: boolean
    required: true
    input_help: Layer 0–2 の MIT OR Apache-2.0・Clean-room 方針および docs（AGPL-3.0-only）との一方向依存境界に同意しますか？
  - id: agree_sec_std
    label: セキュアコーディング基準への同意
    type: boolean
    required: true
    input_help: "SORANE-SEC-STD（unsafe 禁止・Strict-CSP・ゼロ innerHTML・最小権限）を遵守することに同意しますか？"
  - id: public_key_note
    label: 事前共有メモ・自己紹介（任意）
    type: textarea
    required: false
    input_help: 事前に共有したい SSH / ML-DSA 公開鍵や自己紹介があれば記入してください（任意）。

review_fields:
  - id: verified_github_login
    label: 確認済み GitHub ログイン名
    type: text
    required: true
  - id: admitted_role
    label: 承認ロール
    type: select
    options: [contributor, reviewer, committer]
    required: true
  - id: admitted_at
    label: 承認日
    type: date
    required: true

workflow:
  initial_status: pending
  issue_allowed_statuses: [active]
  auto_revoke_on_statuses: [removed]
  require_hitl_for_issue: true
  allow_reinspection_supersede: false

credential:
  template_id: sorane-contributor-v1
  formats: [dc+sd-jwt, mso_mdoc]
  validity_days: 365
  mdoc:
    doctype: dev.sorane.contributor.1
    namespace: dev.sorane.contributor.1
  sd_jwt:
    vct: https://send.sorane.dev/vct/sorane-contributor/v1
  claims:
    - name: github_login
      source_field: verified_github_login
      selective_disclosure: false
    - name: role
      source_field: admitted_role
      selective_disclosure: false
    - name: admitted_at
      source_field: admitted_at
      selective_disclosure: true
    - name: target_repos
      source_field: target_repos
      selective_disclosure: true
---

# Sorane Project 参加登録・本人確認（GitHub 連携）

Sorane Project へのコントリビュータ参加登録テンプレートです。マイナンバーカード等の最小属性（氏名・生年月日）のみで本人確認を行い、12桁の個人番号は収集しません。

## プライバシーと役割分離
- **個人番号の非収集**: 番号法上の利用目的がないため、個人番号は一切要求しません。
- **実名と公開ハンドルの分離**: 氏名・生年月日は `membership_officer` 鍵で個別に暗号化され、交付される `sorane-contributor-v1` VC には `github_login` と承認ロールのみが含まれます。
