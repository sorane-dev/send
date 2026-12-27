---
schema: sorane.procedure.template.v1
id: b2b-vendor-screening-v1
version: "1.0.0"
title: 取引先審査・反社/コンプラ申告・調達登録（B2B高機密版）
category: b2b_procurement
legal_basis: 犯罪収益移転防止法・暴排条例・消費税法（適格請求書）・下請法
issuer_role: procurement_compliance_office

applicant_guide:
  overview: 新規取引先の基本情報、反社会的勢力排除の誓約・実質的支配者（UBO）情報、および振込先口座・決算資料を 4 層役割分離暗号化で安全に提出できます。
  purpose: 取引先審査、コンプライアンス・反社チェック、適格請求書番号確認、および調達マスタ登録・年次再審査のために利用します。
  instructions: 一般調達情報・コンプラ/反社情報・財務/口座情報は別々の鍵で端末内暗号化され、それぞれの担当部門のみが復号できます。
  documents: 反社排除誓約書、登記事項証明書（履歴事項全部証明書）、必要に応じてセキュリティチェックシートおよび決算書（PDF）をご準備ください。
  contact: 補正や再審査の連絡は、提出元と同じブラウザの Send アカウント宛に暗号化メッセージで通知されます。

intake_fields:
  - id: company_name
    label: 商号（法人名）
    type: text
    required: true
    dedup_key: true
  - id: corporate_number
    label: 法人番号（13桁）
    type: text
    required: true
    dedup_key: true
    input_help: 国税庁指定の13桁の法人番号を入力してください。
  - id: representative_name
    label: 代表者氏名
    type: text
    required: true
    input_hint: name
  - id: headquarters_address
    label: 本店所在地
    type: text
    required: true
  - id: invoice_registered
    label: 適格請求書発行事業者の登録状況
    type: select
    options: [適格請求書発行事業者（登録済）, 免税事業者・未登録]
    required: true
  - id: invoice_registration_number
    label: 適格請求書登録番号（T+13桁）
    type: text
    required: true
    input_help: Tで始まる14文字（例 T1234567890123）を入力してください。
    visible_when:
      field: invoice_registered
      equals: 適格請求書発行事業者（登録済）
  - id: contact_department
    label: 窓口部署名
    type: text
    required: true
  - id: contact_name
    label: 窓口担当者氏名
    type: text
    required: true
    input_hint: name
  - id: contact_email
    label: 窓口メールアドレス
    type: text
    required: true
    export_mask: omit
  - id: subcontract_planned
    label: 再委託の予定
    type: select
    options: [なし, あり（再委託先あり）]
    required: true
  - id: subcontractors
    label: 再委託先一覧
    type: repeatable_group
    max_items: 10
    required: true
    visible_when:
      field: subcontract_planned
      equals: あり（再委託先あり）
    subfields:
      - id: sub_company_name
        label: 再委託先商号
        type: text
        required: true
      - id: sub_corporate_number
        label: 再委託先法人番号（13桁）
        type: text
        required: false
      - id: sub_scope
        label: 再委託業務内容
        type: text
        required: true
  - id: security_certifications
    label: 保有セキュリティ認証
    type: multiselect
    options: [ISO/IEC 27001 (ISMS), プライバシーマーク, SOC 2 Type II, 取得予定・なし]
    required: false
  - id: nda_agreed
    label: 秘密保持・反社排除条項への同意
    type: select
    options: [秘密保持および反社会的勢力排除条項に同意する]
    required: true
  - id: anti_social_pledge_signed
    label: 反社会的勢力排除の誓約（コンプラ限定）
    type: select
    options: [反社会的勢力に該当せず将来も関係しないことを誓約する]
    required: true
    sensitivity: restricted
    allowed_roles: [compliance_officer]
    export_mask: omit
  - id: anti_social_pledge_doc
    label: 反社排除誓約書（PDF・写真）
    type: file
    accept: [application/pdf, image/jpeg, image/png]
    storage_mode: blob
    max_file_bytes: 10485760
    max_files: 2
    required: true
    sensitivity: restricted
    allowed_roles: [compliance_officer]
    export_mask: omit
  - id: corporate_registry_doc
    label: 登記事項証明書（PDF・写真）
    type: file
    accept: [application/pdf, image/jpeg, image/png]
    storage_mode: blob
    max_file_bytes: 10485760
    max_files: 2
    required: true
    sensitivity: restricted
    allowed_roles: [compliance_officer]
    export_mask: omit
  - id: security_assessment_doc
    label: セキュリティ評価シート（任意）
    type: file
    accept: [application/pdf, image/jpeg, image/png]
    storage_mode: blob
    max_file_bytes: 20971520
    max_files: 3
    required: false
    sensitivity: restricted
    allowed_roles: [compliance_officer]
    export_mask: omit
  - id: beneficial_owners
    label: 実質的支配者（UBO）・役員申告（コンプラ限定）
    type: repeatable_group
    max_items: 10
    required: true
    sensitivity: restricted
    allowed_roles: [compliance_officer]
    export_mask: omit
    subfields:
      - id: ubo_name
        label: 氏名
        type: text
        required: true
      - id: ubo_birth_date
        label: 生年月日
        type: date
        required: true
      - id: ubo_ownership_pct
        label: 議決権保有比率（%）
        type: number
        required: true
      - id: ubo_nationality
        label: 国籍
        type: text
        required: false
      - id: ubo_role
        label: 区分
        type: select
        options: [代表取締役・役員, 大株主・実質的支配者]
        required: true
  - id: bank_name
    label: 振込先金融機関名（財務限定）
    type: text
    required: true
    sensitivity: restricted
    allowed_roles: [finance_officer]
    export_mask: omit
  - id: bank_branch_name
    label: 支店名（財務限定）
    type: text
    required: true
    sensitivity: restricted
    allowed_roles: [finance_officer]
    export_mask: omit
  - id: bank_account_type
    label: 口座種別（財務限定）
    type: select
    options: [普通, 当座]
    required: true
    sensitivity: restricted
    allowed_roles: [finance_officer]
    export_mask: omit
  - id: bank_account_number
    label: 口座番号（財務限定）
    type: text
    required: true
    sensitivity: restricted
    allowed_roles: [finance_officer]
    export_mask: omit
  - id: bank_account_holder_kana
    label: 口座名義（カナ・財務限定）
    type: text
    required: true
    sensitivity: restricted
    allowed_roles: [finance_officer]
    export_mask: omit
  - id: financial_statements_doc
    label: 決算資料（PDF・財務限定）
    type: file
    accept: [application/pdf]
    storage_mode: blob
    max_file_bytes: 20971520
    max_files: 3
    required: false
    sensitivity: restricted
    allowed_roles: [finance_officer]
    export_mask: omit

review_fields:
  - id: vendor_code
    label: 取引先コード
    type: text
    required: true
  - id: screening_outcome
    label: 反社・コンプラ審査結果
    type: select
    options: [クリア, 要追加審査（HITL）, 取引不可]
    required: true
  - id: risk_tier
    label: 取引先リスク区分
    type: select
    options: [標準, 重要委託先（情報資産取扱）, 要監視]
    required: true
  - id: next_review_date
    label: 次回年次再審査期日
    type: date
    required: true
  - id: compliance_approver_note
    label: コンプラ承認メモ
    type: textarea
    required: false
  - id: finance_approver_note
    label: 財務承認メモ
    type: textarea
    required: false

workflow:
  initial_status: pending
  issue_allowed_statuses: [active]
  auto_revoke_on_statuses: [checked_out, removed]
  require_hitl_for_issue: true
  allow_reinspection_supersede: true

credential:
  template_id: b2b-qualified-vendor-v1
  formats: [mso_mdoc, dc+sd-jwt]
  validity_days: 365
  mdoc:
    doctype: dev.sorane.qualified-vendor.1
    namespace: dev.sorane.qualified-vendor.1
  sd_jwt:
    vct: https://send.sorane.dev/vct/qualified-vendor/v1
  claims:
    - name: vendor_code
      source_field: vendor_code
      selective_disclosure: false
    - name: corporate_number
      source_field: corporate_number
      selective_disclosure: false
    - name: company_name
      source_field: company_name
      selective_disclosure: true
    - name: invoice_registration_number
      source_field: invoice_registration_number
      selective_disclosure: true
    - name: risk_tier
      source_field: risk_tier
      selective_disclosure: true
    - name: next_review_date
      source_field: next_review_date
      selective_disclosure: true
---

# 取引先審査・反社/コンプラ申告・調達登録（B2B高機密版）ガイド

## 概要
本テンプレートは、企業間の取引先新規登録・反社/コンプライアンス申告・適格請求書確認・年次再審査を **4 層の役割分離暗号化（E2EE）** と **2 名承認（職務分掌 / Four-Eyes）** で運用するための実務版定義です。

## 鍵分離と閲覧権限
- **一般調達情報（`general`）**: 商号・法人番号・適格請求書登録番号・窓口情報・再委託先など。調達担当（`procurement_staff`）が閲覧可能です。
- **コンプラ・反社情報（`compliance_officer`）**: 反社排除誓約書、登記事項証明書、セキュリティ評価シート、実質的支配者（UBO）情報。コンプラ審査鍵でのみ復号可能です。
- **財務・口座情報（`finance_officer`）**: 振込先口座および決算資料（PDF）。財務担当鍵でのみ復号可能です。
- **災害復旧エスクロー（`hq_escrow`）**: 役員管理の復旧鍵（任意構成）。

## 適格取引先 VC への非転記
発行される適格取引先 VC（`mso_mdoc` / `dc+sd-jwt`）には `vendor_code`・`corporate_number`・`company_name`・`invoice_registration_number`・`risk_tier`・`next_review_date` のみを投影し、銀行口座・決算資料・UBO 情報は一切含めません。

## 2 名承認・年次再審査・失効
コンプライアンス責任者と財務責任者の **異なる DID** による `COSE_Sign1` 承認署名（職務分掌）の検証を必須とし、次回再審査期日超過または取引終了時には VC 失効および監査チェーンへの記録を行います。
