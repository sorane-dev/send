---
schema: sorane.procedure.template.v1
id: child-allowance-claim-v1
version: "1.0.0"
title: 児童手当 認定請求・額改定・現況届（dCBOR/CDDL・XML互換版）
category: municipal_welfare
legal_basis: 児童手当法 第7条
issuer_role: municipal_welfare_office

identity_verification:
  required: false
  accepted_documents: [my_number_card, iso_mdl]
  require_identity_match: false
  statutory_basis:
    law: 児童手当法 第7条・行政手続における特定の個人を識別するための番号の利用等に関する法律 第16条
    purpose: 児童手当の認定請求・額改定・現況届における請求者本人確認および受給要件審査
  claims:
    - id: full_name
      doctype: org.iso.18013.5.1.mDL
      namespace: org.iso.18013.5.1
      element: family_name
      required: false
    - id: birth_date
      doctype: org.iso.18013.5.1.mDL
      namespace: org.iso.18013.5.1
      element: birth_date
      required: false
    - id: resident_address
      doctype: org.iso.18013.5.1.mDL
      namespace: org.iso.18013.5.1
      element: resident_address
      required: false

applicant_guide:
  overview: 児童手当（認定請求・額改定請求・現況届）を、標準 CDDL スキーマで検証された決定論的 CBOR（dCBOR）形式と互換 XML 形式で安全に提出できます。
  purpose: 児童手当の受給資格認定、支給額改定、および支給口座・監護状況の確認事務に利用します。
  instructions: 対象児童の明細や「大学生年代（監護相当・生計費の負担）」「別居監護」の有無に応じて必要な添付書類欄が表示されます。添付 XML は XXE 検査を経て無損失で格納され、振込口座と個人番号（マイナンバー）は担当権限者別の暗号ブロックへ分離されます。
  documents: 請求者および対象児童の情報、振込先口座情報、該当する場合は「監護相当・生計費の負担についての確認書」「別居監護申立書」（XML / dCBOR / PDF / 画像）、年金の加入証明書または VC。
  contact: 自治体 児童手当・子育て支援窓口

intake_fields:
  - id: application_kind
    label: 手続き区分
    type: select
    options: [initial_claim, amount_revision, current_status_report]
    required: true
    input_help: 新規・転入は initial_claim、増減額は amount_revision、現況届は current_status_report を選択してください。
  - id: full_name
    label: 請求者氏名（漢字・異体字そのまま）
    type: text
    required: true
    dedup_key: true
    from_id_claim: full_name
    input_hint: name
    input_help: IVS / MJ 文字などの異体字も正規化せずそのまま保持されます。
  - id: full_name_kana
    label: 請求者氏名（フリガナ）
    type: text
    required: true
  - id: birth_date
    label: 請求者生年月日
    type: date
    required: true
    dedup_key: true
    export_mask: partial
    from_id_claim: birth_date
  - id: resident_address
    label: 請求者住所
    type: text
    required: true
    export_mask: partial
    from_id_claim: resident_address
  - id: contact_phone
    label: 連絡先電話番号
    type: text
    required: true
    export_mask: partial
    input_hint: tel
  - id: pension_category
    label: 加入している公的年金制度
    type: select
    options: [national_pension, employees_pension, mutual_aid_national, mutual_aid_local, private_school_mutual_aid, other]
    required: true
  - id: eligible_children
    label: 支給対象児童（18歳年度末まで）
    type: repeatable_group
    max_items: 10
    required: false
    input_help: 養育・監護している対象児童を「追加」ボタンで行ごとに記入してください。
    subfields:
      - id: child_name
        label: 児童氏名
        type: text
        required: true
      - id: child_name_kana
        label: 児童フリガナ
        type: text
        required: false
      - id: child_birth_date
        label: 児童生年月日
        type: date
        required: true
      - id: relationship
        label: 続柄
        type: select
        options: [child, adopted_child, guardian_minor, other]
        required: true
      - id: cohabiting
        label: 同居区分
        type: select
        options: [cohabiting, separate]
        required: true
  - id: has_college_age_dependents
    label: 大学生年代（18歳年度末超〜22歳年度末）の監護相当・生計費負担対象の子がいますか
    type: boolean
    required: false
  - id: custody_expense_confirmation
    label: 監護相当・生計費の負担についての確認書
    type: file
    accept: [application/xml, text/xml, application/cbor, application/pdf, image/jpeg, image/png]
    storage_mode: inline
    max_file_bytes: 262144
    max_files: 2
    required: false
    input_help: XML（DTD/ENTITY 非対応・無損失格納）、dCBOR、PDF または画像で添付できます。
    visible_when:
      field: has_college_age_dependents
      equals: true
  - id: has_separate_residence_child
    label: 別居している対象児童がいますか
    type: boolean
    required: false
  - id: separate_custody_statement
    label: 別居監護申立書
    type: file
    accept: [application/xml, text/xml, application/cbor, application/pdf, image/jpeg, image/png]
    storage_mode: inline
    max_file_bytes: 262144
    max_files: 2
    required: false
    input_help: XML（ぴったりサービス等互換の無損失 XML）、dCBOR、PDF または画像で添付できます。
    visible_when:
      field: has_separate_residence_child
      equals: true
  - id: pension_proof
    label: 職場の年金加入証明書（VC または書類）
    type: file
    accept: [application/xml, text/xml, application/cbor, application/pdf, image/jpeg, image/png]
    storage_mode: inline
    max_file_bytes: 262144
    max_files: 2
    required: false
    input_help: ウォレットの年金加入証明 VC を最小開示で添付するか、XML / dCBOR / PDF / 画像で添付してください。
    accept_credentials:
      - label: 年金加入証明書（デジタル証明書 VC）
        formats: [dc+sd-jwt, mso_mdoc]
        vct: https://send.sorane.dev/vct/pension-enrollment/v1
        doctype: dev.sorane.pension-enrollment.1
        required_claims: [pension_system, employer_name]
        optional_claims: [insured_name, enrolled_since]
  - id: payout_bank_details
    label: 振込先金融機関・口座情報（会計担当限定）
    type: textarea
    required: false
    sensitivity: restricted
    allowed_roles: [welfare_finance_officer]
    export_mask: omit
    input_help: 銀行コード・支店コード・種別・口座番号・名義カナ（一般 dCBOR fields には格納されません）。
  - id: individual_number
    label: 請求者個人番号（マイナンバー・特定個人情報担当限定）
    type: text
    required: false
    sensitivity: restricted
    allowed_roles: [my_number_officer]
    export_mask: omit
    input_help: 番号法第16条に基づく特定個人情報。一般 dCBOR fields・AI プロンプト・CSV には含まれません。

review_fields:
  - id: decision_number
    label: 認定通知書 番号
    type: text
    required: true
  - id: issuing_municipality
    label: 発行自治体名
    type: text
    required: true
  - id: monthly_amount_jpy
    label: 支給月額（円）
    type: number
    required: true
  - id: decision_status
    label: 審査結果区分
    type: select
    options: [認定, 額改定承認, 現況確認済, 却下・要再確認]
    required: true

workflow:
  initial_status: pending
  issue_allowed_statuses: [active]
  auto_revoke_on_statuses: [checked_out, removed]
  require_hitl_for_issue: true
  allow_reinspection_supersede: false

credential:
  template_id: child-allowance-notice-v1
  formats: [dc+sd-jwt, mso_mdoc]
  validity_days: 365
  mdoc:
    doctype: dev.sorane.child-allowance-notice.1
    namespace: dev.sorane.child-allowance-notice.1
  sd_jwt:
    vct: https://send.sorane.dev/vct/child-allowance-notice/v1
  claims:
    - name: decision_number
      source_field: decision_number
      selective_disclosure: false
    - name: issuing_municipality
      source_field: issuing_municipality
      selective_disclosure: false
    - name: monthly_amount_jpy
      source_field: monthly_amount_jpy
      selective_disclosure: true
    - name: decision_status
      source_field: decision_status
      selective_disclosure: false
    - name: application_kind
      source_field: application_kind
      selective_disclosure: true
---

# 児童手当 認定請求・額改定・現況届（dCBOR/CDDL・XML互換版）

## 概要
本テンプレートは、児童手当法第 7 条に基づく認定請求・額改定請求・現況届を、`docs/schemas/application-payload-v1.cddl` および `docs/schemas/examples/child-allowance-v1.cddl` に準拠した **決定論的 CBOR（dCBOR / RFC 8949 §4.2）** で受け渡すための正式テンプレートです。

## 添付書類と XML 互換性
- **監護相当・生計費の負担についての確認書**・**別居監護申立書**は、既存自治体システム・ぴったりサービス等の XML（`application/xml` / `text/xml`）を XXE 検査（`<!DOCTYPE` / `<!ENTITY` 拒否）の上で無損失のまま dCBOR コンテナへ格納できます。
- **職場の年金加入証明書**は SD-JWT VC（`https://send.sorane.dev/vct/pension-enrollment/v1`）による最小開示提出と書類添付の両方に対応します。
- 受付詳細画面（`/app/`）および `scripts/application-payload-cli.mjs` から、`.cbor`（dCBOR）、署名付き `.cose`（COSE_Sign1）、`.cddl`（自動生成スキーマ）、互換 `.xml`（`urn:sorane:application:payload:v1`）を出力・検証できます。

## 特定個人情報（マイナンバー）・振込口座の保護
`payout_bank_details`（`welfare_finance_officer`）および `individual_number`（`my_number_officer`）は `sensitivity: restricted` として分離され、一般 `fields`・決定論的 CBOR 平文マップ・SD-JWT VC クレーム・CSV 出力には絶対に含まれません。
