---
schema: sorane.procedure.template.v1
id: disaster-relief-benefit-v1
version: "1.0.0"
title: 被災者支援・減免申請（罹災証明 VC 再利用対応）
category: municipal_disaster_relief
issuer_role: municipal_relief_desk

identity_verification:
  required: false
  accepted_documents: [my_number_card, iso_mdl]
  require_identity_match: false
  statutory_basis:
    law: 被災者生活再建支援法・自治体減免条例
    purpose: 被災者支援・減免申請における申請者基本情報の確認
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
    - id: pre_disaster_address
      doctype: org.iso.18013.5.1.mDL
      namespace: org.iso.18013.5.1
      element: resident_address
      required: false

applicant_guide:
  overview: 交付済みの罹災証明書（デジタル証明書 VC または紙の写し）を添付して、被災者生活再建支援金・減免措置の申請を行います。
  purpose: 被害区分に応じた被災者支援金・税・使用料減免の審査および振込手続きに使用します。
  instructions: 端末内ウォレットに交付済みの罹災証明 VC がある場合は、必要な項目だけを最小開示で添付できます。紙の罹災証明書をお持ちの方は写真または PDF で添付してください。
  documents: 罹災証明書（デジタル証明書 VC または写真・PDF）
  contact: 自治体 被災者支援窓口

intake_fields:
  - id: full_name
    label: 申請者氏名
    type: text
    required: true
    dedup_key: true
    from_id_claim: full_name
    input_help: 世帯主または申請者の氏名を入力してください。
  - id: birth_date
    label: 生年月日
    type: date
    required: false
    from_id_claim: birth_date
  - id: pre_disaster_address
    label: 被災住家の所在地
    type: text
    required: true
    from_id_claim: pre_disaster_address
  - id: contact_phone
    label: 連絡先電話番号
    type: text
    required: true
  - id: disaster_certificate
    label: 罹災証明書
    type: file
    required: true
    accept: [application/pdf, image/jpeg, image/png]
    storage_mode: blob
    max_file_bytes: 5242880
    input_help: ウォレットに保管された罹災証明 VC を最小開示で添付するか、紙の証明書の写真・PDF を添付してください。
    accept_credentials:
      - label: 罹災証明書（デジタル証明書）
        formats: [dc+sd-jwt, mso_mdoc]
        vct: https://send.sorane.dev/vct/disaster-certificate/v1
        doctype: dev.sorane.disaster-certificate.1
        required_claims: [certificate_no, issuing_municipality, damage_level]
        optional_claims: [disaster_name, disaster_date, holder_name, dwelling_address]
  - id: relief_programs
    label: 希望する支援・減免メニュー
    type: multiselect
    required: true
    options: [被災者生活再建支援金, 住民税・固定資産税の減免, 水道・下水道料金の減免, 災害見舞金]
  - id: remarks
    label: 補足・振込希望などの連絡事項（任意）
    type: textarea
    required: false

review_fields:
  - id: relief_decision
    label: 支援・減免判定
    type: select
    options: [支給・減免承認, 要追加確認, 非該当]
    required: true
  - id: relief_amount_jpy
    label: 決定支給額（円・任意）
    type: number
    required: false

workflow:
  initial_status: pending
  issue_allowed_statuses: [active]
  auto_revoke_on_statuses: [removed]
  require_hitl_for_issue: true
  allow_reinspection_supersede: false
---

# 被災者支援・減免申請（罹災証明 VC 再利用対応）

交付済みの `risai-certificate-v1`（`https://send.sorane.dev/vct/disaster-certificate/v1`）を端末内ウォレットから `accept_credentials` 経由で最小開示添付し、再入力や紙の写し提出を減らす被災者支援・減免申請の正式手続きテンプレートです。
