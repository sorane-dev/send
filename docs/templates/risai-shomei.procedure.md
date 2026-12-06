---
schema: sorane.procedure.template.v1
id: risai-shomei-v1
version: "1.0.0"
title: 罹災証明書 交付申請・被害認定・証明書発行
category: disaster_relief
legal_basis: 災害対策基本法 第90条の2
issuer_role: municipality_disaster_office

identity_verification:
  required: true
  accepted_documents: [my_number_card, iso_mdl]
  require_identity_match: true
  statutory_basis:
    law: 災害対策基本法 第90条の2
    purpose: 住家被害に係る罹災証明書の交付申請における本人確認および世帯・住所照合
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
    - id: pre_disaster_address
      doctype: org.iso.18013.5.1.mDL
      namespace: org.iso.18013.5.1
      element: resident_address
      required: true

intake_fields:
  - id: full_name
    label: 申請者氏名（世帯主）
    type: text
    required: true
    dedup_key: true
    from_id_claim: full_name
  - id: birth_date
    label: 生年月日
    type: date
    required: true
    dedup_key: true
    export_mask: partial
    from_id_claim: birth_date
  - id: pre_disaster_address
    label: 被災住家の所在地
    type: text
    required: true
    dedup_key: true
    export_mask: partial
    from_id_claim: pre_disaster_address
  - id: disaster_name
    label: 災害名
    type: text
    required: true
  - id: disaster_date
    label: 被災日
    type: date
    required: true
  - id: contact_phone
    label: 連絡先電話番号
    type: text
    required: false
    export_mask: partial
  - id: damage_summary
    label: 被害状況の概要（自己申告・写真添付メモ）
    type: textarea
    required: false
  - id: evidence_photo_hash
    label: 被害状況写真の添付ハッシュ（任意）
    type: text
    required: false
  - id: special_circumstances
    label: 特別な配慮・調査立会いメモ（調査担当限定）
    type: textarea
    required: false
    sensitivity: restricted
    allowed_roles: [damage_inspector]
    export_mask: omit

review_fields:
  - id: damage_level
    label: 認定された被害の程度
    type: select
    options: [全壊, 大規模半壊, 中規模半壊, 半壊, 準半壊, 準半壊に至らない（一部損壊）]
    required: true
  - id: inspection_date
    label: 被害認定調査日
    type: date
    required: true
  - id: certificate_no
    label: 罹災証明書 交付番号
    type: text
    required: true
  - id: issuing_municipality
    label: 発行自治体（市町村長）
    type: text
    required: true

workflow:
  initial_status: pending
  issue_allowed_statuses: [active]
  auto_revoke_on_statuses: [checked_out, removed]
  require_hitl_for_issue: true
  allow_reinspection_supersede: true

credential:
  template_id: risai-certificate-v1
  formats: [mso_mdoc, dc+sd-jwt]
  validity_days: 1095
  mdoc:
    doctype: dev.sorane.disaster-certificate.1
    namespace: dev.sorane.disaster-certificate.1
  sd_jwt:
    vct: https://send.sorane.dev/vct/disaster-certificate/v1
  claims:
    - name: certificate_no
      source_field: certificate_no
      selective_disclosure: false
    - name: issuing_municipality
      source_field: issuing_municipality
      selective_disclosure: false
    - name: disaster_name
      source_field: disaster_name
      selective_disclosure: true
    - name: disaster_date
      source_field: disaster_date
      selective_disclosure: true
    - name: damage_level
      source_field: damage_level
      selective_disclosure: true
    - name: inspection_date
      source_field: inspection_date
      selective_disclosure: true
    - name: holder_name
      source_field: full_name
      selective_disclosure: true
    - name: dwelling_address
      source_field: pre_disaster_address
      selective_disclosure: true
---

# 罹災証明書（りさいしょうめいしょ）交付申請ガイド

## 制度の概要
罹災証明書は、災害対策基本法第 90 条の 2 に基づき、地震・水害・台風などの災害によって**住家（現に居住している建物）**が被害を受けた場合、市町村長が被害認定調査を行って被害の程度を公的に証明する書類です。

被災者生活再建支援金、応急仮設住宅の入居、住宅の応急修理、義援金の配分、税・保険料の減免、金融機関の融資手続きなどに利用できます。

## 罹災証明書と被災証明書の違い
- **罹災証明書**: **住家（住まい）**の被害程度（全壊〜一部損壊）を証明するもの。
- **被災証明書**: 住家以外（カーポート・倉庫・車両・家財など）や、断水・停電・避難事実など「被災した事実」を証明するもの。

## 被害の程度（6 区分）
1. **全壊**: 住家が滅失、または損壊が著しく補修して元通りに再使用することが困難な状態（損害割合 50% 以上等）
2. **大規模半壊**: 居住する住家が半壊し、構造耐力上主要な部分の補修を含む大規模な補修を行わなければ居住が困難な状態（40% 以上 50% 未満）
3. **中規模半壊**: 居住する住家が半壊し、居室の壁・床または天井のいずれかの室内に面する部分の過半の補修を含む相当規模の補修が必要な状態（30% 以上 40% 未満）
4. **半壊**: 住家がその居住のための基本的機能の一部を喪失した状態（20% 以上 30% 未満）
5. **準半壊**: 半壊には至らないが、住家が損壊し補修しなければ居住が困難な状態（10% 以上 20% 未満）
6. **準半壊に至らない（一部損壊）**: 損害割合 10% 未満

## 申請の流れ（soraneSend ワークフロー）
1. **本人確認・身分証読取**: マイナンバーカードまたは運転免許証（mDL）を読み取り、氏名・生年月日・被災住家所在地を自動入力・証明添付します。
2. **申請入力・写真添付**: 災害名・被災日・被害状況の概要を入力し、可能であれば片付け前の被害状況写真を添付して暗号化送信します。
3. **受理・被害認定調査**: 自治体担当者が申請を受理し、現地調査または自己判定方式（写真確認）により被害の程度を認定します。
4. **デジタル罹災証明書（mdoc / SD-JWT VC）の発行**: 認定結果に基づき、選択的開示に対応した証明書 VC を E2EE チャネルまたは OID4VCI で交付します。支援金や通信料減免の申請時には「災害名」と「被害の程度」だけを選択的開示して提出できます。
5. **再調査（被害程度の変更）**: 認定結果に不服がある場合や追加被害が判明した場合は再調査を申請できます。再認定時は旧証明書 VC が Status List で自動失効され、新しい証明書 VC が再発行されます。
