---
schema: sorane.procedure.template.v1
id: risai-shomei-field-v2
version: "2.0.0"
title: 罹災証明書 交付申請・被害認定・再調査（実務版）
category: disaster_relief
legal_basis: 災害対策基本法 第90条の2
issuer_role: municipality_disaster_office

identity_verification:
  required: true
  accepted_documents: [my_number_card, iso_mdl]
  require_identity_match: true
  statutory_basis:
    law: 災害対策基本法 第90条の2
    purpose: 住家被害に係る罹災証明書の交付申請における本人確認および住基台帳・世帯照合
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

applicant_guide:
  overview: 被災した住家の世帯主、同一世帯員、または委任を受けた代理人が罹災証明書の交付を申請できます。
  purpose: 住家の被害程度を公的に証明する罹災証明書の発行申請を受け付けます。添付写真や委任状は端末内で暗号化してから送信します。
  instructions: 申請者区分や被害認定の希望方式を選ぶと、必要な入力欄（委任状・被害写真）が自動で表示されます。
  documents: マイナンバーカード等の本人確認書類、自己判定方式の場合は被害状況写真（最大6枚）、代理申請の場合は委任状をご用意ください。

intake_fields:
  - id: applicant_type
    label: 申請者の区分
    type: select
    options: [本人（世帯主）, 同一世帯員, 代理人（委任状あり）]
    required: true
  - id: proxy_name
    label: 代理人氏名
    type: text
    required: true
    input_hint: name
    input_help: 代理人が申請する場合は代理人のフルネームを入力してください。
    visible_when:
      field: applicant_type
      equals: 代理人（委任状あり）
  - id: proxy_power_of_attorney
    label: 委任状（写真またはPDF）
    type: file
    accept: [image/jpeg, image/png, application/pdf]
    storage_mode: blob
    max_file_bytes: 5242880
    max_files: 2
    required: true
    input_help: 世帯主の署名または記名押印がある委任状を添付してください（1ファイル最大5MB・最大2ファイル）。
    visible_when:
      field: applicant_type
      equals: 代理人（委任状あり）
  - id: full_name
    label: 被災世帯主の氏名
    type: text
    required: true
    dedup_key: true
    from_id_claim: full_name
    input_hint: name
  - id: former_name
    label: 旧姓（該当する場合のみ）
    type: text
    required: false
  - id: full_name_kana
    label: フリガナ（全角カタカナ）
    type: text
    required: false
  - id: birth_date
    label: 世帯主の生年月日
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
    input_help: 例 令和8年能登半島地震・台風第10号など
  - id: disaster_date
    label: 被災日
    type: date
    required: true
  - id: contact_phone
    label: 連絡先電話番号
    type: text
    required: false
    export_mask: partial
    input_hint: tel
  - id: assessment_method
    label: 被害認定の希望方式
    type: select
    options: [現地調査を希望, 自己判定方式（一部損壊・写真提出）]
    required: true
    input_help: 明らかに一部損壊（準半壊に至らない）で早期交付を希望する場合は「自己判定方式」を選択し写真を添付してください。
  - id: damage_photos
    label: 被害状況写真（外観・浸水・損壊箇所）
    type: file
    accept: [image/jpeg, image/png, image/webp]
    storage_mode: blob
    max_file_bytes: 10485760
    max_files: 6
    required: true
    input_help: 建物全景・損壊箇所のアップなど最大6枚（1枚最大10MB）まで添付できます。端末内でAES-256-GCM暗号化して送信します。
    visible_when:
      field: assessment_method
      equals: 自己判定方式（一部損壊・写真提出）
  - id: damage_summary
    label: 被害状況の概要
    type: textarea
    required: false
    input_help: 屋根瓦の落下、外壁のひび割れ、床上浸水高さなど具体的な状況を記入してください。
  - id: household_members
    label: 同居世帯員の構成（世帯主以外）
    type: repeatable_group
    max_items: 12
    required: false
    input_help: 被災日時点で同一世帯だったご家族を「追加」ボタンで行ごとに記入してください。
    subfields:
      - id: member_name
        label: 世帯員氏名
        type: text
        required: true
      - id: relationship
        label: 世帯主との続柄
        type: select
        options: [配偶者, 子, 父・母, 祖父母, その他同居親族]
        required: true
      - id: member_birth_date
        label: 生年月日
        type: date
        required: false
  - id: special_circumstances
    label: 立会い時の配慮事項・要支援情報（調査担当限定）
    type: textarea
    required: false
    sensitivity: restricted
    allowed_roles: [damage_inspector]
    export_mask: omit

review_fields:
  - id: resident_id
    label: 住基宛名番号（LGWAN照合結果）
    type: text
    required: false
    export_mask: partial
  - id: damage_level
    label: 認定された被害の程度
    type: select
    options: [全壊, 大規模半壊, 中規模半壊, 半壊, 準半壊, 準半壊に至らない（一部損壊）]
    required: true
  - id: inspection_round
    label: 調査区分
    type: select
    options: [一次調査, 二次調査（再調査）]
    required: true
  - id: reinspection_reason
    label: 再調査の理由・変更根拠
    type: textarea
    required: true
    visible_when:
      field: inspection_round
      equals: 二次調査（再調査）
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

# 罹災証明書 交付申請・被害認定・再調査（実務版）ガイド

## 概要
本テンプレートは、災害対策基本法第 90 条の 2 に基づく罹災証明書の交付申請を、**条件分岐フォーム（代理申請・自己判定方式）**、**世帯員リストの繰り返し入力**、**最大 6 枚・1 枚最大 10MB の E2EE 暗号化被害写真添付（Claim Check Blob）**、**オフライン LGWAN 住基台帳照合**、および**二次調査（再調査）による旧 VC 失効＋再発行**まで一貫して運用するための実務版定義です。

## 被害写真の撮影ポイント（自己判定方式）
- 建物全体が写る写真（東西南北など 2〜4 方向）
- 屋根・外壁・基礎の破損や、浸水深が分かる写真（メジャー等を添えると判定がスムーズです）
- 写真は端末内で AES-256-GCM により暗号化された後にアップロードされ、リレーサーバーやストレージ管理者は写真を閲覧できません。

## 再調査（二次調査）について
一次調査の被害認定結果に疑義がある場合は、自治体窓口または返信チャネル経由で再調査を申請できます。再調査で被害の程度が変更された場合、旧罹災証明 VC は Status List 上で自動的に失効マーク（`superseded_by_reinspection`）され、新しい被害程度が記載された VC が再発行されます。
