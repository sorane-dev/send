---
schema: sorane.procedure.template.v1
id: shelter-evacuee-bcp-v1
version: "1.0.0"
title: 避難所入所・要配慮・安否登録（BCP実務版）
category: disaster_bcp
legal_basis: 災害対策基本法 第49条の7・第86条の6
issuer_role: municipality_shelter_hq

applicant_guide:
  overview: 避難所の入所受付、物資配給、安否確認、および要配慮者支援のための登録です。
  purpose: 避難所の名簿作成、物資の適正配給、救護班による医療・福祉支援、および同意の範囲内での安否確認に使います。
  instructions: 氏名と避難区分を入力してください。持病・服薬等の欄は救護班（および災害対策本部復旧鍵）のみが復号できる暗号化で保護されます。
  contact: 避難所受付スタッフまたは災害対策本部にお声がけください。
  faq:
    - question: DV 等支援措置の対象ですが登録して大丈夫ですか？
      answer: 安否照会への公開同意で「支援措置（厳格非公開）」を選ぶと、外部からの安否照会リストから自動的に除外されます。
    - question: 持病や服薬のメモは一般の受付スタッフにも見えますか？
      answer: いいえ。救護班専用の鍵で暗号化されるため、一般の受付スタッフ端末やマスク済み CSV には表示されません。

intake_fields:
  - id: full_name
    label: 氏名
    type: text
    required: true
    dedup_key: true
    export_mask: none
    input_hint: name
  - id: kana
    label: フリガナ
    type: text
    required: false
    export_mask: none
  - id: birth_date
    label: 生年月日
    type: date
    required: false
    dedup_key: true
    export_mask: partial
  - id: pre_disaster_address
    label: 被災前住所
    type: text
    required: false
    dedup_key: true
    export_mask: partial
    input_help: 番地まで分かる範囲で記入してください（任意）。
  - id: shelter_type
    label: 避難区分
    type: select
    options: [避難所内, 車中泊, 在宅避難, 親戚宅, 福祉避難所]
    required: true
    export_mask: none
  - id: zone_or_room
    label: 区画・班
    type: text
    required: false
    export_mask: none
    input_help: 案内された区画や班があれば記入してください（例: 体育館 A班）。
  - id: household_size
    label: 世帯人数
    type: number
    required: false
    export_mask: none
  - id: contact_phone
    label: 連絡先電話番号（任意）
    type: text
    required: false
    export_mask: partial
    input_hint: tel
  - id: consent_safety_disclosure
    label: 安否照会への公開同意
    type: select
    options: [公開可, 非公開, 支援措置（厳格非公開）]
    required: true
    export_mask: none
    input_help: 外部・家族からの安否照会への回答可否を選びます。支援措置対象の方は「支援措置（厳格非公開）」を選択してください。
  - id: needs_assistance
    label: 要配慮事項あり
    type: boolean
    required: false
    export_mask: none
  - id: assistance_categories
    label: 要配慮内訳
    type: multiselect
    options: [乳幼児, 妊産婦, 要介護, 障がい, 食物アレルギー, 外国人, ペット同行]
    required: false
    export_mask: none
  - id: medical_notes
    label: 持病・服薬・医療配慮（救護班限定）
    type: textarea
    required: false
    sensitivity: restricted
    allowed_roles: [medical_officer]
    export_mask: omit
    input_help: 救護班・保健師の鍵で個別に暗号化されます。一般スタッフや外部には開示されません。

workflow:
  initial_status: pending
  issue_allowed_statuses: [active]
  auto_revoke_on_statuses: [checked_out, removed]
  require_hitl_for_issue: true
  allow_reinspection_supersede: false

credential:
  template_id: evacuee-pass-v1
  formats: [mso_mdoc, dc+sd-jwt]
  validity_days: 30
  mdoc:
    doctype: dev.sorane.evacuee.1
    namespace: dev.sorane.evacuee.1
  sd_jwt:
    vct: https://send.sorane.dev/vct/evacuee-pass/v1
  claims:
    - name: full_name
      source_field: full_name
      selective_disclosure: true
    - name: shelter_type
      source_field: shelter_type
      selective_disclosure: false
    - name: household_size
      source_field: household_size
      selective_disclosure: true
---

# 避難所入所・要配慮・安否登録（BCP 実務版）

災害発生時の避難所受付・在宅避難者把握・物資配給・保健医療連携を、通信途絶下（オフライン／避難所内ローカル Wi-Fi リレー）でも安全に継続するための実務テンプレートです。

## 主な保護機能
- **エンドツーエンド暗号化（E2EE）**: 入力内容は端末内で暗号化され、中継リレーやクラウド上に平文を残しません。
- **救護班限定暗号化（`medical_officer`）**: 持病・服薬等の要配慮メモは救護班鍵（および設定時は災害対策本部エスクロー鍵）のみに個別暗号化され、一般受付端末やマスク済み CSV には一切露出しません。
- **DV 等支援措置の厳格隔離**: 安否照会への公開同意で「支援措置（厳格非公開）」または「非公開」を選択した場合、安否照会用リストから自動的に除外されます。
- **スマホ非所持者対応**: 受付スタッフによる代理登録後、氏名等の個人情報を一切含まない署名付き受付票 QR（`EVAC1:`）を印刷手交し、物資配給の重複チェックインに利用できます。
