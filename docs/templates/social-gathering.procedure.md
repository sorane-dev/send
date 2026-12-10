---
schema: sorane.procedure.template.v1
id: sample-social-gathering
version: "1.0.0"
title: 飲み会の参加登録
applicant_guide:
  overview: 飲み会に参加する方の人数を確認します。
  purpose: 人数の確認と、開催場所や集合時刻が変わった場合の連絡に使います。
  instructions: 氏名を入力してください。備考と連絡先電話番号は任意です。
  faq:
    - question: 電話番号は必須ですか？
      answer: 任意です。空欄のまま登録できます。
intake_fields:
  - id: full_name
    label: 氏名
    required: true
    input_hint: name
  - id: note
    label: 備考
    type: textarea
    input_help: 到着が遅れる場合や、幹事に伝えたいことがあれば記入してください。
  - id: contact_phone
    label: 連絡先電話番号（任意）
    input_hint: tel
    input_help: 会場や集合時刻の変更を電話で受け取りたい場合に記入してください。
    export_mask: omit
---

## 飲み会の参加登録

飲み会に参加する方の人数を確認します。氏名のみで登録できます。
