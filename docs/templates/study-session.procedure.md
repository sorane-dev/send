---
schema: sorane.procedure.template.v1
id: sample-study-session
version: "1.0.0"
title: 勉強会の参加登録
applicant_guide:
  overview: 勉強会への参加を受け付けます。
  purpose: 参加者の把握と、開催日時・会場に変更があった場合の連絡に使います。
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
    input_help: 関心のあるテーマや当日の質問があれば記入してください。
  - id: contact_phone
    label: 連絡先電話番号（任意）
    input_hint: tel
    input_help: 日時・会場の変更を電話で受け取りたい場合に記入してください。
    export_mask: omit
---

## 勉強会の参加登録

勉強会への参加を受け付けます。氏名のみで登録できます。
