---
schema: sorane.procedure.template.v1
id: sample-shelter-registration
version: "1.0.0"
title: 避難所登録
applicant_guide:
  overview: 避難所に到着した方の登録です。
  purpose: 避難所の受付と、必要に応じた支援の連絡に使います。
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
    input_help: 受付スタッフに伝えたいことがあれば記入してください。
  - id: contact_phone
    label: 連絡先電話番号（任意）
    input_hint: tel
    input_help: 受付や支援に関する連絡を受けられる番号があれば記入してください。
    export_mask: omit
---

## 避難所登録

避難所に到着した方の登録です。氏名のみで登録できます。
