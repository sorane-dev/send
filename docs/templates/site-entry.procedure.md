---
schema: sorane.procedure.template.v1
id: sample-site-entry
version: "1.0.0"
title: 入構申請（試用サンプル）
intake_fields:
  - id: applicant_name
    label: 申請者氏名
    required: true
  - id: training_name
    label: 受講した研修
    type: select
    options: [入構基礎研修, 更新研修]
    required: true
  - id: completion_date
    label: 修了年月日
    type: date
    required: true
  - id: record_number
    label: 研修記録の管理番号
review_fields:
  - id: staff_note
    label: 審査メモ
---

## 申請案内

入構研修を修了した人が使う架空の申請です。修了日と研修名を確認してください。
