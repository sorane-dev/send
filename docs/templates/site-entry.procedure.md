---
schema: sorane.procedure.template.v1
id: sample-site-entry
version: "1.0.0"
title: 入構申請（試用サンプル）
applicant_guide:
  overview: 入構研修を修了した方が申請できます。
  documents: お手元の修了記録で、研修名と修了年月日を確認してください。
  deadline: 試用サンプルでは、入構予定日の前日までに申請してください。
intake_fields:
  - id: applicant_name
    label: 申請者氏名
    required: true
    input_help: 研修の修了記録に記載されている氏名を入力してください。
  - id: training_name
    label: 受講した研修
    type: select
    options: [入構基礎研修, 更新研修]
    required: true
  - id: completion_date
    label: 修了年月日
    type: date
    required: true
    input_help: 修了記録に記載されている日付を入力してください。
  - id: record_number
    label: 研修記録の管理番号
review_fields:
  - id: staff_note
    label: 審査メモ
---

## 申請案内

入構研修を修了した人が使う架空の申請です。修了日と研修名を確認してください。
