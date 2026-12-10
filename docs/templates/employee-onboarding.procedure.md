---
schema: sorane.procedure.template.v1
id: sample-employee-onboarding
version: "1.0.0"
title: 入社時届出（試用サンプル）
applicant_guide:
  overview: 入社手続きの試用サンプルです。架空の情報を入力してください。
  purpose: 入社準備と、必要な追加手続きの案内に使います。
  documents: 指定された場合に、通勤経路の合成PDFを添付してください。
  deadline: 勤務先の案内に従ってください。
  contact: 補正連絡には同じブラウザのSendアカウントが必要です。
intake_fields:
  - id: employee_name
    label: 氏名
    required: true
  - id: name_kana
    label: 氏名（フリガナ）
  - id: start_date
    label: 入社予定日
    type: date
    required: true
  - id: contact_email
    label: 入社前の連絡用メール
    required: true
    export_mask: omit
  - id: commute
    label: 通勤費の申請予定
    type: select
    required: true
    options: [申請する, 申請しない, 未定]
  - id: commute_document
    label: 通勤経路の資料
    type: file
    accept: [application/pdf]
    max_file_bytes: 262144
    export_mask: omit
    input_help: 通勤費を申請し、資料を指定された場合に添付してください。
  - id: benefits_guidance
    label: 扶養の手続きの案内
    type: select
    options: [案内を希望する, 案内は不要, 未定]
---

## 入社前に確認すること

氏名、入社予定日、入社前の連絡先を確認します。勤務先の案内に従い、通勤費を申請する方だけが指定された資料を提出します。扶養の手続きは案内希望だけを確認します。

現住所、緊急連絡先、給与振込先、扶養親族の詳細、身分証明書、個人番号は、勤務先が用途に応じて指定する手続きで扱います。

補正を受け取るには、送信前に同じブラウザで Send アカウントを作成し、確認画面で返信先を確認してください。
