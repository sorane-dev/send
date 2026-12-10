---
schema: sorane.procedure.template.v1
id: sample-employee-onboarding
version: "2.0.0"
title: 入社時届出（試用サンプル）
applicant_guide:
  overview: 架空の情報で入社届を試せます。
  purpose: 入社準備と、必要な追加手続きの案内に使います。
  contact: 補正連絡には同じブラウザのSendアカウントが必要です。
intake_fields:
  - id: full_name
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
  - id: commute_route
    label: 通勤経路
    input_help: 申請する方は、出発駅・乗換駅・到着駅を順に入力してください。
  - id: commute_fare_yen
    label: 片道運賃（円）
    type: number
    input_help: 申請する方は、片道分を円で入力してください。
  - id: benefits_guidance
    label: 扶養の手続きの案内
    type: select
    options: [案内を希望する, 案内は不要, 未定]
---

## 入社前に確認すること

氏名、入社予定日、入社前の連絡先を確認します。通勤費を申請する方は経路と片道運賃を入力します。扶養の手続きは案内希望だけを確認します。

現住所、緊急連絡先、給与振込先、扶養親族の詳細、身分証明書、個人番号は、勤務先が用途に応じて指定する手続きで扱います。

補正を受け取るには、送信前に同じブラウザで Send アカウントを作成し、確認画面で返信先を確認してください。
