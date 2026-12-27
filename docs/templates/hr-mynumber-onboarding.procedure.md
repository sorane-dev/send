---
schema: sorane.procedure.template.v1
id: hr-mynumber-onboarding-v1
version: "1.0.0"
title: 入社手続き・マイナンバー収集申請（特定個人情報分離版）
category: hr_onboarding
legal_basis: 番号法第9条・第14条・第16条（源泉徴収票・社会保険・雇用保険届出事務）
issuer_role: hr_mynumber_officer

identity_verification:
  required: true
  accepted_documents: [my_number_card, iso_mdl]
  require_identity_match: true
  statutory_basis:
    law: 行政手続における特定の個人を識別するための番号の利用等に関する法律 第16条
    purpose: 入社時の本人確認および源泉徴収票・社会保険・雇用保険届出事務のための特定個人情報収集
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
    - id: resident_address
      doctype: org.iso.18013.5.1.mDL
      namespace: org.iso.18013.5.1
      element: resident_address
      required: true

applicant_guide:
  overview: 入社に伴う基本情報、給与振込口座、および個人番号（マイナンバー）・扶養親族の個人番号を役割分離暗号化して安全に提出できます。
  purpose: 源泉徴収票作成、扶養控除等申告書、住民税特別徴収、雇用保険および健康保険・厚生年金保険の法定届出事務にのみ利用します。
  instructions: 一般人事情報・給与口座情報・個人番号は別々の鍵で端末内暗号化され、それぞれの担当権限者のみが復号できます。
  documents: 番号確認書類（マイナンバーカード裏面・通知カード等）、身元確認書類（運転免許証・マイナンバーカード表面等）、該当する方は在留カードをご準備ください。
  contact: 再提出や補正が必要な場合は、同じブラウザの Send アカウント宛に暗号化メッセージで連絡します。

intake_fields:
  - id: full_name
    label: 氏名
    type: text
    required: true
    dedup_key: true
    from_id_claim: full_name
    input_hint: name
  - id: name_kana
    label: 氏名（フリガナ）
    type: text
    required: false
  - id: birth_date
    label: 生年月日
    type: date
    required: true
    dedup_key: true
    export_mask: partial
    from_id_claim: birth_date
  - id: resident_address
    label: 現住所（住民票住所）
    type: text
    required: true
    export_mask: partial
    from_id_claim: resident_address
  - id: hire_date
    label: 入社予定日
    type: date
    required: true
  - id: employment_type
    label: 雇用区分
    type: select
    options: [正社員, 契約社員, パート・アルバイト, 役員]
    required: true
  - id: commute_method
    label: 通勤方法
    type: select
    options: [公共交通機関, 自家用車・バイク, 徒歩・自転車, フルリモート]
    required: true
  - id: commute_route
    label: 通勤経路（最寄駅・乗換駅）
    type: text
    required: true
    input_help: 出発駅・乗換駅・到着駅を順に記入してください。
    visible_when:
      field: commute_method
      equals: 公共交通機関
  - id: commute_fare_yen
    label: 片道運賃（円）
    type: number
    required: true
    visible_when:
      field: commute_method
      equals: 公共交通機関
  - id: has_dependents
    label: 税法上の扶養親族の有無
    type: select
    options: [なし, あり]
    required: true
  - id: foreign_national
    label: 在留カードの所持区分
    type: select
    options: [該当しない, 該当する（在留カード所持）]
    required: true
  - id: bank_name
    label: 振込先金融機関名
    type: text
    required: true
    sensitivity: restricted
    allowed_roles: [payroll_officer]
    export_mask: omit
  - id: bank_branch_name
    label: 支店名
    type: text
    required: true
    sensitivity: restricted
    allowed_roles: [payroll_officer]
    export_mask: omit
  - id: bank_account_type
    label: 口座種別
    type: select
    options: [普通, 当座]
    required: true
    sensitivity: restricted
    allowed_roles: [payroll_officer]
    export_mask: omit
  - id: bank_account_number
    label: 口座番号
    type: text
    required: true
    sensitivity: restricted
    allowed_roles: [payroll_officer]
    export_mask: omit
  - id: bank_account_holder_kana
    label: 口座名義（カナ）
    type: text
    required: true
    sensitivity: restricted
    allowed_roles: [payroll_officer]
    export_mask: omit
  - id: individual_number
    label: 個人番号（マイナンバー・12桁）
    type: text
    required: true
    sensitivity: restricted
    allowed_roles: [my_number_officer]
    export_mask: omit
    input_help: ハイフンなし12桁の数字で入力してください（特定個人情報担当のみ復号可）。
  - id: number_verification_doc
    label: 番号確認書類（写真またはPDF）
    type: file
    accept: [image/jpeg, image/png, application/pdf]
    storage_mode: blob
    max_file_bytes: 10485760
    max_files: 2
    required: true
    sensitivity: restricted
    allowed_roles: [my_number_officer]
    export_mask: omit
    input_help: マイナンバーカード裏面等を添付してください（最大2ファイル・10MB）。
  - id: identity_verification_doc
    label: 身元確認書類（写真またはPDF）
    type: file
    accept: [image/jpeg, image/png, application/pdf]
    storage_mode: blob
    max_file_bytes: 10485760
    max_files: 2
    required: true
    sensitivity: restricted
    allowed_roles: [my_number_officer]
    export_mask: omit
    input_help: マイナンバーカード表面・運転免許証等を添付してください（最大2ファイル・10MB）。
  - id: residence_card_doc
    label: 在留カード（両面の写真またはPDF）
    type: file
    accept: [image/jpeg, image/png, application/pdf]
    storage_mode: blob
    max_file_bytes: 10485760
    max_files: 2
    required: true
    sensitivity: restricted
    allowed_roles: [my_number_officer]
    export_mask: omit
    visible_when:
      field: foreign_national
      equals: 該当する（在留カード所持）
  - id: dependents_my_numbers
    label: 扶養親族情報・個人番号（特定個人情報担当限定）
    type: repeatable_group
    max_items: 10
    required: true
    sensitivity: restricted
    allowed_roles: [my_number_officer]
    export_mask: omit
    visible_when:
      field: has_dependents
      equals: あり
    subfields:
      - id: dep_name
        label: 扶養親族の氏名
        type: text
        required: true
      - id: dep_relationship
        label: 続柄
        type: select
        options: [配偶者, 子, 父母, その他親族]
        required: true
      - id: dep_birth_date
        label: 生年月日
        type: date
        required: true
      - id: dep_individual_number
        label: 扶養親族の個人番号（12桁）
        type: text
        required: true
      - id: dep_cohabitation
        label: 同居区分
        type: select
        options: [同居, 別居]
        required: true

review_fields:
  - id: employee_no
    label: 社員番号
    type: text
    required: true
  - id: department
    label: 配属部署
    type: text
    required: true
  - id: job_title
    label: 役職
    type: text
    required: false
  - id: mynumber_verification_status
    label: 番号・本人確認ステータス
    type: select
    options: [未確認, 本人確認・番号確認済, 再提出依頼中]
    required: true
  - id: termination_date
    label: 退職日（法定保存期間の起算用）
    type: date
    required: false
  - id: statutory_purposes
    label: 利用目的（法定保存期間算定用）
    type: multiselect
    options: [源泉徴収票作成, 健康保険・厚生年金届出, 雇用保険届出, 住民税特別徴収, 扶養控除等申告書]
    required: false

workflow:
  initial_status: pending
  issue_allowed_statuses: [active]
  auto_revoke_on_statuses: [checked_out, removed]
  require_hitl_for_issue: true
  allow_reinspection_supersede: true

credential:
  template_id: hr-employee-id-v1
  formats: [mso_mdoc, dc+sd-jwt]
  validity_days: 365
  mdoc:
    doctype: dev.sorane.employee.1
    namespace: dev.sorane.employee.1
  sd_jwt:
    vct: https://send.sorane.dev/vct/employee-id/v1
  claims:
    - name: employee_no
      source_field: employee_no
      selective_disclosure: false
    - name: full_name
      source_field: full_name
      selective_disclosure: true
    - name: department
      source_field: department
      selective_disclosure: true
    - name: job_title
      source_field: job_title
      selective_disclosure: true
    - name: hire_date
      source_field: hire_date
      selective_disclosure: true
---

# 入社手続き・マイナンバー収集申請（特定個人情報分離版）ガイド

## 概要
本テンプレートは、企業の人事・労務部門が入社時の基本情報、給与振込口座情報、および特定個人情報（個人番号・確認書類・扶養親族の個人番号）を **3 層の役割分離暗号化（E2EE）** により収集・管理するための実務版定義です。

## 鍵分離と閲覧権限
- **一般人事情報（`general`）**: 氏名・入社日・雇用区分・通勤経路など。一般人事担当者（`hr_staff`）が閲覧できます。
- **給与口座情報（`payroll_officer`）**: 振込先金融機関・口座番号等。給与担当者鍵でのみ復号可能です。
- **特定個人情報（`my_number_officer`）**: 個人番号、番号確認書類・身元確認書類（E2EE Blob）、扶養親族の個人番号。特定個人情報取扱担当者鍵（および災害復旧用 `hq_escrow` 鍵）でのみ復号可能です。

## 社員証 VC への非転記
発行される社員証 VC（`mso_mdoc` / `dc+sd-jwt`）には `employee_no`・`full_name`・`department`・`job_title`・`hire_date` のみを含め、個人番号および給与口座情報は一切含めません。

## 法定保存期間と廃棄（暗号化シュレッディング）
退職日と利用目的（税務 7 年、雇用保険 4 年、社会保険 2 年）に基づき法定保存期間満了を判定し、満了後は `entry.removed` および暗号化鍵破棄証明（`mynumber.crypto_shredded`）を改ざん検知可能な取扱記録簿（COSE_Sign1 ハッシュチェーン）へ記録します。
