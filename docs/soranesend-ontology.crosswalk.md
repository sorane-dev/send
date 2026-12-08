---
type: ontology-crosswalk
title: soraneSend ドキュメント共通語彙（Dynamic Crosswalk）
properties:
  topic:
    label: 領域
    value_type: enum
    aliases: ["category", "分類", "domain", "layer"]
    options: ["Architecture", "Crypto Agility", "Social Graph", "Operations", "Compliance", "Supply Chain", "Manual"]
  status:
    label: 状態
    value_type: enum
    aliases: ["state", "進捗"]
    options: ["active", "draft", "deprecated", "archived"]
  audience:
    label: 対象読者
    value_type: text
    aliases: ["target_audience", "読者"]
  updated_at:
    label: 更新日
    value_type: date
    aliases: ["last_updated", "更新日時"]
---

# soraneSend ドキュメント共通語彙定義

`soraneDocs` の Live Base View（[`soranesend-docs.base.md`](soranesend-docs.base.md)）において、各 Markdown 設計書・マニュアル・運用手順書のフロントマター属性を統一的に集約・フィルタリングするための OKF v0.3 Crosswalk 定義です。
