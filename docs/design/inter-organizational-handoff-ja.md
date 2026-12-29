---
x-ibis-format: document
title: 機関間の個人情報引継ぎ 設計案
subtitle: soraneSend における対象者の照合と案件単位の配送許可
category: 設計案
keywords: "soraneSend, BPMN, 名寄せ, データ連携"
size: A4
margins: 17mm
style_set: formal
paragraph_spacing: compact
footer: "{page}"
x-ibis-blocks:
  invariant:
    title: 守る条件
    tone: important
  decision:
    title: 実証で確認すること
    tone: note
---

# 機関間の個人情報引継ぎ 設計案

**版 0.5 / 実装前レビュー用 / 合成データによる実証**

転校・進学、二次避難、転職、転院に伴い、個人に関するデータや文書を機関間で引き継ぐ。受領側が受入対象と送付元を指定し、送付元が自らの業務記録から対象者と提供条件を確認する。soraneSend は承認された版を指定先に暗号化配送し、受領側は取込結果を案件に返す。学校間の初回実証では、機械可読な学籍データを校務システムに直接取り込む。二次避難では同じ配送の仕組みを再利用できるか確認する。

> [!invariant]
> 対象者照合と提供権限はそれぞれ確認する。両方が確定し、有効な配送許可を検証できた案件でだけ、受取先に文書本体を送る。
> 指導要録の引継ぎでは、対象者と宛先の根拠を校務データまたは元の帳票から読み、案件と照合してから配送封筒を作る。送付元は認証した機関・署名鍵と記録の発行元を照合して決める。

## 1. システム境界 {#system_boundary}

| 担当 | 保持するもの・判断すること |
| --- | --- |
| 送付元の業務システム | 在籍・受付・雇用・患者記録、対象者照合、提供根拠と決裁、対象行から出力した文書とその版 |
| soraneDocs | 校務データの項目検証、対応帳票からの来歴付き抽出、交換用データへの変換、送受領時の帳票表示、閲覧用 PDF の生成。原資料と照合根拠を送付元の管理下で扱う |
| 受領側の業務システム | 受入・申請・紹介案件、受取資格と担当者権限、取込先の記録、正式な取込結果 |
| soraneSend | 認証済みの宛先との案件通信、有効な許可の検証、暗号文の搬送、配送・受領の証跡。中継時には配送識別子・サイズ・時刻などのメタデータを扱う |
| 両機関の管理者 | 機関・業務窓口・鍵の信頼関係、権限の更新・失効、監査と保存・削除の運用 |

照合は両機関の管理下で行う。既存の進学・移送・紹介番号などを優先し、番号を共有できない場合は、案件内で保護された必要最小限の照合属性を使う。名簿全件や照合属性を配送許可や中継ログに入れる経路は設けない。対象者参照には案件ごとに発行した用途限定の参照を使い、ローカルの記録 ID との対応は各機関で持つ。

## 2. 共通業務フロー {#common_workflow}

図 {{ref:fig_handoff}} は照合と提供判断の境界を示す。3レーンは責任分界を示す業務モデルで、各機関は自らのシステムで担当操作を行う。図は依頼から取込までの主経路と照合・許可の分岐を示す。再確認、取消、版の差替えは [状態と再試行](#handoff_status) に定義する。

```bpmn
<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
  xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
  xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
  xmlns:di="http://www.omg.org/spec/DD/20100524/DI"
  id="HandoffDefinitions" targetNamespace="urn:sorane:handoff:design">
  <bpmn:process id="Handoff" name="機関間の個人情報引継ぎ" isExecutable="false">
    <bpmn:laneSet id="Responsibilities">
      <bpmn:lane id="RecipientLane" name="受領機関">
        <bpmn:flowNodeRef>Start</bpmn:flowNodeRef>
        <bpmn:flowNodeRef>OpenCase</bpmn:flowNodeRef>
        <bpmn:flowNodeRef>Authorize</bpmn:flowNodeRef>
        <bpmn:flowNodeRef>VerifyImport</bpmn:flowNodeRef>
        <bpmn:flowNodeRef>Completed</bpmn:flowNodeRef>
      </bpmn:lane>
      <bpmn:lane id="SenderLane" name="送付元">
        <bpmn:flowNodeRef>Match</bpmn:flowNodeRef>
        <bpmn:flowNodeRef>Binding</bpmn:flowNodeRef>
        <bpmn:flowNodeRef>Hold</bpmn:flowNodeRef>
        <bpmn:flowNodeRef>Approve</bpmn:flowNodeRef>
      </bpmn:lane>
      <bpmn:lane id="RelayLane" name="Send リレー">
        <bpmn:flowNodeRef>Validate</bpmn:flowNodeRef>
        <bpmn:flowNodeRef>DeliveryGate</bpmn:flowNodeRef>
        <bpmn:flowNodeRef>Reject</bpmn:flowNodeRef>
      </bpmn:lane>
    </bpmn:laneSet>
    <bpmn:startEvent id="Start"/>
    <bpmn:task id="OpenCase" name="受取依頼を作成"/>
    <bpmn:userTask id="Match" name="対象者を照合"/>
    <bpmn:exclusiveGateway id="Binding"/>
    <bpmn:endEvent id="Hold"/>
    <bpmn:task id="Authorize" name="受入を許可"/>
    <bpmn:userTask id="Approve" name="データ照合・承認"/>
    <bpmn:serviceTask id="Validate" name="許可を検証"/>
    <bpmn:exclusiveGateway id="DeliveryGate"/>
    <bpmn:endEvent id="Reject"/>
    <bpmn:task id="VerifyImport" name="復号・検証・取込"/>
    <bpmn:endEvent id="Completed"/>
    <bpmn:sequenceFlow id="StartCase" sourceRef="Start" targetRef="OpenCase"/>
    <bpmn:sequenceFlow id="AskMatch" sourceRef="OpenCase" targetRef="Match"/>
    <bpmn:sequenceFlow id="CheckBinding" sourceRef="Match" targetRef="Binding"/>
    <bpmn:sequenceFlow id="NeedReview" sourceRef="Binding" targetRef="Hold" name="要確認・不一致"/>
    <bpmn:sequenceFlow id="Confirm" sourceRef="Binding" targetRef="Authorize" name="照合確定"/>
    <bpmn:sequenceFlow id="Allow" sourceRef="Authorize" targetRef="Approve"/>
    <bpmn:sequenceFlow id="RequestUpload" sourceRef="Approve" targetRef="Validate"/>
    <bpmn:sequenceFlow id="CheckAuthorization" sourceRef="Validate" targetRef="DeliveryGate"/>
    <bpmn:sequenceFlow id="BlockUpload" sourceRef="DeliveryGate" targetRef="Reject" name="許可不成立"/>
    <bpmn:sequenceFlow id="Deliver" sourceRef="DeliveryGate" targetRef="VerifyImport" name="暗号文を配送"/>
    <bpmn:sequenceFlow id="ReturnReceipt" sourceRef="VerifyImport" targetRef="Completed"/>
  </bpmn:process>
  <bpmndi:BPMNDiagram id="HandoffDiagram">
    <bpmndi:BPMNPlane id="HandoffPlane" bpmnElement="Handoff">
      <bpmndi:BPMNShape id="RecipientLane_di" bpmnElement="RecipientLane" isHorizontal="true">
        <dc:Bounds x="0" y="0" width="1056" height="145"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="SenderLane_di" bpmnElement="SenderLane" isHorizontal="true">
        <dc:Bounds x="0" y="145" width="1056" height="135"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="RelayLane_di" bpmnElement="RelayLane" isHorizontal="true">
        <dc:Bounds x="0" y="280" width="1056" height="125"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Start_di" bpmnElement="Start">
        <dc:Bounds x="54" y="59" width="32" height="32"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="OpenCase_di" bpmnElement="OpenCase">
        <dc:Bounds x="112" y="49" width="128" height="52"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Match_di" bpmnElement="Match">
        <dc:Bounds x="248" y="173" width="128" height="52"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Binding_di" bpmnElement="Binding">
        <dc:Bounds x="409" y="179" width="40" height="40"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Hold_di" bpmnElement="Hold">
        <dc:Bounds x="413" y="239" width="32" height="32"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Authorize_di" bpmnElement="Authorize">
        <dc:Bounds x="473" y="49" width="128" height="52"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Approve_di" bpmnElement="Approve">
        <dc:Bounds x="563" y="173" width="138" height="52"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Validate_di" bpmnElement="Validate">
        <dc:Bounds x="660" y="297" width="120" height="52"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="DeliveryGate_di" bpmnElement="DeliveryGate">
        <dc:Bounds x="806" y="303" width="40" height="40"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Reject_di" bpmnElement="Reject">
        <dc:Bounds x="982" y="350" width="32" height="32"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="VerifyImport_di" bpmnElement="VerifyImport">
        <dc:Bounds x="822" y="49" width="143" height="52"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Completed_di" bpmnElement="Completed">
        <dc:Bounds x="997" y="59" width="32" height="32"/>
      </bpmndi:BPMNShape>
      <bpmndi:BPMNEdge id="StartCase_di" bpmnElement="StartCase">
        <di:waypoint x="86" y="75"/>
        <di:waypoint x="112" y="75"/>
      </bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="AskMatch_di" bpmnElement="AskMatch">
        <di:waypoint x="221" y="101"/>
        <di:waypoint x="221" y="199"/>
        <di:waypoint x="248" y="199"/>
      </bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="CheckBinding_di" bpmnElement="CheckBinding">
        <di:waypoint x="376" y="199"/>
        <di:waypoint x="409" y="199"/>
      </bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="NeedReview_di" bpmnElement="NeedReview">
        <di:waypoint x="429" y="219"/>
        <di:waypoint x="429" y="239"/>
        <bpmndi:BPMNLabel><dc:Bounds x="442" y="222" width="104" height="18"/></bpmndi:BPMNLabel>
      </bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Confirm_di" bpmnElement="Confirm">
        <di:waypoint x="449" y="199"/>
        <di:waypoint x="500" y="199"/>
        <di:waypoint x="500" y="101"/>
        <bpmndi:BPMNLabel><dc:Bounds x="510" y="150" width="80" height="18"/></bpmndi:BPMNLabel>
      </bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Allow_di" bpmnElement="Allow">
        <di:waypoint x="583" y="101"/>
        <di:waypoint x="583" y="173"/>
      </bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="RequestUpload_di" bpmnElement="RequestUpload">
        <di:waypoint x="680" y="225"/>
        <di:waypoint x="680" y="297"/>
      </bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="CheckAuthorization_di" bpmnElement="CheckAuthorization">
        <di:waypoint x="780" y="323"/>
        <di:waypoint x="806" y="323"/>
      </bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="BlockUpload_di" bpmnElement="BlockUpload">
        <di:waypoint x="826" y="343"/>
        <di:waypoint x="826" y="366"/>
        <di:waypoint x="982" y="366"/>
        <bpmndi:BPMNLabel><dc:Bounds x="854" y="343" width="102" height="18"/></bpmndi:BPMNLabel>
      </bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Deliver_di" bpmnElement="Deliver">
        <di:waypoint x="846" y="323"/>
        <di:waypoint x="891" y="323"/>
        <di:waypoint x="891" y="101"/>
        <bpmndi:BPMNLabel><dc:Bounds x="898" y="214" width="96" height="18"/></bpmndi:BPMNLabel>
      </bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="ReturnReceipt_di" bpmnElement="ReturnReceipt">
        <di:waypoint x="965" y="75"/>
        <di:waypoint x="997" y="75"/>
      </bpmndi:BPMNEdge>
    </bpmndi:BPMNPlane>
  </bpmndi:BPMNDiagram>
</bpmn:definitions>
```

図 {{seq:figure}} {#fig_handoff}

転入先の受取依頼から業務取込まで

1. **受領側が案件を作る。** 確定した転入予定者の行から、登録済みの転入元、目的、文書種別を指定する。この時点で相手に渡すのは依頼と最小限の照合情報。本文を受け付ける許可は、照合結果を確認してから発行する。
2. **送付元が対象行を確定する。** 自校の在籍記録を照合し、候補と根拠を担当者に示す。受領側は一致確認を受け、当初の転入予定者が引き続き有効であることを確かめる。
3. **受領側が受入許可を発行する。** 両側の確認と受領側の承認権限を確かめ、案件版、送付元、宛先鍵、文書種別と交換形式を指定する。送付元では Docs が確定した在籍行の校務データまたは帳票を読み、対象者・宛先・発行元を案件と照合する。担当者は実際に送る項目と版を確認して承認する。
4. **Send が暗号文を配送する。** Send が検証済みの項目から配送用メタデータを組み立て、交換用データと承認記録を署名・暗号化する。リレーは許可と封筒への拘束を検証し、通過した封筒だけを受領側へ公開する。
5. **受領側が取込結果を返す。** データのスキーマ、版、送付元、取込先の行を確認し、項目を業務記録へ反映する。取込または差戻しを記録し、送付元へ返す。

## 3. 画面と担当権限 {#screens}

Web PWA の「名簿」から依頼を作り、両機関が「引継ぎ」一覧と案件詳細を使う。校務システムとの接続後も、同じ案件を参照する。案件詳細の先頭には **相手の機関・対象者・文書種別・版・次に操作する側** を表示する。対象者の表示には、自機関で確認済みの名簿行を使う。

| 場面 | 表示、入力、完了時の操作 |
| --- | --- |
| 管理者による窓口設定 | 機関名、学校コード、窓口、鍵、担当者と権限を登録。鍵変更や権限停止の履歴を確認する。実証は管理者が事前登録した二校を使う |
| 転入先の名簿 | 対象行の「受取依頼を作成」から転入元と文書種別を選択。同じ予定行・文書種別の進行中案件があれば既存案件を開く |
| 両校の引継ぎ一覧 | 受取依頼と送付依頼を分け、自分の操作待ち、相手の操作待ち、取込待ち、完了・取消で絞り込む。担当外の案件の表示は権限で制限する |
| 転入元の照合 | 先方から受けた最小限の照合項目と自校の候補を並べる。正規化で一致した項目と、異体字・欠落などの要確認理由を項目別に表示。「この在籍記録と結び付ける」で独立した確認根拠を記録する |
| 転入先の受入許可 | 確定した自校の予定行、転入元、要求文書を確認。「この案件の受入を許可」で署名付き許可を発行する。許可切れのときは最新の案件状態を確認して更新する |
| 転入元の承認・送付 | 案件から開いた Docs で、送付項目と元の校務データまたは帳票の欄を並べて表示する。送付元・宛先・対象者は読み取り専用とする。「承認して送付」の確認後に暗号化と送信を開始する。修正が必要なときは元データまたは案件を訂正して再検証する |
| 転入先の受領・取込 | 「指導要録を表示」で受領した版を閲覧し、PDF を出力できる。取込確認では当初の名簿行と現在値・変更後の値・送付元・版を表示し、「指定した行に取り込む」か「差し戻す」を選ぶ。矛盾や未対応項目は保留理由を表示する |
| 両校の案件履歴 | 依頼、担当者確認、許可、配送、差戻し、業務取込を時系列で表示。取消済みの操作を復活させず、訂正時は新しい版を明示する |

端末が再読込された場合も、状態と操作可否は最新の案件情報から復元する。接続できない間は確認中と表示し、受入許可や取消の結果を推測で確定しない。一般通知に氏名や帳票内容を出さず、対象者が分かる情報は認証後の業務画面で表示する。

| 権限 | できること |
| --- | --- |
| 受領側の担当者 | 受領側名簿の対象行を指定して依頼し、自機関の案件を参照する |
| 受領側の承認・取込担当 | 受入許可の発行・取消、文書の業務取込・差戻しを行う。承認と取込の権限は区別して登録できる |
| 送付元の照合担当 | 自機関に割り当てられた案件について、照合候補の確認と対象行の確定を行う |
| 送付元の提供承認担当 | 出力元と文書版を確認し、提供を承認する。承認後の送付操作も権限の範囲に含める |
| 機関管理者 | 自機関の窓口・鍵・担当者を管理する。業務文書の閲覧・決裁はそれぞれの担当権限に従う |

実証では同じ試験担当者が自機関内で複数の権限を持てる。校間で鍵を共用せず、操作主体と機関の所属・権限を別々に検証する。権限はサーバーの各操作でも検証し、画面の表示だけで判断しない。

## 4. 照合と文書の出力元 {#identity_binding}

| 記録 | 確定の条件 |
| --- | --- |
| 受領側の対象行 | 受取依頼作成時に固定した転入予定記録。許可発行と取込時に同じ予定行が有効か再確認する |
| 送付元の対象行 | 既存の共通案件参照で一意に確認できる場合は、その証拠と対象行を記録する。共通参照が使えない場合は最小限の属性で候補を絞り、独立した記録を担当者が確認する |
| 文書の出力元 | 確定した送付元の業務記録から文書を出力したことを、送付元のコネクターが対象者参照、文書種別、案件版、本文ハッシュとともに証明する。承認者はその出力を承認する |

氏名・生年月日だけで候補が一つになっても、独立した根拠が確認できるまでは要確認とする。異体字・旧姓・候補重複・根拠不足には理由を返す。候補なし、明確な不一致、取消済みの対象行には送付許可を出さない。例外を解消する場合は権限のある担当者が根拠を確認し、照合をやり直す。

PoC は各校の模擬校務システムに名簿行と文書出力を持たせ、Rust の照合器を各校の処理から呼ぶ。照合属性、名簿の全件、実際の行 ID は相手の検索 API やリレーに公開しない。共通参照を使えないときに相手へ渡すのは案件の照合に必要な属性だけとし、相手窓口に暗号化する。

### 交換するデータの意味と形式 {#exchange_format}

機械取込に使う本文は、分野別のスキーマと版を持つ構造化データとする。学校間連携では、項目の意味とコードを文科省「教育データ標準 5.1」の指導要録情報・転学ユースケースに対応付け、GIF の教育実装データモデルを参照する。デジタル庁の調査報告も過渡期の PDF 送付から XML・JSON 等の構造化データに進む案を示している。[文科省・教育データ標準](https://www.mext.go.jp/a_menu/other/data_00001.htm) · [デジタル庁・GIF 教育実装データモデル](https://gif.digital.go.jp/2.2/454_%E5%AE%9F%E8%A3%85%E3%83%87%E3%83%BC%E3%82%BF%E3%83%A2%E3%83%87%E3%83%AB_%E6%95%99%E8%82%B2/index.html) · [デジタル庁・成果報告書 図3–28](https://www.digital.go.jp/assets/contents/node/basic_page/field_ref_resources/3ee83b3e-231a-49d2-921b-97a0718a20dd/228b3044/20260626_policies_education_2025report_outline_01.pdf#page=29)

| 利用場面 | COSE で配送する本文 |
| --- | --- |
| 接続する校務環境で既存形式の出力・取込を確認済み | APPLIC の指導要録情報 XML など、合意済みの形式・版を検証してそのまま送る。Send の案件参照や承認は封筒の内側で追加する |
| 初回の合成実証 | 学籍情報の小さな範囲を、二校で合意した版付き JSON で送る。対象者の照合、送付元・受領校の学校コード、転学に関する日付・学年等から始める。項目ごとに文科省標準との対応と取込先を記録する |
| 原本・署名付き PDF の併送が必要な案件 | 構造化データと原本を同じ案件版で送り、本文と添付双方のハッシュを承認に結び付ける |

初回 JSON は実証範囲に限った交換形式である。実運用で正式な指導要録の写しとして扱う条件と対象データの範囲は学校・教育委員会と確認する。

#### APPLIC XML の利用実態と採用条件 {#applic_xml_operational_evidence}

- **製品と相互接続試験。** C4th と内田洋行のデータ連携ユニットは、小中学校版 V2.2 の指導要録情報メッセージの出力・取込を準拠登録している。両社を含む16団体が参加した2025年1月の APPLIC 相互接続試験では、小中学校版の製品間でデータ交換を確認している。[C4th の準拠確認](https://www.applic.or.jp/pf/entry/checklists/K000620-0019.pdf#page=2) · [内田洋行の準拠確認](https://www.applic.or.jp/pf/entry/checklists/K000327-0028.pdf#page=2) · [APPLIC・相互接続試験結果](https://www.applic.or.jp/tech/sosetu/press20250212.pdf#page=3)
- **学校間の利用。** デジタル庁の2025年度調査では、転学向けの APPLIC XML は対応製品が多く、ネットワーク分離などにより実運用例は少ないとされる。同調査の中学から高校への進学では、指導要録等を高校の校務システムにデータとして取り込む運用が確認されておらず、PDF を主にして XML・JSON を併送する案を示している。高知県四万十町の事務手引きでは、県内の統一校務システムを使う学校間での電子引継ぎを確認できる。異なる校務製品を使う学校間での APPLIC XML の日常運用は、調べた公開資料では具体例を特定できなかった。[デジタル庁・成果報告書資料集 p.71](https://www.digital.go.jp/assets/contents/node/basic_page/field_ref_resources/3ee83b3e-231a-49d2-921b-97a0718a20dd/b4a99276/20260626_policies_education_2025report_outline_03.pdf#page=71) · [四万十町・転出入事務手引き p.3](https://www.kochinet.ed.jp/shimanto-t/zimukeikaku/zimukeikaku-tenshutunyu.pdf#page=3)

APPLIC XML は転学で使う候補とする。採用を判断するときは、候補校の導入版・オプションで同じ指導要録メッセージの版を扱えるかを確認し、送付元が出力した合成の児童生徒一人分を受領校の試験環境で取り込む。対象者の対応、項目とコードの反映、学校独自項目の欠落の有無を確認し、業務上必要な項目を引き継げる組み合わせで採用する。

### soraneDocs で送る項目と宛先を確認する {#document_extraction}

校務システムから機械可読データを取得できる場合は、その項目と出力元を使う。帳票から変換する場合は、Docs が登録済みの様式定義で欄を読み、項目の値・元の欄・元ファイルの SHA-256・定義の版を確認できるようにする。初回は合成の XLSX 一様式を、版を固定した BindingSpec で読み取る。Docs 内部の抽出結果は交換スキーマへ明示的に対応付け、セル番号などの様式固有情報は送付元の確認に使う。

| 確認する項目 | 検証 |
| --- | --- |
| 対象児童生徒 | 校務データまたは生徒用に定義した欄の内容を、確定した送付元の在籍行と照合する。保護者欄や他ページとの取り違え、複数候補は要確認にする |
| 宛先 | 校務データの受領校、または帳票の今回の転学先・宛名欄を読む。学校コードか確認済みの学校名・所在地から登録された窓口を一意に解決し、受取依頼と受入許可の両方に一致させる |
| 発行元と送付元 | データの出力元・帳票の発行元を、認証した送付元機関と署名鍵に結び付ける。担当者が承認画面で宛先・発行元・対象者を直接書き換える操作は提供しない |

中学校の参考様式には独立した宛名欄がなく、記載要領では転学先の学校名・所在地等を記入する。送付先を特定できない様式では、校務システムから取得した現在の転学先を使うか、確認済みの案件と元ファイルのハッシュに結び付いた署名付き送付状を使う。帳票に記載された転学先が案件と食い違う場合は保留する。位置付きテキスト抽出が必要な平坦化 PDF や、OCR が必要なスキャンは、対応する様式ごとに変換精度を検証する。[中学校の指導要録の記載事項](https://www.mext.go.jp/b_menu/hakusho/nc/attach/1415198.htm) · [中学校の参考様式](https://www.mext.go.jp/component/b_menu/nc/__icsFiles/afieldfile/2019/04/09/1415206_2.pdf#page=1)

### 指導要録をブラウザーで確認し、必要時に PDF にする {#school_record_view}

利用者は Send の案件画面で「指導要録を表示」を開き、紙に近い様式1（学籍に関する記録）と様式2（指導に関する記録）を閲覧する。送付側は送信予定の値と宛先・対象者を照合し、受領側は同じ本文から得た値を閲覧して「取込内容を確認」に進む。各様式には送付元、本文の版、検証結果と、受領範囲を表示する。学籍だけを受け取った案件では、様式2の状態を「受領対象外」と表示する。

1. **検証した本文から帳票を生成する。** 送信前は承認予定の本文、受領後は復号して署名・案件・対象者を検証した本文を使う。APPLIC XML は対応する固定の XSD で検証し、版付きの対応表で帳票用の値に変換する。XML は元のバイト列を保ち、校務システムへの取込にも同じ本文を使う。検証には登録済みのローカル資産を使い、XML の外部実体、外部スキーマ取得、入力由来の XSLT を無効にする。
2. **Docs のビューアーに渡す。** 承認済みの様式と対応表で DOCX をメモリ上に生成し、版を固定した soraneDocs Web を `iframe` に組み込む。既存の `attachIframe` と `load({ bytes, readOnly: true })` を使う。案件・取込の操作と PDF 出力の認可はホストが担い、ビューアーには生成した帳票だけを渡す。資産は管理下のオリジンで配信し、本文や案件情報を URL、アプリのキャッシュ、外部のフォント・変換サービスに渡さない。画面を閉じたらビューアーと一時データを破棄する。[Docs・ブラウザー版の組み込み](https://github.com/sorane-dev/docs/blob/0a44c114666723ec6ba79bf2d4319f68ad60cee5/docs/web-embedding-ja.md)
3. **表示した版を PDF に書き出す。** 権限を持つ担当者の操作で Web 版の PDF 生成を呼び、ホストが PDF バイト列を受け取る。出力物は「受領データから生成した閲覧用写し」と表示し、検証に使った本文のハッシュ、様式・対応表・描画環境の版を案件内に記録する。正式な写しに使う条件や発行校の文書署名が必要な場合の取扱いは教育委員会と決める。

Docs の合成サンプルを DOCX に生成し、ローカルの Chrome で読み取り専用の iframe に表示して、ブラウザーから A4 の PDF 4ページを書き出せることを確認した。追加するのは APPLIC XML の検証・項目対応、Send 案件内のビューアー接続、画面と PDF の再現性の確認である。様式・フォント・改ページを固定し、学年別の繰り返し欄、長い所見、異体字、学校独自項目を合成データで確認する。文字や欄が欠ける場合、原値と理由を表示して確認を保留する。対応する V2.2 の XSD 配布には APPLIC の会員ログインが必要なため、協力先から利用可能な仕様一式とサンプルを得て対応表を確定する。[Docs・指導要録の帳票生成デモ](https://github.com/sorane-dev/docs/blob/0a44c114666723ec6ba79bf2d4319f68ad60cee5/test/fixtures/docx-form/full-school-record/README.md) · [APPLIC・小中学校版 V2.2](https://www.applic.or.jp/jigyo/ict-platform/standard-2024/applic-0002-2024/standard-2024-1/edu-junior-v-2-2/)

### APPLIC を起点に JSON Schema と VC を定義する {#school_record_credential}

APPLIC の要素・繰り返し・コード辞書を元に、版付きの項目対応表と JSON Schema Draft 2020-12 の教育向けプロファイルを定義できる。対応表には出典の APPLIC 版と XML 名前空間、JSON の項目、帳票の欄、取込先を記録する。年度単位の記録は配列として扱い、学校コードや整理番号は先頭ゼロを保てる文字列にする。空欄・未記録・対象外の意味、コード表、独自項目、複数値の扱いを定め、学校種や年度をまたぐ条件は業務規則として検証する。字形と元の値を保持し、照合用の正規化は別に行う。初回 PoC の学籍 JSON を項目対応の検証に使い、相互取込を確認した校務製品には APPLIC XML を直接渡す。[APPLIC・小中学校版 V2.2](https://www.applic.or.jp/jigyo/ict-platform/standard-2024/applic-0002-2024/standard-2024-1/edu-junior-v-2-2/) · [Docs・Binding IR](https://github.com/sorane-dev/docs/blob/0a44c114666723ec6ba79bf2d4319f68ad60cee5/docs/design/binding-ir-architecture.md)

受領後の別システムや別手続でも発行元を検証する必要がある場合は、検証済み JSON のうち発行目的に必要な項目を W3C VC Data Model 2.0 の `credentialSubject` に入れる。業務データ用スキーマを参照し、資格情報全体を検証する版付きスキーマを `credentialSchema` で指定する。発行元は記録を証明できる権限を持つ学校・設置者とし、発行権限と署名鍵の対応、記録の対象期間、訂正・失効を検証できるようにする。必要に応じて APPLIC 原本のハッシュと対応表の版を発行者の署名で結び付ける。署名形式の候補は W3C `application/vc+cose`。これを Send の暗号化封筒の本文として運び、受領側が配送署名と発行元の署名をそれぞれ検証する。既存の本人確認用 VC 提示は窓口の操作認可に使う。初回の再利用実証は在籍期間・修了など目的を絞り、指導要録全体を持ち回る運用は教育委員会と利用範囲を確認する。[W3C・VC Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/#data-schemas) · [W3C・VC JSON Schema（勧告候補草案）](https://www.w3.org/TR/2025/CRD-vc-json-schema-20250204/) · [W3C・VC の COSE 署名](https://www.w3.org/TR/vc-jose-cose/#securing-json-ld-verifiable-credentials-with-cose)

### 構造化データを COSE に入れて取り込む {#document_envelope}

1. **Docs で送付データを確定する。** 対応するスキーマで検証し、受領者に届く項目と値を表示する。担当者が承認したデータを固定し、実際に送る JSON または XML のバイト列の SHA-256 を記録する。元の帳票から変換した場合は元ファイルの SHA-256、対応付けの版と、送信本文の SHA-256 を同じ出力記録に結び付ける。原本を併送する条件ではそのハッシュも承認する。
2. **Send で宛先とデータを再検証する。** 案件参照・版、対象者参照、受入許可、文書種別、許可された形式・スキーマ版、送付元と受領鍵を照合する。実際の本文からハッシュを再計算する。送信するデータ・案件版・鍵が承認後に変わったら、案件を確認し直す。
3. **署名して暗号化する。** 構造化された本文、その形式・スキーマ識別子と版、案件内の対象者参照、宛先と承認を COSE の内側に入れて署名・暗号化する。本文ハッシュは配送した元のバイト列で検証し、受領側で読み直して再生成した JSON や XML のバイト列は使わない。氏名・宛名・学籍項目は外側の配送ヘッダーやファイル名に置かない。
4. **受領側の業務システムに取り込む。** 復号後に、署名・本文ハッシュ・受領側の案件と、取り込めるスキーマ版を確認する。版を指定した対応表で、対象の名簿行への変更内容を示す。担当者が承認すれば転記せず取り込み、結果を返す。未対応の版、項目、コードや型エラーがあれば保留し、欠落を空欄で補ったり、未対応項目を捨てて部分的に取込済みにしたりしない。予定行や前の履歴への反映は業務システムで管理する。

Docs の [Binding IR](https://github.com/sorane-dev/docs/blob/df23884087d740e16e364b0b279e5fef608f2518/docs/design/binding-ir-architecture.md) は対応書式から来歴付きの構造化データを生成する。Send の [COSE 封筒の作成](../../protocol/delivery-envelope.ts) は宛先マニフェストの検証と署名・暗号化を担う。追加する接続は、案件と照合した本文・スキーマ・出力記録を Docs から Send へ渡し、受領側の模擬校務システムまで項目を取り込む部分である。

## 5. 案件状態と配送契約 {#delivery_contract}

### 状態と再試行 {#handoff_status}

同一案件を識別する案件参照と、内容の世代を示す案件版を持つ。版の中での同時更新はイベント番号で検知する。文書や送付元などの訂正で再審査が必要な場合は新しい版を作る。受領側の対象者を変更する場合は旧案件を取り消し、新しい名簿行から別案件を作る。

実証リレーは署名付きの案件イベントを順に受け付け、配送に必要な現在の版・状態・許可を管理する。本人の記録、照合根拠と業務上の取込確定は各機関の業務システムが管理する。画面の状態は確定したイベントを基に表示し、機関間で通知が未了の操作は処理中として扱う。

受取可能、取消、差戻し、取込結果は既存の案件スレッドを使って共有する。送信時はリレーが案件の現在の許可を確認する。SSF は、担当者のアカウント停止など、複数のシステムで共有すべき権限変更に使う候補として扱う。

| 表示名（状態） | 状態を進める操作と条件 |
| --- | --- |
| 照合待ち（`requested`） | 受領側が確定済みの受入行から依頼を作成する。送付元が確定または要確認を返す |
| 要確認（`needs_review`） | 送付元が曖昧さや食い違いを確認し、根拠を得たら同じ版で照合を確定する。案件内容の訂正を要する場合は差し戻す |
| 受入許可待ち（`matched`） | 送付元の照合確定を受け、受領側が対象行の有効性と相手を確認して許可を発行する |
| 送付待ち（`authorized`） | 送付元が文書を承認し、リレーが許可と送信の拘束を検証して配送する。権限を再確認すれば、未使用・未配送の許可を更新できる |
| 配送済み・取込待ち（`delivered`） | リレーが暗号文を公開する。受領側は文書を検証し「受領」証跡を返せる。業務取込の成功または差戻しで状態を進める |
| 差戻し（`changes_requested`） | 送付元が依頼の訂正を求める場合、送付元が提供を撤回する場合、または受領側が検証・取込時に問題を発見した場合。許可を失効させ、訂正後は受領側が新しい版を照合待ちから始める |
| 取込済み（`imported`） | 受領側の記録に文書が確定した後に限り取込結果を返す。取込後の訂正は別案件として扱い、元の証跡を参照する |
| 取消（`cancelled`） | 受領側の権限者が取込確定前に取消を確定し、許可を失効させる |

「受領」は本文の復号・完全性確認の証跡で、「取込済み」は業務記録への確定結果を表す。許可の有効期限は**新しい配送を認める期限**とする。期限内に公開された文書は、期限が過ぎても案件の取消・取込資格の喪失・版の更新がなければ取り込める。未配送のまま期限が切れた場合は「送付待ち」に期限切れの理由を示す。

### 署名する記録

| 記録 | 署名者と関係付け | 検証する場所 |
| --- | --- | --- |
| 受取依頼・照合結果 | 各機関が案件参照、案件版、操作主体、結果を署名する。個人属性と照合根拠の詳細は必要な担当窓口向けに暗号化する | 相手機関のゲートウェイ |
| 受入許可 | 受領側の権限者が一意な許可ID、案件参照・版、送付元の機関と鍵、宛先窓口と受領鍵、受入可能なデータ種別・形式・スキーマ版を指す方針の識別子と版、発行時刻・期限、対象リレーを署名する | 送付元ゲートウェイと対象リレー。現在の発行権限と案件の版も確認する |
| 本文の出力・承認 | 送付元のコネクターが、確定した対象者の案件内参照、案件版、データ種別、形式・スキーマ版、本文ハッシュを署名する。提供承認者はその出力、宛先と対象者の確認結果、許可IDへの承認を署名する。両方の記録を暗号化した封筒に入れる | 送付元ゲートウェイと受領側 |
| 暗号文の配送記録 | 送付元のゲートウェイが、出力と提供承認を検証してから、許可ID、案件参照・版、宛先、暗号化封筒IDを署名する。別置き添付を扱う場合は対象添付への拘束も含める | リレー |
| 業務取込結果 | 受領側が案件参照・版、文書への参照、取込結果ID、成功または差戻し、時刻を署名する | 送付元。本人属性と業務台帳の行 ID は中継用メタデータに含めない |

受取先ごとに不透明な方針識別子を使い、目的や文書種別の実際の意味は両端が同じ版の方針から解決する。リレーが確認するのは署名、鍵、許可の有効性、暗号文への拘束などの配送条件。文書の内容、対象者、出力元の妥当性はそれぞれの業務システムが確認する。

### 操作と失敗時の応答 {#operation_contract}

操作名は設計上の名称。既存の案件スレッドに対応するメッセージ形式と、許可を強制する配送APIの接続方法は実装時に決める。

| 操作 | 受付条件と戻り値 |
| --- | --- |
| 依頼を作成・照合を記録 | 認証済みの相手機関、対象の名簿行、文書種別、操作権限を確認。作成済みの案件参照、照合結果と次の操作を返す |
| 許可を発行・更新 | 現在の案件版、照合確定、有効な受入行、承認権限を確認。同一版の許可を再発行するときは前の許可を失効させる |
| 暗号文を送付 | 宛先鍵の一致、現時点の権限、案件の版と許可、封筒IDへの拘束を確認。受付と公開を確定できた場合だけ配送結果を返す |
| 取込結果を返す | 受領側が案件版・文書・取込先の有効性を確認して取込を確定した後に返す。同じ取込結果IDの再通知は同じ結果として扱う |
| 差戻し・取消 | 権限と最新状態を確認し、旧版または取消済みの許可を失効させる。競合した操作には最新状態の再取得を促す |

同じ操作IDと同じ内容での再試行には、確定済みの結果を返す。操作IDの使い回しや古いイベント番号による更新は競合として扱う。リレーは許可IDへの封筒IDの固定と公開を競合から保護する。同じ許可・封筒の再試行は二重に配送せず、異なる封筒への使い回しは拒否する。応答が途切れた場合も、端末は確定済みの結果を照会できる。

受領側が取消を開始した時点で自機関への新規取込を止め、リレーで失効が確定するまでは「取消処理中」と表示する。取消が配送公開より先にリレーで確定した場合は公開しない。先に配送が確定した場合は配送の証跡を残す。受領側の取消と取込確定は、同じ業務記録の版を照合して一方だけを先に確定する。すでに取得・確定された本文の回収は各機関の運用で扱う。取込確定後に通知が途切れた場合は、保存した同じ取込結果を再通知する。

> [!invariant] 実証窓口に届く全経路で許可を検証
> 実証の本文は単一のインライン配送経路に絞る。この窓口では他の本文入稿経路を明示的に閉じる。別置き添付・分割転送を追加するときは、アップロード許可の発行、添付の確定、受領側への公開で同じ条件を検証する。

初回依頼や照合結果は本文の許可より前に通る。この経路は登録済みの機関・担当権限と許可された操作種別で制御し、送付元・受領側のゲートウェイが案件メッセージの項目を検証する。本文を扱う経路での許可検証と、暗号化する前の内容検証を組み合わせる。

監査には案件参照、版、操作ID、操作主体の鍵識別子、結果の分類と時刻を残す。氏名、名簿行 ID、平文ハッシュ、文書内容はリレーのログやプッシュ通知に入れない。照合根拠と原本は各機関の管理に置き、中継用暗号文と業務原本の保管期間はそれぞれ定める。

## 6. 用途別の提供条件 {#profiles}

[提供条件の YAML](inter-organizational-handoff/profiles.yaml) に、照合根拠、受入状態、承認主体、渡せる文書、閲覧者、実証段階を記述した。この定義は設計レビューで使う。

| 用途 | 設計上の差分 |
| --- | --- |
| 学校 | 在籍記録と確定した転入予定行から始める。学籍情報を機械可読な小さなデータとして教務窓口へ送り、転記を省く。取消と別人のデータの扱いも実証する |
| 避難所 | 受入側は移送案件から仮受付を作れる。移送に必要な一般受付情報と保健担当向け配慮事項には別々の配送許可を使う |
| 転職 | 本人が依頼・提示先・提供項目を指定する。前職が請求された項目を証明し、本人への交付または本人指定先への配送を扱う |
| 転院 | 予定転院の紹介・受入案件を両院の記録にひも付ける。担当部署を限定し、既存の診療文書仕様を使う。緊急時や暫定IDは医療機関と業務条件を詰める |

## 7. 既存部品との接続と実証の範囲 {#implementation}

| 使う部品 | 追加する接続 |
| --- | --- |
| [Web PWA の名簿](../../site/app/roster-ui.js)・[ローカル名寄せ](../../crates/send-identity-match/README.md) | 名簿行からの受取依頼、要確認理由の表示と確定、模擬校務システムへの照合・文書出力・取込 |
| [soraneDocs の項目抽出と Send 連携設計](https://github.com/sorane-dev/docs/blob/df23884087d740e16e364b0b279e5fef608f2518/docs/design/soranesend-integration.md)・[ブラウザー版の組み込み](https://github.com/sorane-dev/docs/blob/0a44c114666723ec6ba79bf2d4319f68ad60cee5/docs/web-embedding-ja.md) | 来歴付きの抽出、交換スキーマへの対応付け、同じ帳票での送信前・受領後の確認と PDF 生成、本文バイト列の承認、受領側の項目取込 |
| [暗号化配送と送達証跡](distributed-document-delivery-ja.md)・[案件スレッド](../../worker/delivery-threads.ts) | 引継ぎ画面への配線、役割別の状態遷移、取込結果。既存の配送 ACK の後も業務取込まで追跡する |
| [文書と宛先にひも付く署名付き承認](../../protocol/agent-delegation.ts)・[窓口の認証](../conformance/oidc-registration.md) | 受領側の許可と送付元の承認をつなぎ、実証窓口の本文入稿で強制する。職員の役割と権限を案件操作に結び付ける |
| [申請テンプレート](../procedure-template-ja.md) | 項目定義と閲覧ロールを参考にする。今回の BPMN と YAML はレビューで使い、機械実行の仕様は別途定める |

初回実証の前提は、隔離された単一の TypeScript リレー、二つの機関鍵と試験担当者、合成名簿、模擬校務コネクター、送付元の合成 XLSX 一様式と、インラインで運べる版付き学籍 JSON 一種類。名簿は既定の合成データを表示し、一案件ずつ扱う。実システム間で使う交換形式・版は、候補校間で合成データの出力・取込を確認して決める。紙や PDF しかない様式への変換、原本の併送、一括処理、別置き添付、全国の窓口登録はその後に拡張する。

模擬校務コネクターは、受領側では「受入行を確認する」「取込対象の項目差分を表示する」「その行へ版を指定して反映する」、送付元では「在籍記録を照合する」「確定した行から引継ぎデータと出力元の証明を作る」を提供する。受入行確認では現在の版と有効性を取得し、取込ではその版を条件に更新する。学校固有の項目名や帳票形式はこの接続部分で扱う。

## 8. 実証の受入条件 {#acceptance}

表 {{ref:tbl_acceptance}} は実装後に確かめる項目。UIは二つの独立したブラウザーセッション、配送の制約はAPIと中継用ストレージ、業務結果は模擬校務システムで確認する。

表 {{seq:table}} {#tbl_acceptance}

| ID | ケース | 合格条件 |
| --- | --- | --- |
| A1 | 学校。照合済みの案件から送付 | 二校の画面で依頼から取込まで進み、対象生徒の行に一度だけ記録される。引渡し・受領・取込をそれぞれ確認できる |
| A2 | 学校。異体字、同姓同名、未登録、別人文書 | 異体字は理由付きで確認に回り、独立した根拠で確定したときだけ送付できる。未確定の対象や別人の文書では本文が送付されない |
| A3 | 二次避難。移動先では仮受付 | 移送案件の一般情報を引き継ぐ。保健担当向け情報は、一般担当の鍵では復号できない |
| A4 | 許可後に応答を失う、同じ操作を再試行 | 同じ許可・暗号文で配送は一度。別の暗号文、宛先差替え、古い版を拒否し、業務取込も二重にならない |
| A5 | 保管・ログ・通知を検査 | リレーや中継用ストレージに平文の名簿・本文・平文ハッシュが残らず、一般通知にも氏名や文書名が出ない |
| A6 | 転職。本人は在職期間のみを請求 | 求めた項目だけを証明し、指定外の項目や提出先への配送要求を拒否する |
| A7 | 予定転院。紹介案件の受入先が変更 | 旧担当部署への配送・取込を停止し、確認し直した新担当部署の鍵にだけ配送する |
| A8 | 権限のない担当者、承認前、許可外の入稿経路 | 画面で操作できず、直接のAPI操作でも許可なしの本文を可視化・配送しない。正規画面は未許可の本文アップロードを開始しない |
| A9 | 転入取消と送付・取込が重なる | 取消が先なら公開・取込を止める。配送済みで取消した場合は両方の証跡を見せる。端末の再読込後も確定結果が一致する |
| A10 | 許可切れの前後 | 未配送なら更新まで止まる。期限内に公開済みで受入資格が有効なものは、その後も取込まで進められる |
| A11 | 合成 XLSX から抽出し、版付き JSON を Docs から Send へ渡す | 元の欄から送付元・宛先・対象者を確認する。受領側は復号したデータを予定行の所定項目に転記なしで反映し、取込結果を返す |
| A12 | 同じファイル名の別人データ、転学先・発行元の不一致、未登録様式、元データとプレビューの不一致 | 該当箇所と保留理由を示し、送信用の封筒を確定しない。承認後に交換用データを差し替えた場合も止まる |
| A13 | 封筒と受領側の情報を検査 | 対象者と配送用の項目は復号後に確認でき、外側の COSE ヘッダー・配送用ファイル名・リレーログには出ない |
| A14 | 受領側が扱えないスキーマ版、項目・型・コード、不完全な取込対応表 | 項目ごとに理由を示し、対象行を部分更新しない。承認した JSON だけで正常系を完了できることも確認する |
| A15 | 受領した学籍 JSON を帳票表示し、閲覧用 PDF に書き出す | 画面と PDF に同じ対象・版・値を表示する。権限を持つ職員が操作して出力し、外部への本文・帳票の通信が発生しない。様式2の未受領を空欄と区別できる |
| A16 | APPLIC XML を採用する組み合わせで全文を渡す | 合成一人分の元の XML が受領後も同じバイト列で取り込め、様式1・2と PDF に対応する値が出る。未対応項目、外字欠け、所見の見切れを検知して確認に回せる |

> [!decision]
> 最初に学校の A1、A2、A4、A5、A8–A15 を確認し、次に同じ配送・許可の検証を使って二次避難の A3 を通す。A16 は APPLIC 形式を採用する製品間の確認に使う。転職と転院は設計の適用範囲を確認するための例として扱う。

## 9. 実装前に確認すること {#review}

| 確認者 | すり合わせる判断 |
| --- | --- |
| 学校・教育委員会 | どの時点で転入予定を確定できるか。両校で利用できる転学案件番号や独立した照合根拠は何か。受入・提供・取込を誰が承認するか |
| 校務システム担当 | 候補校の導入版・オプションで、どの交換仕様と版の出力・取込を再現できるか。標準の項目・コードと自システムの項目をどう対応付けるか。対象者・転学先・発行元の根拠をどの出力から取れるか |
| 運用担当 | 窓口と担当者の登録・鍵失効、提供根拠と閲覧権限、原本と監査記録の保管、障害・誤送付時に誰がどう対応するか |

確認結果に応じて、まず学校用の方針とコネクター契約を更新する。状態遷移、署名と配送許可、監査に変更が必要なら、二次避難にも通用するかを同じ設計書で見直す。

### 参照資料

- [デジタル庁・教育分野の認証基盤に関する検討会 取りまとめ](https://www.digital.go.jp/assets/contents/node/basic_page/field_ref_resources/d3945ec8-93c1-492c-b7ed-351a41b7e4d5/3bd5465d/20250530_meeting_education-authentication%201.pdf#page=8)
- [デジタル庁・教育分野の認証基盤に関する調査研究 成果報告書](https://www.digital.go.jp/assets/contents/node/basic_page/field_ref_resources/3ee83b3e-231a-49d2-921b-97a0718a20dd/228b3044/20260626_policies_education_2025report_outline_01.pdf#page=12)
- [防災庁・被災者支援版EEIワーキンググループ資料](https://www.bousai.go.jp/oyakudachi/pdf/r8_dai1kai_shien.pdf#page=36)
- [厚生労働省・退職時の証明](https://www.check-roudou.mhlw.go.jp/qa/roudousya/kaiko/q9.html)
- [厚生労働省・電子カルテ情報共有サービス](https://www.mhlw.go.jp/stf/seisakunitsuite/bunya/kenkou_iryou/iryou/johoka/denkarukyouyuu.html)
