# components.json + assessment.json + meta.json -> report.md. Numbers come from the scan; only judgements come from the assessment.
include "common";

def verdicts: ["有效風險", "待確認", "接受", "無可被利用風險", "誤判", "未完成", "未評估"];
def status_zh: {
  fixed: "已有修復版本", affected: "尚無修復版本", will_not_fix: "供應商不修復",
  fix_deferred: "供應商延後修復", end_of_life: "已終止支援", under_investigation: "調查中"
}[.] // .;
def heading: if .version then "\(.name | code) \(.version | md)" else (.name | md) end;
def breakdown: .counts | to_entries | map(select(.value > 0) | "\(.key) \(.value)") | join("、");
def filled: if type == "string" and test("\\S") then md else "未填" end;

($a[0]) as $as | ($meta[0]) as $m | .image as $img
| (.components | map(
    . as $c | ($as.items[.id]) as $i
    | . + {a: $i, verdict: (
        if $i != null and (verdicts[:5] | index([$i.verdict])) then $i.verdict
        elif .in_scope then "未完成" else "未評估" end)})
   | sort_by((.severity | rank), (.verdict as $v | verdicts | index([$v])), -.count, .id)) as $list
| ($list | map(select(.kind == "vuln"))) as $v

| "# 容器映像風險評估報告\(if $draft then "（草稿）" else "" end)", "",

  "## 0. 掃描資訊", "",
  ([
    ["目標映像", ($img.name | code)],
    ["Image ID", ($img.id // "無" | code)],
    ["Repo digest", ($img.digests | if length == 0 then "無" else map(code) | join("、") end)],
    ["架構", ($img.arch // "未知" | md)],
    ["作業系統", ("\($img.os.Family // "未知") \($img.os.Name // "")" | md) + (if $img.os.EOSL then "（**已終止支援，弱點結果可能不完整**）" else "" end)],
    ["掃描引擎", "Trivy \($m.trivy.Version // "未知")"],
    ["弱點資料庫更新時間", ($m.trivy.VulnerabilityDB.UpdatedAt // "未知")],
    ["離線掃描", (if $m.offline then "是" else "否" end)],
    ["掃描時間", $img.scanned_at],
    ["掃描範圍", ($img.types | map(code) | join("、"))],
    ["逐項評估範圍", (if .assess_min == "UNKNOWN" then "全部等級" else "\(.assess_min) 以上，以及所有機密" end)],
    ["評估者", ($as.assessor | filled)]
  ] | map(row) | table(["項目", "內容"])), "",

  "## 1. 結果摘要", "", "### 1.1 風險數量", "",
  ([($v | group_by(.category)[] | . as $g | [$g[0].category | md] + [sevs[] as $s | $g | map(.counts[$s]) | add | tostring]),
    (["**合計**"] + [sevs[] as $s | "**\($v | map(.counts[$s]) | add // 0)**"])]
   | map(row) | table(["類別"] + sevs)), "",
  "同一元件的同一弱點只計一次；Trivy 原始筆數為 \(.raw_vulnerabilities)。", "",
  ([["Misconfiguration", "misconfig"], ["Secret", "secret"]]
   | map(. as $k | [$k[0], ($list | map(select(.kind == $k[1]) | .count) | add // 0 | tostring)] | row)
   | table(["其他掃描", "數量"])), "",

  "### 1.2 判定統計", "",
  ([verdicts[] as $x | ($list | map(select(.verdict == $x)) | length) | select(. > 0) | [$x, tostring]]
   | map(row) | table(["判定", "元件數"])), "",

  "### 1.3 風險總覽", "",
  ([$list | to_entries[] | .key as $n | .value
    | [($n + 1 | tostring), (.category | md), heading, .severity, (.count | tostring), .verdict]
      + (if .verdict == "未評估" then ["低於逐項評估範圍", "未定", "未定"]
         else [(.a.rationale | filled), (.a.modify | filled), (.a.action | filled)] end)]
   | map(row) | table(["序號", "類別", "風險名稱", "風險等級", "數量", "判定", "風險評估說明", "是否修改", "處理方式說明/緩解措施"])), "",

  "## 2. 風險明細", "",
  ($list | to_entries[] | .key as $n | .value
   | "### 2.\($n + 1) \(heading)（\(breakdown)）", "",
     ([
       (if .kind == "vuln" then ["受影響套件", (.packages | map(code) | join("、"))] else ["規則", (.rule | code)] end),
       ["位置", (if (.paths | length) == 0 then "無" else (.paths[:10] | map(code) | join("、")) + (if (.paths | length) > 10 then " 等 \(.paths | length) 處" else "" end) end)],
       (if .kind != "vuln" then ["說明", (.messages | join("；") | md)] else empty end),
       (if .resolution then ["建議修正", (.resolution | md)] else empty end),
       (if .verdict == "未評估" then ["評估", "低於逐項評估範圍"]
        else ["可被利用程度", (.a.exploitability | filled)], ["判定依據", (.a.evidence | filled)] end),
       (if .verdict == "接受" then ["風險接受者", (.a.accepted_by | filled)] else empty end)
     ] | map(row) | table(["欄位", "內容"])), "",
     (if .kind == "vuln" then
       ([.vulns[] | [
           (if (.url // "" | test("^https://[^\\s()<>|]+$")) then "[\(.id | md)](\(.url))" else (.id | md) end),
           .severity, (.severity_source // "未標示" | md),
           (if .cvss then "\(.cvss.score)（\(.cvss.source)）" else "無" end),
           (if .cvss.vector then (.cvss.vector | code) else "無" end),
           (.status | status_zh | md), (if .fixed == "" then "無" else (.fixed | md) end), (.title | if . == "" then "無" else md end)
         ]] | map(row) | table(["識別碼", "等級", "等級來源", "CVSS", "攻擊條件", "修復狀態", "修復版本", "標題"])), ""
      else empty end)),

  "## 3. 部署情境", ""
