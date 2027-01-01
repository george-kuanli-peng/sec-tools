# components.json + assessment.json -> one line per problem.
def allowed: {
  "有效風險": ["低", "中低", "中", "高"],
  "無可被利用風險": ["無法被利用"],
  "誤判": ["無法被利用"],
  "接受": ["不適用"],
  "待確認": ["未定"]
};
def blank: (type != "string") or test("^\\s*$");

. as $c
| ($a[0].items // {}) as $items
| ($c.components | map(.id)) as $ids
| (if ($a[0].assessor | blank) then "assessor 未填（評估者，例如人員姓名或 agent 名稱）" else empty end),
  ($items | keys[] | select(. as $k | $ids | index([$k]) | not) | "\(.)：不在這次的掃描結果中"),
  ($c.components[] | . as $comp | $items[.id] as $i
    | if $i == null then (if .in_scope then "\(.id)：沒有評估" else empty end)
      else
        (if ($i.verdict | blank) then "\($comp.id)：verdict 未填"
         elif (allowed | has($i.verdict) | not) then "\($comp.id)：verdict 不可為「\($i.verdict)」"
         elif ([$i.exploitability] | inside(allowed[$i.verdict]) | not) then
           "\($comp.id)：「\($i.verdict)」的 exploitability 須為 \(allowed[$i.verdict] | join("、"))"
         else empty end),
        (("rationale", "evidence", "action") as $f | select($i[$f] | blank) | "\($comp.id)：\($f) 未填"),
        (if ($i.modify == "Y" or $i.modify == "N") then empty else "\($comp.id)：modify 須為 Y 或 N" end),
        # Accepting a risk is a decision for a person, so it needs a name.
        (if $i.verdict == "接受" and ($i.accepted_by | blank) then "\($comp.id)：「接受」須由負責人決定，並填寫 accepted_by" else empty end)
      end)
