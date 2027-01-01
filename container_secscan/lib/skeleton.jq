# components.json -> assessment.json to fill in. hint is only there for the reader.
{
  assessor: "",
  items: (.components | map(select(.in_scope) | {
    key: .id,
    value: {
      hint: "\(.severity) \(.name) \(.version // "")",
      verdict: "", exploitability: "", rationale: "", evidence: "", modify: "", action: ""
    }
  }) | from_entries)
}
