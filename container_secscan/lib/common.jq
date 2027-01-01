def sevs: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
def rank: . as $s | (sevs | index($s)) // 4;
def count_sev: . as $list | reduce sevs[] as $s ({}; .[$s] = ($list | map(select(. == $s)) | length));
# Advisory text, paths and package names come from outside: keep them from breaking or injecting into the Markdown tables.
def md: tostring | gsub("[\r\n]+"; " ") | gsub("&"; "&amp;") | gsub("<"; "&lt;") | gsub("\\["; "\\[") | gsub("\\|"; "\\|");
def code: "`" + (tostring | gsub("[\r\n]+"; " ") | gsub("`"; "'") | gsub("\\|"; "\\|")) + "`";
def row: "| " + join(" | ") + " |";
def table($head): (($head | row), ($head | map("---") | row), .[]);
