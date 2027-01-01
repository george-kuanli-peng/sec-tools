# Terminal summary after a scan.
include "common";
def total($k): map(select(.kind == $k) | .count) | add // 0;
.image as $i | .components as $c
| ($meta[0].trivy.VulnerabilityDB.UpdatedAt // null) as $db
| "",
  "映像      \($i.name)（\($i.os.Family // "未知") \($i.os.Name // "")，\($i.arch // "未知")）",
  "弱點資料庫 \($db // "未知")",
  (sevs[] as $s | "  \($s + "          " | .[0:10])\($c | map(select(.kind == "vuln") | .counts[$s]) | add // 0)"),
  "  錯誤設定 \($c | total("misconfig"))，機密 \($c | total("secret"))",
  "  元件 \($c | length) 個，其中 \($c | map(select(.in_scope)) | length) 個須逐項評估",
  (if $i.os.EOSL then "警告：此映像的作業系統版本已終止支援，弱點結果可能不完整" else empty end),
  (if $db and (now - ($db | sub("\\.[0-9]+Z$"; "Z") | fromdate)) > 7 * 86400 then "警告：弱點資料庫已超過 7 天未更新" else empty end),
  ""
