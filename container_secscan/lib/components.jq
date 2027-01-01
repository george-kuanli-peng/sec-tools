# Trivy JSON -> one entry per component: a package at one version, a misconfiguration rule, or a secret.
# OS packages are grouped by source package (openssl, not libssl3 + openssl), because they are fixed together.
include "common";

def score: .V40Score // .V3Score // .V2Score;
def vector: if .V40Score then .V40Vector elif .V3Score then .V3Vector else .V2Vector end;
# Prefer the score of the source that set the severity; otherwise NVD, GHSA, Red Hat, then any other.
def cvss:
  . as $v
  | [([$v.SeveritySource, "nvd", "ghsa", "redhat"] + (($v.CVSS // {}) | keys))[]
     | select(. != null) | . as $s | ($v.CVSS // {})[$s] | select(. != null and score != null)
     | {source: $s, score: score, vector: vector}]
  | first // null;

def src_version:
  (if (.SrcEpoch // 0) > 0 then "\(.SrcEpoch):" else "" end) + .SrcVersion
  + (if (.SrcRelease // "") != "" then "-\(.SrcRelease)" else "" end);

def vulns:
  [.Results[]? | . as $r
   | INDEX($r.Packages[]?; .Identifier.UID // .ID // "") as $pkgs
   | $r.Vulnerabilities[]? | . as $v
   | ($pkgs[$v.PkgIdentifier.UID // $v.PkgID // ""] // {}) as $p
   | ($r.Class == "os-pkgs" and ($p.SrcName // "") != "" and ($p.SrcVersion // "") != "") as $src
   | {
       category: (if $r.Class == "os-pkgs" then "OS (\($r.Type))" else $r.Type end),
       name: (if $src then $p.SrcName else $v.PkgName end),
       version: (if $src then ($p | src_version) else $v.InstalledVersion end),
       package: $v.PkgName,
       path: ($v.PkgPath // (if $r.Class == "os-pkgs" then null else $r.Target end)),
       vuln: {
         id: $v.VulnerabilityID, severity: ($v.Severity // "UNKNOWN"), severity_source: $v.SeveritySource,
         status: ($v.Status // "unknown"), fixed: ($v.FixedVersion // ""), cvss: ($v | cvss),
         title: ($v.Title // ""), url: $v.PrimaryURL
       }
     }]
  | group_by([.category, .name, .version])
  | map((map(.vuln) | unique_by(.id) | sort_by((.severity | rank), -(.cvss.score // 0), .id)) as $list | {
      id: "\(.[0].category | sub("^OS \\((?<t>.*)\\)$"; "os-\(.t)")):\(.[0].name)@\(.[0].version)",
      kind: "vuln", category: .[0].category, name: .[0].name, version: .[0].version,
      packages: (map(.package) | unique), paths: (map(.path | select(. != null)) | unique),
      severity: $list[0].severity, count: ($list | length), counts: ($list | map(.severity) | count_sev),
      vulns: $list
    });

def misconfigs:
  [.Results[]? | .Target as $t | .Misconfigurations[]? | select((.Status // "FAIL") == "FAIL") | . + {target: $t}]
  | group_by([.ID, .target])
  | map({
      id: "misconfig:\(.[0].ID):\(.[0].target)",
      kind: "misconfig", category: "Misconfiguration", name: .[0].Title, rule: .[0].ID, version: null,
      packages: [], paths: [.[0].target], severity: (.[0].Severity // "UNKNOWN"), count: length,
      counts: (map(.Severity // "UNKNOWN") | count_sev),
      messages: (map(.Message) | unique), resolution: .[0].Resolution, url: .[0].PrimaryURL
    });

# Trivy masks the matched value; only the rule and location are kept here.
def secrets:
  [.Results[]? | .Target as $t | .Secrets[]? | . + {target: $t}]
  | group_by([.RuleID, .target])
  | map({
      id: "secret:\(.[0].RuleID):\(.[0].target)",
      kind: "secret", category: "Secret", name: .[0].Title, rule: .[0].RuleID, version: null,
      packages: [], paths: [.[0].target], severity: (.[0].Severity // "UNKNOWN"), count: length,
      counts: (map(.Severity // "UNKNOWN") | count_sev),
      messages: (map("第 \(.StartLine) 行") | unique)
    });

($min | rank) as $limit
| {
    schema: 1,
    image: {
      name: .ArtifactName, id: .Metadata.ImageID, digests: (.Metadata.RepoDigests // []),
      os: .Metadata.OS, arch: .Metadata.ImageConfig.architecture, scanned_at: .CreatedAt,
      types: ([.Results[]?.Type | select(. != null)] | unique)
    },
    assess_min: $min,
    # Trivy's own numbers, before merging binary packages: lets a reader reconcile the report with scan.json.
    raw_vulnerabilities: ([.Results[]?.Vulnerabilities[]?] | length),
    components: ([vulns[], misconfigs[], secrets[]]
      | map(.in_scope = ((.severity | rank) <= $limit or .kind == "secret"))
      | sort_by((.severity | rank), -.count, .id))
  }
