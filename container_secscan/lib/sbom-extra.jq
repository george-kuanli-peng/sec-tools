# Add software Trivy cannot detect (files fetched with curl, interpreters unpacked by hand ...) to an SPDX SBOM.
([.relationships[] | select(.spdxElementId == "SPDXRef-DOCUMENT" and .relationshipType == "DESCRIBES") | .relatedSpdxElement] | first) as $image
| ($extra[0] | if type != "array" then error("--sbom-extra 的內容必須是 JSON 陣列") else . end
   | to_entries | map(.key as $n | .value
     | if (.name and .version) then . else error("--sbom-extra 每一項都需要 name 與 version") end
     | {
         SPDXID: "SPDXRef-Extra-\($n + 1)", name, versionInfo: .version,
         downloadLocation: (.download // "NOASSERTION"), filesAnalyzed: false,
         licenseConcluded: "NOASSERTION", licenseDeclared: (.license // "NOASSERTION"), copyrightText: "NOASSERTION"
       }
       + (if .purl then {externalRefs: [{referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: .purl}]} else {} end))) as $new
| .packages += $new
| .relationships += [$new[] | {spdxElementId: $image, relationshipType: "CONTAINS", relatedSpdxElement: .SPDXID}]
