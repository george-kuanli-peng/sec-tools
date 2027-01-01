# container_secscan

通用的容器映像資安工具包。直接掃描本機 Docker 裡的映像，不需要先匯出 tar 檔。

| 任務 | 指令 | 產出 |
| --- | --- | --- |
| SBOM | `./secscan sbom IMAGE` | `sbom.spdx.json`、`sbom.cdx.json` |
| 映像掃描（弱點、機密、錯誤設定） | `./secscan scan IMAGE` | `scan.json`、`components.json` |
| 風險評估報告 | AI agent 或人工填寫評估後，`./secscan report RUN_DIR` | `report.md`（繁體中文） |

## 環境需求

- Ubuntu 24.04+ 或 Debian 13+，x86_64 或 ARM64
- Docker Engine，且目前使用者在 `docker` 群組內，**或**可以使用 `sudo`
- `bash`、`jq`、`curl`
- Trivy：由 `install.sh` 安裝在工具包內，不影響系統上既有的 Trivy

Trivy 與 jq 都是免費的開源軟體，不需要授權。目前只支援 Docker，不支援 Podman 或獨立的 containerd。

## 安裝

```sh
chmod +x secscan install.sh      # 從 Windows 複製過來時需要
./install.sh --with-deps         # 用 apt 安裝 jq、curl，再安裝 Trivy
./secscan doctor                 # 檢查環境
```

Docker Engine 請依[官方文件](https://docs.docker.com/engine/install/)安裝。加入 `docker` 群組等於取得主機的 root 權限，因此不加入也可以，見下方「使用 sudo」。

## 使用

```sh
# 1. 說明部署情境，風險評估會以此為依據
cp examples/context.md context.md    # 編輯內容

# 2. 產生 SBOM 並掃描
docker pull nginx:1.29
./secscan all --context context.md nginx:1.29

# 3. 評估：在 Claude Code 中輸入「評估 <結果目錄> 並產生風險報告」
#    其他 agent 或人工評估請依 docs/RISK-REPORT.md

# 4. 產生報告（agent 會自行執行）
./secscan report reports/nginx_1.29/<時間>
```

每次執行都建立新的結果目錄，不會覆蓋舊結果。元件很多時，可用 `--assess-min HIGH` 只逐項評估 HIGH 以上的項目；其餘仍會列在報告中，標示為「未評估」。所有選項見 `./secscan help`。

### 使用 sudo

使用者不在 `docker` 群組時，照常執行即可：

```sh
./secscan all --context context.md nginx:1.29
```

工具遇到 Docker 權限不足時會改用 sudo，並在需要時詢問密碼。只有 `docker` 與 `trivy` 以 root 執行（Trivy 要直接讀取 Docker socket），結果檔案仍屬於目前使用者。

| 設定 | 行為 |
| --- | --- |
| `SECSCAN_SUDO=auto`（預設） | Docker 回報權限不足時才使用 sudo |
| `SECSCAN_SUDO=1` | 一律使用 sudo |
| `SECSCAN_SUDO=0` | 不使用 sudo，沒有權限就停止 |

- 也可以整支以 `sudo ./secscan ...` 執行，結束時會把結果目錄的擁有者改回原本的使用者。sudo 預設會清除環境變數，需要時請寫在指令內，例如 `sudo SECSCAN_OFFLINE=1 ./secscan scan IMAGE`。
- `check`、`report` 與 `update-db` 不需要 Docker 權限，不必加 sudo。`install.sh` 也不必，它只在 `--with-deps` 安裝套件時自行呼叫 sudo。
- CI 或 AI agent 沒有終端機可輸入密碼，會直接停止而不會卡住。請先由使用者在終端機執行 `scan`，再把結果目錄交給 agent 評估。
- 不建議為此替 `docker` 設定免密碼 sudo，效果等同免密碼的 root。

### SBOM 補充項目

Trivy 偵測不到手動下載的程式，例如用 `curl` 安裝的執行檔。請仿照 `examples/sbom-extra.json` 列出，再用 `--sbom-extra FILE` 補進 SPDX SBOM。這些項目只出現在 SBOM，**不會被掃描弱點**。

### CI

```sh
./secscan scan --fail-on CRITICAL,HIGH IMAGE
```

發現指定等級的弱點時，以結束碼 3 結束。此選項只檢查弱點，不檢查機密與錯誤設定。

### 離線環境

在能連網的機器上執行 `./install.sh` 與 `./secscan update-db`，把 `tools/` 和 `.cache/` 一起複製到離線機器的工具包內，再執行：

```sh
SECSCAN_OFFLINE=1 ./secscan all IMAGE
```

兩台機器的 CPU 架構須相同。弱點資料庫超過 7 天未更新時會出現警告。內部有鏡像站時，可改設 `TRIVY_DB_REPOSITORY`、`TRIVY_JAVA_DB_REPOSITORY` 與 `TRIVY_CHECKS_BUNDLE_REPOSITORY`。

## 更新 Trivy

版本與 SHA-256 鎖定在 `trivy.lock`，目前為 **0.77.0**。`secscan` 只執行版本相符的 Trivy。

- **不可使用 0.69.4、0.69.5、0.69.6**：2026 年 3 月供應鏈攻擊的受影響版本（CVE-2026-33634）。
- **應使用 0.72.0 以上**：之前的版本有路徑穿越弱點（GHSA-mcj4-mphf-j9ff、GHSA-8rc5-4fr6-64pw）。

更新步驟：

1. 查看 [Trivy 安全公告](https://github.com/aquasecurity/trivy/security/advisories)。建議等新版發布一到兩週後再採用。
2. 從該版本的 `trivy_<版本>_checksums.txt` 取得兩個架構的 `tar.gz` 雜湊值，改寫 `trivy.lock`。
3. 執行 `./install.sh` 與 `./secscan doctor`，再掃描一個已知的映像，確認結果合理。

弱點資料庫與程式版本分開，每次連網掃描時會自動檢查更新。

## 安全設計

- 掃描只使用本機映像，不會自動改抓遠端的同名映像。
- 掃描時停用目前目錄的 `.trivyignore`、`trivy.yaml` 與會過濾結果的 `TRIVY_*` 環境變數，避免弱點被默默忽略。
- 關閉 Trivy 的使用資料回傳。連網掃描仍會下載資料庫；掃描含 JAR 的映像時，可能會向 Maven 查詢套件資訊，離線模式則不會。
- 報告的版本、CVSS 與數量由程式帶入，AI 只寫判斷。判斷缺漏、格式錯誤，或對應到不存在的元件時，不會產生正式報告。
- 「接受風險」必須填寫負責人。這是格式檢查，無法證明該人員確實同意。
- 結果目錄只有擁有者可讀，並排除在 Git 之外。

## 限制

- 只找得到已公開且 Trivy 資料庫收錄的弱點，不含原始碼掃描、滲透測試或執行期監控。
- AI 的判定須經人員複核，特別是「誤判」與「無可被利用風險」。
- SBOM 與報告沒有數位簽章。
