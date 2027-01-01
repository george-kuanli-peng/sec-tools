# sec-tools

資安工具集。每個子目錄是一個獨立的工具包，各有自己的說明與執行需求。

| 工具包 | 用途 | 環境 |
| --- | --- | --- |
| [container_secscan](container_secscan/README.md) | 容器映像的 SBOM、弱點掃描與風險評估報告 | Ubuntu 24.04+、Debian 13+ |

## 使用

```sh
git clone https://github.com/george-kuanli-peng/sec-tools.git
cd sec-tools/container_secscan
./install.sh --with-deps
./secscan doctor
```

使用 Claude Code 等 AI agent 時，請在工具包的子目錄中啟動，才會載入該工具包的 agent 與規則。

## 新增工具包

- 一個工具包一個子目錄，不依賴其他子目錄，並在上表加入一列。
- 掃描結果、報告、憑證與客戶資訊不可提交；產出目錄須列入該工具包的 `.gitignore`。