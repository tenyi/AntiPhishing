# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 專案概述

Windows 桌面 GUI 郵件防護工具（Rust 2024 edition，`anti-phishing-gui`）。從 IMAP 讀取指定日期郵件，**逐封送地端 LLM（OpenAI 相容 API）判定是否釣魚**，判定為真者搬移至 `phishing_mailbox`；既有關鍵字/評分規則僅作 log 參考。技術棧：`eframe`（wgpu 後端）+ `tray-icon` + `single-instance`；網路與解析用 `imap`、`mailparse`、`quick-xml`、`zip`、`ureq`。

## 常用指令（PowerShell）

```powershell
cargo check          # 型別檢查
cargo fmt --check    # 格式檢查（CI 級驗證）
cargo fmt            # 格式化
cargo test           # 單元測試（不連線真實 IMAP）
cargo test <名稱>     # 跑單一測試，如 cargo test detects_external_word_image_relationship
cargo run            # 開發模式執行
cargo build --release  # Release 建置
```

Release 執行檔：`.\target\release\anti-phishing-gui.exe`。執行檔旁需有 `config.toml`；從其他工作目錄啟動時，`config.toml` 是相對路徑（`CONFIG_PATH`），須以執行檔所在目錄為工作目錄。

## 架構

判定核心（設定結構、評分、LLM 判定、IMAP 操作、DOCX 偵測、.eml 評估）在共用 crate `../AntiPhishingCore`（以 `use antiphishing_core::*` 引入，核心的測試在該 crate）；本專案 `src/main.rs` 只放 GUI、掃描主迴圈 `scan_mail`、搬移確認、排程、日誌與進度持久化，`src/theme.rs` 放外觀。以下條目中的 `llm_judge`、`phishing_score` 等函式實作位於核心：

- **設定**：`Config`（imap / detection / gui 三段）載入自專案目錄 `config.toml`，載入失敗時用 `Config::default()` 並顯示警告；GUI「儲存設定」寫回 `config.toml`（`toml::to_string_pretty`）。
- **掃描流程** `scan_mail`：`connect`（imaps 或 starttls）→ `select` 來源信箱 → `uid_search("ON <date>")` → `uid_fetch RFC822` → `parse_mail` → `llm_judge`（判定為 `is_phishing` 者）暫存進待隔離清單；若開啟確認（預設），掃描一氣呵成跑完並加入 `pending_queue`，立即登出斷開 IMAP 連線；若未開啟確認，則於本輪中直接自動搬移。掃描結束後斷點正常推進，背景定時排程絕不因等待確認而卡死。
- **搬移確認與佇列**：`[gui] confirm_before_move`（預設 true）開啟時，掃描發現之疑似郵件存入 `pending_queue`（持久化於 `scan_state.toml` 跨重啟保留），UI 彈出確認視窗（Modal Dialog）並於頂部顯示提醒橫條。使用者點擊「隔離選取郵件」時，啟動獨立短暫的搬移 Worker（`execute_move_task`）：重新建立乾淨連線 → 搬移所選 UID（具郵件不存在之容錯機制）→ `uid_expunge` → 立即登出關閉連線，並自佇列剔除已搬移項目；點擊「全部跳過」或「稍後處理」不阻塞背景排程。
- **LLM 判定（決策依據）** `llm_judge`：POST `{[llm].base_url}/chat/completions`（`ureq`，逾時在 `Agent` 上設定；若有 `api_key` 則附加 `Authorization: Bearer <api_key>`），system 提示要求嚴格 JSON `{"is_phishing": bool, "reason": str}`、不確定一律 false（含 QR code/手機掃描、品牌網域偽裝、關稅/手續費等訊號）；user 內容為 From/Subject/內文（截斷至 `max_chars`），DOCX 外部圖片連結（`external_word_image_targets`）附為提示行。內文經 `extract_body_text` 自 subparts 提取（mailparse 的 `get_body()` 對 multipart 回傳空）：text/plain + text/html 轉純文字（`html_to_text` 剝 style/script、base64 圖，保留 img alt）；charset 未指定（mailparse 預設 us-ascii 會亂碼）時改以 UTF-8 解碼。`parse_llm_verdict` 容許 ` ```json ` 圍欄。**`base_url`/`model` 為空＝停用**（掃描不搬移）；單信抓取或解析失敗＝該封跳過、記 log、繼續（不中斷整輪掃描）。
- **評分** `phishing_score`：可疑寄件網域 +4、關鍵字命中 +min(count,3)、≥2 個連結 +2、連結含 `@` +3、QR 內嵌圖（quishing）+4、品牌偽裝（From 顯示名稱含 DHL/FedEx/UPS/momo/PChome/蝦皮 等但網域非官方，`BRAND_OFFICIAL_DOMAINS`）+3、DOCX 外部圖片 +`external_word_image_score`、信任網域 −3；**僅寫入 log 供參考，不再決定搬移**。
- **DOCX 偵測**：附件 `ZipArchive` 掃 `word/*.rels`，只取 `Type` 以 `/image` 結尾、`TargetMode=External`、`http(s)://` 開頭的 Relationship。刻意不連網下載、不啟動 Office。
- **排程**：無獨立排程執行緒；`eframe::App::logic` 每幀 poll，`Instant >= next_check` 時觸發掃描（`request_repaint_after(1s)` 保持喚醒）。啟動、排程定時掃描與手動指定日期皆掃「前一日＋指定日」（防伺服器 UTC 跨日時區落差）；排程掃描配合 `last_seen` 斷點續掃，手動點擊「立即掃描指定日期」則強制傳入 `last_seen = None` 進行全量檢查。`receiver.is_some()` 護欄同時擋住 pending 確認期間的二次掃描（包含系統匣「立即掃描」）。
- **日誌與進度持久化**：所有執行紀錄經 `App::push_log` 統一處理——附加寫入執行檔目錄下 `logs/YYYY-MM-DD.log`（每行 `[YYYY-MM-DD HH:MM:SS]` 前綴；無新郵件之空掃不寫日誌），並入列 `logs: Vec<LogEntry>`（寫入時 `prune_logs` 只留當日條目）。每輪 Done 後以 `persist_scan_state` 將斷點（UIDVALIDITY＋最大已判定 UID）與最後判定郵件資訊寫到 `scan_state.toml`；`App::new` 載入該檔回復 `last_seen`／`last_check`／`last_mail`，使重啟後首輪即靠 `filter_new_uids` 跳過舊信。載入失敗＝警告＋全量重掃（安全側）；寫檔失敗只提示一次不影響掃描；啟動時另清理超過 `[gui] log_retention_days` 天（`LOG_RETENTION_DAYS` 預設 30；0＝永不清理，`cleanup_retention_days` 轉換）的舊日誌並回填今日尾端 200 行（`BACKFILL_LOG_LINES`，自動過濾空掃歷史）到 UI。
- **UI 布局**：主畫面為三張卡片（`theme::card`）：「狀態」（掃描進度只在此顯示一次；另以 `theme::stat` 並列最後檢查、下次檢查倒數、待確認隔離數）、「掃描」（日期、立即掃描、.eml 判定）、「執行紀錄」（填滿剩餘高度，恆顯示，空時顯示「尚無執行紀錄」；時間戳由 `split_log_line` 拆出，只顯示時分秒）；有待確認郵件時頂部顯示 danger 色橫條。設定頁以分頁按鈕切換，內容包在卡片內。
- **外觀主題**：`[gui] theme`（`system`／`light`／`dark`，預設 `system`）；`theme::install_style` 於 `App::new` 安裝間距、字級、圓角與兩套底色，`theme::apply_theme` 套用偏好；主畫面頂列按鈕與「排程與系統匣」分頁的下拉選單可即時切換，按「儲存設定」才寫入。顏色一律取自 `theme::palette`（依深淺色），不要寫死 `Color32::from_rgb`；主要／危險操作按鈕用 `theme::filled_button`，單行輸入框用 `theme::text_input`。
- **系統匣**：關閉視窗預設轉為縮小至系統匣（`CancelClose` + `Visible(false)` 或 `Minimized(true)`，視 `hide_taskbar_when_minimized`）；真正退出僅經系統匣「結束」（先設 `allow_exit` 再 `Close`）。`single-instance` 在 `main` 入口防重複啟動。
- **字型**：`font_family` 支援字型檔路徑或固定映射（Noto Sans TC → `NotoSansTC-Regular.otf`（刻意不用可變字型 VF：egui 無法指定字重，預設字重過細），Windows 找不到時退回微軟正黑體、微軟正黑體 → `msjh.ttc`），啟動時注入 egui，改後需重啟。

## 開發守則

- UI 文字、日誌、註解一律 **zh-TW 繁體中文**；KISS 原則，不引入多餘抽象。
- 帳密僅存 `config.toml`（已在 `.gitignore`），不得寫死程式碼或提交版本控制。
- 附件偵測不可連網下載外部資源或啟動外部 Office 程式。
- **每次修改完成後必須更新 `Cargo.toml` 的版號**再提交：新功能升 minor（0.3.0 → 0.4.0）、錯誤修正升 patch（0.3.0 → 0.3.1）；版號同步更新 `Cargo.lock`（跑一次 `cargo check` 即可）。
- 修改後驗證：`cargo check` + `cargo fmt --check` + `cargo test` 皆須通過。
