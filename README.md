# ESP32 電燈開關（免改牆內線路・舵機智慧開關）

![ESP32-C3](https://img.shields.io/badge/Hardware-ESP32--C3_%2B_MG90S-E7352C?logo=espressif&logoColor=white)
![Arduino](https://img.shields.io/badge/Firmware-Arduino_C%2B%2B-00979D?logo=arduino&logoColor=white)
![Hermes](https://img.shields.io/badge/Hermes-Telegram_Plugin-26A5E4?logo=telegram&logoColor=white)
![CI](https://img.shields.io/badge/CI-pytest_%2B_Arduino_CLI-10B981)

> **不用拆開電箱、完全不碰高壓電！用一塊 ESP32-C3 加上便宜的 MG90S 舵機黏在傳統牆壁開關外側，透過手機捷徑、區網網頁或在 Telegram 說「開燈／關燈」就能物理按壓開關。**

![ESP32-C3 免改線智慧電燈開關系統架構](docs/overview.png)

## 一眼看懂設計亮點

| 亮點 | 實際解決什麼問題 |
| --- | --- |
| **100% 低壓免改線** | 接線都在 USB 5V 低壓側，舵機從牆面外側按壓開關並自動回中，安全又適合租屋族。 |
| **三種控制方式** | ① 開區網網頁點按鈕；② iPhone 捷徑單次呼叫 `POST /api/move` 秒切；③ 在 Telegram 私聊對 Hermes 說「開燈」「關燈」「狀態」。 |
| **防呆不連按＋自動自癒** | 關閉 Wi-Fi 省電避免漏接；斷線 2 分鐘或卡住 30 秒看門狗自動重啟；開關指令只送一次避免連按兩次。 |
| **好查問題的連線診斷** | 路由器換 IP 時可用 MAC 自動尋回；電腦開 VPN 擋住區網時主動提示；跨重開機記住上次 Wi-Fi 斷線原因與重連次數。 |

```mermaid
flowchart LR
    WEB["區網網頁
LAN_URL"] -->|"HTTP 控制"| ESP["ESP32-C3
(USB 5V 供電)"]
    IOS["iPhone 捷徑
POST /api/move"] -->|"X-Switch-Key"| ESP
    TG["Telegram 私聊
「開燈 / 關燈 / 狀態」"] --> HERMES["電腦端 Hermes 外掛
(含 MAC 尋址與 VPN 診斷)"] --> ESP
    ESP -->|"GPIO4 PWM"| SERVO["MG90S 舵機
從外側按壓牆壁開關"]
```

- [ESP32 韌體原始碼](firmware/WallSwitch/WallSwitch.ino)
- [Hermes Telegram 外掛](hermes/wall-switch-telegram/)

## 接線

本專案的接線都在 USB 低壓側。舵機固定在牆壁開關外側。先拔掉 USB 電源再接線。

| 電源或訊號 | 接到哪裡 |
| --- | --- |
| 綠色 USB 取電端子的 5 V 正極 | ESP32 的 `5V` 腳與舵機紅線，從正極 WAGO 各拉一條 |
| 綠色 USB 取電端子的負極 | ESP32 的 `GND` 與舵機棕線，從負極 WAGO 各拉一條 |
| ESP32 的 `GPIO4` | 舵機訊號線，MG90S 常見為橙色 |

ESP32 由 `5V` 排針供電時，板子的 USB‑C 留空。要用電腦 USB 上傳韌體，先拔掉綠色端子的電源，並取下板上 `5V` 的外接線。使用 WAGO 221‑413 時，請依原廠規格選線與剝線。這個裝置在換掉 WAGO 到 ESP32 的兩條細供電線後，才通過共用 5 V 電源的測試。

## 燒錄與連線

1. 在 Arduino IDE 安裝 Espressif 的 ESP32 板卡套件，開啟 `firmware/WallSwitch/WallSwitch.ino`。實測使用 3.3.12，板型選 **ESP32C3 Dev Module**，啟用 **USB CDC On Boot**。
2. 上傳後打開 115200 baud 的序列監控。首次啟動會顯示 `AP_SSID`、`SETUP_KEY` 和 `SETUP_URL`。將 `SETUP_KEY` 存在本機。
3. 手機加入 `AP_SSID`，用 `SETUP_KEY` 當密碼，再打開 `SETUP_URL`，填入家中 2.4 GHz Wi‑Fi 的名稱與密碼。
4. 配對後讓手機切回家中 Wi‑Fi，等約 90 秒讓設定熱點關閉，再開序列監控顯示的 `LAN_URL`。帳號是 `light`，密碼是 `SETUP_KEY`。
5. 舵臂離開牆壁開關時，先測對中、開燈、關燈。調整固定位置和行程，讓舵臂能按下開關並回中。

## 連接 Hermes 和 Telegram

1. 在能連到 ESP32 控制頁的電腦上設定 Hermes 的 Telegram 頻道。將你的 Telegram 使用者 ID 加到該設定檔的 `TELEGRAM_ALLOWED_USERS`。實測使用 Hermes Agent 0.23.0。
2. 在該設定檔執行 `hermes --profile wall-switch config path`，找出設定檔資料夾。把 `hermes/wall-switch-telegram` 複製到該資料夾的 `plugins` 下面。若設定檔名稱不同，指令和下方設定都換成實際名稱。
3. 把 `device-credential.example.txt` 複製成 `device-credential.txt`，只替換尖括號內的內容，保留「設定密碼」後的全形空格。
4. 把 `settings.example.json` 複製成 `settings.json`，改成自己的設定。

   | 欄位 | 填入內容 |
   | --- | --- |
   | `address` | `LAN_URL` 裡的家用區網 IPv4，只填位址 |
   | `mac` | ESP32 的 Wi‑Fi MAC（例如 `3c:0d:0d:41:4e:74`）。換路由器、位址變了時，外掛會用它在區網找到 ESP32，並自動改寫 `address`。可省略 |
   | `credential_file` | `device-credential.txt` 的絕對路徑 |
   | `telegram_env_file` | 該 Hermes 設定檔的 `.env` 絕對路徑 |
   | `telegram_profile` | 實際使用的 Hermes 設定檔名稱 |

5. 執行 `hermes --profile wall-switch plugins enable wall-switch-telegram`。Gateway 運作後，在授權帳號和機器人的私聊傳「狀態」，再測「開燈」和「關燈」。也可以用 `/light status`、`/light on` 和 `/light off`。

「狀態」查的是控制頁能否連線。ESP32 可以回報舵機指令已完成，燈泡實際亮熄要以現場看到的為準。使用 Telegram 時，執行 Hermes Gateway 的電腦與 ESP32 都要保持上線。

## iPhone 捷徑（單次請求快速版）

舊版捷徑需要先 `GET /nonce` 再 `POST /move`（共 4～6 次來回加上 `303` 轉址與 HTML 解析），容易多等 2～5 秒。更新韌體後可直接用單一動作「取得 URL 內容」呼叫 `/api/move`：

- **URL**：`http://<ESP32 的區網 IP>/api/move?side=on`（關燈改 `side=off`；請填 IP，不要用 `.local`）
- **方法**：`POST`
- **標頭**：`X-Switch-Key` 填入本機保存的 `SETUP_KEY`
- 回傳純文字 `ok`（HTTP 200），不再重導向或回傳 HTML。

## 連線穩定性與自動檢查

- 韌體用 `WiFi.setSleep(false)` 關掉 Wi‑Fi 省電，避免 ESP32 偶爾來不及回應。改韌體時不要拿掉。
- Hermes 外掛連不到 ESP32 時，會在約 15 秒內重試查詢控制頁；送出開關燈的指令只送一次，不會重送，避免舵機連按兩次。
- 已存好的 Wi‑Fi 連不上超過 2 分鐘，ESP32 會自己重開；程式卡住 30 秒，看門狗（自動重開保護）也會讓它重開。用設定熱點配網時不會自動重開。
- 換路由器或路由器重開後，ESP32 的區網位址可能會變（2026-12-10 從 `.114` 變 `.103`）。Telegram 外掛設定 `mac`、轉發器加上 `--mac` 後，連不到舊位址時會用 MAC 在區網找到新位址：外掛會更新 `settings.json`，轉發器會記在 `relay.log`。開關燈只在確定換了位址時才重送，舊位址根本沒連上，所以不會按兩次。
- 轉發器的參數放在 `relay/settings.json`（照 `relay/settings.example.json` 填，不會上傳 GitHub），開機自動啟動只要執行 `pythonw.exe "...\relay\wall_switch_relay.py"`。Windows 的 Run 啟動指令上限是 260 字，2026-12-20 重開機後轉發器沒啟動，當時的指令有 347 字。啟動和啟動失敗都會記在 `relay.log`。
- 改完自動啟動或重啟轉發器後，執行 `powershell -ExecutionPolicy Bypass -File relay\check.ps1`。它會讀 Windows 真正的啟動設定，並確認轉發器在執行、不會跟著別的程式被關掉、電腦在電燈的 Wi-Fi 上。（2026-12-23 轉發器跟著啟動它的桌面 App 一起被關掉；而且從 App 裡改的啟動設定只有 App 自己看得到，2026-12-24 才發現）
- 電腦跳到別的 Wi-Fi（例如舊路由器）時就找不到電燈。轉發器和 Telegram 外掛會直接說「電腦連到別的 Wi-Fi」。（2026-12-24）
- 執行 Hermes 的電腦開著 VPN（例如 Proton VPN）時，可能整個區網都被擋住，看起來就像 ESP32 斷線。外掛連不到 ESP32 時會順便 ping 路由器；路由器也不通，就會回覆「問題在電腦這邊，請先把 VPN 斷線」。
- 在 Telegram 傳「狀態」，會顯示已連續運作多久、上次啟動原因（通電、電壓不足、斷線自動重開、程式卡住等），以及 Wi‑Fi 重連了幾次，方便查斷線原因。
- ESP32 會記下每次 Wi‑Fi 連不上的原因（找不到路由器、密碼被拒、交換密碼逾時、被路由器踢掉等），自己重開也不會忘（拔電才會清掉）。連回來後，Telegram「狀態」會多一行「上次斷線的原因」，以及連回來前失敗、自動重開了幾次；`/health` 也有 `wifi_fail`、`wifi_code`（原始代碼）、`wifi_fails`、`offline_restarts`。（2026-12-12 ESP32 斷線好幾個小時卻查不出原因後加上）
- 修改後執行 `python -m pytest tests`（需要 `pytest`、`requests`），確認上述幾點和目前舵機行程沒有被改掉。GitHub 也會在每個 PR 自動跑測試並編譯韌體。

裝置密碼、Telegram Token 和實際設定留在本機。對外分享時使用 repo 裡的空白範本。
