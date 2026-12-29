# Apps Script 後端設定

GitHub Pages 負責託管靜態網頁；Google Apps Script 負責 Google 帳號驗證，並將使用者資料與共用設定儲存在 Google 試算表。由於 Apps Script 網頁應用程式無法自訂 CORS 回應標頭，前端會透過隱藏的 iframe bridge 呼叫後端。

## 1. 建立試算表與 Apps Script 專案

1. 建立 Google 試算表，並從網址複製試算表 ID。
2. 前往 [script.google.com](https://script.google.com) 建立獨立 Apps Script 專案。
3. 將 `gas/Code.gs` 加入專案，檔名設為 `Code.gs`；新增 HTML 檔案 `Bridge`，並貼上 `gas/Bridge.html` 的內容。

## 2. 設定 Google 登入

1. 在 [Google Cloud Console](https://console.cloud.google.com/) 設定 OAuth 同意畫面，並建立 **OAuth 用戶端 ID → Web 應用程式**。
2. 在 **已授權的 JavaScript 來源** 加入 `https://jjjiiimmmmm.github.io`。
3. 若同意畫面仍在測試模式，請將要測試登入的 Google 帳號加入測試使用者。

應用程式使用 Google Identity Services 登入。後端會向 Google 驗證 ID token，並以其中已驗證的電子郵件識別使用者；不會採信瀏覽器自行提供的電子郵件地址。

## 3. 設定並初始化 Apps Script

在 Apps Script 的 **專案設定 → 指令碼屬性** 加入以下項目：

| 屬性 | 值 |
| --- | --- |
| `SPREADSHEET_ID` | 第 1 步建立的試算表 ID |
| `GOOGLE_CLIENT_ID` | 第 2 步建立的 OAuth 2.0 Web 用戶端 ID |
| `SUPERADMIN_EMAIL` | 初始 SuperAdmin 的 Google 帳號 |
| `ALLOWED_ORIGIN` | `https://jjjiiimmmmm.github.io` |

在 Apps Script 編輯器選取 `setupDatabase` 並執行一次，授權試算表與外部連線所需的權限。

## 4. 部署並連接網頁應用程式

1. 在 Apps Script 選擇 **部署 → 新增部署作業 → 網頁應用程式**。
2. **執行身分**選擇你的帳號，**誰可以存取**選擇**任何人**。指令碼會以擁有者權限寫入試算表，但所有資料請求仍須附上有效的 Google ID token。
3. 部署並授權後，複製結尾為 `/exec` 的網址。
4. 在 `index.html` 的 `GAS_WEB_APP_URL` 中，將 `PASTE_APPS_SCRIPT_WEB_APP_URL` 替換成該網址。
5. 將變更推送到 `main`，GitHub Pages 就會發布前端。日後修改 Apps Script 程式碼時，請到 **部署 → 管理部署作業 → 編輯**建立新版本。

## 試算表資料表

`setupDatabase` 會建立 `Users`、`States`、`Applications` 與 `Config` 工作表。指定的 SuperAdmin 第一次登入時會取得 SuperAdmin 權限。使用者資料會拆分成多個區塊，以符合試算表儲存格大小限制；每位使用者只能讀取自己 Google 帳號的資料。

若尚未設定 Apps Script 網址，應用程式會維持離線模式，資料仍會保存在目前瀏覽器中。
