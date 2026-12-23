# adguard-tw-blocklists

把[終結內容農場](https://danny0838.github.io/content-farm-terminator/)的詐騙網站與內容農場清單，轉成 AdGuard Home 可擋子網域的格式。每天 04:17（台灣時間）自動檢查更新。

原始清單是純網域格式，AdGuard Home 只會擋完全相同的主機名，`www.` 等子網域擋不到。這裡改用 `||domain^`。

## 訂閱網址

```
https://raw.githubusercontent.com/blackjw1212/adguard-tw-blocklists/main/scam-sites.txt
```

```
https://raw.githubusercontent.com/blackjw1212/adguard-tw-blocklists/main/content-farms.txt
```

## 轉換規則

- 一般網域會連同子網域一起擋。
- 共用網域後綴（依 [Public Suffix List](https://publicsuffix.org/)，例如 `myshopify.com`）和 `exact_only.txt` 裡的平台，只擋主機名本身。
- 網址路徑規則、`51*.com` 這類過寬的萬用字元、IP 和無效項目會略過。各類數量記在 `status.json`。
- 若會擋到 `never_block.txt` 的網域，或規則數驟減超過 20%，就中止更新，保留上一版。

## 誤封處理

把網域加進 `exact_only.txt` 後推送，會立即重新產生清單。清單內容有誤請回報給上游專案。

## 授權

MIT。清單資料來自 Danny Lin 與終結內容農場貢獻者，資料來源包含內政部警政署 165、數位發展部與 TWNIC。
