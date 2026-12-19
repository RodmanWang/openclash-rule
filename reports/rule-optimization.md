# OpenClash 规则整理报告

- 扫描文件：25
- 更新文件：15
- 去重数量：40
- 空 payload 跳过：1

## 文件隔离与安全原则

- 所有 provider 在完整预检通过后才写入；任一 YAML/结构错误则零文件写入。
- 每个文件独立分类和去重；绝不跨文件移动、复制、合并、拆分或删除规则。
- 含普通注释、复杂结构或无法可靠识别的文件保持原样并跳过。
- 空 payload（包括 NoPass.yaml）合法，原样保留。

| 文件 | 状态 | 整理前 | 去重 | 整理后 | 未分类 |
|---|---|---:|---:|---:|---:|
| target/rule-provider/Adobe.yaml | updated | 27 | 1 | 26 | 0 |
| target/rule-provider/AiTools.yaml | updated | 25 | 0 | 25 | 0 |
| target/rule-provider/Apple.yaml | updated | 38 | 10 | 28 | 0 |
| target/rule-provider/DBL.yaml | updated | 79 | 2 | 77 | 77 |
| target/rule-provider/Domestic-IP.yaml | skipped-unsupported | 0 | 0 | 0 | 0 |
| target/rule-provider/Domestic.yaml | skipped-unsupported | 0 | 0 | 0 | 0 |
| target/rule-provider/EUR·Media.yaml | unchanged | 2 | 0 | 2 | 0 |
| target/rule-provider/Game-Domain.yaml | skipped-unsupported | 0 | 0 | 0 | 0 |
| target/rule-provider/Game-IP.yaml | skipped-unsupported | 0 | 0 | 0 | 0 |
| target/rule-provider/Game.yaml | updated | 161 | 18 | 143 | 12 |
| target/rule-provider/Generally·Media.yaml | updated | 95 | 2 | 93 | 66 |
| target/rule-provider/HK·Media.yaml | updated | 28 | 0 | 28 | 0 |
| target/rule-provider/JP·Media.yaml | updated | 30 | 0 | 30 | 0 |
| target/rule-provider/KR·Media.yaml | updated | 6 | 0 | 6 | 6 |
| target/rule-provider/Microsoft.yaml | updated | 565 | 2 | 563 | 0 |
| target/rule-provider/Netflix.yaml | unchanged | 36 | 0 | 36 | 0 |
| target/rule-provider/NoPass.yaml | skip-empty | 0 | 0 | 0 | 0 |
| target/rule-provider/PayPal.yaml | updated | 3 | 0 | 3 | 0 |
| target/rule-provider/Proxy-IP.yaml | skipped-unsupported | 0 | 0 | 0 | 0 |
| target/rule-provider/Proxy.yaml | updated | 1051 | 1 | 1050 | 204 |
| target/rule-provider/Special.yaml | updated | 129 | 0 | 129 | 0 |
| target/rule-provider/TW·Media.yaml | updated | 21 | 3 | 18 | 0 |
| target/rule-provider/Telegram.yaml | unchanged | 29 | 0 | 29 | 0 |
| target/rule-provider/Test.yaml | unchanged | 10 | 0 | 10 | 0 |
| target/rule-provider/US·Media.yaml | updated | 111 | 1 | 110 | 0 |

## 分类详情

### target/rule-provider/Adobe.yaml
Adobe, Amazon

### target/rule-provider/AiTools.yaml
ChatGPT, Claude AI, Gamma AI, Google, Meta AI, Microsoft, Microsoft AI, Perplexity AI

### target/rule-provider/Apple.yaml
Apple

### target/rule-provider/DBL.yaml
Other

### target/rule-provider/EUR·Media.yaml
All4

### target/rule-provider/Game.yaml
2K, Amazon, CapCom, Easports, Epic Games, Fall Guys, Mortal Kombat, Playstation, PUBG Asia & Southeast Asia, Steam, Unity, Other

### target/rule-provider/Generally·Media.yaml
Google, Twitch, Twitter, Twitter / X, Vimeo, Youtube, Other

### target/rule-provider/HK·Media.yaml
Akamai, Amazon, HBO GO HKG, myTV_SUPER

### target/rule-provider/JP·Media.yaml
AbemaTV, Akamai, Hulu JP, Japonx, niconico

### target/rule-provider/KR·Media.yaml
Other

### target/rule-provider/Microsoft.yaml
Akamai, Microsoft

### target/rule-provider/Netflix.yaml
Netflix

### target/rule-provider/PayPal.yaml
PayPal

### target/rule-provider/Proxy.yaml
Ad, AdGuard, Adguard, Adobe, Advertising, Akamai, Amazon, Android, Apple, Asus, BT, CDN, Certificate, Chrome Extensions, Cloudflare, Clubhouse, Code, Coudflare, Dandanzan, Developer, DigiCert, Discord, Disqus, DNS, Domain Registrar, Dropbox, Dubox, Edgecast, Exception, Facebook, Fastly, GenRocket, Github, Google, GoogleCN, Instagram, Intel, IP Query, IPAD, Jomashop, Kakao Talk, Kaspersky, Ladonet, Level 3, Line, Malwarebytes, Media, Meta, Microsoft, NTP, NTT, OneDrive, PayPal, Performive LLC, Pinterest, Pixiv, Potato Chat, PotPlayer, Razer, Reddit, Riot Games, SamSung, SoftDown, SoftLayer, Sony, Spark, Sports, Subtitle, Synology, TapTa, TapTap, TV Player, Ubuntu, V2EX, Vmware, VPN, VPS, Whatsapp, Wikimedia, Wondershare, Yandex, Other

### target/rule-provider/Special.yaml
Apple, Cloudflare, DNS（abroad-direct）, DNS（AdGuardDNS）, DNS（domestic）, DNS（NovaXNS）, Download, Game, Google, local, NTP(CN), Playstation, Proxy plugin, Qiyoubooster, SMTP, Steam, SteamCN, UUBooster

### target/rule-provider/TW·Media.yaml
Amazon, Bahamut, JOOX, KKTV, LiTV, 华文电视

### target/rule-provider/Telegram.yaml
Telegram

### target/rule-provider/Test.yaml
TEST

### target/rule-provider/US·Media.yaml
Akamai, Amazon, Amazon Prime Video, Disney+, HBO NOW, Hulu, Pandora, Spotify, TikTok
