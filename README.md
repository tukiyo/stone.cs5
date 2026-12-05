# stone.cs5-y2038 — Stone for .NET Framework (C# 5.0 / csc.exe / Y2038-Safe)

`stone` (Simple Repeater, v2.4LB) を **2038年問題対応（全時刻 64bit 化）** しつつ、**Windows 標準搭載の `csc.exe` (`.NET Framework v4.0.30319` / C# 5.0)** のみでビルドできるよう移植したプロジェクトです。  
Visual Studio、NuGet、OpenSSL DLL、PCRE DLL、外部 `.config` ファイルは一切不要で、単一の `stone.exe` を生成します。

- 2038年問題の詳細な比較と解決内容については [YEAR2038_FIX.md](./YEAR2038_FIX.md) を参照してください。

## ビルド方法 (Windows)

`stone.cs5-y2038` フォルダで `build.bat` を実行するか、以下のコマンドを実行してください。

```bat
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /codepage:65001 /optimize+ /platform:anycpu /target:exe /win32manifest:app.manifest /out:stone.exe /r:System.dll /r:System.Core.dll /r:System.ServiceProcess.dll *.cs
```

## 主な対応機能

- **TCP / UDP 中継**: IPv4 / IPv6 (`v6`, `v6only`)、UDP→TCP / TCP→UDP 2バイト長フレーム中継、`-I` 発信元インタフェース指定、`-r` `SO_REUSEADDR`
- **TLS / SSL (`-q`, `-z`)**: Windows 標準 Schannel (`SslStream`) による TLS 1.0〜1.2（Win11/Server 2022 環境では TLS 1.3 も利用可能）
  - `.pfx` (`pfx=`, `pfxpat=`, `passfile=`)
  - PEM 証明書・RSA 秘密鍵 (`cert=`, `key=`, `certkey=`, `*pat`) — 純粋 C# ASN.1 DER パーサー内蔵
  - **Windows 証明書ストア** (`store=SUBJ:...`, `store=THUMB:...`, `storeCA`) — `cryptoapi.c` 相当をネイティブ対応
  - SNI 仮想ホスト切替 (`sni`, `servername=`) — 同一ポート上の複数 stone を ClientHello ピークで自動切替
  - クライアント/サーバ証明書検証 (`verify`, `verify,ifany`, `verify,once`, `verify,none`, `depth=`, `uniq`, `crl_check`, `crl_check_all`, `re<n>=`, `re-<n>=`, `ignore`, `lb<n>=<m>`)
- **HTTP プロキシ**: `proxy` / `proxy/v4only` / `proxy/v6only` (`GET`/`HEAD`/`POST`/`CONNECT`, `https://` 上流 TLS, `-x` ポート/ホスト ACL, `-H` DNS キャッシュ)
- **拡張プロトコル**: over-HTTP (`/http`), ヘッダ挿入 (`/proxy`, `/mproxy` + `\a`,`\A`,`\0`〜`\9`,`\?N...\:...\/`), POP→APOP (`/apop`), Base64 (`/base`), `/ident`
- **ロードバランシング & フェイルオーバー**: `-B`, `-b`, `-s` チャットヘルスチェック
- **管理コマンド**: `health` サーバー (`HELO`, `STAT`, `FREE`, `CLOCK`, `CVS_ID`, `CONFIG`, `STONE`, `LIMIT`, `GET`/`POST`/`HEAD`, `QUIT`), `identd` サーバー
- **Windows サービス実行**: `-M run_svc <name>`（Windows 標準の `sc.exe create` で登録し、`net start <name>` で起動）
  - 組み込みの `-M install` / `-M remove` が必要な場合は `build.bat /define:ENABLE_SERVICE_INSTALL` でビルド可能
- **長期稼働対策**:
  - TCP `Accept` / UDP `ReceiveFrom` の一時エラーでリスナーを落とさずバックオフ付きリトライ継続
  - Windows UDP の ICMP Unreachable による `WSAECONNRESET` (10054) を `SIO_UDP_CONNRESET` で無効化
  - アクティブ通信中のタイムアウト自動更新と、無通信セッション（TCP `-T` / UDP 60秒・`-u` LRU）の自動回収
  - `ThreadPool.SetMinThreads` によるバースト接続時の遅延防止と各ワーカーの例外隔離

## 使用例

```bat
rem 設定チェックのみ
stone.exe -N 127.0.0.1:80 10080

rem TLS リバースプロキシ (Windows 証明書ストア使用)
stone.exe -z store=SUBJ:myhost.example.com localhost:80 443/ssl

rem Windows サービスとして登録して起動 (管理者コマンドプロンプト)
sc.exe create repeater binPath= "\"C:\stone\stone.exe\" -M run_svc repeater -C C:\stone\stone.cfg" DisplayName= "Stone - repeater" depend= TcpIp start= demand
net start repeater
```

## アンチウイルス誤検知対策

既定の `build.bat` で生成される `stone.exe` は、アンチウイルスソフトによるヒューリスティック誤検知を最小限に抑えるため以下の設計になっています。

- **P/Invoke (`DllImport`) を完全排除**: `advapi32.dll` (`CreateService` / `OpenSCManager` 等) を既定ビルドから除外（サービス登録は Windows 標準の `sc.exe` を使用）。
- **隠し子プロセス起動 (`Process.Start` + `CreateNoWindow`) を排除**: 外部プリプロセッサ実行 (`-P`) を既定ビルドから除外（必要な場合のみ `build.bat /define:ENABLE_PREPROCESSOR` で有効化）。
- **Win32 バージョン情報とマニフェストを埋め込み**: `AssemblyInfo.cs` の製品・バージョン情報および `app.manifest`（最小権限 `asInvoker`・Windows 7〜11 対応宣言）を単一 `stone.exe` 内に埋め込み（外部 `.config` ファイル不要）。
- **純粋な .NET マネージドコード**: 難読化・パッカー・動的コード生成 (`Reflection.Emit` / `Assembly.Load`)・`unsafe` コードを一切使用しない。

### 複数台へ配布する場合（推奨）

社内 PC 等へ配布する場合は、Windows SDK 付属の `signtool.exe` でコード署名（Authenticode）を付与すると、SmartScreen や法人向け EDR での警告をさらに確実に防止できます。

```bat
signtool.exe sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /f MyCodeSignCert.pfx /p <password> stone.exe
```
