# stone の 2038年問題と `stone.cs5-y2038` (.NET Framework / C# 5.0 版) での解決内容

## 1. 結論（サマリー）

| 項目 | 元の C 版 (`stone/stone.c`) | `.NET Framework` 版 (`stone.cs5-y2038`) |
|---|---|---|
| **2038年問題の影響** | **あり**（Windows 版は **64bit ビルドでも発生**） | **解消済み**（32bit / 64bit ビルドとも安全） |
| **時刻の上限** | 2038年1月19日 12:14:07 (JST) | 西暦 **9999年12月31日** (`System.DateTime`) / 64bit `long` |
| **最悪時の挙動** | ログ時刻が 1901年へ巻き戻り、**NULL 参照でクラッシュ** | 通常どおり稼働継続 |
| **49.7日連続稼働問題** | Windows 版 `GetTickCount()` にラップあり | **解消済み**（`DateTime.UtcNow` ベース） |
| **TLS 実装** | OpenSSL 1.0.x（32bit `long` 依存箇所あり・保守終了） | Windows 標準 Schannel (`SslStream`) |
| **ビルド環境** | Visual Studio + OpenSSL 1.0 + PCRE が必要 | **Windows 標準の `csc.exe` のみ**で単一 `stone.exe` 生成 |

---

## 2. そもそも 2038年問題とは？

UNIX 時刻（1970年1月1日 00:00:00 UTC からの経過秒数）を **符号付き 32bit 整数** で扱うプログラムは、最大値 `2,147,483,647` に達する **2038年1月19日 03:14:07 UTC（日本時間 12:14:07）** の 1 秒後にオーバーフローし、値が **マイナス（`-2,147,483,648` ＝ 1901年12月13日）** に反転してしまいます。

```
2038-01-19 12:14:07 JST  ->  +2,147,483,647 (0x7FFFFFFF)  正常
2038-01-19 12:14:08 JST  ->  -2,147,483,648 (0x80000000)  1901年に巻き戻り・異常動作
```

> **Windows 特有の落とし穴**:  
> Windows の C/C++（MSVC）では **64bit ビルド（x64）であっても `long` 型は 32bit** です。そのため、64bit でビルドしても 32bit 前提の関数・構造体・キャストが残っていると 2038年問題が発生します。

---

## 3. 元の C 版 (`stone.c`) で 2038年以降に起きる具体的な問題

元の C 版（`stone/stone.c` v2.4LB）には、以下の 5 箇所に 2038年（および長期稼働）の危険があります。

### ① Windows 用 `localtime_r` の 32bit 切り捨てとクラッシュ
- **該当箇所**: `stone/stone.c` L903–L943
```c
// stone.c L907
ll = Int32x32To64(*clock, 10000000) + 116444736000000000ULL;
```
- `time_t` が 64bit でも `Int32x32To64` が `*clock` を **符号付き 32bit (`LONG`) に切り捨てる**ため、2038年を超えた瞬間に負数となり 1901年に巻き戻ります。
- さらに `FileTimeToSystemTime()` が失敗して `localtime_r()` が `NULL` を返した場合、呼び出し元の `strntime()` に `NULL` チェックがないため **`Month[t->tm_mon]` でアクセス違反クラッシュ**します。

### ② Windows 用 `gettimeofday` の `tv_sec` オーバーフロー
- **該当箇所**: `stone/stone.c` L946–L963, L982
```c
// stone.c L955, L982
tv->tv_sec = start + (tick / 1000);
...
strntime(str+pos, LONGSTRMAX-pos, (time_t*)&tv.tv_sec, tv.tv_usec);
```
- Windows (Winsock2) の `struct timeval.tv_sec` は **Win64 でも符号付き 32bit `long`** です。2038年に負数へ反転し、`now` との比較が毎回不一致となって時刻計算が破綻します。
- また、64bit `time_t` 環境で 32bit の `&tv.tv_sec` を `(time_t*)` に強制キャストしているため、隣接メモリ（`tv_usec`）まで巻き込んで読み出す不具合も潜んでいます。

### ③ TLS セッションキャッシュ & `health CLOCK` の 32bit `long` キャスト
- **該当箇所**: `stone/stone.c` L3871, L6115
```c
// stone.c L3871 (OpenSSL 1.0.x は long tm を受け取る)
SSL_CTX_flush_sessions(ctx, pair->clock);

// stone.c L6115
snprintf(str, LONGSTRMAX, "now=%ld established=%d readwrite=%d", (long)now, ...);
```
- Windows では `long` が 32bit のため、OpenSSL のセッション期限管理に負の値が渡され、`health` の `CLOCK` 応答も `now=-2147483648` になります。

### ④ 32bit `time_t` 環境でのタイムアウト破綻と番兵値衝突
- **該当箇所**: `stone/stone.c` L3075, L5525, L7342, L8055, L10197
- TCP アイドルタイムアウト（`clock - pair->clock > pair->timeout`）、UDP タイムアウト、DNS キャッシュ期限、ヘルスチェック間隔の減算が 2038年境界でオーバーフローし、**即切断またはタイムアウト不能**になります。
- リスト先頭の番兵値に `pair->clock == -1` を使用しているため、`time()` がエラー等で `-1` を返すとリスト構造が壊れます。

### ⑤ おまけ：Windows 版の 49.7日問題
- **該当箇所**: `stone/stone.c` L948
- `GetTickCount()` は 32bit ミリ秒カウンタのため、OS 起動から **約 49.7日ごとに 0 へ巻き戻り**ます。

---

## 4. `.NET Framework` 版 (`stone.cs5-y2038`) での解決内容

`.NET Framework` 版では、時刻管理・TLS・ソケット制御をすべて 64bit 前提の .NET 標準 API に置き換えています。

| 機能領域 | `.NET Framework` 版の実装 | 該当ファイル |
|---|---|---|
| **ログ・アカウンティング時刻** | `DateTime.Now`（64bit、西暦 9999年12月31日まで）を直接フォーマット。`NULL` 参照や 1901年戻りは発生しない | `Logger.cs` (`FormatStoneTime`) |
| **UNIX タイムスタンプ・統計** | `StoneStats.UnixNow()`・`LastEstablishedUnix`・`LastReadWriteUnix`・`LastActiveUnix` をすべて **64bit `long` (`Int64`)** で保持・`Interlocked.Read/Exchange` で排他更新 | `Types.cs`, `Commands.cs`, `Server.cs` |
| **UDP セッション管理** | 64bit の `DateTime.UtcNow.Ticks` (`long`) で最終通信時刻を管理し、60秒経過または `-u` 上限超過時に自動回収 | `UdpRelay.cs` |
| **TCP / HTTP / プロキシタイムアウト** | 絶対エポック秒ではなく `ReadTimeout` / `WriteTimeout`（相対ミリ秒）をチャンク送受信ごとに更新 | `TcpRelay.cs`, `HttpProxy.cs` |
| **DNS キャッシュ & ヘルスチェック** | `DateTime.UtcNow` と `TimeSpan` による期限比較（`GetTickCount()` 不使用のため 49.7日問題もなし） | `Acl.cs`, `HealthAndLB.cs` |
| **TLS / 証明書有効期限** | OpenSSL 1.0.x を廃止し Windows 標準 `SslStream` (Schannel) + `X509Certificate2` / `X509Chain`（64bit `DateTime` / `FILETIME`）で検証 | `TlsSupport.cs`, `Server.cs` |

---

## 5. 長期稼働に向けたその他の主な違い（元 C 版からの改善点）

2038年問題以外にも、Windows での長期安定稼働のために以下の改善を行っています。

1. **一時エラー時のリスナー自動リトライ**: TCP `Accept` や UDP `ReceiveFrom` で一時エラー（FD 上限・ICMP Unreachable 等）が発生してもリスナーを落とさずバックオフ付きで継続稼働します。
2. **Windows UDP `WSAECONNRESET (10054)` 対策**: `SIO_UDP_CONNRESET` を無効化し、宛先ポート未到達時の ICMP 応答で UDP 中継が異常終了しないようにしています。
3. **TLS 1.2 / 1.1 / 1.0 自動ネゴシエーション & フォールバック**: 既定で `TLS 1.2 | 1.1 | 1.0` を提示するため、TLS 1.2 対応サーバーには TLS 1.2 で、古い TLS 1.0 サーバーには TLS 1.0 で自動接続します（クライアント証明書 mTLS・Windows 証明書ストア `store=`・PEM/PFX すべて対応）。
4. **外部 DLL 不要 & Windows サービス対応 & AV 誤検知対策**: `stone.exe` 単体で動作し、`sc.exe create` ＋ `-M run_svc <名前>` でそのまま Windows サービスとして稼働できます（既定ビルドでは P/Invoke や `Process.Start` を排除し、Win32 バージョン情報・UAC マニフェストを内蔵）。

---

## 6. 2038年以降に向けた運用上の確認ポイント

`stone.exe` 本体の 2038年問題は解消していますが、システム全体として以下もあわせてご確認ください。

- **証明書自体の有効期限**: クライアント証明書・サーバー証明書・CA 証明書の `NotAfter` が 2038年以降（または定期更新運用）になっていること。
- **接続先サーバーおよび OS**: 接続先サーバーや稼働 OS 側も 2038年対応済みであること。
- **サービス自動復旧設定**: Windows サービスとして登録後、サービスプロパティの「回復」タブで異常終了時の自動再起動を設定しておくと、より堅牢な長期運用が可能です。
