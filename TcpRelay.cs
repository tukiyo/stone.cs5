// =============================================================================
// TcpRelay.cs
// TCP 待受ループ（一時エラー時のバックオフリトライ付き）および各種プロトコル中継実装：
// - 通常 TCP / TLS (mTLS・TLS 1.2/1.0 自動フォールバック)
// - over-HTTP (/http サーバー側・クライアント側)
// - HTTP ヘッダ挿入 (/proxy 1回挿入・/mproxy リクエスト毎挿入)
// - POP3 → APOP (MD5) 変換 (/apop)
// - ストリーミング Base64 変換 (/base)
// - RFC 1413 ident 照会 (/ident)
// - TCP → UDP 2バイト長フレーム中継 (/udp)
// =============================================================================
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace StoneDotNet
{
    public sealed partial class StoneServer
    {
        /// <summary>
        /// TCP リスナーの Accept ループ。
        /// EMFILE や一時的なソケットエラーでは終了せず、50ms〜1000ms の指数バックオフで再試行する（stone.c 準拠）。
        /// 各接続は ThreadPool ワーカー内で例外隔離して処理するため、1接続の異常が本体を落とさない。
        /// </summary>
        private void ServeTcp(Stone st)
        {
            int backoffMs = 0;
            while (!_stopped)
            {
                Socket clientSock;
                try
                {
                    clientSock = st.TcpListenerSocket.Accept();
                    backoffMs = 0;
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
                catch (SocketException sex)
                {
                    if (_stopped || sex.SocketErrorCode == SocketError.Interrupted || sex.SocketErrorCode == SocketError.OperationAborted)
                    {
                        return;
                    }
                    // Never abandon listener on transient errors (e.g. EMFILE / WSAEMFILE / WSAECONNRESET)
                    backoffMs = (backoffMs == 0) ? 50 : Math.Min(backoffMs * 2, 1000);
                    Logger.Message(StoneConstants.LogErr, "stone {0}: accept error (retrying in {1}ms): {2}", st.ID, backoffMs, sex.Message);
                    if (_stopEvent.WaitOne(backoffMs)) return;
                    continue;
                }
                catch (Exception ex)
                {
                    if (_stopped) return;
                    backoffMs = (backoffMs == 0) ? 50 : Math.Min(backoffMs * 2, 1000);
                    Logger.Message(StoneConstants.LogErr, "stone {0}: accept error (retrying in {1}ms): {2}", st.ID, backoffMs, ex.Message);
                    if (_stopEvent.WaitOne(backoffMs)) return;
                    continue;
                }

                Socket accepted = clientSock;
                ThreadPool.QueueUserWorkItem(delegate(object state)
                {
                    Interlocked.Increment(ref Stats.AsyncCount);
                    try
                    {
                        HandleTcpClient(st, accepted);
                    }
                    catch (Exception ex)
                    {
                        if (DebugLevel() > 1)
                        {
                            Logger.Message(StoneConstants.LogErr, "stone {0}: unhandled TCP handler error: {1}", st.ID, ex.Message);
                        }
                        try { accepted.Close(); } catch { }
                    }
                    finally
                    {
                        Interlocked.Decrement(ref Stats.AsyncCount);
                    }
                });
            }
        }

        /// <summary>
        /// 1 件の着信 TCP 接続を処理するメインハンドラ。
        /// ident 照会 → ACL 判定 → アカウンティング記録 → サーバー TLS → コマンド／各種中継モードへ振り分ける。
        /// </summary>
        private void HandleTcpClient(Stone st, Socket rawClient)
        {
            rawClient.NoDelay = true;
            IPEndPoint clientEp = rawClient.RemoteEndPoint as IPEndPoint;
            IPAddress clientIp = (clientEp != null) ? clientEp.Address : null;
            int clientPort = (clientEp != null) ? clientEp.Port : 0;

            string identUser = string.Empty;
            if ((st.Proto & ProtoFlags.Ident) != 0 && clientIp != null)
            {
                IPEndPoint localEp = rawClient.LocalEndPoint as IPEndPoint;
                identUser = QueryIdent(clientIp, clientPort, st.ListenPort, localEp != null ? localEp.Address : null);
            }

            XHost xh = AclSupport.CheckXHost(st.XHosts, clientIp, _defaultAllow);
            if (xh == null)
            {
                string fromDenied = (clientEp != null) ? clientEp.ToString() : "unknown";
                if (!string.IsNullOrEmpty(identUser)) fromDenied = identUser + "@" + fromDenied;
                Logger.Message(StoneConstants.LogWarning, "stone {0}: access denied: from {1}", st.ID, fromDenied);
                try { rawClient.Shutdown(SocketShutdown.Both); } catch { }
                try { rawClient.Close(); } catch { }
                return;
            }

            string fromIp = (clientIp != null) ? clientIp.ToString() : string.Empty;
            string fromDisp = (clientEp != null) ? clientEp.ToString() : string.Empty;
            if (!string.IsNullOrEmpty(identUser)) fromDisp = identUser + "@" + fromDisp;
            Logger.Account(st.ListenPort, st.ID, fromDisp, fromIp);

            if ((xh.Mode & 0xF) > 0 || DebugLevel() > 1)
            {
                Logger.Message(StoneConstants.LogDebug, "stone {0}: accepted TCP from {1} mode={2}", st.ID, fromDisp, xh.Mode);
            }

            Stream clientStream = null;
            CertMatchInfo certInfo = null;
            try
            {
                if ((st.Proto & ProtoFlags.SslS) != 0)
                {
                    Stone switched;
                    clientStream = AcceptTls(rawClient, st, out switched, out certInfo);
                    st = switched;
                }
                else
                {
                    clientStream = new NetworkStream(rawClient, false);
                }
            }
            catch (Exception ex)
            {
                Logger.Message(StoneConstants.LogErr, "stone {0}: SSL accept failed from {1}: {2}", st.ID, fromDisp, StoneLogger.FormatException(ex));
                try { rawClient.Close(); } catch { }
                return;
            }

            ApplyStreamTimeouts(clientStream, st.TimeoutSec);

            ProtoFlags cmd = ProtoFlagsHelper.Command(st.Proto);
            if (cmd == ProtoFlags.CommandHealth)
            {
                try { HandleHealthConn(st, clientStream); }
                finally { SafeClose(clientStream, rawClient); }
                return;
            }
            if (cmd == ProtoFlags.CommandIdentd)
            {
                try { HandleIdentdConn(st, rawClient, clientStream); }
                finally { SafeClose(clientStream, rawClient); }
                return;
            }
            if (cmd == ProtoFlags.CommandProxy)
            {
                HandleProxyConn(st, rawClient, clientStream, xh);
                return;
            }

            EscapeContext escCtx = new EscapeContext();
            escCtx.PeerAddr = clientEp;
            escCtx.IdentUser = identUser;
            escCtx.CertMatch = certInfo;

            DestAddr dstAddr;
            try
            {
                dstAddr = HealthAndLB.SelectDestination(st, certInfo, Logger, DebugLevel());
            }
            catch (Exception ex)
            {
                Logger.Message(StoneConstants.LogErr, "stone {0}: cannot resolve destination: {1}", st.ID, ex.Message);
                SafeClose(clientStream, rawClient);
                return;
            }

            // TCP -> UDP framed mode
            if ((st.Proto & ProtoFlags.UdpD) != 0)
            {
                HandleTcpToUdp(st, rawClient, clientStream, dstAddr, xh);
                return;
            }

            // Over-HTTP server mode (/http on sport)
            ByteLineReader clientLineReader = null;
            if ((st.Proto & ProtoFlags.OHttpS) != 0)
            {
                clientLineReader = new ByteLineReader(clientStream, Math.Max(Cfg.XferBufMax, 4096));
                if (!DiscardHttpHeaders(clientLineReader))
                {
                    Logger.Message(StoneConstants.LogErr, "stone {0}: over-http request header error", st.ID);
                    SafeClose(clientStream, rawClient);
                    return;
                }
                byte[] okBytes = Encoding.ASCII.GetBytes("HTTP/1.0 200 OK\r\n\r\n");
                if ((st.Proto & ProtoFlags.BaseS) != 0)
                {
                    okBytes = StoneBase64.Encode(okBytes, 0, okBytes.Length);
                }
                try
                {
                    clientStream.Write(okBytes, 0, okBytes.Length);
                    clientStream.Flush();
                }
                catch
                {
                    SafeClose(clientStream, rawClient);
                    return;
                }
                clientStream = clientLineReader.AsRemainingStream();
            }

            Socket rawBackend = null;
            Stream backendStream = null;
            try
            {
                rawBackend = DialTcp(st, dstAddr);
                if ((st.Proto & ProtoFlags.SslD) != 0)
                {
                    CertMatchInfo ignored;
                    try
                    {
                        backendStream = DialTls(rawBackend, st.SslClient, st.DestHost, out ignored);
                    }
                    catch (Exception tlsEx)
                    {
                        if (st.SslClient != null && st.SslClient.AllowTls10Fallback && IsTlsVersionNegotiationError(tlsEx))
                        {
                            // Retry with pure TLS 1.2 first (in case OS policy rejects legacy TLS 1.0/1.1 in bitmask),
                            // then fall back to pure TLS 1.0 (for version-intolerant legacy TLS 1.0 servers).
                            SslProtocols[] fallbacks = new SslProtocols[] { StoneConstants.ProtoTls12, StoneConstants.ProtoTls10 };
                            Exception lastErr = tlsEx;
                            bool ok = false;
                            for (int fi = 0; fi < fallbacks.Length; fi++)
                            {
                                if (DebugLevel() > 0 || st.SslClient.Verbose > 0)
                                {
                                    Logger.Message(StoneConstants.LogDebug, "stone {0}: TLS handshake failed ({1}), retrying with {2}",
                                        st.ID, StoneLogger.FormatException(lastErr), fallbacks[fi]);
                                }
                                SafeClose(null, rawBackend);
                                rawBackend = DialTcp(st, dstAddr);
                                try
                                {
                                    backendStream = DialTlsWithProtocols(rawBackend, st.SslClient, st.DestHost, fallbacks[fi], out ignored);
                                    ok = true;
                                    break;
                                }
                                catch (Exception retryEx)
                                {
                                    lastErr = retryEx;
                                    if (!IsTlsVersionNegotiationError(retryEx)) break;
                                }
                            }
                            if (!ok) throw lastErr;
                        }
                        else
                        {
                            throw;
                        }
                    }
                }
                else
                {
                    backendStream = new NetworkStream(rawBackend, false);
                }
                ApplyStreamTimeouts(backendStream, st.TimeoutSec);
            }
            catch (Exception ex)
            {
                Logger.Message(StoneConstants.LogErr, "stone {0}: can't connect to {1}: {2}", st.ID, dstAddr.ToString(), StoneLogger.FormatException(ex));
                SafeClose(backendStream, rawBackend);
                SafeClose(clientStream, rawClient);
                return;
            }

            ActiveConn ac = new ActiveConn();
            ac.Stone = st;
            ac.ClientSocket = rawClient;
            ac.BackendSocket = rawBackend;
            ac.ClientAddr = clientEp;
            ac.BackendAddr = rawBackend.RemoteEndPoint;
            RegisterConn(ac);

            try
            {
                // Over-HTTP client mode (/http on dst)
                if ((st.Proto & ProtoFlags.OHttpD) != 0)
                {
                    string req = EscapeSupport.ExpandEscapes(st.ExtraArg, escCtx) + "\r\n\r\n";
                    byte[] reqBytes = Encoding.GetEncoding("ISO-8859-1").GetBytes(req);
                    backendStream.Write(reqBytes, 0, reqBytes.Length);
                    backendStream.Flush();

                    ByteLineReader bReader = new ByteLineReader(backendStream, Math.Max(Cfg.XferBufMax, 4096));
                    if (!DiscardHttpHeaders(bReader))
                    {
                        Logger.Message(StoneConstants.LogErr, "stone {0}: over-http response header error", st.ID);
                        return;
                    }
                    backendStream = bReader.AsRemainingStream();
                }

                // POP -> APOP conversion phase
                if (cmd == ProtoFlags.CommandPop)
                {
                    Stream nextClient, nextBackend;
                    if (!HandlePopToApop(st, clientStream, backendStream, out nextClient, out nextBackend))
                    {
                        return;
                    }
                    clientStream = nextClient;
                    backendStream = nextBackend;
                }

                // /proxy or /mproxy header insertion
                if (cmd == ProtoFlags.CommandIHead || cmd == ProtoFlags.CommandIHeads)
                {
                    RelayWithHeaderInsert(st, ac, rawClient, clientStream, rawBackend, backendStream, xh, escCtx, cmd == ProtoFlags.CommandIHeads);
                    return;
                }

                bool encToBackend = (st.Proto & ProtoFlags.BaseD) != 0;
                bool decFromClient = (st.Proto & ProtoFlags.BaseS) != 0;
                bool encToClient = (st.Proto & ProtoFlags.BaseS) != 0;
                bool decFromBackend = (st.Proto & ProtoFlags.BaseD) != 0;

                RelayStreams(st, ac, rawClient, clientStream, rawBackend, backendStream, xh,
                    encToBackend, decFromClient, encToClient, decFromBackend);
            }
            finally
            {
                SafeClose(backendStream, rawBackend);
                SafeClose(clientStream, rawClient);
                UnregisterConn(ac);
            }
        }

        /// <summary>
        /// クライアント⇔バックエンド間の双方向ストリーム中継。
        /// 読み書きごとにアイドルタイムアウト (-T) を更新し、片方向 EOF 時は HalfCloseWrite (FIN) を伝播させる。
        /// </summary>
        private void RelayStreams(
            Stone st, ActiveConn ac,
            Socket clientSock, Stream clientStream,
            Socket backendSock, Stream backendStream,
            XHost xh,
            bool encToBackend, bool decFromClient, bool encToClient, bool decFromBackend)
        {
            int bufSize = Math.Max(Cfg.XferBufMax, 1024);
            int dumpMode = (xh != null) ? (xh.Mode & 0xF) : 0;

            ManualResetEvent doneA = new ManualResetEvent(false);
            ManualResetEvent doneB = new ManualResetEvent(false);

            // Client -> Backend
            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                try
                {
                    StoneBase64.Decoder dec = decFromClient ? new StoneBase64.Decoder() : null;
                    byte[] buf = new byte[bufSize];
                    while (!_stopped)
                    {
                        ApplyStreamTimeouts(clientStream, st.TimeoutSec);
                        int n = clientStream.Read(buf, 0, buf.Length);
                        if (n <= 0)
                        {
                            HalfCloseWrite(backendSock);
                            break;
                        }
                        byte[] outData = buf;
                        int outLen = n;
                        if (dec != null)
                        {
                            outData = dec.Decode(buf, 0, n);
                            outLen = outData.Length;
                        }
                        if (encToBackend && outLen > 0)
                        {
                            outData = StoneBase64.Encode(outData, 0, outLen);
                            outLen = outData.Length;
                        }
                        if (outLen > 0)
                        {
                            ApplyStreamTimeouts(backendStream, st.TimeoutSec);
                            backendStream.Write(outData, 0, outLen);
                            Interlocked.Add(ref ac.TxBytes, outLen);
                            long now = StoneStats.UnixNow();
                            Interlocked.Exchange(ref ac.LastActiveUnix, now);
                            Interlocked.Exchange(ref Stats.LastReadWriteUnix, now);
                            if (dumpMode > 0)
                            {
                                Logger.PacketDump(st.ID + " " + ac.ID + ">", outData, 0, outLen, dumpMode);
                            }
                        }
                    }
                }
                catch
                {
                    HalfCloseWrite(backendSock);
                }
                finally
                {
                    doneA.Set();
                }
            });

            // Backend -> Client
            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                try
                {
                    StoneBase64.Decoder dec = decFromBackend ? new StoneBase64.Decoder() : null;
                    byte[] buf = new byte[bufSize];
                    while (!_stopped)
                    {
                        ApplyStreamTimeouts(backendStream, st.TimeoutSec);
                        int n = backendStream.Read(buf, 0, buf.Length);
                        if (n <= 0)
                        {
                            HalfCloseWrite(clientSock);
                            break;
                        }
                        byte[] outData = buf;
                        int outLen = n;
                        if (dec != null)
                        {
                            outData = dec.Decode(buf, 0, n);
                            outLen = outData.Length;
                        }
                        if (encToClient && outLen > 0)
                        {
                            outData = StoneBase64.Encode(outData, 0, outLen);
                            outLen = outData.Length;
                        }
                        if (outLen > 0)
                        {
                            ApplyStreamTimeouts(clientStream, st.TimeoutSec);
                            clientStream.Write(outData, 0, outLen);
                            Interlocked.Add(ref ac.RxBytes, outLen);
                            long now = StoneStats.UnixNow();
                            Interlocked.Exchange(ref ac.LastActiveUnix, now);
                            Interlocked.Exchange(ref Stats.LastReadWriteUnix, now);
                            if (dumpMode > 0)
                            {
                                Logger.PacketDump(st.ID + " " + ac.ID + "<", outData, 0, outLen, dumpMode);
                            }
                        }
                    }
                }
                catch
                {
                    HalfCloseWrite(clientSock);
                }
                finally
                {
                    doneB.Set();
                }
            });

            WaitHandle.WaitAll(new WaitHandle[] { doneA, doneB });
            doneA.Close();
            doneB.Close();
        }

        private void RelayWithHeaderInsert(
            Stone st, ActiveConn ac,
            Socket clientSock, Stream clientStream,
            Socket backendSock, Stream backendStream,
            XHost xh, EscapeContext escCtx, bool repeat)
        {
            int dumpMode = (xh != null) ? (xh.Mode & 0xF) : 0;
            ManualResetEvent doneA = new ManualResetEvent(false);
            ManualResetEvent doneB = new ManualResetEvent(false);

            // Client -> Backend
            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                try
                {
                    ByteLineReader br = new ByteLineReader(clientStream, Math.Max(Cfg.XferBufMax, 4096));
                    Encoding latin1 = Encoding.GetEncoding("ISO-8859-1");
                    while (!_stopped)
                    {
                        ApplyStreamTimeouts(clientStream, st.TimeoutSec);
                        string reqLine = br.ReadLineRaw();
                        if (reqLine == null)
                        {
                            HalfCloseWrite(backendSock);
                            break;
                        }
                        string headerLine = EscapeSupport.ExpandEscapes(st.ExtraArg, escCtx) + "\r\n";
                        byte[] combined = latin1.GetBytes(reqLine + headerLine);
                        ApplyStreamTimeouts(backendStream, st.TimeoutSec);
                        backendStream.Write(combined, 0, combined.Length);
                        Interlocked.Add(ref ac.TxBytes, combined.Length);
                        Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
                        if (dumpMode > 0)
                        {
                            Logger.PacketDump(st.ID + " " + ac.ID + ">", combined, 0, combined.Length, dumpMode);
                        }

                        if (!repeat)
                        {
                            // /proxy: copy remaining stream with refreshed timeouts
                            Stream rem = br.AsRemainingStream();
                            byte[] buf = new byte[Math.Max(Cfg.XferBufMax, 4096)];
                            while (!_stopped)
                            {
                                ApplyStreamTimeouts(clientStream, st.TimeoutSec);
                                int n = rem.Read(buf, 0, buf.Length);
                                if (n <= 0) break;
                                ApplyStreamTimeouts(backendStream, st.TimeoutSec);
                                backendStream.Write(buf, 0, n);
                                Interlocked.Add(ref ac.TxBytes, n);
                                Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
                                if (dumpMode > 0) Logger.PacketDump(st.ID + " " + ac.ID + ">", buf, 0, n, dumpMode);
                            }
                            HalfCloseWrite(backendSock);
                            break;
                        }

                        // /mproxy: copy remaining headers and optional body of this HTTP request
                        long contentLen = 0;
                        bool isChunked = false;
                        while (true)
                        {
                            string hline = br.ReadLineRaw();
                            if (hline == null)
                            {
                                HalfCloseWrite(backendSock);
                                return;
                            }
                            byte[] hb = latin1.GetBytes(hline);
                            ApplyStreamTimeouts(backendStream, st.TimeoutSec);
                            backendStream.Write(hb, 0, hb.Length);
                            Interlocked.Add(ref ac.TxBytes, hb.Length);
                            string trimmed = hline.TrimEnd('\r', '\n');
                            if (trimmed.Length == 0) break;
                            int colon = trimmed.IndexOf(':');
                            if (colon > 0)
                            {
                                string k = trimmed.Substring(0, colon).Trim();
                                string v = trimmed.Substring(colon + 1).Trim();
                                if (string.Equals(k, "Content-Length", StringComparison.OrdinalIgnoreCase))
                                {
                                    long cl;
                                    if (long.TryParse(v, out cl) && cl > 0) contentLen = cl;
                                }
                                else if (string.Equals(k, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase)
                                    && v.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    isChunked = true;
                                }
                            }
                        }
                        if (isChunked)
                        {
                            if (!CopyChunked(br, clientStream, backendStream, st.TimeoutSec, ac, true))
                            {
                                HalfCloseWrite(backendSock);
                                break;
                            }
                        }
                        else if (contentLen > 0)
                        {
                            if (!CopyNWithTimeout(br, clientStream, backendStream, contentLen, st.TimeoutSec, ac, true))
                            {
                                HalfCloseWrite(backendSock);
                                break;
                            }
                        }
                    }
                }
                catch
                {
                    HalfCloseWrite(backendSock);
                }
                finally
                {
                    doneA.Set();
                }
            });

            // Backend -> Client
            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                try
                {
                    byte[] buf = new byte[Math.Max(Cfg.XferBufMax, 4096)];
                    while (!_stopped)
                    {
                        ApplyStreamTimeouts(backendStream, st.TimeoutSec);
                        int n = backendStream.Read(buf, 0, buf.Length);
                        if (n <= 0)
                        {
                            HalfCloseWrite(clientSock);
                            break;
                        }
                        ApplyStreamTimeouts(clientStream, st.TimeoutSec);
                        clientStream.Write(buf, 0, n);
                        Interlocked.Add(ref ac.RxBytes, n);
                        Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
                        if (dumpMode > 0) Logger.PacketDump(st.ID + " " + ac.ID + "<", buf, 0, n, dumpMode);
                    }
                }
                catch
                {
                    HalfCloseWrite(clientSock);
                }
                finally
                {
                    doneB.Set();
                }
            });

            WaitHandle.WaitAll(new WaitHandle[] { doneA, doneB });
            doneA.Close();
            doneB.Close();
        }

        /// <summary>
        /// POP3 の USER / PASS コマンドを横取りし、サーバーバナーの &lt;timestamp&gt; チャレンジから
        /// MD5 ダイジェストを計算して APOP コマンドへ変換する（stone.c popComm 準拠）。
        /// </summary>
        private bool HandlePopToApop(Stone st, Stream clientStream, Stream backendStream, out Stream nextClient, out Stream nextBackend)
        {
            nextClient = clientStream;
            nextBackend = backendStream;

            ByteLineReader bbr = new ByteLineReader(backendStream, StoneConstants.BufMax);
            ByteLineReader cbr = new ByteLineReader(clientStream, StoneConstants.BufMax);
            Encoding ascii = Encoding.ASCII;

            string banner = bbr.ReadLineRaw();
            if (banner == null) return false;
            byte[] bannerBytes = ascii.GetBytes(banner);
            clientStream.Write(bannerBytes, 0, bannerBytes.Length);

            string challenge = string.Empty;
            int lt = banner.IndexOf('<');
            if (lt >= 0)
            {
                int gt = banner.IndexOf('>', lt);
                if (gt > lt) challenge = banner.Substring(lt, gt - lt + 1);
            }
            if (challenge.Length == 0)
            {
                nextClient = cbr.AsRemainingStream();
                nextBackend = bbr.AsRemainingStream();
                return true;
            }
            if (DebugLevel() > 6) Logger.Message(StoneConstants.LogDebug, "stone {0}: APOP challenge: {1}", st.ID, challenge);

            string username = null;
            bool gotUser = false;

            while (true)
            {
                string line = cbr.ReadLineRaw();
                if (line == null) return false;
                string trimmed = line.TrimEnd('\r', '\n');
                string cmd, parm;
                SplitCommand(trimmed, out cmd, out parm);
                string up = cmd.ToUpperInvariant();
                if (up == "USER")
                {
                    username = parm;
                    gotUser = true;
                    byte[] resp = ascii.GetBytes("+OK Password required for " + username + "\r\n");
                    clientStream.Write(resp, 0, resp.Length);
                }
                else if (up == "PASS")
                {
                    if (!gotUser)
                    {
                        byte[] resp = ascii.GetBytes("-ERR USER first\r\n");
                        clientStream.Write(resp, 0, resp.Length);
                        continue;
                    }
                    string hexDigest;
                    using (MD5 md5 = MD5.Create())
                    {
                        byte[] hash = md5.ComputeHash(Encoding.GetEncoding("ISO-8859-1").GetBytes(challenge + parm));
                        StringBuilder hex = new StringBuilder(32);
                        for (int i = 0; i < hash.Length; i++) hex.Append(hash[i].ToString("x2"));
                        hexDigest = hex.ToString();
                    }
                    string apop = "APOP " + username + " " + hexDigest + "\r\n";
                    Logger.Message(StoneConstants.LogInfo, "POP -> APOP {0} {1}", username, hexDigest);
                    byte[] apopBytes = ascii.GetBytes(apop);
                    backendStream.Write(apopBytes, 0, apopBytes.Length);
                    nextClient = cbr.AsRemainingStream();
                    nextBackend = bbr.AsRemainingStream();
                    return true;
                }
                else if (up == "APOP")
                {
                    Logger.Message(StoneConstants.LogInfo, "APOP {0}", parm);
                    byte[] raw = ascii.GetBytes(line);
                    backendStream.Write(raw, 0, raw.Length);
                    nextClient = cbr.AsRemainingStream();
                    nextBackend = bbr.AsRemainingStream();
                    return true;
                }
                else if (up == "AUTH" || up == "CAPA")
                {
                    byte[] resp = ascii.GetBytes("-ERR authorization first\r\n");
                    clientStream.Write(resp, 0, resp.Length);
                }
                else
                {
                    Logger.Message(StoneConstants.LogErr, "Unknown POP command: {0}", trimmed);
                    return false;
                }
            }
        }

        private void HandleTcpToUdp(Stone st, Socket rawClient, Stream clientStream, DestAddr dstAddr, XHost xh)
        {
            Socket udpSock = null;
            try
            {
                udpSock = new Socket(dstAddr.Family, SocketType.Dgram, ProtocolType.Udp);
                DisableUdpConnReset(udpSock);
                if (st.From != null && st.From.Family == dstAddr.Family)
                {
                    udpSock.Bind(st.From.ToEndPoint());
                }
                udpSock.Connect(dstAddr.ToEndPoint());
                if (st.TimeoutSec > 0)
                {
                    udpSock.ReceiveTimeout = st.TimeoutSec * 1000;
                    udpSock.SendTimeout = st.TimeoutSec * 1000;
                }
            }
            catch (Exception ex)
            {
                Logger.Message(StoneConstants.LogErr, "stone {0}: TCP>UDP dial {1} failed: {2}", st.ID, dstAddr.ToString(), ex.Message);
                SafeClose(null, udpSock);
                SafeClose(clientStream, rawClient);
                return;
            }

            ActiveConn ac = new ActiveConn();
            ac.Stone = st;
            ac.ClientSocket = rawClient;
            ac.BackendSocket = udpSock;
            ac.ClientAddr = rawClient.RemoteEndPoint;
            ac.BackendAddr = dstAddr.ToEndPoint();
            RegisterConn(ac);

            int dumpMode = (xh != null) ? (xh.Mode & 0xF) : 0;
            ManualResetEvent doneA = new ManualResetEvent(false);
            ManualResetEvent doneB = new ManualResetEvent(false);

            // TCP -> UDP
            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                try
                {
                    byte[] hdr = new byte[StoneConstants.UdpHeadLen];
                    while (!_stopped)
                    {
                        ApplyStreamTimeouts(clientStream, st.TimeoutSec);
                        if (!ReadFull(clientStream, hdr, 0, StoneConstants.UdpHeadLen)) break;
                        int pktLen = (hdr[0] << 8) | hdr[1];
                        byte[] payload = new byte[pktLen];
                        if (pktLen > 0 && !ReadFull(clientStream, payload, 0, pktLen)) break;
                        udpSock.Send(payload, 0, pktLen, SocketFlags.None);
                        Interlocked.Add(ref ac.TxBytes, pktLen);
                        Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
                        if (dumpMode > 0) Logger.PacketDump(st.ID + " TCP>UDP:", payload, 0, pktLen, dumpMode);
                    }
                }
                catch { }
                finally
                {
                    try { udpSock.Close(); } catch { }
                    doneA.Set();
                }
            });

            // UDP -> TCP
            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                try
                {
                    byte[] buf = new byte[65535 + StoneConstants.UdpHeadLen];
                    while (!_stopped)
                    {
                        int n = udpSock.Receive(buf, StoneConstants.UdpHeadLen, 65535, SocketFlags.None);
                        buf[0] = (byte)((n >> 8) & 0xFF);
                        buf[1] = (byte)(n & 0xFF);
                        ApplyStreamTimeouts(clientStream, st.TimeoutSec);
                        clientStream.Write(buf, 0, StoneConstants.UdpHeadLen + n);
                        Interlocked.Add(ref ac.RxBytes, n);
                        Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
                        if (dumpMode > 0) Logger.PacketDump(st.ID + " TCP<UDP:", buf, StoneConstants.UdpHeadLen, n, dumpMode);
                    }
                }
                catch { }
                finally
                {
                    SafeClose(clientStream, rawClient);
                    doneB.Set();
                }
            });

            WaitHandle.WaitAll(new WaitHandle[] { doneA, doneB });
            doneA.Close();
            doneB.Close();
            SafeClose(null, udpSock);
            SafeClose(clientStream, rawClient);
            UnregisterConn(ac);
        }

        private string QueryIdent(IPAddress peerIp, int sport, int cport, IPAddress localIp)
        {
            Socket sock = null;
            try
            {
                sock = new Socket(peerIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                sock.SendTimeout = 5000;
                sock.ReceiveTimeout = 5000;
                if (localIp != null && localIp.AddressFamily == peerIp.AddressFamily)
                {
                    try { sock.Bind(new IPEndPoint(localIp, 0)); } catch { }
                }
                IAsyncResult ar = sock.BeginConnect(new IPEndPoint(peerIp, 113), null, null);
                if (!ar.AsyncWaitHandle.WaitOne(5000, false)) return string.Empty;
                sock.EndConnect(ar);
                byte[] q = Encoding.ASCII.GetBytes(sport + ", " + cport + "\r\n");
                sock.Send(q);
                byte[] buf = new byte[StoneConstants.LongStrMax];
                int n = sock.Receive(buf);
                if (n <= 0) return string.Empty;
                string resp = Encoding.ASCII.GetString(buf, 0, n).TrimEnd('\r', '\n');
                int colon = resp.LastIndexOf(':');
                return (colon >= 0) ? resp.Substring(colon + 1).Trim() : string.Empty;
            }
            catch
            {
                return string.Empty;
            }
            finally
            {
                if (sock != null) { try { sock.Close(); } catch { } }
            }
        }

        private static bool DiscardHttpHeaders(ByteLineReader br)
        {
            while (true)
            {
                string line = br.ReadLineRaw();
                if (line == null) return false;
                if (line.TrimEnd('\r', '\n').Length == 0) return true;
            }
        }

        internal static bool ReadFull(Stream s, byte[] buf, int offset, int count)
        {
            int total = 0;
            while (total < count)
            {
                int n = s.Read(buf, offset + total, count - total);
                if (n <= 0) return false;
                total += n;
            }
            return true;
        }

        internal static void ApplyStreamTimeouts(Stream s, int timeoutSec)
        {
            if (s == null || !s.CanTimeout) return;
            int ms = (timeoutSec > 0) ? (timeoutSec * 1000) : Timeout.Infinite;
            try { s.ReadTimeout = ms; } catch { }
            try { s.WriteTimeout = ms; } catch { }
        }

        internal static void HalfCloseWrite(Socket sock)
        {
            if (sock == null) return;
            try { sock.Shutdown(SocketShutdown.Send); } catch { }
        }

        internal static void SafeClose(Stream stream, Socket sock)
        {
            if (stream != null) { try { stream.Close(); } catch { } }
            if (sock != null)
            {
                try { sock.Shutdown(SocketShutdown.Both); } catch { }
                try { sock.Close(); } catch { }
            }
        }

        internal static void SplitCommand(string line, out string cmd, out string parm)
        {
            string s = line.TrimStart(' ', '\t');
            int idx = s.IndexOfAny(new char[] { ' ', '\t' });
            if (idx >= 0)
            {
                cmd = s.Substring(0, idx);
                parm = s.Substring(idx + 1).TrimStart(' ');
            }
            else
            {
                cmd = s;
                parm = string.Empty;
            }
        }
    }

    // Buffered byte-exact HTTP/line reader that preserves remaining bytes when switching to raw relay.
    internal sealed class ByteLineReader
    {
        private readonly Stream _inner;
        private readonly byte[] _buf;
        private int _pos;
        private int _len;

        public ByteLineReader(Stream inner, int bufSize)
        {
            _inner = inner;
            _buf = new byte[Math.Max(bufSize, 1024)];
        }

        public string ReadLineRaw()
        {
            StringBuilder sb = new StringBuilder();
            while (true)
            {
                if (_pos >= _len)
                {
                    _pos = 0;
                    _len = _inner.Read(_buf, 0, _buf.Length);
                    if (_len <= 0)
                    {
                        return (sb.Length > 0) ? sb.ToString() : null;
                    }
                }
                byte b = _buf[_pos++];
                sb.Append((char)b);
                if (b == (byte)'\n') return sb.ToString();
                if (sb.Length > 65536) return sb.ToString();
            }
        }

        public int ReadBytes(byte[] dst, int offset, int count)
        {
            if (_pos < _len)
            {
                int avail = _len - _pos;
                int take = (count < avail) ? count : avail;
                Buffer.BlockCopy(_buf, _pos, dst, offset, take);
                _pos += take;
                return take;
            }
            return _inner.Read(dst, offset, count);
        }

        public Stream AsRemainingStream()
        {
            if (_pos < _len)
            {
                byte[] rem = new byte[_len - _pos];
                Buffer.BlockCopy(_buf, _pos, rem, 0, rem.Length);
                _pos = _len;
                return new PrefixStream(rem, _inner);
            }
            return _inner;
        }
    }
}
