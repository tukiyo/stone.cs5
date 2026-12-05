// =============================================================================
// HttpProxy.cs
// stone 内蔵 HTTP プロキシ (proxy / proxy/v4only / proxy/v6only) の実装。
// - GET / HEAD / POST / PUT / DELETE / OPTIONS / PATCH および HTTPS トンネル (CONNECT) に対応
// - http:// だけでなく https:// 宛先の上流 TLS 接続にも対応
// - -x による接続先ポート・ホスト ACL、-H DNS キャッシュ、-b バックアップ切替、Keep-Alive 再利用をサポート
// =============================================================================
using System;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace StoneDotNet
{
    public sealed partial class StoneServer
    {
        /// <summary>
        /// HTTP プロキシ接続のメインループ。Keep-Alive で複数リクエストを処理し、
        /// 接続先ホストが変わった場合はバックエンドソケットを張り直す。
        /// </summary>
        private void HandleProxyConn(Stone st, Socket rawClient, Stream clientStream, XHost clientXHost)
        {
            ActiveConn ac = new ActiveConn();
            ac.Stone = st;
            ac.ClientSocket = rawClient;
            ac.ClientAddr = rawClient.RemoteEndPoint;
            RegisterConn(ac);

            Socket backendSock = null;
            Stream backendStream = null;
            DestAddr currentDst = null;
            bool currentHttps = false;
            Encoding latin1 = Encoding.GetEncoding("ISO-8859-1");

            try
            {
                ByteLineReader br = new ByteLineReader(clientStream, Math.Max(Cfg.XferBufMax, 4096));
                while (!_stopped)
                {
                    ApplyStreamTimeouts(clientStream, st.TimeoutSec);
                    string reqLine = br.ReadLineRaw();
                    if (reqLine == null) return;
                    string trimmed = reqLine.TrimEnd('\r', '\n');
                    if (trimmed.Length == 0) continue;

                    string[] fields = trimmed.Split(new char[] { ' ' }, 3, StringSplitOptions.RemoveEmptyEntries);
                    if (fields.Length < 2)
                    {
                        Logger.Message(StoneConstants.LogErr, "stone {0}: malformed proxy request: {1}", st.ID, trimmed);
                        return;
                    }
                    string method = fields[0].ToUpperInvariant();
                    string target = fields[1];
                    string version = (fields.Length >= 3) ? fields[2] : "HTTP/1.0";

                    // CONNECT tunnel
                    if (method == "CONNECT")
                    {
                        Logger.Message(StoneConstants.LogInfo, "CONNECT {0}", target);
                        string chost, cport;
                        SplitProxyHostPort(target, "443", out chost, out cport);
                        XHost xh;
                        string errMsg;
                        DestAddr dstAddr = ResolveProxyDest(st, chost, cport, clientXHost, out xh, out errMsg);
                        if (dstAddr == null)
                        {
                            Logger.Message(StoneConstants.LogWarning, "stone {0}: CONNECT {1} denied/failed: {2}", st.ID, target, errMsg);
                            WriteAscii(clientStream, "HTTP/1.0 403 Forbidden\r\n\r\n");
                            return;
                        }
                        if (!DiscardHttpHeaders(br)) return;

                        try
                        {
                            backendSock = DialTcp(st, dstAddr);
                            backendStream = new NetworkStream(backendSock, false);
                            ApplyStreamTimeouts(backendStream, st.TimeoutSec);
                            ac.BackendSocket = backendSock;
                            ac.BackendAddr = backendSock.RemoteEndPoint;
                        }
                        catch (Exception ex)
                        {
                            Logger.Message(StoneConstants.LogErr, "stone {0}: CONNECT dial {1} failed: {2}", st.ID, dstAddr, ex.Message);
                            WriteAscii(clientStream, "HTTP/1.0 502 Bad Gateway\r\n\r\n");
                            return;
                        }

                        WriteAscii(clientStream, "HTTP/1.0 200 OK\r\n\r\n");
                        RelayStreams(st, ac, rawClient, br.AsRemainingStream(), backendSock, backendStream, xh,
                            false, false, false, false);
                        return;
                    }

                    if (method != "GET" && method != "HEAD" && method != "POST"
                        && method != "PUT" && method != "DELETE" && method != "OPTIONS" && method != "PATCH")
                    {
                        Logger.Message(StoneConstants.LogErr, "Unknown method: {0}", trimmed);
                        return;
                    }
                    Logger.Message(StoneConstants.LogInfo, "{0} {1}", method, target);

                    string host, port, path;
                    bool useHttps;
                    if (!ParseProxyUrl(target, out host, out port, out path, out useHttps))
                    {
                        Logger.Message(StoneConstants.LogErr, "Unknown URL format: {0}", target);
                        return;
                    }

                    XHost activeXh;
                    string resolveErr;
                    DestAddr resolvedDst = ResolveProxyDest(st, host, port, clientXHost, out activeXh, out resolveErr);
                    if (resolvedDst == null)
                    {
                        Logger.Message(StoneConstants.LogWarning, "stone {0}: proxy {1} denied/failed: {2}", st.ID, target, resolveErr);
                        WriteAscii(clientStream, "HTTP/1.0 403 Forbidden\r\n\r\n");
                        return;
                    }

                    StringBuilder hdrBuf = new StringBuilder();
                    hdrBuf.Append(method).Append(' ').Append(path).Append(' ').Append(version).Append("\r\n");
                    long contentLen = 0;
                    bool isChunked = false;
                    bool clientKeepAlive = string.Equals(version, "HTTP/1.1", StringComparison.OrdinalIgnoreCase);

                    while (true)
                    {
                        string hline = br.ReadLineRaw();
                        if (hline == null) return;
                        hdrBuf.Append(hline);
                        string ht = hline.TrimEnd('\r', '\n');
                        if (ht.Length == 0) break;
                        int colon = ht.IndexOf(':');
                        if (colon > 0)
                        {
                            string k = ht.Substring(0, colon).Trim();
                            string v = ht.Substring(colon + 1).Trim();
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
                            else if (string.Equals(k, "Connection", StringComparison.OrdinalIgnoreCase)
                                || string.Equals(k, "Proxy-Connection", StringComparison.OrdinalIgnoreCase))
                            {
                                if (v.IndexOf("close", StringComparison.OrdinalIgnoreCase) >= 0) clientKeepAlive = false;
                                else if (v.IndexOf("keep-alive", StringComparison.OrdinalIgnoreCase) >= 0) clientKeepAlive = true;
                            }
                        }
                    }

                    // Reconnect backend if destination or scheme changed
                    if (backendSock == null || currentDst == null || !currentDst.SameTarget(resolvedDst) || currentHttps != useHttps)
                    {
                        SafeClose(backendStream, backendSock);
                        backendStream = null;
                        backendSock = null;
                        ac.BackendSocket = null;
                        try
                        {
                            backendSock = DialTcp(st, resolvedDst);
                            if (useHttps)
                            {
                                CertMatchInfo ignored;
                                backendStream = DialTls(backendSock, st.SslClient, host, out ignored);
                            }
                            else
                            {
                                backendStream = new NetworkStream(backendSock, false);
                            }
                            ApplyStreamTimeouts(backendStream, st.TimeoutSec);
                            ac.BackendSocket = backendSock;
                            ac.BackendAddr = backendSock.RemoteEndPoint;
                            currentDst = resolvedDst;
                            currentHttps = useHttps;
                        }
                        catch (Exception ex)
                        {
                            Logger.Message(StoneConstants.LogErr, "stone {0}: proxy connect {1} failed: {2}", st.ID, resolvedDst, StoneLogger.FormatException(ex));
                            WriteAscii(clientStream, "HTTP/1.0 502 Bad Gateway\r\n\r\n");
                            return;
                        }
                    }

                    byte[] reqBytes = latin1.GetBytes(hdrBuf.ToString());
                    ApplyStreamTimeouts(backendStream, st.TimeoutSec);
                    backendStream.Write(reqBytes, 0, reqBytes.Length);
                    Interlocked.Add(ref ac.TxBytes, reqBytes.Length);
                    Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
                    if (activeXh != null && (activeXh.Mode & 0xF) > 0)
                    {
                        Logger.PacketDump(st.ID + " proxy>", reqBytes, 0, reqBytes.Length, activeXh.Mode);
                    }

                    if (isChunked)
                    {
                        if (!CopyChunked(br, clientStream, backendStream, st.TimeoutSec, ac, true)) return;
                    }
                    else if (contentLen > 0)
                    {
                        if (!CopyNWithTimeout(br, clientStream, backendStream, contentLen, st.TimeoutSec, ac, true)) return;
                    }

                    bool respClosed;
                    if (!ForwardProxyResponse(st, ac, clientStream, backendStream, method == "HEAD", activeXh, out respClosed))
                    {
                        return;
                    }
                    if (respClosed || !clientKeepAlive) return;
                }
            }
            catch { }
            finally
            {
                SafeClose(backendStream, backendSock);
                SafeClose(clientStream, rawClient);
                UnregisterConn(ac);
            }
        }

        private bool ForwardProxyResponse(
            Stone st, ActiveConn ac, Stream clientStream, Stream backendStream,
            bool isHead, XHost xh, out bool serverClose)
        {
            serverClose = true;
            Encoding latin1 = Encoding.GetEncoding("ISO-8859-1");
            ApplyStreamTimeouts(backendStream, st.TimeoutSec);
            ByteLineReader br = new ByteLineReader(backendStream, Math.Max(Cfg.XferBufMax, 4096));
            string statusLine = br.ReadLineRaw();
            if (statusLine == null) return false;

            StringBuilder hdrBuf = new StringBuilder();
            hdrBuf.Append(statusLine);
            long contentLen = -1;
            bool isChunked = false;
            serverClose = statusLine.StartsWith("HTTP/1.0", StringComparison.OrdinalIgnoreCase);

            int statusCode = 200;
            string[] sfields = statusLine.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (sfields.Length >= 2)
            {
                int sc;
                if (int.TryParse(sfields[1], out sc)) statusCode = sc;
            }

            while (true)
            {
                string hline = br.ReadLineRaw();
                if (hline == null) return false;
                hdrBuf.Append(hline);
                string ht = hline.TrimEnd('\r', '\n');
                if (ht.Length == 0) break;
                int colon = ht.IndexOf(':');
                if (colon > 0)
                {
                    string k = ht.Substring(0, colon).Trim();
                    string v = ht.Substring(colon + 1).Trim();
                    if (string.Equals(k, "Content-Length", StringComparison.OrdinalIgnoreCase))
                    {
                        long cl;
                        if (long.TryParse(v, out cl) && cl >= 0) contentLen = cl;
                    }
                    else if (string.Equals(k, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase)
                        && v.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        isChunked = true;
                    }
                    else if (string.Equals(k, "Connection", StringComparison.OrdinalIgnoreCase))
                    {
                        if (v.IndexOf("close", StringComparison.OrdinalIgnoreCase) >= 0) serverClose = true;
                        else if (v.IndexOf("keep-alive", StringComparison.OrdinalIgnoreCase) >= 0) serverClose = false;
                    }
                }
            }

            byte[] hdrBytes = latin1.GetBytes(hdrBuf.ToString());
            ApplyStreamTimeouts(clientStream, st.TimeoutSec);
            clientStream.Write(hdrBytes, 0, hdrBytes.Length);
            Interlocked.Add(ref ac.RxBytes, hdrBytes.Length);
            Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
            if (xh != null && (xh.Mode & 0xF) > 0)
            {
                Logger.PacketDump(st.ID + " proxy<", hdrBytes, 0, hdrBytes.Length, xh.Mode);
            }

            if (isHead || (statusCode >= 100 && statusCode < 200) || statusCode == 204 || statusCode == 304)
            {
                return true;
            }
            if (isChunked)
            {
                return CopyChunked(br, backendStream, clientStream, st.TimeoutSec, ac, false);
            }
            if (contentLen >= 0)
            {
                if (contentLen > 0)
                {
                    return CopyNWithTimeout(br, backendStream, clientStream, contentLen, st.TimeoutSec, ac, false);
                }
                return true;
            }

            // Copy until EOF
            byte[] buf = new byte[32768];
            while (!_stopped)
            {
                ApplyStreamTimeouts(backendStream, st.TimeoutSec);
                int n = br.ReadBytes(buf, 0, buf.Length);
                if (n <= 0) break;
                ApplyStreamTimeouts(clientStream, st.TimeoutSec);
                clientStream.Write(buf, 0, n);
                Interlocked.Add(ref ac.RxBytes, n);
                Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
            }
            serverClose = true;
            return true;
        }

        internal static bool CopyNWithTimeout(
            ByteLineReader br, Stream srcStream, Stream dstStream,
            long total, int timeoutSec, ActiveConn ac, bool isTx)
        {
            byte[] buf = new byte[32768];
            long copied = 0;
            while (copied < total)
            {
                int chunk = (int)Math.Min(buf.Length, total - copied);
                ApplyStreamTimeouts(srcStream, timeoutSec);
                int n = br.ReadBytes(buf, 0, chunk);
                if (n <= 0) return false;
                ApplyStreamTimeouts(dstStream, timeoutSec);
                dstStream.Write(buf, 0, n);
                copied += n;
                if (isTx) Interlocked.Add(ref ac.TxBytes, n);
                else Interlocked.Add(ref ac.RxBytes, n);
            }
            return true;
        }

        internal static bool CopyChunked(
            ByteLineReader br, Stream srcStream, Stream dstStream,
            int timeoutSec, ActiveConn ac, bool isTx)
        {
            Encoding latin1 = Encoding.GetEncoding("ISO-8859-1");
            while (true)
            {
                ApplyStreamTimeouts(srcStream, timeoutSec);
                string line = br.ReadLineRaw();
                if (line == null) return false;
                byte[] lb = latin1.GetBytes(line);
                ApplyStreamTimeouts(dstStream, timeoutSec);
                dstStream.Write(lb, 0, lb.Length);

                string sizeHex = line.Trim();
                int semi = sizeHex.IndexOf(';');
                if (semi >= 0) sizeHex = sizeHex.Substring(0, semi).Trim();
                long sz;
                if (!long.TryParse(sizeHex, System.Globalization.NumberStyles.HexNumber,
                    System.Globalization.CultureInfo.InvariantCulture, out sz))
                {
                    return false;
                }
                if (sz == 0)
                {
                    while (true)
                    {
                        string tline = br.ReadLineRaw();
                        if (tline == null) return false;
                        byte[] tb = latin1.GetBytes(tline);
                        dstStream.Write(tb, 0, tb.Length);
                        if (tline.TrimEnd('\r', '\n').Length == 0) return true;
                    }
                }
                if (!CopyNWithTimeout(br, srcStream, dstStream, sz + 2, timeoutSec, ac, isTx)) return false;
            }
        }

        private DestAddr ResolveProxyDest(
            Stone st, string host, string port, XHost clientXHost,
            out XHost activeXh, out string errMsg)
        {
            activeXh = clientXHost;
            errMsg = null;
            int fam = 0;
            if ((st.Proto & ProtoFlags.IpOnlyD) != 0)
            {
                fam = ((st.Proto & ProtoFlags.V6D) != 0) ? 6 : 4;
            }
            DestAddr dstAddr;
            try
            {
                dstAddr = AddrCache.Resolve(host, port, fam);
            }
            catch (Exception ex)
            {
                errMsg = ex.Message;
                return null;
            }

            if ((st.Proto & ProtoFlags.NoBackup) == 0)
            {
                BackupRule bk = HealthAndLB.FindBackup(Cfg.Backups, dstAddr);
                if (bk != null)
                {
                    bk.MarkUsed(2);
                    if (bk.IsUnhealthy) dstAddr = bk.Backup;
                }
            }

            if (st.PortXHosts != null && st.PortXHosts.Count > 0)
            {
                bool portMatched;
                XHost matched = AclSupport.CheckPortXHosts(st.PortXHosts, dstAddr.IP, dstAddr.Port, _defaultAllow, out portMatched);
                if (matched == null)
                {
                    errMsg = portMatched ? ("proxy may not connect to " + host) : ("proxy may not connect to port " + port);
                    return null;
                }
                if (matched.Mode != 0) activeXh = matched;
            }
            return dstAddr;
        }

        private static void SplitProxyHostPort(string target, string defaultPort, out string host, out string port)
        {
            if (target.StartsWith("[", StringComparison.Ordinal))
            {
                int end = target.IndexOf(']');
                if (end > 0)
                {
                    host = target.Substring(1, end - 1);
                    string rest = target.Substring(end + 1);
                    port = rest.StartsWith(":", StringComparison.Ordinal) ? rest.Substring(1) : defaultPort;
                    return;
                }
            }
            int colon = target.LastIndexOf(':');
            if (colon > 0)
            {
                host = target.Substring(0, colon);
                port = target.Substring(colon + 1);
                return;
            }
            host = target;
            port = defaultPort;
        }

        private static bool ParseProxyUrl(string rawUrl, out string host, out string port, out string path, out bool useHttps)
        {
            host = null;
            port = null;
            path = "/";
            useHttps = false;
            string rest;
            if (rawUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                rest = rawUrl.Substring(7);
                port = "80";
            }
            else if (rawUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                rest = rawUrl.Substring(8);
                port = "443";
                useHttps = true;
            }
            else
            {
                return false;
            }
            string hostPort = rest;
            int slash = rest.IndexOf('/');
            if (slash >= 0)
            {
                hostPort = rest.Substring(0, slash);
                path = rest.Substring(slash);
            }
            SplitProxyHostPort(hostPort, port, out host, out port);
            return !string.IsNullOrEmpty(host);
        }

        private static void WriteAscii(Stream s, string text)
        {
            try
            {
                byte[] b = Encoding.ASCII.GetBytes(text);
                s.Write(b, 0, b.Length);
                s.Flush();
            }
            catch { }
        }
    }
}
