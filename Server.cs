// =============================================================================
// Server.cs
// StoneServer クラスのライフサイクル管理（リスナー起動・停止・共有 SNI ポート管理）、
// アクティブ接続テーブル（health / identd 用）、および TCP/TLS 接続ヘルパー。
// .NET Framework 4.x の SslStream に対して、TLS ClientHello ピークによる
// SNI 仮想ホスト切替と mTLS クライアント証明書選択コールバックを提供する。
// =============================================================================
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace StoneDotNet
{
    /// <summary>
    /// 全 Stone インスタンスの待受・中継・統計・停止を統括するメインサーバー（partial class）。
    /// </summary>
    public sealed partial class StoneServer
    {
        public readonly GlobalConfig Cfg;
        public readonly StoneLogger Logger;
        public readonly StoneStats Stats;
        public readonly AddrCache AddrCache;
        private readonly XHost _defaultAllow;
        private readonly ManualResetEvent _stopEvent = new ManualResetEvent(false);
        private volatile bool _stopped;

        private long _nextConnId;
        private readonly object _connLock = new object();
        private readonly Dictionary<long, ActiveConn> _conns = new Dictionary<long, ActiveConn>();
        private readonly List<Thread> _listenerThreads = new List<Thread>();
        private Thread _backupThread;

        public StoneServer(GlobalConfig cfg, StoneLogger logger)
        {
            Cfg = cfg;
            Logger = logger;
            Stats = new StoneStats();
            AddrCache = new AddrCache(cfg.AddrCacheSize);
            _defaultAllow = new XHost();
            _defaultAllow.MBits = 0;
            _defaultAllow.Mode = cfg.DumpMode;
        }

        public bool IsStopped
        {
            get { return _stopped; }
        }

        public int DebugLevel()
        {
            return Cfg.Debug;
        }

        public void RegisterConn(ActiveConn ac)
        {
            long id = Interlocked.Increment(ref _nextConnId);
            ac.ID = id;
            ac.StartedUtc = DateTime.UtcNow;
            ac.LastActiveUnix = StoneStats.UnixNow();
            lock (_connLock)
            {
                _conns[id] = ac;
            }
            Interlocked.Add(ref Stats.ActivePairs, 2);
        }

        public void UnregisterConn(ActiveConn ac)
        {
            if (ac == null || ac.ID == 0) return;
            bool removed;
            lock (_connLock)
            {
                removed = _conns.Remove(ac.ID);
            }
            if (removed)
            {
                Interlocked.Add(ref Stats.ActivePairs, -2);
            }
        }

        public void DumpActiveStatus()
        {
            lock (_connLock)
            {
                foreach (ActiveConn ac in _conns.Values)
                {
                    Logger.Message(StoneConstants.LogInfo, "stone {0} conn {1}: {2} -> {3} tx:{4} rx:{5}",
                        ac.Stone.ID, ac.ID, ac.ClientAddr, ac.BackendAddr,
                        Interlocked.Read(ref ac.TxBytes), Interlocked.Read(ref ac.RxBytes));
                }
            }
        }

        public Stone LookupIdentd(int cport, IPAddress serverIp, int sport)
        {
            lock (_connLock)
            {
                foreach (ActiveConn ac in _conns.Values)
                {
                    if (ac.BackendSocket == null) continue;
                    try
                    {
                        IPEndPoint laddr = ac.BackendSocket.LocalEndPoint as IPEndPoint;
                        IPEndPoint raddr = ac.BackendSocket.RemoteEndPoint as IPEndPoint;
                        if (laddr == null || raddr == null) continue;
                        if (laddr.Port == cport && raddr.Port == sport && raddr.Address.Equals(serverIp))
                        {
                            return ac.Stone;
                        }
                    }
                    catch { }
                }
            }
            return null;
        }

        /// <summary>
        /// 全 Stone のリスナーソケットを起動し、バックグラウンド監視および待受スレッドを開始する。
        /// 同一ポートを共有する複数 Stone（SNI 仮想ホスト用）は親リスナーに束ねて起動する。
        /// </summary>
        public void Start()
        {
            // Avoid .NET Framework ThreadPool 500ms thread-injection stalls under concurrent load
            int minW, minIO;
            ThreadPool.GetMinThreads(out minW, out minIO);
            if (minW < 64) minW = 64;
            if (minIO < 64) minIO = 64;
            ThreadPool.SetMinThreads(minW, minIO);

            Dictionary<string, Stone> parents = new Dictionary<string, Stone>();
            List<Stone> topStones = new List<Stone>();

            for (int i = 0; i < Cfg.Stones.Count; i++)
            {
                Stone st = Cfg.Stones[i];
                bool isUdp = (st.Proto & ProtoFlags.UdpS) != 0;
                string key = (isUdp ? "udp:" : "tcp:") + st.ListenAddr.Family.ToString() + ":" + st.ListenAddr.ToString();
                Stone parent;
                if (st.ListenAddr.Port != 0 && parents.TryGetValue(key, out parent))
                {
                    st.Parent = parent;
                    parent.Children.Add(st);
                    Logger.Message(StoneConstants.LogInfo, "{0} (shared listener with stone {1})",
                        ConfigParser.StoneSummary(st), parent.ID);
                    continue;
                }
                parents[key] = st;
                topStones.Add(st);
            }

            try
            {
                for (int i = 0; i < topStones.Count; i++)
                {
                    OpenStoneListener(topStones[i]);
                    Logger.Message(StoneConstants.LogInfo, "{0}", ConfigParser.StoneSummary(topStones[i]));
                }
            }
            catch
            {
                Stop();
                throw;
            }

            _backupThread = HealthAndLB.StartBackupMonitor(Cfg.Backups, Stats, Logger, DebugLevel, _stopEvent);

            for (int i = 0; i < topStones.Count; i++)
            {
                Stone captured = topStones[i];
                Thread t = new Thread(delegate()
                {
                    if ((captured.Proto & ProtoFlags.UdpS) != 0)
                    {
                        ServeUdp(captured);
                    }
                    else
                    {
                        ServeTcp(captured);
                    }
                });
                t.IsBackground = true;
                t.Name = "StoneListener_" + captured.ID;
                t.Start();
                _listenerThreads.Add(t);
            }
        }

        private void OpenStoneListener(Stone st)
        {
            DestAddr la = st.ListenAddr;
            bool isUdp = (st.Proto & ProtoFlags.UdpS) != 0;
            bool isV6 = (st.Proto & ProtoFlags.V6S) != 0;
            bool v6Only = isV6 && ((st.Proto & ProtoFlags.IpOnlyS) != 0);

            AddressFamily fam = isV6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            SocketType stype = isUdp ? SocketType.Dgram : SocketType.Stream;
            ProtocolType proto = isUdp ? ProtocolType.Udp : ProtocolType.Tcp;

            Socket sock = new Socket(fam, stype, proto);
            if (isV6)
            {
                try
                {
                    // 27 == IPV6_V6ONLY (numeric cast ensures compatibility with .NET 4.0 through 4.8)
                    sock.SetSocketOption(SocketOptionLevel.IPv6, (SocketOptionName)27, v6Only ? 1 : 0);
                }
                catch { }
            }
            if (!isUdp && Cfg.ReuseAddr)
            {
                sock.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            }
            if (isUdp)
            {
                // Disable Windows WSAECONNRESET (10054) on ICMP Port Unreachable for UDP listeners
                DisableUdpConnReset(sock);
            }

            IPEndPoint bindEp = new IPEndPoint(la.IP, la.Port);
            try
            {
                sock.Bind(bindEp);
            }
            catch (SocketException sex)
            {
                try { sock.Close(); } catch { }
                // オリジナル C 版 (stone.c) と同様に "stone <id>: Can't bind <addr:port> err=<code>" 形式で報告する
                throw new InvalidOperationException(
                    string.Format("stone {0}: Can't bind {1} err={2} ({3})",
                        st.ID, la.ToString(), sex.ErrorCode, sex.Message),
                    sex);
            }
            catch (Exception ex)
            {
                try { sock.Close(); } catch { }
                throw new InvalidOperationException(
                    string.Format("stone {0}: Can't bind {1}: {2}",
                        st.ID, la.ToString(), ex.Message),
                    ex);
            }

            IPEndPoint actual = sock.LocalEndPoint as IPEndPoint;
            if (actual != null)
            {
                st.ListenPort = actual.Port;
                st.ListenAddr.Port = actual.Port;
            }

            if (isUdp)
            {
                st.UdpSocket = sock;
            }
            else
            {
                try
                {
                    sock.Listen(Cfg.BacklogMax);
                }
                catch (SocketException sex)
                {
                    try { sock.Close(); } catch { }
                    throw new InvalidOperationException(
                        string.Format("stone {0}: Can't listen {1} err={2} ({3})",
                            st.ID, la.ToString(), sex.ErrorCode, sex.Message),
                        sex);
                }
                catch (Exception ex)
                {
                    try { sock.Close(); } catch { }
                    throw new InvalidOperationException(
                        string.Format("stone {0}: Can't listen {1}: {2}",
                            st.ID, la.ToString(), ex.Message),
                        ex);
                }
                st.TcpListenerSocket = sock;
            }
        }

        /// <summary>
        /// Windows の UDP ソケットで ICMP Port Unreachable 受信時に WSAECONNRESET (10054)
        /// が発生する既定挙動を無効化する（長期稼働時の UDP リスナー保護）。
        /// </summary>
        public static void DisableUdpConnReset(Socket sock)
        {
            try
            {
                const int SIO_UDP_CONNRESET = -1744830452;
                sock.IOControl((IOControlCode)SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, null);
            }
            catch { }
        }

        public void Stop()
        {
            if (_stopped) return;
            _stopped = true;
            _stopEvent.Set();

            for (int i = 0; i < Cfg.Stones.Count; i++)
            {
                Stone st = Cfg.Stones[i];
                if (st.TcpListenerSocket != null)
                {
                    try { st.TcpListenerSocket.Close(); } catch { }
                }
                if (st.UdpSocket != null)
                {
                    try { st.UdpSocket.Close(); } catch { }
                }
                lock (st.UdpLock)
                {
                    foreach (UdpOrigin orig in st.UdpOrigins.Values)
                    {
                        Interlocked.Exchange(ref orig.Closed, 1);
                        if (orig.PeerSocket != null) { try { orig.PeerSocket.Close(); } catch { } }
                    }
                    st.UdpOrigins.Clear();
                }
                lock (st.UdpTcpLock)
                {
                    foreach (UdpTcpSession sess in st.UdpTcpSessions.Values)
                    {
                        Interlocked.Exchange(ref sess.Closed, 1);
                        if (sess.TcpStream != null) { try { sess.TcpStream.Close(); } catch { } }
                        if (sess.TcpSocket != null) { try { sess.TcpSocket.Close(); } catch { } }
                    }
                    st.UdpTcpSessions.Clear();
                }
            }

            lock (_connLock)
            {
                foreach (ActiveConn ac in _conns.Values)
                {
                    if (ac.ClientSocket != null) { try { ac.ClientSocket.Close(); } catch { } }
                    if (ac.BackendSocket != null) { try { ac.BackendSocket.Close(); } catch { } }
                }
            }
        }

        public Socket DialTcp(Stone st, DestAddr dst)
        {
            Interlocked.Increment(ref Stats.ActiveConns);
            Socket sock = null;
            try
            {
                sock = new Socket(dst.Family, SocketType.Stream, ProtocolType.Tcp);
                sock.NoDelay = true;
                if (st.From != null && st.From.Family == dst.Family)
                {
                    sock.Bind(st.From.ToEndPoint());
                }
                IAsyncResult ar = sock.BeginConnect(dst.ToEndPoint(), null, null);
                if (!ar.AsyncWaitHandle.WaitOne(StoneConstants.ConnTimeoutMs, false))
                {
                    sock.Close();
                    throw new TimeoutException("Connect timeout to " + dst.ToString());
                }
                sock.EndConnect(ar);
                Interlocked.Exchange(ref Stats.LastEstablishedUnix, StoneStats.UnixNow());
                return sock;
            }
            catch
            {
                if (sock != null) { try { sock.Close(); } catch { } }
                throw;
            }
            finally
            {
                Interlocked.Decrement(ref Stats.ActiveConns);
            }
        }

        public SslStream DialTls(Socket rawSock, StoneSSL ss, string fallbackHost, out CertMatchInfo certInfo)
        {
            return DialTlsWithProtocols(rawSock, ss, fallbackHost, ss != null ? ss.EnabledProtocols : StoneConstants.ProtoTls12, out certInfo);
        }

        /// <summary>
        /// クライアント側 TLS ハンドシェイクを実行する。
        /// -q sni 未指定時は SNI を送らない (stone.c 準拠)。クライアント証明書指定時は
        /// LocalCertificateSelectionCallback を渡して確実に mTLS 提示させる。
        /// </summary>
        public SslStream DialTlsWithProtocols(Socket rawSock, StoneSSL ss, string fallbackHost, SslProtocols protocols, out CertMatchInfo certInfo)
        {
            if (ss == null) throw new InvalidOperationException("Missing client SSL configuration");
            string expectedHost = !string.IsNullOrEmpty(ss.Name) ? ss.Name : (fallbackHost ?? string.Empty);

            CertMatchInfo capturedInfo = null;
            string capturedErr = null;

            RemoteCertificateValidationCallback valCb = delegate(
                object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs)
            {
                return TlsSupport.VerifyStonePeer(
                    ss, cert, chain, errs, false, expectedHost, Logger, DebugLevel(),
                    out capturedInfo, out capturedErr);
            };

            NetworkStream ns = new NetworkStream(rawSock, false);
            ns.ReadTimeout = StoneConstants.ConnTimeoutMs;
            ns.WriteTimeout = StoneConstants.ConnTimeoutMs;

            bool traceTls = (ss.Verbose > 0 || DebugLevel() > 1);
            HandshakeCaptureStream capStream = traceTls ? new HandshakeCaptureStream(ns) : null;
            Stream underlying = (capStream != null) ? (Stream)capStream : (Stream)ns;

            LocalCertificateSelectionCallback selectCb = null;
            if (ss.LocalCertificate != null)
            {
                selectCb = delegate(
                    object sender, string targetHost, X509CertificateCollection localCertificates,
                    X509Certificate remoteCertificate, string[] acceptableIssuers)
                {
                    return ss.LocalCertificate;
                };
            }

            SslStream ssl = new SslStream(underlying, false, valCb, selectCb);
            X509Certificate2Collection clientCerts = null;
            if (ss.LocalCertificate != null)
            {
                clientCerts = new X509Certificate2Collection();
                clientCerts.Add(ss.LocalCertificate);
            }

            try
            {
                // Match stone.c (line 3591): only send SNI when -q sni is explicitly enabled,
                // and never send a raw IP literal as SNI (RFC 6066).
                string sniName = string.Empty;
                if (ss.UseSni && !string.IsNullOrEmpty(expectedHost))
                {
                    IPAddress parsedIp;
                    if (!IPAddress.TryParse(expectedHost, out parsedIp))
                    {
                        sniName = expectedHost;
                    }
                }
                if (traceTls)
                {
                    Logger.Message(StoneConstants.LogDebug, "TLS client handshake: sni=\"{0}\" (useSni={1}) proto={2} hasClientCert={3} certSubj=\"{4}\"",
                        sniName, ss.UseSni, protocols, clientCerts != null,
                        ss.LocalCertificate != null ? ss.LocalCertificate.Subject : "");
                }
                ssl.AuthenticateAsClient(sniName, clientCerts, protocols, ss.CrlCheck);
                if (capStream != null) capStream.StopCapture();
            }
            catch (Exception ex)
            {
                if (capStream != null)
                {
                    Logger.Message(StoneConstants.LogDebug, "TLS handshake summary: {0}",
                        capStream.DescribeHandshake());
                }
                ssl.Dispose();
                if (!string.IsNullOrEmpty(capturedErr))
                {
                    throw new AuthenticationException(capturedErr, ex);
                }
                throw;
            }

            certInfo = capturedInfo;
            if (ss.Verbose > 0 || DebugLevel() > 1)
            {
                Logger.Message(StoneConstants.LogDebug, "TLS client connected: protocol={0} cipher={1}",
                    ssl.SslProtocol, ssl.CipherAlgorithm);
            }
            return ssl;
        }

        public static bool IsTlsVersionNegotiationError(Exception ex)
        {
            Exception cur = ex;
            int depth = 0;
            while (cur != null && depth < 8)
            {
                System.ComponentModel.Win32Exception w32 = cur as System.ComponentModel.Win32Exception;
                if (w32 != null)
                {
                    uint code = unchecked((uint)w32.NativeErrorCode);
                    // SEC_E_ALGORITHM_MISMATCH (0x80090331), SEC_E_ILLEGAL_MESSAGE (0x80090326),
                    // SEC_E_UNSUPPORTED_FUNCTION (0x80090302)
                    if (code == 0x80090331u || code == 0x80090326u || code == 0x80090302u)
                    {
                        return true;
                    }
                }
                cur = cur.InnerException;
                depth++;
            }
            return false;
        }

        /// <summary>
        /// サーバー側 TLS ハンドシェイクを実行する。
        /// 同一ポートに複数の SNI 子 Stone がある場合は、ClientHello の SNI 拡張を先読みして
        /// 該当 Stone とその証明書へ動的に切り替えたうえで AuthenticateAsServer を呼ぶ。
        /// </summary>
        public SslStream AcceptTls(Socket rawSock, Stone st, out Stone activeStone, out CertMatchInfo certInfo)
        {
            activeStone = st;
            if (st.SslServer == null) throw new InvalidOperationException("Missing server SSL configuration");

            NetworkStream ns = new NetworkStream(rawSock, false);
            ns.ReadTimeout = StoneConstants.ConnTimeoutMs;
            ns.WriteTimeout = StoneConstants.ConnTimeoutMs;

            Stream handshakeStream = ns;
            // Support SNI virtual hosting across shared child stones by peeking TLS ClientHello
            if (st.SslServer.UseSni && st.Children.Count > 0)
            {
                byte[] peeked;
                string sniHost = PeekTlsClientHelloSni(ns, out peeked);
                if (peeked != null && peeked.Length > 0)
                {
                    handshakeStream = new PrefixStream(peeked, ns);
                }
                if (!string.IsNullOrEmpty(sniHost) && !string.Equals(sniHost, st.SslServer.Name, StringComparison.OrdinalIgnoreCase))
                {
                    bool matched = false;
                    for (int i = 0; i < st.Children.Count; i++)
                    {
                        Stone child = st.Children[i];
                        if (child.SslServer != null && string.Equals(child.SslServer.Name, sniHost, StringComparison.OrdinalIgnoreCase))
                        {
                            if (child.SslServer.Verbose > 0 || DebugLevel() > 2)
                            {
                                Logger.Message(StoneConstants.LogDebug, "stone {0}: SNI switching server context to stone {1} ({2})",
                                    st.ID, child.ID, sniHost);
                            }
                            activeStone = child;
                            matched = true;
                            break;
                        }
                    }
                    if (!matched)
                    {
                        throw new AuthenticationException("Unknown SNI servername: " + sniHost);
                    }
                }
            }

            StoneSSL ss = activeStone.SslServer;
            if (ss.LocalCertificate == null)
            {
                throw new InvalidOperationException("Server SSL certificate is not configured");
            }

            CertMatchInfo capturedInfo = null;
            string capturedErr = null;
            RemoteCertificateValidationCallback valCb = delegate(
                object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errs)
            {
                return TlsSupport.VerifyStonePeer(
                    ss, cert, chain, errs, true, string.Empty, Logger, DebugLevel(),
                    out capturedInfo, out capturedErr);
            };

            SslStream ssl = new SslStream(handshakeStream, false, valCb);
            bool reqClientCert = (ss.Verify != VerifyMode.None);
            try
            {
                try
                {
                    ssl.AuthenticateAsServer(ss.LocalCertificate, reqClientCert, ss.EnabledProtocols, ss.CrlCheck);
                }
                catch (ArgumentException)
                {
                    if (ss.EnabledProtocols == SslProtocols.None)
                    {
                        ssl.AuthenticateAsServer(ss.LocalCertificate, reqClientCert, StoneConstants.ProtoTls12, ss.CrlCheck);
                    }
                    else
                    {
                        throw;
                    }
                }
            }
            catch (Exception ex)
            {
                ssl.Dispose();
                if (!string.IsNullOrEmpty(capturedErr))
                {
                    throw new AuthenticationException(capturedErr, ex);
                }
                throw;
            }

            certInfo = capturedInfo;
            if (ss.Verbose > 0 || DebugLevel() > 2)
            {
                Logger.Message(StoneConstants.LogDebug, "stone {0}: TLS server accepted: protocol={1} cipher={2}",
                    activeStone.ID, ssl.SslProtocol, ssl.CipherAlgorithm);
            }
            return ssl;
        }

        // Peeks a TLS ClientHello record to extract the SNI hostname without consuming it from the handshake.
        private static string PeekTlsClientHelloSni(Stream s, out byte[] peeked)
        {
            peeked = null;
            byte[] hdr = new byte[5];
            int got = ReadExactOrPartial(s, hdr, 0, 5);
            if (got < 5)
            {
                if (got > 0)
                {
                    peeked = new byte[got];
                    Buffer.BlockCopy(hdr, 0, peeked, 0, got);
                }
                return null;
            }
            int recLen = (hdr[3] << 8) | hdr[4];
            if (hdr[0] != 22 || recLen <= 0 || recLen > 16384)
            {
                peeked = hdr;
                return null;
            }
            byte[] full = new byte[5 + recLen];
            Buffer.BlockCopy(hdr, 0, full, 0, 5);
            int bodyGot = ReadExactOrPartial(s, full, 5, recLen);
            if (bodyGot < recLen)
            {
                peeked = new byte[5 + bodyGot];
                Buffer.BlockCopy(full, 0, peeked, 0, 5 + bodyGot);
                return null;
            }
            peeked = full;

            // Parse Handshake ClientHello
            int p = 5;
            int end = full.Length;
            if (p + 4 > end || full[p] != 1) return null; // HandshakeType.client_hello = 1
            p += 4; // type(1) + length(3)
            if (p + 34 > end) return null;
            p += 2 + 32; // client_version(2) + random(32)
            if (p + 1 > end) return null;
            int sessIdLen = full[p++];
            p += sessIdLen;
            if (p + 2 > end) return null;
            int csLen = (full[p] << 8) | full[p + 1];
            p += 2 + csLen;
            if (p + 1 > end) return null;
            int compLen = full[p++];
            p += compLen;
            if (p + 2 > end) return null;
            int extTotal = (full[p] << 8) | full[p + 1];
            p += 2;
            int extEnd = Math.Min(end, p + extTotal);
            while (p + 4 <= extEnd)
            {
                int extType = (full[p] << 8) | full[p + 1];
                int extLen = (full[p + 2] << 8) | full[p + 3];
                p += 4;
                if (p + extLen > extEnd) break;
                if (extType == 0 && extLen >= 5) // server_name extension
                {
                    int listLen = (full[p] << 8) | full[p + 1];
                    int lp = p + 2;
                    int lend = Math.Min(p + extLen, lp + listLen);
                    while (lp + 3 <= lend)
                    {
                        byte nameType = full[lp++];
                        int nameLen = (full[lp] << 8) | full[lp + 1];
                        lp += 2;
                        if (lp + nameLen > lend) break;
                        if (nameType == 0)
                        {
                            return Encoding.ASCII.GetString(full, lp, nameLen);
                        }
                        lp += nameLen;
                    }
                }
                p += extLen;
            }
            return null;
        }

        private static int ReadExactOrPartial(Stream s, byte[] buf, int offset, int count)
        {
            int total = 0;
            while (total < count)
            {
                int n = s.Read(buf, offset + total, count - total);
                if (n <= 0) break;
                total += n;
            }
            return total;
        }
    }

    // Stream wrapper that replays buffered prefix bytes before delegating to the underlying stream.
    internal sealed class PrefixStream : Stream
    {
        private readonly byte[] _prefix;
        private int _pos;
        private readonly Stream _inner;

        public PrefixStream(byte[] prefix, Stream inner)
        {
            _prefix = prefix;
            _inner = inner;
        }

        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return _inner.CanWrite; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position
        {
            get { throw new NotSupportedException(); }
            set { throw new NotSupportedException(); }
        }
        public override int ReadTimeout
        {
            get { return _inner.ReadTimeout; }
            set { _inner.ReadTimeout = value; }
        }
        public override int WriteTimeout
        {
            get { return _inner.WriteTimeout; }
            set { _inner.WriteTimeout = value; }
        }
        public override void Flush() { _inner.Flush(); }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { _inner.Write(buffer, offset, count); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos < _prefix.Length)
            {
                int avail = _prefix.Length - _pos;
                int take = (count < avail) ? count : avail;
                Buffer.BlockCopy(_prefix, _pos, buffer, offset, take);
                _pos += take;
                return take;
            }
            return _inner.Read(buffer, offset, count);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _inner.Dispose();
            base.Dispose(disposing);
        }
    }

    // Captures initial received bytes during TLS handshake for debug diagnostics (-d -d).
    internal sealed class HandshakeCaptureStream : Stream
    {
        private readonly Stream _inner;
        private readonly byte[] _recv = new byte[8192];
        private int _recvLen;
        private bool _capturing = true;

        public HandshakeCaptureStream(Stream inner)
        {
            _inner = inner;
        }

        public int RecvCount { get { return _recvLen; } }

        public void StopCapture() { _capturing = false; }

        public string DescribeHandshake()
        {
            if (_recvLen <= 0) return "(no bytes received)";
            StringBuilder sb = new StringBuilder();
            sb.AppendFormat("total={0}B", _recvLen);
            int p = 0;
            while (p + 5 <= _recvLen)
            {
                byte recType = _recv[p];
                int ver = (_recv[p + 1] << 8) | _recv[p + 2];
                int recLen = (_recv[p + 3] << 8) | _recv[p + 4];
                p += 5;
                int recEnd = Math.Min(_recvLen, p + recLen);
                if (recType == 21 && p + 2 <= recEnd)
                {
                    sb.AppendFormat(" | Alert(ver=0x{0:x4}, level={1}, desc={2})", ver, _recv[p], _recv[p + 1]);
                }
                else if (recType == 22)
                {
                    int hp = p;
                    while (hp + 4 <= recEnd)
                    {
                        byte htype = _recv[hp];
                        int hlen = (_recv[hp + 1] << 16) | (_recv[hp + 2] << 8) | _recv[hp + 3];
                        hp += 4;
                        int hend = Math.Min(recEnd, hp + hlen);
                        if (htype == 2 && hp + 35 <= hend)
                        {
                            int sidLen = _recv[hp + 34];
                            int csPos = hp + 35 + sidLen;
                            int cs = (csPos + 2 <= hend) ? ((_recv[csPos] << 8) | _recv[csPos + 1]) : -1;
                            sb.AppendFormat(" | ServerHello(ver=0x{0:x2}{1:x2}, cipher=0x{2:x4})", _recv[hp], _recv[hp + 1], cs);
                        }
                        else if (htype == 11)
                        {
                            sb.AppendFormat(" | Certificate(len={0})", hlen);
                            int cp = hp + 3;
                            int idx = 0;
                            while (cp + 3 <= hend && idx < 5)
                            {
                                int clen = (_recv[cp] << 16) | (_recv[cp + 1] << 8) | _recv[cp + 2];
                                cp += 3;
                                if (cp + clen <= hend)
                                {
                                    try
                                    {
                                        byte[] cder = new byte[clen];
                                        Buffer.BlockCopy(_recv, cp, cder, 0, clen);
                                        X509Certificate2 c = new X509Certificate2(cder);
                                        sb.AppendFormat(" [#{0}: subj=\"{1}\" sig={2} key={3}({4}b)]",
                                            idx, c.Subject, c.SignatureAlgorithm.FriendlyName,
                                            c.PublicKey.Oid.FriendlyName,
                                            c.PublicKey.Key != null ? c.PublicKey.Key.KeySize : 0);
                                    }
                                    catch (Exception cex)
                                    {
                                        sb.AppendFormat(" [#{0}: parseErr={1}]", idx, cex.Message);
                                    }
                                }
                                cp += clen;
                                idx++;
                            }
                        }
                        else if (htype == 12)
                        {
                            sb.AppendFormat(" | ServerKeyExchange(len={0}, head=", hlen);
                            int show = Math.Min(16, hend - hp);
                            for (int i = 0; i < show; i++)
                            {
                                if (i > 0) sb.Append(' ');
                                sb.Append(_recv[hp + i].ToString("x2"));
                            }
                            sb.Append(')');
                        }
                        else if (htype == 13)
                        {
                            sb.AppendFormat(" | CertificateRequest(len={0})", hlen);
                        }
                        else if (htype == 14)
                        {
                            sb.Append(" | ServerHelloDone");
                        }
                        else
                        {
                            sb.AppendFormat(" | HS(type={0}, len={1})", htype, hlen);
                        }
                        hp = hp + hlen;
                        if (hp > recEnd) break;
                    }
                }
                else
                {
                    sb.AppendFormat(" | Rec(type={0}, ver=0x{1:x4}, len={2})", recType, ver, recLen);
                }
                p = p + recLen;
                if (p > _recvLen) break;
            }
            return sb.ToString();
        }

        public override bool CanRead { get { return _inner.CanRead; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return _inner.CanWrite; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position
        {
            get { throw new NotSupportedException(); }
            set { throw new NotSupportedException(); }
        }
        public override int ReadTimeout
        {
            get { return _inner.ReadTimeout; }
            set { _inner.ReadTimeout = value; }
        }
        public override int WriteTimeout
        {
            get { return _inner.WriteTimeout; }
            set { _inner.WriteTimeout = value; }
        }
        public override void Flush() { _inner.Flush(); }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { _inner.Write(buffer, offset, count); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = _inner.Read(buffer, offset, count);
            if (_capturing && n > 0 && _recvLen < _recv.Length)
            {
                int take = Math.Min(n, _recv.Length - _recvLen);
                Buffer.BlockCopy(buffer, offset, _recv, _recvLen, take);
                _recvLen += take;
            }
            return n;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
