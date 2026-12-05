// =============================================================================
// Types.cs
// stone (.NET Framework / C# 5.0 移植版) で使用する定数・列挙型・データ構造の定義。
// 時刻・統計カウンタにはすべて System.DateTime および 64bit long (Int64) を採用し、
// 2038年問題および 32bit オーバーフローを根本的に回避している。
// =============================================================================
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Threading;

namespace StoneDotNet
{
    /// <summary>
    /// stone 全体で共有する基本定数・ログ優先度・TLS プロトコル数値定数。
    /// </summary>
    public static class StoneConstants
    {
        public const string Version = "2.4LB-netfx";
        public const string CvsId = "@(#) $Id: stone.cs5-y2038,v 2.4 2026/12/05 stone.cs5-y2038 Port $";
        public const int BacklogMax = 50;          // listen() の既定バックログ長 (-A)
        public const int BufMax = 2048;            // 汎用バッファ既定長
        public const int LongStrMax = 1024;        // 長文ログ・ダンプ行の最大長
        public const int StrMax = 127;             // 変数名・識別子の最大長
        public const int ConnTimeoutMs = 60000;    // 接続確立・UDP セッションの既定タイムアウト (60秒)
        public const int LbMax = 100;              // -B ロードバランシング宛先の最大登録数
        public const int NMatchMax = 9;            // TLS 正規表現キャプチャの最大数 (\1..\9)
        public const int DepthMax = 10;            // 証明書チェーン検証深さの最大値 (0..9)
        public const int CacheTtlSeconds = 180;    // -H DNS キャッシュの有効期間 (3分)
        public const int UdpHeadLen = 2;           // UDP-over-TCP / TCP-over-UDP の 2バイト長ヘッダサイズ

        // syslog 互換のログ優先度レベル
        public const int LogCrit = 2;
        public const int LogErr = 3;
        public const int LogWarning = 4;
        public const int LogNotice = 5;
        public const int LogInfo = 6;
        public const int LogDebug = 7;

        // .NET Framework 4.0〜4.8 のどの参照アセンブリでもコンパイルできるよう
        // SslProtocols 列挙値を数値キャストで明示定義している。
        public const SslProtocols ProtoSsl3 = (SslProtocols)48;
        public const SslProtocols ProtoTls10 = (SslProtocols)192;
        public const SslProtocols ProtoTls11 = (SslProtocols)768;
        public const SslProtocols ProtoTls12 = (SslProtocols)3072;
        public const SslProtocols ProtoTls13 = (SslProtocols)12288;
    }

    /// <summary>
    /// 各 stone のプロトコル種別・拡張オプションを表すビットフラグ（stone.c 準拠）。
    /// 末尾 S は待受側 (Source)、末尾 D は接続先側 (Destination) を意味する。
    /// </summary>
    [Flags]
    public enum ProtoFlags : uint
    {
        None = 0,

        CommandMask = 0x0f00,
        CommandIHead = 0x0100,   // /proxy
        CommandIHeads = 0x0200,  // /mproxy
        CommandPop = 0x0300,     // /apop
        CommandHealth = 0x0400,  // health
        CommandIdentd = 0x0500,  // identd
        CommandProxy = 0x0600,   // proxy

        Ident = 0x1000,
        NoBackup = 0x2000,
        UdpS = 0x4000,
        UdpD = 0x8000,
        V6S = 0x10000,
        V6D = 0x20000,
        IpOnlyS = 0x40000,
        IpOnlyD = 0x80000,
        UnixS = 0x100000,
        UnixD = 0x200000,
        BlockS = 0x400000,
        BlockD = 0x800000,
        SslS = 0x1000000,
        SslD = 0x2000000,
        OHttpS = 0x4000000,
        OHttpD = 0x8000000,
        BaseS = 0x10000000,
        BaseD = 0x20000000,

        Ssl = SslS | SslD,
        V6 = V6S | V6D,
        Udp = UdpS | UdpD,
        IpOnly = IpOnlyS | IpOnlyD,
        Unix = UnixS | UnixD,
        Block = BlockS | BlockD,
        OHttp = OHttpS | OHttpD,
        Base = BaseS | BaseD
    }

    public static class ProtoFlagsHelper
    {
        public static ProtoFlags Command(ProtoFlags p)
        {
            return p & ProtoFlags.CommandMask;
        }
    }

    /// <summary>
    /// 名前解決済みのネットワークアドレス（IP・ポート・TCP/UDP・アドレスファミリ）。
    /// </summary>
    public sealed class DestAddr
    {
        public bool IsUdp;
        public AddressFamily Family;
        public string Host;
        public int Port;
        public IPAddress IP;

        public DestAddr()
        {
            Family = AddressFamily.InterNetwork;
            Host = string.Empty;
        }

        public IPEndPoint ToEndPoint()
        {
            return new IPEndPoint(IP, Port);
        }

        public bool SameTarget(DestAddr other)
        {
            if (other == null) return false;
            if (Port != other.Port) return false;
            if (IP != null && other.IP != null) return IP.Equals(other.IP);
            return string.Equals(Host, other.Host, StringComparison.OrdinalIgnoreCase);
        }

        public override string ToString()
        {
            string h = IP != null ? IP.ToString() : Host;
            if (IP != null && IP.AddressFamily == AddressFamily.InterNetworkV6)
            {
                return "[" + h + "]:" + Port.ToString();
            }
            return h + ":" + Port.ToString();
        }
    }

    /// <summary>
    /// 接続元/接続先アクセス制御 (ACL) の 1 エントリ、または否定トグル ("!")。
    /// </summary>
    public sealed class XHost
    {
        public bool Negate;
        public IPAddress IP;
        public int MBits;
        public int Family; // 0 = any, 4 = IPv4, 6 = IPv6
        public int Mode;   // dump mode p<m>
    }

    public sealed class XPortRange
    {
        public int From;
        public int End;
    }

    public sealed class PortXHosts
    {
        public List<XPortRange> Ports;
        public List<XHost> XHosts;

        public PortXHosts()
        {
            Ports = new List<XPortRange>();
            XHosts = new List<XHost>();
        }
    }

    public sealed class ChatStep
    {
        public byte[] Send;
        public Regex Expect;
        public string RawExpect;
    }

    /// <summary>
    /// -b オプションで定義されるマスター／バックアップ切替ルールおよび監視状態。
    /// 複数スレッド（監視タイマーと中継スレッド）から参照されるため内部ロックで保護する。
    /// </summary>
    public sealed class BackupRule
    {
        public DestAddr Check;
        public DestAddr Master;
        public DestAddr Backup;
        public ProtoFlags Proto;
        public List<ChatStep> Chat;
        public int IntervalSec;

        private readonly object _lock = new object();
        private bool _unhealthy;
        private int _used;
        private DateTime _lastCheckUtc;
        private bool _checking;

        public BackupRule()
        {
            Chat = new List<ChatStep>();
            _lastCheckUtc = DateTime.MinValue;
        }

        public bool IsUnhealthy
        {
            get
            {
                lock (_lock) { return _unhealthy; }
            }
            set
            {
                lock (_lock) { _unhealthy = value; }
            }
        }

        public void MarkUsed(int level)
        {
            lock (_lock)
            {
                if (_used < level) _used = level;
            }
        }

        public bool TryBeginCheck(DateTime nowUtc)
        {
            lock (_lock)
            {
                if (_used < 2 || IntervalSec <= 0 || _checking) return false;
                if (_lastCheckUtc != DateTime.MinValue && (nowUtc - _lastCheckUtc).TotalSeconds < IntervalSec)
                {
                    return false;
                }
                _checking = true;
                return true;
            }
        }

        public bool EndCheck(bool healthy)
        {
            lock (_lock)
            {
                bool prev = _unhealthy;
                _unhealthy = !healthy;
                _lastCheckUtc = DateTime.UtcNow;
                _checking = false;
                return prev;
            }
        }
    }

    public sealed class LBSet
    {
        public ProtoFlags Proto;
        public List<DestAddr> Dsts;

        public LBSet()
        {
            Dsts = new List<DestAddr>();
        }
    }

    public enum VerifyMode
    {
        None = 0,
        Peer = 1,
        PeerIfAny = 2,
        PeerOnce = 3
    }

    public enum ShutdownMode
    {
        Accurate = 0,
        NoWait = 1,
        Unclean = 2
    }

    /// <summary>
    /// -q（クライアント側）または -z（サーバー側）で蓄積される TLS/SSL 設定オプション。
    /// </summary>
    public sealed class SSLOpts
    {
        public int Verbose;
        public ShutdownMode ShutdownMode;
        public VerifyMode Verify;
        public int Depth;
        public bool CrlCheck;
        public bool CrlCheckAll;
        public bool Uniq;
        public bool NoTls10;
        public bool NoTls11;
        public bool NoTls12;
        public bool NoTls13;
        public bool NoSsl3;
        public SslProtocols ForceVersion;
        public bool ServerPref;
        public bool Bugs;
        public string SidCtx;
        public bool UseSni;
        public string ServerName;
        public string KeyFile;
        public string CertFile;
        public string KeyFilePat;
        public string CertFilePat;
        public string CaFile;
        public string CaPath;
        public string PfxFile;
        public string PfxFilePat;
        public string PassFile;
        public string PassFilePat;
        public string Passwd;
        public bool CertIgnore;
        public bool CertStoreCA;
        public string CertStore;
        public string CipherList;
        public string[] Regexp;
        public int LbMod;
        public int LbParm;

        public SSLOpts()
        {
            Depth = StoneConstants.DepthMax - 1;
            Regexp = new string[StoneConstants.DepthMax];
            LbParm = -1;
        }

        public SSLOpts Clone()
        {
            SSLOpts copy = (SSLOpts)MemberwiseClone();
            copy.Regexp = new string[StoneConstants.DepthMax];
            Array.Copy(Regexp, copy.Regexp, StoneConstants.DepthMax);
            return copy;
        }
    }

    /// <summary>
    /// コンパイル済みの TLS/SSL 実行時設定（証明書・プロトコル・検証用正規表現・uniq シリアル管理）。
    /// </summary>
    public sealed class StoneSSL
    {
        public int Verbose;
        public ShutdownMode ShutdownMode;
        public int Depth;
        public VerifyMode Verify;
        public bool CrlCheck;
        public bool CrlCheckAll;
        public bool CertIgnore;
        public bool CertStoreCA;
        public bool UseSni;
        public string Name;
        public SslProtocols EnabledProtocols;
        public bool AllowTls10Fallback;
        public X509Certificate2 LocalCertificate;
        public X509Certificate2Collection CustomRoots;
        public Regex[] Re;
        public int LbMod;
        public int LbParm;
        public bool UniqEnabled;

        private readonly object _serialLock = new object();
        private bool _serialSet;
        private string _serialHex;

        public StoneSSL()
        {
            Re = new Regex[StoneConstants.DepthMax];
            CustomRoots = new X509Certificate2Collection();
        }

        public bool CheckAndRecordSerial(string serialHex, out string expectedHex)
        {
            lock (_serialLock)
            {
                if (!_serialSet)
                {
                    _serialSet = true;
                    _serialHex = serialHex;
                    expectedHex = serialHex;
                    return true;
                }
                expectedHex = _serialHex;
                return string.Equals(_serialHex, serialHex, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    public sealed class CertMatchInfo
    {
        public string SerialHex;
        public string[] Matches;

        public CertMatchInfo()
        {
            SerialHex = string.Empty;
            Matches = new string[StoneConstants.NMatchMax + 1];
            for (int i = 0; i < Matches.Length; i++) Matches[i] = string.Empty;
        }
    }

    /// <summary>
    /// 1 つのリピーター定義（&lt;st&gt;）に対応する設定および実行時ソケット／セッション状態。
    /// 同一待受ポートで複数 SNI を扱う場合は Parent / Children で親子関連を持つ。
    /// </summary>
    public sealed class Stone
    {
        public int ID;
        public ProtoFlags Proto;
        public string ListenHost;
        public string ListenIntf;
        public string ListenServ;
        public DestAddr ListenAddr;
        public int ListenPort;

        public string DestHost;
        public string DestServ;
        public readonly object DstLock = new object();
        public List<DestAddr> Dsts;
        public List<BackupRule> Backups;
        public DestAddr From;

        public string ExtraArg;
        public int TimeoutSec;
        public List<XHost> XHosts;
        public List<PortXHosts> PortXHosts;

        public StoneSSL SslServer;
        public StoneSSL SslClient;

        public Stone Parent;
        public List<Stone> Children;

        private long _rrIndex;
        public Socket TcpListenerSocket;
        public Socket UdpSocket;

        public readonly object UdpLock = new object();
        public Dictionary<string, UdpOrigin> UdpOrigins;
        public readonly object UdpTcpLock = new object();
        public Dictionary<string, UdpTcpSession> UdpTcpSessions;

        public Stone()
        {
            Dsts = new List<DestAddr>();
            Backups = new List<BackupRule>();
            XHosts = new List<XHost>();
            PortXHosts = new List<PortXHosts>();
            Children = new List<Stone>();
            UdpOrigins = new Dictionary<string, UdpOrigin>();
            UdpTcpSessions = new Dictionary<string, UdpTcpSession>();
        }

        public long NextRoundRobin()
        {
            return Interlocked.Increment(ref _rrIndex) - 1;
        }
    }

    public sealed class UdpOrigin
    {
        public Stone Stone;
        public IPEndPoint From;
        public Socket PeerSocket;
        public IPEndPoint DstEndPoint;
        public XHost XHost;
        public long LastUsedTicks;
        public int Closed;
    }

    public sealed class UdpTcpSession
    {
        public Stone Stone;
        public IPEndPoint From;
        public Socket TcpSocket;
        public System.IO.Stream TcpStream;
        public XHost XHost;
        public long LastUsedTicks;
        public int Closed;
        public readonly object WriteLock = new object();
    }

    public sealed class ActiveConn
    {
        public long ID;
        public Stone Stone;
        public Socket ClientSocket;
        public Socket BackendSocket;
        public EndPoint ClientAddr;
        public EndPoint BackendAddr;
        public DateTime StartedUtc;
        public long LastActiveUnix;
        public long TxBytes;
        public long RxBytes;
    }

    public sealed class GlobalConfig
    {
        public string ConfigFile;
        public List<string> ConfigArgs;
        public string CppCommand;
        public string CppOptions;
        public bool DryRun;
        public int Debug;
        public int DumpMode;
        public bool NumericAddr;
        public int OriginMax;
        public int NForks;
        public int SyslogLevel;
        public string LogFileName;
        public string AccFileName;
        public string PidFile;
        public int XferBufMax;
        public int PairTimeoutSec;
        public int BacklogMax;
        public bool ReuseAddr;
        public int AddrCacheSize;
        public DestAddr ConnectFrom;
        public string ServiceAction;
        public string ServiceName;

        public List<PortXHosts> PortXHosts;
        public List<ChatStep> HealthChat;
        public List<BackupRule> Backups;
        public List<LBSet> LBSets;
        public SSLOpts ServerOpts;
        public SSLOpts ClientOpts;
        public List<Stone> Stones;

        public GlobalConfig()
        {
            ConfigArgs = new List<string>();
            OriginMax = 100;
            XferBufMax = 1000;
            PairTimeoutSec = 600;
            BacklogMax = StoneConstants.BacklogMax;
            PortXHosts = new List<PortXHosts>();
            HealthChat = new List<ChatStep>();
            Backups = new List<BackupRule>();
            LBSets = new List<LBSet>();
            Stones = new List<Stone>();
            ServerOpts = TlsSupport.DefaultSSLOpts(true);
            ClientOpts = TlsSupport.DefaultSSLOpts(false);
        }
    }

    /// <summary>
    /// プロセス全体の稼働統計（health コマンドの HELO / STAT / CLOCK / LIMIT で参照）。
    /// すべての時刻・カウンタは 64bit long で管理し 2038年問題と 32bit 溢れを防ぐ。
    /// </summary>
    public sealed class StoneStats
    {
        public DateTime StartTimeUtc;
        public long LastEstablishedUnix;
        public long LastReadWriteUnix;
        public long ActivePairs;
        public long ActiveConns;
        public long ActiveOrigins;
        public long AsyncCount;

        public StoneStats()
        {
            StartTimeUtc = DateTime.UtcNow;
            long now = UnixNow();
            LastEstablishedUnix = now;
            LastReadWriteUnix = now;
        }

        public static long UnixNow()
        {
            return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        }
    }
}
