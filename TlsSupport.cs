// =============================================================================
// TlsSupport.cs
// TLS/SSL オプション解析 (-q / -z)、証明書読込 (PEM / PKCS#12 .pfx / Windows 証明書ストア)、
// 証明書チェーン・正規表現・シリアル固定・ホスト名検証、および SSL LB ハッシュ計算。
// .NET Framework 4.x では PEM 秘密鍵を標準 API で直接読めないため、
// 下部に純粋 C# 5.0 の ASN.1 DER パーサー (PemKeyLoader) を内蔵している。
// =============================================================================
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace StoneDotNet
{
    /// <summary>
    /// stone の -q / -z オプション解析、証明書読み込み、およびピア証明書検証ロジック。
    /// </summary>
    public static class TlsSupport
    {
        /// <summary>
        /// SSLOpts を stone.c の sslopts_default() 準拠の初期状態にリセットする。
        /// </summary>
        public static SSLOpts DefaultSSLOpts(bool isServer)
        {
            SSLOpts opts = new SSLOpts();
            opts.Verify = VerifyMode.None;
            opts.Depth = StoneConstants.DepthMax - 1;
            opts.NoSsl3 = true;
            opts.CipherList = Environment.GetEnvironmentVariable("SSL_CIPHER");
            opts.LbParm = -1;
            if (isServer)
            {
                opts.CertFile = "stone.pem";
                opts.KeyFile = "stone.pem";
            }
            return opts;
        }

        /// <summary>
        /// 1 つの -q または -z 引数を解析して opts に反映する（verify, depth, re&lt;n&gt;, tls*, cert/key/pfx/store 等）。
        /// </summary>
        public static void ParseSSLOpt(string arg, SSLOpts opts, bool isServer)
        {
            if (arg == "default")
            {
                SSLOpts def = DefaultSSLOpts(isServer);
                opts.Verbose = def.Verbose;
                opts.ShutdownMode = def.ShutdownMode;
                opts.Verify = def.Verify;
                opts.Depth = def.Depth;
                opts.CrlCheck = def.CrlCheck;
                opts.CrlCheckAll = def.CrlCheckAll;
                opts.Uniq = def.Uniq;
                opts.NoTls10 = def.NoTls10;
                opts.NoTls11 = def.NoTls11;
                opts.NoTls12 = def.NoTls12;
                opts.NoTls13 = def.NoTls13;
                opts.NoSsl3 = def.NoSsl3;
                opts.ForceVersion = def.ForceVersion;
                opts.ServerPref = def.ServerPref;
                opts.Bugs = def.Bugs;
                opts.SidCtx = def.SidCtx;
                opts.UseSni = def.UseSni;
                opts.ServerName = def.ServerName;
                opts.KeyFile = def.KeyFile;
                opts.CertFile = def.CertFile;
                opts.KeyFilePat = def.KeyFilePat;
                opts.CertFilePat = def.CertFilePat;
                opts.CaFile = def.CaFile;
                opts.CaPath = def.CaPath;
                opts.PfxFile = def.PfxFile;
                opts.PfxFilePat = def.PfxFilePat;
                opts.PassFile = def.PassFile;
                opts.PassFilePat = def.PassFilePat;
                opts.Passwd = def.Passwd;
                opts.CertIgnore = def.CertIgnore;
                opts.CertStoreCA = def.CertStoreCA;
                opts.CertStore = def.CertStore;
                opts.CipherList = def.CipherList;
                opts.Regexp = new string[StoneConstants.DepthMax];
                opts.LbMod = 0;
                opts.LbParm = -1;
                return;
            }
            if (arg == "verbose")
            {
                opts.Verbose++;
                return;
            }
            if (arg.StartsWith("shutdown=", StringComparison.Ordinal))
            {
                string mode = arg.Substring(9);
                if (mode == "nowait") opts.ShutdownMode = ShutdownMode.NoWait;
                else if (mode == "accurate") opts.ShutdownMode = ShutdownMode.Accurate;
                else if (mode == "unclean") opts.ShutdownMode = ShutdownMode.Unclean;
                else throw new ArgumentException("Invalid SSL shutdown mode: " + arg);
                return;
            }
            if (arg == "verify" || arg.StartsWith("verify,", StringComparison.Ordinal))
            {
                string sub = arg.Substring(6);
                if (sub == ",none")
                {
                    opts.Verify = VerifyMode.None;
                }
                else if (isServer)
                {
                    if (sub == "") opts.Verify = VerifyMode.Peer;
                    else if (sub == ",ifany") opts.Verify = VerifyMode.PeerIfAny;
                    else if (sub == ",once") opts.Verify = VerifyMode.PeerOnce;
                    else throw new ArgumentException("Invalid SSL verify option: " + arg);
                }
                else if (sub == "")
                {
                    opts.Verify = VerifyMode.Peer;
                }
                else
                {
                    throw new ArgumentException("Invalid SSL client verify option: " + arg);
                }
                return;
            }
            if (arg == "crl_check")
            {
                opts.CrlCheck = true;
                return;
            }
            if (arg == "crl_check_all")
            {
                opts.CrlCheck = true;
                opts.CrlCheckAll = true;
                return;
            }
            if (arg.Length >= 4 && arg[0] == 'r' && arg[1] == 'e' && arg[2] >= '0' && arg[2] <= '9' && arg[3] == '=')
            {
                int depth = arg[2] - '0';
                opts.Regexp[depth] = arg.Substring(4);
                return;
            }
            if (arg.Length >= 5 && arg.StartsWith("re-", StringComparison.Ordinal) && arg[3] >= '1' && arg[3] <= '9' && arg[4] == '=')
            {
                int depth = arg[3] - '0';
                opts.Regexp[StoneConstants.DepthMax - depth] = arg.Substring(5);
                return;
            }
            if (arg.StartsWith("depth=", StringComparison.Ordinal))
            {
                int d;
                if (!int.TryParse(arg.Substring(6), out d)) throw new ArgumentException("Invalid SSL depth: " + arg);
                if (d >= StoneConstants.DepthMax) d = StoneConstants.DepthMax - 1;
                if (d < 0) d = 0;
                opts.Depth = d;
                return;
            }
            if (arg == "bugs") { opts.Bugs = true; return; }
            if (arg == "tls1") { opts.ForceVersion = StoneConstants.ProtoTls10; return; }
            if (arg == "tls1.1") { opts.ForceVersion = StoneConstants.ProtoTls11; return; }
            if (arg == "tls1.2") { opts.ForceVersion = StoneConstants.ProtoTls12; return; }
            if (arg == "tls1.3") { opts.ForceVersion = StoneConstants.ProtoTls13; return; }
            if (arg == "ssl3") { opts.ForceVersion = StoneConstants.ProtoSsl3; return; }
            if (arg == "ssl2") { throw new ArgumentException("SSLv2 is not supported by .NET Framework Schannel"); }
            if (arg == "no_tls1") { opts.NoTls10 = true; return; }
            if (arg == "no_tls1.1") { opts.NoTls11 = true; return; }
            if (arg == "no_tls1.2") { opts.NoTls12 = true; return; }
            if (arg == "no_tls1.3") { opts.NoTls13 = true; return; }
            if (arg == "no_ssl3") { opts.NoSsl3 = true; return; }
            if (arg == "no_ssl2") { return; }
            if (arg == "serverpref") { opts.ServerPref = true; return; }
            if (arg == "uniq") { opts.Uniq = true; return; }
            if (arg.StartsWith("sid_ctx=", StringComparison.Ordinal)) { opts.SidCtx = arg.Substring(8); return; }
            if (arg == "sni") { opts.UseSni = true; return; }
            if (arg.StartsWith("servername=", StringComparison.Ordinal)) { opts.ServerName = arg.Substring(11); return; }
            if (arg.StartsWith("key=", StringComparison.Ordinal))
            {
                opts.KeyFile = arg.Substring(4);
                opts.KeyFilePat = null;
                opts.PfxFile = null;
                opts.CertStore = null;
                return;
            }
            if (arg.StartsWith("keypat=", StringComparison.Ordinal))
            {
                opts.KeyFilePat = arg.Substring(7);
                opts.PfxFile = null;
                return;
            }
            if (arg.StartsWith("cert=", StringComparison.Ordinal))
            {
                opts.CertFile = arg.Substring(5);
                opts.CertFilePat = null;
                opts.PfxFile = null;
                opts.CertStore = null;
                return;
            }
            if (arg.StartsWith("certpat=", StringComparison.Ordinal))
            {
                opts.CertFilePat = arg.Substring(8);
                opts.PfxFile = null;
                return;
            }
            if (arg.StartsWith("certkey=", StringComparison.Ordinal))
            {
                string f = arg.Substring(8);
                opts.CertFile = f;
                opts.KeyFile = f;
                opts.CertFilePat = null;
                opts.KeyFilePat = null;
                opts.PfxFile = null;
                opts.CertStore = null;
                return;
            }
            if (arg.StartsWith("certkeypat=", StringComparison.Ordinal))
            {
                string f = arg.Substring(11);
                opts.CertFilePat = f;
                opts.KeyFilePat = f;
                opts.PfxFile = null;
                return;
            }
            if (arg.StartsWith("CAfile=", StringComparison.Ordinal)) { opts.CaFile = arg.Substring(7); return; }
            if (arg.StartsWith("CApath=", StringComparison.Ordinal)) { opts.CaPath = arg.Substring(7); return; }
            if (arg.StartsWith("pfx=", StringComparison.Ordinal))
            {
                opts.PfxFile = arg.Substring(4);
                opts.PfxFilePat = null;
                opts.CertFile = null;
                opts.KeyFile = null;
                opts.CertFilePat = null;
                opts.KeyFilePat = null;
                opts.CertStore = null;
                return;
            }
            if (arg.StartsWith("pfxpat=", StringComparison.Ordinal))
            {
                opts.PfxFilePat = arg.Substring(7);
                opts.CertFile = null;
                opts.KeyFile = null;
                opts.CertFilePat = null;
                opts.KeyFilePat = null;
                return;
            }
            if (arg.StartsWith("passfile=", StringComparison.Ordinal))
            {
                opts.PassFile = arg.Substring(9);
                opts.PassFilePat = null;
                return;
            }
            if (arg.StartsWith("passfilepat=", StringComparison.Ordinal))
            {
                opts.PassFilePat = arg.Substring(12);
                opts.PassFile = null;
                return;
            }
            if (arg.StartsWith("ignore", StringComparison.Ordinal)) { opts.CertIgnore = true; return; }
            if (arg.StartsWith("storeCA", StringComparison.Ordinal)) { opts.CertStoreCA = true; return; }
            if (arg.StartsWith("store=", StringComparison.Ordinal))
            {
                opts.CertStore = arg.Substring(6);
                opts.CertFile = null;
                opts.KeyFile = null;
                opts.PfxFile = null;
                return;
            }
            if (arg.StartsWith("cipher=", StringComparison.Ordinal)) { opts.CipherList = arg.Substring(7); return; }
            if (arg.Length >= 4 && arg[0] == 'l' && arg[1] == 'b' && arg[2] >= '0' && arg[2] <= '9' && arg[3] == '=')
            {
                int m;
                if (!int.TryParse(arg.Substring(4), out m) || m <= 0)
                {
                    throw new ArgumentException("Invalid SSL lb option: " + arg);
                }
                opts.LbParm = arg[2] - '0';
                opts.LbMod = m;
                return;
            }
            throw new ArgumentException("Invalid SSL Option: " + arg);
        }

        public static string ExpandPatternFile(string pat, string name, string src, string dst)
        {
            if (string.IsNullOrEmpty(pat)) return string.Empty;
            if (name == null) name = string.Empty;
            if (src == null) src = string.Empty;
            if (dst == null) dst = string.Empty;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < pat.Length; i++)
            {
                if (pat[i] == '%' && i + 1 < pat.Length)
                {
                    i++;
                    switch (pat[i])
                    {
                        case 'n': sb.Append(name); break;
                        case 's': sb.Append(src); break;
                        case 't': sb.Append(dst); break;
                        default: sb.Append(pat[i]); break;
                    }
                }
                else
                {
                    sb.Append(pat[i]);
                }
            }
            return sb.ToString();
        }

        public static void ExpandSSLFilePatterns(SSLOpts opts, string src, string dst, StoneLogger logger, int debug)
        {
            if (!string.IsNullOrEmpty(opts.PfxFilePat))
            {
                opts.PfxFile = ExpandPatternFile(opts.PfxFilePat, opts.ServerName, src, dst);
                if (debug > 3 && logger != null) logger.Message(StoneConstants.LogDebug, "exPatPfx: {0} => {1}", opts.PfxFilePat, opts.PfxFile);
            }
            else
            {
                if (!string.IsNullOrEmpty(opts.CertFilePat))
                {
                    opts.CertFile = ExpandPatternFile(opts.CertFilePat, opts.ServerName, src, dst);
                    if (debug > 3 && logger != null) logger.Message(StoneConstants.LogDebug, "exPatCert: {0} => {1}", opts.CertFilePat, opts.CertFile);
                }
                if (!string.IsNullOrEmpty(opts.KeyFilePat))
                {
                    opts.KeyFile = ExpandPatternFile(opts.KeyFilePat, opts.ServerName, src, dst);
                    if (debug > 3 && logger != null) logger.Message(StoneConstants.LogDebug, "exPatKey: {0} => {1}", opts.KeyFilePat, opts.KeyFile);
                }
            }
            if (!string.IsNullOrEmpty(opts.PassFilePat))
            {
                opts.PassFile = ExpandPatternFile(opts.PassFilePat, opts.ServerName, src, dst);
                if (debug > 3 && logger != null) logger.Message(StoneConstants.LogDebug, "exPatPass: {0} => {1}", opts.PassFilePat, opts.PassFile);
            }
            if (!string.IsNullOrEmpty(opts.PassFile))
            {
                if (!File.Exists(opts.PassFile))
                {
                    throw new FileNotFoundException("Can't open passwd file: " + opts.PassFile);
                }
                string text = File.ReadAllText(opts.PassFile, Encoding.UTF8);
                int nl = text.IndexOfAny(new char[] { '\r', '\n' });
                opts.Passwd = (nl >= 0) ? text.Substring(0, nl) : text;
            }
        }

        /// <summary>
        /// SSLOpts から実行用の StoneSSL を構築する（プロトコル決定・CA/証明書ロード・正規表現コンパイル）。
        /// </summary>
        public static StoneSSL BuildStoneSSL(SSLOpts opts, bool isServer, StoneLogger logger, int debug)
        {
            StoneSSL ss = new StoneSSL();
            ss.Verbose = opts.Verbose;
            ss.ShutdownMode = opts.ShutdownMode;
            ss.Depth = opts.Depth;
            ss.Verify = opts.Verify;
            ss.CrlCheck = opts.CrlCheck;
            ss.CrlCheckAll = opts.CrlCheckAll;
            ss.CertIgnore = opts.CertIgnore;
            ss.CertStoreCA = opts.CertStoreCA;
            ss.UseSni = opts.UseSni;
            ss.Name = opts.ServerName;
            ss.LbMod = opts.LbMod;
            ss.LbParm = opts.LbParm;
            ss.UniqEnabled = opts.Uniq;

            // Compute enabled SslProtocols bitmask (standalone stone.exe, no app.config needed)
            if (opts.ForceVersion != SslProtocols.None)
            {
                ss.EnabledProtocols = opts.ForceVersion;
                ss.AllowTls10Fallback = false;
            }
            else
            {
                SslProtocols p = SslProtocols.None;
                if (!opts.NoSsl3) p |= StoneConstants.ProtoSsl3;
                if (!opts.NoTls10) p |= StoneConstants.ProtoTls10;
                if (!opts.NoTls11) p |= StoneConstants.ProtoTls11;
                if (!opts.NoTls12) p |= StoneConstants.ProtoTls12;
                if (p == SslProtocols.None) p = StoneConstants.ProtoTls12;
                ss.EnabledProtocols = p;
                ss.AllowTls10Fallback = !opts.NoTls10 && ((p & StoneConstants.ProtoTls12) != 0);
            }

            // Load custom CA certificates
            if (!string.IsNullOrEmpty(opts.CaFile))
            {
                LoadCertsIntoCollection(opts.CaFile, ss.CustomRoots);
            }
            if (!string.IsNullOrEmpty(opts.CaPath) && Directory.Exists(opts.CaPath))
            {
                string[] files = Directory.GetFiles(opts.CaPath);
                for (int i = 0; i < files.Length; i++)
                {
                    try { LoadCertsIntoCollection(files[i], ss.CustomRoots); } catch { }
                }
            }

            // Load certificate + private key
            if (!string.IsNullOrEmpty(opts.CertStore))
            {
                ss.LocalCertificate = LoadCertificateFromStore(opts.CertStore);
                if (ss.LocalCertificate == null)
                {
                    throw new Exception("Can't load certificate from Windows Certificate Store: " + opts.CertStore);
                }
            }
            else if (!string.IsNullOrEmpty(opts.PfxFile))
            {
                ss.LocalCertificate = LoadPfxCertificate(opts.PfxFile, opts.Passwd ?? string.Empty);
            }
            else if (!string.IsNullOrEmpty(opts.CertFile) || !string.IsNullOrEmpty(opts.KeyFile))
            {
                string certFile = !string.IsNullOrEmpty(opts.CertFile) ? opts.CertFile : opts.KeyFile;
                string keyFile = !string.IsNullOrEmpty(opts.KeyFile) ? opts.KeyFile : opts.CertFile;
                if (!File.Exists(certFile))
                {
                    throw new FileNotFoundException("Can't open SSL cert file: " + certFile);
                }
                if (!File.Exists(keyFile))
                {
                    throw new FileNotFoundException("Can't open SSL key file: " + keyFile);
                }
                ss.LocalCertificate = PemKeyLoader.LoadCertificateAndKey(certFile, keyFile);
                if (!ss.LocalCertificate.HasPrivateKey)
                {
                    throw new CryptographicException("Loaded certificate has no private key: " + certFile + " / " + keyFile);
                }
            }

            // Compile certificate regexes (case-insensitive, matching stone.c REG_EXTENDED|REG_ICASE)
            for (int i = 0; i < StoneConstants.DepthMax; i++)
            {
                if (!string.IsNullOrEmpty(opts.Regexp[i]))
                {
                    ss.Re[i] = new Regex(opts.Regexp[i], RegexOptions.IgnoreCase | RegexOptions.Compiled);
                    if (debug > 5 && logger != null)
                    {
                        logger.Message(StoneConstants.LogDebug, "regexp[{0}]={1}", i, opts.Regexp[i]);
                    }
                }
            }

            return ss;
        }

        private static X509Certificate2 LoadPfxCertificate(string pfxPath, string password)
        {
            X509Certificate2 cert;
            try
            {
                cert = new X509Certificate2(
                    pfxPath,
                    password,
                    X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet);
            }
            catch
            {
                cert = new X509Certificate2(
                    pfxPath,
                    password,
                    X509KeyStorageFlags.Exportable | X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
            }
            return UpgradeLegacyRsaCspIfNeeded(cert);
        }

        // OpenSSL-generated .pfx files often specify PROV_RSA_FULL (Type 1, SHA-1 only),
        // which causes Schannel TLS 1.2 client auth to fail with SEC_E_ALGORITHM_MISMATCH (0x80090331).
        // Re-import exportable Type 1 RSA keys into PROV_RSA_AES (Type 24, SHA-256 capable).
        private static X509Certificate2 UpgradeLegacyRsaCspIfNeeded(X509Certificate2 cert)
        {
            if (cert == null || !cert.HasPrivateKey) return cert;
            try
            {
                RSACryptoServiceProvider rsa = cert.PrivateKey as RSACryptoServiceProvider;
                if (rsa == null || rsa.CspKeyContainerInfo == null || rsa.CspKeyContainerInfo.ProviderType != 1)
                {
                    return cert;
                }
                RSAParameters rp = rsa.ExportParameters(true);
                CspParameters csp = new CspParameters();
                csp.ProviderType = 24; // PROV_RSA_AES
                csp.KeyNumber = (int)KeyNumber.Exchange;
                csp.KeyContainerName = "StoneKey_" + Guid.NewGuid().ToString("N");
                csp.Flags = CspProviderFlags.NoPrompt;

                using (RSACryptoServiceProvider upgraded = new RSACryptoServiceProvider(csp))
                {
                    upgraded.PersistKeyInCsp = false;
                    upgraded.ImportParameters(rp);
                    X509Certificate2 pubCopy = new X509Certificate2(cert.RawData);
                    pubCopy.PrivateKey = upgraded;
                    byte[] pfxBytes = pubCopy.Export(X509ContentType.Pfx, string.Empty);
                    try
                    {
                        return new X509Certificate2(
                            pfxBytes,
                            string.Empty,
                            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet);
                    }
                    catch
                    {
                        return new X509Certificate2(
                            pfxBytes,
                            string.Empty,
                            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
                    }
                }
            }
            catch
            {
                return cert;
            }
        }

        private static void LoadCertsIntoCollection(string filePath, X509Certificate2Collection coll)
        {
            string text = File.ReadAllText(filePath, Encoding.ASCII);
            List<byte[]> blocks = PemKeyLoader.ExtractPemBlocks(text, "CERTIFICATE");
            if (blocks.Count > 0)
            {
                for (int i = 0; i < blocks.Count; i++)
                {
                    coll.Add(new X509Certificate2(blocks[i]));
                }
            }
            else
            {
                coll.Add(new X509Certificate2(filePath));
            }
        }

        /// <summary>
        /// Windows 証明書ストア (CurrentUser\My → LocalMachine\My) から SUBJ: または THUMB: で証明書を検索する。
        /// 元 C 版の cryptoapi.c 相当機能を .NET ネイティブ実装したもの。
        /// </summary>
        public static X509Certificate2 LoadCertificateFromStore(string prop)
        {
            StoreLocation[] locations = new StoreLocation[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine };
            for (int i = 0; i < locations.Length; i++)
            {
                X509Store store = new X509Store(StoreName.My, locations[i]);
                try
                {
                    store.Open(OpenFlags.ReadOnly);
                    X509Certificate2Collection found = null;
                    if (prop.StartsWith("SUBJ:", StringComparison.OrdinalIgnoreCase))
                    {
                        string subj = prop.Substring(5);
                        found = store.Certificates.Find(X509FindType.FindBySubjectName, subj, false);
                    }
                    else if (prop.StartsWith("THUMB:", StringComparison.OrdinalIgnoreCase))
                    {
                        string thumb = prop.Substring(6).Replace(" ", string.Empty).Replace(":", string.Empty);
                        found = store.Certificates.Find(X509FindType.FindByThumbprint, thumb, false);
                    }
                    else
                    {
                        found = store.Certificates.Find(X509FindType.FindBySubjectName, prop, false);
                    }
                    if (found != null && found.Count > 0)
                    {
                        for (int j = 0; j < found.Count; j++)
                        {
                            if (found[j].HasPrivateKey) return found[j];
                        }
                        return found[0];
                    }
                }
                finally
                {
                    store.Close();
                }
            }
            return null;
        }

        public static string X509SubjectOneline(X509Certificate2 cert)
        {
            if (cert == null) return string.Empty;
            // Convert RFC 2253 / X500DistinguishedName "CN=foo, O=bar, C=JP" into OpenSSL oneline "/C=JP/O=bar/CN=foo"
            string dn = cert.SubjectName.Name;
            if (string.IsNullOrEmpty(dn)) return string.Empty;
            List<string> parts = SplitDnComponents(dn);
            parts.Reverse();
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < parts.Count; i++)
            {
                string part = parts[i].Trim();
                if (part.Length == 0) continue;
                int eq = part.IndexOf('=');
                if (eq > 0)
                {
                    string k = part.Substring(0, eq).Trim();
                    string v = part.Substring(eq + 1).Trim();
                    if (v.Length >= 2 && v[0] == '"' && v[v.Length - 1] == '"')
                    {
                        v = v.Substring(1, v.Length - 2);
                    }
                    if (string.Equals(k, "S", StringComparison.OrdinalIgnoreCase)) k = "ST";
                    if (string.Equals(k, "E", StringComparison.OrdinalIgnoreCase)) k = "emailAddress";
                    sb.Append('/');
                    sb.Append(k);
                    sb.Append('=');
                    sb.Append(v);
                }
            }
            return sb.ToString();
        }

        private static List<string> SplitDnComponents(string dn)
        {
            List<string> result = new List<string>();
            StringBuilder cur = new StringBuilder();
            bool inQuotes = false;
            for (int i = 0; i < dn.Length; i++)
            {
                char c = dn[i];
                if (c == '\\' && i + 1 < dn.Length)
                {
                    cur.Append(dn[++i]);
                    continue;
                }
                if (c == '"')
                {
                    inQuotes = !inQuotes;
                    cur.Append(c);
                    continue;
                }
                if (c == ',' && !inQuotes)
                {
                    result.Add(cur.ToString());
                    cur.Length = 0;
                    continue;
                }
                cur.Append(c);
            }
            if (cur.Length > 0) result.Add(cur.ToString());
            return result;
        }

        public static bool HostCmp(string pat, string host)
        {
            string p = (pat ?? string.Empty).ToUpperInvariant();
            string s = (host ?? string.Empty).ToUpperInvariant();
            int pi = 0, si = 0, starIdx = -1, matchIdx = 0;
            while (si < s.Length)
            {
                if (pi < p.Length && p[pi] == s[si])
                {
                    pi++;
                    si++;
                }
                else if (pi < p.Length && p[pi] == '*')
                {
                    starIdx = pi;
                    matchIdx = si;
                    pi++;
                }
                else if (starIdx != -1)
                {
                    pi = starIdx + 1;
                    matchIdx++;
                    si = matchIdx;
                }
                else
                {
                    return false;
                }
            }
            while (pi < p.Length && p[pi] == '*') pi++;
            return pi == p.Length;
        }

        public static bool HostCheck(X509Certificate2 cert, string host)
        {
            if (string.IsNullOrEmpty(host)) return true;
            // Check SAN DNS names / IP addresses
            for (int i = 0; i < cert.Extensions.Count; i++)
            {
                X509Extension ext = cert.Extensions[i];
                if (ext.Oid != null && ext.Oid.Value == "2.5.29.17")
                {
                    string formatted = ext.Format(false);
                    string[] items = formatted.Split(new char[] { ',', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    for (int j = 0; j < items.Length; j++)
                    {
                        string it = items[j].Trim();
                        int eq = it.IndexOf('=');
                        if (eq > 0)
                        {
                            string val = it.Substring(eq + 1).Trim();
                            if (HostCmp(val, host)) return true;
                        }
                    }
                }
            }
            string cn = cert.GetNameInfo(X509NameType.SimpleName, false);
            if (!string.IsNullOrEmpty(cn) && HostCmp(cn, host)) return true;
            return false;
        }

        /// <summary>
        /// SslStream の RemoteCertificateValidationCallback から呼ばれる stone 独自検証処理。
        /// 検証手順: (1) uniq シリアル一致 → (2) クライアント時ホスト名照合 → (3) チェーン/CA/深さ/CRL 検証 → (4) re&lt;n&gt; 正規表現＆キャプチャ抽出。
        /// </summary>
        public static bool VerifyStonePeer(
            StoneSSL ss,
            X509Certificate remoteCertificate,
            X509Chain providedChain,
            SslPolicyErrors sslPolicyErrors,
            bool isServer,
            string expectedHost,
            StoneLogger logger,
            int debug,
            out CertMatchInfo matchInfo,
            out string errorMsg)
        {
            matchInfo = null;
            errorMsg = null;

            if (ss == null || ss.Verify == VerifyMode.None)
            {
                return true;
            }
            if (remoteCertificate == null)
            {
                if (ss.Verify == VerifyMode.PeerIfAny) return true;
                errorMsg = "peer did not present a certificate";
                return false;
            }

            X509Certificate2 leaf = remoteCertificate as X509Certificate2;
            if (leaf == null) leaf = new X509Certificate2(remoteCertificate);

            string serialHex = (leaf.GetSerialNumberString() ?? string.Empty).ToLowerInvariant().TrimStart('0');
            if (serialHex.Length == 0) serialHex = "0";

            matchInfo = new CertMatchInfo();
            matchInfo.SerialHex = serialHex;
            matchInfo.Matches[0] = serialHex;

            // 1. uniq serial check
            if (ss.UniqEnabled)
            {
                string expected;
                if (!ss.CheckAndRecordSerial(serialHex, out expected))
                {
                    errorMsg = "SSL serial number mismatch: " + serialHex + " != " + expected;
                    return false;
                }
            }

            // 2. Host check in client mode when re0 is not set
            if (!isServer && !string.IsNullOrEmpty(expectedHost) && ss.Re[0] == null)
            {
                if (!HostCheck(leaf, expectedHost))
                {
                    errorMsg = "certificate host mismatch for " + expectedHost;
                    return false;
                }
            }

            // 3. Build and validate chain
            X509Chain chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = ss.CrlCheck ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
            chain.ChainPolicy.RevocationFlag = ss.CrlCheckAll
                ? X509RevocationFlag.EntireChain
                : X509RevocationFlag.EndCertificateOnly;

            bool useCustomRoots = ss.CustomRoots != null && ss.CustomRoots.Count > 0;
            if (useCustomRoots)
            {
                for (int i = 0; i < ss.CustomRoots.Count; i++)
                {
                    chain.ChainPolicy.ExtraStore.Add(ss.CustomRoots[i]);
                }
                if (!ss.CertStoreCA)
                {
                    chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                }
            }
            if (providedChain != null)
            {
                for (int i = 1; i < providedChain.ChainElements.Count; i++)
                {
                    chain.ChainPolicy.ExtraStore.Add(providedChain.ChainElements[i].Certificate);
                }
            }

            bool chainOk = chain.Build(leaf);
            if (chainOk && useCustomRoots && !ss.CertStoreCA)
            {
                // Verify chain root matches one of CustomRoots
                X509Certificate2 root = chain.ChainElements[chain.ChainElements.Count - 1].Certificate;
                bool trusted = false;
                for (int i = 0; i < ss.CustomRoots.Count; i++)
                {
                    if (string.Equals(ss.CustomRoots[i].Thumbprint, root.Thumbprint, StringComparison.OrdinalIgnoreCase))
                    {
                        trusted = true;
                        break;
                    }
                }
                if (!trusted)
                {
                    chainOk = false;
                    errorMsg = "certificate root is not in configured CAfile/CApath";
                }
            }

            int depthCount = chain.ChainElements.Count;
            if (depthCount - 1 > ss.Depth)
            {
                chainOk = false;
                errorMsg = "certificate chain depth exceeds " + ss.Depth.ToString();
            }

            if (!chainOk && !ss.CertIgnore)
            {
                if (errorMsg == null)
                {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < chain.ChainStatus.Length; i++)
                    {
                        if (i > 0) sb.Append("; ");
                        sb.Append(chain.ChainStatus[i].StatusInformation.Trim());
                    }
                    errorMsg = sb.Length > 0 ? sb.ToString() : sslPolicyErrors.ToString();
                }
                if (ss.Verbose > 0 && logger != null)
                {
                    logger.Message(StoneConstants.LogDebug, "SSL verify error: {0}", errorMsg);
                }
                return false;
            }

            // 4. Regex verification and capture group extraction (\1..\9)
            int nextSlot = 1;
            for (int depth = depthCount - 1; depth >= 0; depth--)
            {
                X509Certificate2 c = chain.ChainElements[depth].Certificate;
                string subj = X509SubjectOneline(c);
                if (ss.Verbose > 0 && logger != null)
                {
                    logger.Message(StoneConstants.LogDebug, "[depth{0}={1}]", depth, subj);
                }
                Regex re = null;
                int negIdx = StoneConstants.DepthMax - depthCount + depth;
                if (negIdx >= 0 && negIdx < StoneConstants.DepthMax) re = ss.Re[negIdx];
                if (re == null && depth < StoneConstants.DepthMax) re = ss.Re[depth];
                if (re != null)
                {
                    Match m = re.Match(subj);
                    if (!m.Success)
                    {
                        errorMsg = "certificate depth " + depth + " subject did not match regex";
                        return false;
                    }
                    for (int j = 1; j < m.Groups.Count && nextSlot <= StoneConstants.NMatchMax; j++)
                    {
                        if (m.Groups[j].Success)
                        {
                            matchInfo.Matches[nextSlot] = m.Groups[j].Value;
                            if (debug > 4 && logger != null)
                            {
                                logger.Message(StoneConstants.LogDebug, "\\{0}={1}", nextSlot, matchInfo.Matches[nextSlot]);
                            }
                            nextSlot++;
                        }
                    }
                }
            }

            return true;
        }

        public static bool ComputeSSLBOffset(StoneSSL ss, CertMatchInfo info, out int offset)
        {
            offset = -1;
            if (ss == null || ss.LbMod <= 0 || info == null) return false;
            string s;
            if (ss.LbParm >= 0 && ss.LbParm <= StoneConstants.NMatchMax)
            {
                s = info.Matches[ss.LbParm];
            }
            else
            {
                s = info.Matches[1];
            }
            if (string.IsNullOrEmpty(s)) s = info.Matches[0];
            if (string.IsNullOrEmpty(s)) return false;

            int off = 0;
            int off2 = 0;
            for (int i = 0; i < s.Length; i++)
            {
                char ch = s[i];
                if (off2 >= 0)
                {
                    if (ch >= '0' && ch <= '9') off2 = off2 * 10 + (ch - '0');
                    else off2 = -1;
                }
                off <<= 6;
                off += (ch & 0x3f);
            }
            if (off2 > 0) off = off2;
            if (off < 0) off = -off;
            offset = off % ss.LbMod;
            return true;
        }
    }

    /// <summary>
    /// .NET Framework 4.x 向けの純粋 C# 5.0 PEM 証明書・RSA 秘密鍵 (PKCS#1 / PKCS#8) ローダー。
    /// 読み込んだ RSA 秘密鍵を PROV_RSA_AES (SHA-256 対応) へインポートし、インメモリ PFX 経由で
    /// Windows Schannel が直接利用できるネイティブ CryptoAPI ハンドル付き X509Certificate2 を生成する。
    /// </summary>
    public static class PemKeyLoader
    {
        public static List<byte[]> ExtractPemBlocks(string pemText, string label)
        {
            List<byte[]> list = new List<byte[]>();
            string header = "-----BEGIN " + label + "-----";
            string footer = "-----END " + label + "-----";
            int idx = 0;
            while (idx < pemText.Length)
            {
                int start = pemText.IndexOf(header, idx, StringComparison.Ordinal);
                if (start < 0) break;
                start += header.Length;
                int end = pemText.IndexOf(footer, start, StringComparison.Ordinal);
                if (end < 0) break;
                string b64 = pemText.Substring(start, end - start)
                    .Replace("\r", string.Empty)
                    .Replace("\n", string.Empty)
                    .Replace(" ", string.Empty)
                    .Trim();
                list.Add(Convert.FromBase64String(b64));
                idx = end + footer.Length;
            }
            return list;
        }

        public static X509Certificate2 LoadCertificateAndKey(string certPath, string keyPath)
        {
            string certPem = File.ReadAllText(certPath, Encoding.ASCII);
            List<byte[]> certBlocks = ExtractPemBlocks(certPem, "CERTIFICATE");
            X509Certificate2 cert = (certBlocks.Count > 0)
                ? new X509Certificate2(certBlocks[0])
                : new X509Certificate2(certPath);

            if (string.IsNullOrEmpty(keyPath) || !File.Exists(keyPath))
            {
                return cert;
            }

            string keyPem = File.ReadAllText(keyPath, Encoding.ASCII);
            byte[] pkcs1Der = null;
            List<byte[]> rsaBlocks = ExtractPemBlocks(keyPem, "RSA PRIVATE KEY");
            if (rsaBlocks.Count > 0)
            {
                pkcs1Der = rsaBlocks[0];
            }
            else
            {
                List<byte[]> pkcs8Blocks = ExtractPemBlocks(keyPem, "PRIVATE KEY");
                if (pkcs8Blocks.Count > 0)
                {
                    pkcs1Der = UnwrapPkcs8RsaKey(pkcs8Blocks[0]);
                }
            }
            if (pkcs1Der == null)
            {
                if (keyPem.IndexOf("ENCRYPTED", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    throw new CryptographicException("Encrypted PEM private keys are not directly supported; please convert to PKCS#12 (.pfx) or use Windows Cert Store (store=...)");
                }
                if (keyPem.IndexOf("EC PRIVATE KEY", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    throw new CryptographicException("PEM EC private keys are not directly supported on .NET Framework 4.x; please convert to PKCS#12 (.pfx) or use Windows Cert Store (store=...)");
                }
                return cert;
            }

            RSAParameters rsaParams = ParsePkcs1RsaPrivateKey(pkcs1Der);
            CspParameters csp = new CspParameters();
            csp.ProviderType = 24; // PROV_RSA_AES (supports SHA-256)
            csp.KeyNumber = (int)KeyNumber.Exchange;
            csp.KeyContainerName = "StoneKey_" + Guid.NewGuid().ToString("N");
            csp.Flags = CspProviderFlags.NoPrompt;

            using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider(csp))
            {
                rsa.PersistKeyInCsp = false;
                rsa.ImportParameters(rsaParams);
                cert.PrivateKey = rsa;
                // Round-trip through in-memory PFX so Schannel receives a native CryptoAPI handle
                byte[] pfxBytes = cert.Export(X509ContentType.Pfx, string.Empty);
                try
                {
                    return new X509Certificate2(
                        pfxBytes,
                        string.Empty,
                        X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet);
                }
                catch
                {
                    return new X509Certificate2(
                        pfxBytes,
                        string.Empty,
                        X509KeyStorageFlags.Exportable | X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
                }
            }
        }

        private static byte[] UnwrapPkcs8RsaKey(byte[] der)
        {
            int pos = 0;
            ExpectTag(der, ref pos, 0x30); // SEQUENCE
            ReadLength(der, ref pos);
            ReadElement(der, ref pos, 0x02); // version INTEGER
            ReadElement(der, ref pos, 0x30); // AlgorithmIdentifier SEQUENCE
            return ReadElement(der, ref pos, 0x04); // privateKey OCTET STRING
        }

        private static RSAParameters ParsePkcs1RsaPrivateKey(byte[] der)
        {
            int pos = 0;
            ExpectTag(der, ref pos, 0x30); // SEQUENCE
            ReadLength(der, ref pos);
            ReadInteger(der, ref pos); // version
            byte[] modulus = ReadInteger(der, ref pos);
            byte[] exponent = ReadInteger(der, ref pos);
            byte[] d = ReadInteger(der, ref pos);
            byte[] p = ReadInteger(der, ref pos);
            byte[] q = ReadInteger(der, ref pos);
            byte[] dp = ReadInteger(der, ref pos);
            byte[] dq = ReadInteger(der, ref pos);
            byte[] iq = ReadInteger(der, ref pos);

            int modLen = modulus.Length;
            int halfLen = modLen / 2;

            RSAParameters rp = new RSAParameters();
            rp.Modulus = modulus;
            rp.Exponent = exponent;
            rp.D = PadLeft(d, modLen);
            rp.P = PadLeft(p, halfLen);
            rp.Q = PadLeft(q, halfLen);
            rp.DP = PadLeft(dp, halfLen);
            rp.DQ = PadLeft(dq, halfLen);
            rp.InverseQ = PadLeft(iq, halfLen);
            return rp;
        }

        private static void ExpectTag(byte[] buf, ref int pos, byte tag)
        {
            if (pos >= buf.Length || buf[pos] != tag)
            {
                throw new CryptographicException("Invalid ASN.1 DER structure (expected tag 0x" + tag.ToString("X2") + ")");
            }
            pos++;
        }

        private static int ReadLength(byte[] buf, ref int pos)
        {
            if (pos >= buf.Length) throw new CryptographicException("Unexpected EOF in DER length");
            byte b = buf[pos++];
            if ((b & 0x80) == 0) return b;
            int count = b & 0x7F;
            if (count == 0 || count > 4 || pos + count > buf.Length)
            {
                throw new CryptographicException("Unsupported DER length encoding");
            }
            int len = 0;
            for (int i = 0; i < count; i++)
            {
                len = (len << 8) | buf[pos++];
            }
            return len;
        }

        private static byte[] ReadElement(byte[] buf, ref int pos, byte tag)
        {
            ExpectTag(buf, ref pos, tag);
            int len = ReadLength(buf, ref pos);
            if (pos + len > buf.Length) throw new CryptographicException("Truncated DER element");
            byte[] data = new byte[len];
            Buffer.BlockCopy(buf, pos, data, 0, len);
            pos += len;
            return data;
        }

        private static byte[] ReadInteger(byte[] buf, ref int pos)
        {
            byte[] raw = ReadElement(buf, ref pos, 0x02);
            int start = 0;
            while (start < raw.Length - 1 && raw[start] == 0) start++;
            if (start == 0) return raw;
            byte[] trimmed = new byte[raw.Length - start];
            Buffer.BlockCopy(raw, start, trimmed, 0, trimmed.Length);
            return trimmed;
        }

        private static byte[] PadLeft(byte[] src, int targetLen)
        {
            if (src.Length >= targetLen) return src;
            byte[] dst = new byte[targetLen];
            Buffer.BlockCopy(src, 0, dst, targetLen - src.Length, src.Length);
            return dst;
        }
    }
}
