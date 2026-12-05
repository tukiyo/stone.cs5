// =============================================================================
// Config.cs
// コマンドライン引数および設定ファイル (-C / -P / -Q) のトークナイザ・パーサー。
// stone.c の gettoken() / doopts() / dohyphen() / doargs() / getdist() に準拠し、
// 環境変数展開 ($VAR / ${VAR})、引用符、# コメント、複数 <stone> 定義 (-- 区切り) を処理する。
// =============================================================================
using System;
using System.Collections.Generic;
#if ENABLE_PREPROCESSOR
using System.Diagnostics;
#endif
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace StoneDotNet
{
    /// <summary>
    /// &lt;host&gt;:&lt;port&gt;/&lt;ext&gt; または &lt;sport&gt;/&lt;ext&gt; の解析結果。
    /// </summary>
    public sealed class ParsedDist
    {
        public string Host;
        public string Serv;
        public string Intf;
        public ProtoFlags Proto;
        public bool HasHost;
    }

    /// <summary>
    /// CLI オプション・設定ファイル・stone 定義文字列を GlobalConfig へ変換するパーサー群。
    /// </summary>
    public static class ConfigParser
    {
        // Windows 環境で /etc/services 参照を不要にするための主要サービス名→ポート番号対応表
        private static readonly Dictionary<string, int> WellKnownPorts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            { "ftp-data", 20 }, { "ftp", 21 }, { "ssh", 22 }, { "telnet", 23 },
            { "smtp", 25 }, { "domain", 53 }, { "dns", 53 }, { "http", 80 },
            { "www", 80 }, { "pop", 110 }, { "pop3", 110 }, { "ident", 113 },
            { "auth", 113 }, { "nntp", 119 }, { "ntp", 123 }, { "imap", 143 },
            { "imap2", 143 }, { "snmp", 161 }, { "ldap", 389 }, { "https", 443 },
            { "smtps", 465 }, { "syslog", 514 }, { "submission", 587 },
            { "ldaps", 636 }, { "imaps", 993 }, { "pop3s", 995 },
            { "socks", 1080 }, { "mysql", 3306 }, { "rdp", 3389 },
            { "postgresql", 5432 }, { "redis", 6379 }, { "http-alt", 8080 }
        };

        public static List<string> TokenizeConfig(TextReader reader)
        {
            List<string> tokens = new List<string>();
            while (true)
            {
                string tok = ReadConfigToken(reader);
                if (tok == null) break;
                tokens.Add(tok);
            }
            return tokens;
        }

        private static void SkipComment(TextReader r)
        {
            int c;
            while ((c = r.Read()) != -1 && c != '\r' && c != '\n') { }
            while ((c = r.Peek()) != -1 && (c == '\r' || c == '\n')) r.Read();
        }

        private static string ReadEnvVar(TextReader r)
        {
            int c = r.Peek();
            if (c == -1) return string.Empty;
            bool paren = false;
            if (c == '{')
            {
                r.Read();
                paren = true;
            }
            StringBuilder name = new StringBuilder();
            while (name.Length < StoneConstants.StrMax)
            {
                c = r.Peek();
                if (c == -1) break;
                if (paren && c == '}')
                {
                    r.Read();
                    break;
                }
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')
                {
                    name.Append((char)r.Read());
                }
                else
                {
                    break;
                }
            }
            if (name.Length == 0) return string.Empty;
            return Environment.GetEnvironmentVariable(name.ToString()) ?? string.Empty;
        }

        private static bool IsAsciiSpace(int c)
        {
            return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
        }

        private static string ReadConfigToken(TextReader r)
        {
            while (true)
            {
                int c = r.Peek();
                if (c == -1) return null;
                if (c == '#')
                {
                    r.Read();
                    SkipComment(r);
                    continue;
                }
                if (IsAsciiSpace(c))
                {
                    r.Read();
                    continue;
                }
                break;
            }

            StringBuilder sb = new StringBuilder();
            char quote = '\0';
            while (sb.Length < StoneConstants.BufMax - 1)
            {
                int ci = r.Read();
                if (ci == -1)
                {
                    return sb.Length > 0 ? sb.ToString() : null;
                }
                char c = (char)ci;
                if (quote != '\'')
                {
                    if (c == '$')
                    {
                        string val = ReadEnvVar(r);
                        if (sb.Length + val.Length > StoneConstants.BufMax - 1)
                        {
                            val = val.Substring(0, StoneConstants.BufMax - 1 - sb.Length);
                        }
                        sb.Append(val);
                        continue;
                    }
                    if (c == '\\')
                    {
                        int nci = r.Read();
                        if (nci == -1) break;
                        char nc = (char)nci;
                        if (nc == 'n') sb.Append('\n');
                        else if (nc == 'r') sb.Append('\r');
                        else if (nc == 't') sb.Append('\t');
                        else sb.Append(nc);
                        continue;
                    }
                }
                if (quote != '\0')
                {
                    if (c == quote)
                    {
                        quote = '\0';
                        continue;
                    }
                }
                else if (c == '\'' || c == '"')
                {
                    quote = c;
                    continue;
                }
                else if (IsAsciiSpace(c))
                {
                    int next = r.Peek();
                    if (next == ':' || next == '=')
                    {
                        sb.Append((char)r.Read());
                        continue;
                    }
                    break;
                }
                else if (c == '#')
                {
                    SkipComment(r);
                    continue;
                }
                sb.Append(c);
            }
            return sb.ToString();
        }

        public static List<string> LoadConfigFile(GlobalConfig cfg, StoneLogger logger)
        {
            if (string.IsNullOrEmpty(cfg.ConfigFile)) return null;
            string content;
            if (!string.IsNullOrEmpty(cfg.CppCommand))
            {
#if ENABLE_PREPROCESSOR
                string[] parts = cfg.CppCommand.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                StringBuilder argBuilder = new StringBuilder();
                for (int i = 1; i < parts.Length; i++)
                {
                    if (argBuilder.Length > 0) argBuilder.Append(' ');
                    argBuilder.Append(parts[i]);
                }
                if (!string.IsNullOrEmpty(cfg.CppOptions))
                {
                    if (argBuilder.Length > 0) argBuilder.Append(' ');
                    argBuilder.Append(cfg.CppOptions);
                }
                string host = Dns.GetHostName();
                if (!string.IsNullOrEmpty(host))
                {
                    argBuilder.Append(" -DHOST=").Append(host);
                    argBuilder.Append(" -DHOST_").Append(host.Replace('.', '_'));
                }
                string home = Environment.GetEnvironmentVariable("USERPROFILE");
                if (string.IsNullOrEmpty(home)) home = Environment.GetEnvironmentVariable("HOME");
                if (!string.IsNullOrEmpty(home))
                {
                    argBuilder.Append(" \"-DHOME=").Append(home).Append('"');
                }
                argBuilder.Append(" \"").Append(cfg.ConfigFile).Append('"');

                ProcessStartInfo psi = new ProcessStartInfo(parts[0], argBuilder.ToString());
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.CreateNoWindow = true;
                using (Process proc = Process.Start(psi))
                {
                    content = proc.StandardOutput.ReadToEnd();
                    proc.WaitForExit();
                }
#else
                // 外部プロセス起動 (Process.Start + CreateNoWindow) は AV 誤検知の主要因になりやすいため
                // 既定ビルドでは無効化している。-P が必要な場合のみ /define:ENABLE_PREPROCESSOR でビルドする。
                throw new NotSupportedException(
                    "External preprocessor (-P) is disabled in this build to avoid AV false positives. " +
                    "Rebuild with /define:ENABLE_PREPROCESSOR if you need -P.");
#endif
            }
            else
            {
                content = File.ReadAllText(cfg.ConfigFile, Encoding.UTF8);
            }

            List<string> toks;
            using (StringReader sr = new StringReader(content))
            {
                toks = TokenizeConfig(sr);
            }
            List<string> argv = new List<string>(toks.Count + 1);
            argv.Add(cfg.ConfigFile);
            argv.AddRange(toks);
            return argv;
        }

        public static ParsedDist ParseDist(string raw)
        {
            ParsedDist res = new ParsedDist();
            string s = raw;
            string protoStr = null;

            int slash = s.IndexOf('/');
            if (slash >= 0)
            {
                protoStr = s.Substring(slash + 1);
                s = s.Substring(0, slash);
            }
            if (!string.IsNullOrEmpty(protoStr))
            {
                res.Proto |= ParseProtoExtensions(protoStr);
            }

            if (s == "proxy")
            {
                res.Proto = (res.Proto & ~ProtoFlags.CommandMask) | ProtoFlags.CommandProxy;
                res.Host = "proxy";
                res.HasHost = true;
                return res;
            }
            if (s == "health")
            {
                res.Proto = (res.Proto & ~ProtoFlags.CommandMask) | ProtoFlags.CommandHealth;
                res.Host = "health";
                res.HasHost = true;
                return res;
            }
            if (s == "identd")
            {
                res.Proto = (res.Proto & ~ProtoFlags.CommandMask) | ProtoFlags.CommandIdentd;
                res.Host = "identd";
                res.HasHost = true;
                return res;
            }

            if (s.StartsWith("[", StringComparison.Ordinal))
            {
                int end = s.IndexOf(']');
                if (end < 0) throw new ArgumentException("Invalid bracketed host in " + raw);
                string hostPart = s.Substring(1, end - 1);
                string rest = s.Substring(end + 1);
                if (!rest.StartsWith(":", StringComparison.Ordinal))
                {
                    throw new ArgumentException("Missing port in " + raw);
                }
                res.Serv = rest.Substring(1);
                int pct = hostPart.IndexOf('%');
                if (pct >= 0)
                {
                    res.Host = hostPart.Substring(0, pct);
                    res.Intf = hostPart.Substring(pct + 1);
                }
                else
                {
                    res.Host = hostPart;
                }
                res.HasHost = true;
                return res;
            }

            int colon = s.LastIndexOf(':');
            if (colon >= 0)
            {
                string hostPart = s.Substring(0, colon);
                res.Serv = s.Substring(colon + 1);
                int pct = hostPart.IndexOf('%');
                if (pct >= 0)
                {
                    res.Host = hostPart.Substring(0, pct);
                    res.Intf = hostPart.Substring(pct + 1);
                }
                else
                {
                    res.Host = hostPart;
                }
                res.HasHost = true;
                return res;
            }

            res.Serv = s;
            res.HasHost = false;
            return res;
        }

        private static ProtoFlags ParseProtoExtensions(string ext)
        {
            ProtoFlags pf = ProtoFlags.None;
            string[] tokens = ext.Split(new char[] { ',', '/' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < tokens.Length; i++)
            {
                string tok = tokens[i];
                if (tok == "tcp") pf &= ~ProtoFlags.Udp;
                else if (tok == "udp") pf |= ProtoFlags.Udp;
                else if (tok == "http") pf |= ProtoFlags.OHttp;
                else if (tok == "base") pf |= ProtoFlags.Base;
                else if (tok == "ident") pf |= ProtoFlags.Ident;
                else if (tok == "proxy") pf = (pf & ~ProtoFlags.CommandMask) | ProtoFlags.CommandIHead;
                else if (tok == "mproxy") pf = (pf & ~ProtoFlags.CommandMask) | ProtoFlags.CommandIHeads;
                else if (tok == "nobackup") pf |= ProtoFlags.NoBackup;
                else if (tok == "ssl") pf |= ProtoFlags.Ssl;
                else if (tok == "v6") pf |= ProtoFlags.V6;
                else if (tok == "v6only") pf |= ProtoFlags.V6 | ProtoFlags.IpOnly;
                else if (tok == "v4only") pf |= ProtoFlags.IpOnly;
                else if (tok == "block") pf |= ProtoFlags.Block;
                else if (tok == "apop") pf = (pf & ~ProtoFlags.CommandMask) | ProtoFlags.CommandPop;
                else throw new ArgumentException("Unknown protocol extension: " + tok);
            }
            return pf;
        }

        public static void ParseHostPortExt(string raw, out string host, out string port, out string ext, out bool hasPort)
        {
            ext = string.Empty;
            string s = raw;
            int slash = s.IndexOf('/');
            if (slash >= 0)
            {
                ext = s.Substring(slash + 1);
                s = s.Substring(0, slash);
            }
            if (s.StartsWith("[", StringComparison.Ordinal))
            {
                int end = s.IndexOf(']');
                if (end < 0) throw new ArgumentException("Invalid address: " + raw);
                host = s.Substring(1, end - 1);
                string rest = s.Substring(end + 1);
                if (rest.StartsWith(":", StringComparison.Ordinal))
                {
                    port = rest.Substring(1);
                    hasPort = true;
                    return;
                }
                port = string.Empty;
                hasPort = false;
                return;
            }
            IPAddress bareIp;
            if (IPAddress.TryParse(s, out bareIp) && bareIp.AddressFamily == AddressFamily.InterNetworkV6)
            {
                host = s;
                port = string.Empty;
                hasPort = false;
                return;
            }
            int colon = s.LastIndexOf(':');
            if (colon > 0)
            {
                host = s.Substring(0, colon);
                port = s.Substring(colon + 1);
                hasPort = true;
                return;
            }
            host = s;
            port = string.Empty;
            hasPort = false;
        }

        public static int ResolvePort(string serv)
        {
            if (string.IsNullOrEmpty(serv)) return 0;
            int p;
            if (int.TryParse(serv, out p))
            {
                if (p < 0 || p > 65535) throw new ArgumentException("Port out of range: " + serv);
                return p;
            }
            if (WellKnownPorts.TryGetValue(serv, out p)) return p;
            throw new ArgumentException("Unknown service/port: " + serv);
        }

        public static DestAddr ResolveHostPort(string host, string serv, bool isUdp, int family)
        {
            int port = ResolvePort(serv);
            DestAddr da = new DestAddr();
            da.IsUdp = isUdp;
            da.Host = host ?? string.Empty;
            da.Port = port;

            if (string.IsNullOrEmpty(host))
            {
                if (family == 6)
                {
                    da.IP = IPAddress.IPv6Any;
                    da.Family = AddressFamily.InterNetworkV6;
                }
                else
                {
                    da.IP = IPAddress.Any;
                    da.Family = AddressFamily.InterNetwork;
                }
                return da;
            }

            int resolvedFam;
            da.IP = AclSupport.ResolveHostIP(host, family, out resolvedFam);
            da.Family = (resolvedFam == 6) ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            return da;
        }

        /// <summary>
        /// CLI 引数と -C 設定ファイルを統合解析して GlobalConfig を構築する。
        /// -h 指定時はヘルプトピック文字列を返し、通常時は null を返す。
        /// </summary>
        public static string ParseAllArgs(string[] args, GlobalConfig cfg, StoneLogger logger)
        {
            List<string> argv = new List<string>(args.Length + 1);
            argv.Add("stone");
            for (int k = 0; k < args.Length; k++) argv.Add(args[k]);

            string helpTopic;
            int i = ParseGlobalOpts(argv, cfg, logger, out helpTopic);
            if (!string.IsNullOrEmpty(helpTopic)) return helpTopic;

            // Handle -M install / remove early before parsing stones
            if (cfg.ServiceAction == "install" || cfg.ServiceAction == "remove")
            {
                return null;
            }

            List<string> configArgs = null;
            int configIdx = 0;
            if (!string.IsNullOrEmpty(cfg.ConfigFile))
            {
                configArgs = LoadConfigFile(cfg, logger);
                cfg.ConfigArgs = configArgs;
                if (cfg.Debug > 1 && logger != null)
                {
                    for (int t = 1; t < configArgs.Count; t++)
                    {
                        logger.Message(StoneConstants.LogDebug, "cfg token[{0}]: \"{1}\"", t, configArgs[t]);
                    }
                }
                configIdx = ParseGlobalOpts(configArgs, cfg, logger, out helpTopic);
                if (!string.IsNullOrEmpty(helpTopic)) return helpTopic;
            }

            if (configArgs != null && configArgs.Count > configIdx)
            {
                if (argv.Count > i) ParseStoneArgs(argv, i, cfg, logger);
                ParseStoneArgs(configArgs, configIdx, cfg, logger);
            }
            else
            {
                ParseStoneArgs(argv, i, cfg, logger);
            }
            return null;
        }

        private static int ParseGlobalOpts(List<string> argv, GlobalConfig cfg, StoneLogger logger, out string helpTopic)
        {
            helpTopic = null;
            int argc = argv.Count;
            int i = 1;
            for (; i < argc; i++)
            {
                string arg = argv[i];
                if (!arg.StartsWith("-", StringComparison.Ordinal) || arg == "-") break;
                for (int pos = 1; pos < arg.Length; pos++)
                {
                    char opt = arg[pos];
                    if (opt == '-') return i + 1;
                    if (opt == 'h')
                    {
                        helpTopic = (i + 1 < argc) ? argv[i + 1] : "summary";
                        return i;
                    }
                    if (opt == 'N')
                    {
                        cfg.DryRun = true;
                        continue;
                    }
                    if (opt == 'C')
                    {
                        if (!string.IsNullOrEmpty(cfg.ConfigFile))
                        {
                            throw new ArgumentException("Duplicate -C option");
                        }
                        if (i + 1 >= argc) throw new ArgumentException("Option -C requires config <file>");
                        cfg.ConfigFile = argv[++i];
                        continue;
                    }
                    if (opt == 'M')
                    {
                        if (i + 2 >= argc) throw new ArgumentException("Illegal Option: -M requires <install|remove|run_svc> <name>");
                        cfg.ServiceAction = argv[++i];
                        cfg.ServiceName = argv[++i];
                        if (cfg.ServiceAction != "install" && cfg.ServiceAction != "remove" && cfg.ServiceAction != "run_svc")
                        {
                            throw new ArgumentException("Illegal Option: -M " + cfg.ServiceAction + " " + cfg.ServiceName);
                        }
                        continue;
                    }
                    bool handled;
                    i = ParseHyphenOpt(opt, argv, i, cfg, logger, out handled);
                    if (!handled)
                    {
                        throw new ArgumentException("Invalid Option: -" + opt);
                    }
                }
            }
            return i;
        }

        private static int ParseHyphenOpt(char opt, List<string> argv, int argi, GlobalConfig cfg, StoneLogger logger, out bool handled)
        {
            handled = true;
            int argc = argv.Count;
            switch (opt)
            {
                case 'd': cfg.Debug++; break;
                case 'p': cfg.DumpMode = (cfg.DumpMode + 1) & 0xF; break;
                case 'l': cfg.SyslogLevel++; break;
                case 'L':
                    if (++argi >= argc) throw new ArgumentException("option -L requires log <file>");
                    cfg.LogFileName = argv[argi];
                    if (!cfg.DryRun && logger != null) logger.SetLogFile(cfg.LogFileName);
                    break;
                case 'a':
                    if (++argi >= argc) throw new ArgumentException("option -a requires accounting <file>");
                    cfg.AccFileName = argv[argi];
                    if (!cfg.DryRun && logger != null) logger.SetAccFile(cfg.AccFileName);
                    break;
                case 'i':
                    if (++argi >= argc) throw new ArgumentException("option -i requires pid <file>");
                    cfg.PidFile = argv[argi];
                    break;
                case 'n': cfg.NumericAddr = true; break;
                case 'u':
                    if (++argi >= argc) throw new ArgumentException("option -u requires # of <max> UDP sessions");
                    cfg.OriginMax = int.Parse(argv[argi]);
                    break;
                case 'X':
                    if (++argi >= argc) throw new ArgumentException("option -X requires size of Xfer buffer <n>");
                    cfg.XferBufMax = int.Parse(argv[argi]);
                    break;
                case 'T':
                    if (++argi >= argc) throw new ArgumentException("option -T requires timeout <n>");
                    cfg.PairTimeoutSec = int.Parse(argv[argi]);
                    break;
                case 'A':
                    if (++argi >= argc) throw new ArgumentException("option -A requires length of backlog <n>");
                    cfg.BacklogMax = int.Parse(argv[argi]);
                    break;
                case 'c':
                    if (++argi >= argc) throw new ArgumentException("option -c requires <dir>");
                    break;
                case 'f':
                    if (++argi >= argc) throw new ArgumentException("option -f requires <n>");
                    cfg.NForks = int.Parse(argv[argi]);
                    break;
                case 'r': cfg.ReuseAddr = true; break;
                case 'x': argi = ParsePortXHostsOpt(argv, argi, cfg, logger); break;
                case 's': argi = ParseChatOpt(argv, argi, cfg); break;
                case 'b': argi = ParseBackupOpt(argv, argi, cfg); break;
                case 'B': argi = ParseLBSetOpt(argv, argi, cfg); break;
                case 'H':
                    if (++argi >= argc) throw new ArgumentException("option -H requires addr cache size <n>");
                    cfg.AddrCacheSize = int.Parse(argv[argi]);
                    break;
                case 'I':
                    if (++argi >= argc) throw new ArgumentException("option -I requires local interface <host>");
                    if (string.IsNullOrEmpty(argv[argi]))
                    {
                        cfg.ConnectFrom = null;
                    }
                    else
                    {
                        string h, p, ext;
                        bool hasPort;
                        ParseHostPortExt(argv[argi], out h, out p, out ext, out hasPort);
                        int fam = (ext == "v6") ? 6 : 0;
                        cfg.ConnectFrom = ResolveHostPort(h, hasPort ? p : "0", false, fam);
                    }
                    break;
                case 'q':
                    if (++argi >= argc) throw new ArgumentException("Illegal Option: -q without <SSL>");
                    TlsSupport.ParseSSLOpt(argv[argi], cfg.ClientOpts, false);
                    break;
                case 'z':
                    if (++argi >= argc) throw new ArgumentException("Illegal Option: -z without <SSL>");
                    TlsSupport.ParseSSLOpt(argv[argi], cfg.ServerOpts, true);
                    break;
                case 'P':
                    if (++argi >= argc) throw new ArgumentException("option -P requires preprocessor <command>");
                    cfg.CppCommand = argv[argi];
                    break;
                case 'Q':
                    if (++argi >= argc) throw new ArgumentException("option -Q requires <options>");
                    cfg.CppOptions = argv[argi];
                    break;
                case 'o':
                case 'g':
                case 't':
                    if (++argi >= argc) throw new ArgumentException("option -" + opt + " requires argument");
                    break;
                case 'D':
                    break;
                default:
                    handled = false;
                    break;
            }
            return argi;
        }

        private static int ParsePortXHostsOpt(List<string> argv, int i, GlobalConfig cfg, StoneLogger logger)
        {
            i++;
            if (i >= argv.Count) throw new ArgumentException("option -x requires port list");
            if (argv[i] == "--")
            {
                cfg.PortXHosts.Clear();
                return i;
            }
            string portSpec = argv[i];
            PortXHosts pxh = new PortXHosts();
            string[] segs = portSpec.Split(',');
            for (int k = 0; k < segs.Length; k++)
            {
                string seg = segs[k];
                if (string.IsNullOrEmpty(seg)) throw new ArgumentException("Illegal -x port list: " + portSpec);
                int dash = seg.IndexOf('-');
                XPortRange r = new XPortRange();
                if (dash >= 0)
                {
                    r.From = ResolvePort(seg.Substring(0, dash));
                    r.End = ResolvePort(seg.Substring(dash + 1));
                }
                else
                {
                    int p = ResolvePort(seg);
                    r.From = p;
                    r.End = p;
                }
                pxh.Ports.Add(r);
            }
            i++;
            List<string> hostTokens = new List<string>();
            for (; i < argv.Count; i++)
            {
                if (argv[i] == "--") break;
                hostTokens.Add(argv[i]);
            }
            string prefix = (cfg.Debug > 5) ? "XHosts: " : null;
            pxh.XHosts = AclSupport.BuildXHosts(hostTokens, 0, logger, prefix);
            cfg.PortXHosts.Insert(0, pxh);
            return i;
        }

        private static int ParseChatOpt(List<string> argv, int i, GlobalConfig cfg)
        {
            i++;
            List<ChatStep> steps = new List<ChatStep>();
            for (; i < argv.Count; i += 2)
            {
                if (argv[i] == "--")
                {
                    cfg.HealthChat = steps;
                    return i;
                }
                if (i + 1 >= argv.Count) throw new ArgumentException("chat script (-s) ends unexpectedly");
                ChatStep step = new ChatStep();
                step.Send = EscapeSupport.ParseChatSend(argv[i]);
                step.RawExpect = argv[i + 1];
                step.Expect = new Regex(argv[i + 1], RegexOptions.Compiled);
                steps.Add(step);
            }
            throw new ArgumentException("chat script (-s) missing terminating '--'");
        }

        private static int ParseBackupOpt(List<string> argv, int argi, GlobalConfig cfg)
        {
            argi++;
            string checkHost = null, checkPort = null, checkExt = null;
            for (; argi < argv.Count; argi++)
            {
                if (argv[argi].StartsWith("host=", StringComparison.Ordinal)) checkHost = argv[argi].Substring(5);
                else if (argv[argi].StartsWith("port=", StringComparison.Ordinal)) checkPort = argv[argi].Substring(5);
                else if (argv[argi].StartsWith("ext=", StringComparison.Ordinal)) checkExt = argv[argi].Substring(4);
                else break;
            }
            if (argi + 2 >= argv.Count) throw new ArgumentException("Irregular backup (-b) option");
            int intervalSec = int.Parse(argv[argi]);

            string mHost, mPort, mExt;
            bool mHasPort;
            ParseHostPortExt(argv[argi + 1], out mHost, out mPort, out mExt, out mHasPort);
            if (!mHasPort) throw new ArgumentException("Illegal master: " + argv[argi + 1]);
            DestAddr masterAddr = ResolveHostPort(mHost, mPort, false, mExt == "v6" ? 6 : 0);

            string bHost, bPort, bExt;
            bool bHasPort;
            ParseHostPortExt(argv[argi + 2], out bHost, out bPort, out bExt, out bHasPort);
            if (!bHasPort) throw new ArgumentException("Illegal backup: " + argv[argi + 2]);
            DestAddr backupAddr = ResolveHostPort(bHost, bPort, false, bExt == "v6" ? 6 : 0);

            DestAddr checkAddr = masterAddr;
            if (checkHost != null || checkPort != null || checkExt != null)
            {
                string ch = checkHost ?? mHost;
                string cp = checkPort ?? mPort;
                string ce = checkExt ?? mExt;
                try { checkAddr = ResolveHostPort(ch, cp, false, ce == "v6" ? 6 : 0); } catch { }
            }

            BackupRule b = new BackupRule();
            b.Check = checkAddr;
            b.Master = masterAddr;
            b.Backup = backupAddr;
            b.IntervalSec = intervalSec;
            b.Chat = new List<ChatStep>(cfg.HealthChat);
            if (intervalSec <= 0) b.IsUnhealthy = true;
            cfg.Backups.Insert(0, b);
            return argi + 2;
        }

        private static int ParseLBSetOpt(List<string> argv, int i, GlobalConfig cfg)
        {
            i++;
            LBSet lbs = new LBSet();
            for (; i < argv.Count; i++)
            {
                if (argv[i] == "--") break;
                if (lbs.Dsts.Count >= StoneConstants.LbMax) throw new ArgumentException("Too many load balancing hosts");
                string h, p, ext;
                bool hasPort;
                ParseHostPortExt(argv[i], out h, out p, out ext, out hasPort);
                if (!hasPort) throw new ArgumentException("Illegal load balancing host: " + argv[i]);
                lbs.Dsts.Add(ResolveHostPort(h, p, false, ext == "v6" ? 6 : 0));
            }
            if (lbs.Dsts.Count == 0) throw new ArgumentException("-B requires at least one host:port");
            cfg.LBSets.Insert(0, lbs);
            return i;
        }

        private static void ParseStoneArgs(List<string> argv, int startIdx, GlobalConfig cfg, StoneLogger logger)
        {
            int argc = argv.Count;
            if (argc - startIdx < 1) throw new ArgumentException("No <stone> specified");
            int stoneId = cfg.Stones.Count + 1;

            for (int i = startIdx; i < argc; i++)
            {
                string arg = argv[i];
                if (arg.StartsWith("-", StringComparison.Ordinal) && arg != "-" && arg != "--")
                {
                    for (int pos = 1; pos < arg.Length; pos++)
                    {
                        bool handled;
                        i = ParseHyphenOpt(arg[pos], argv, i, cfg, logger, out handled);
                        if (!handled) throw new ArgumentException("Invalid Option: " + arg);
                    }
                    continue;
                }
                if (arg == "--") continue;

                ParsedDist dstParsed = ParseDist(arg);
                if (!dstParsed.HasHost) throw new ArgumentException("Invalid <host>:<port>: " + arg);
                if (++i >= argc) throw new ArgumentException("Missing <sport> after " + arg);
                ParsedDist srcParsed = ParseDist(argv[i]);

                i++;
                List<string> tailTokens = new List<string>();
                for (; i < argc; i++)
                {
                    if (argv[i] == "--") break;
                    tailTokens.Add(argv[i]);
                }

                ProtoFlags proto = ProtoFlags.None;
                ProtoFlags sproto = srcParsed.Proto;
                ProtoFlags dproto = dstParsed.Proto;

                if ((sproto & ProtoFlags.Udp) != 0)
                {
                    proto |= ProtoFlags.UdpS;
                    if ((sproto & ProtoFlags.V6) != 0) proto |= ProtoFlags.V6S;
                    if ((sproto & ProtoFlags.IpOnly) != 0) proto |= ProtoFlags.IpOnlyS;
                }
                else
                {
                    if ((sproto & ProtoFlags.OHttp) != 0) proto |= ProtoFlags.OHttpS;
                    if ((sproto & ProtoFlags.Ssl) != 0) proto |= ProtoFlags.SslS;
                    if ((sproto & ProtoFlags.V6) != 0) proto |= ProtoFlags.V6S;
                    if ((sproto & ProtoFlags.IpOnly) != 0) proto |= ProtoFlags.IpOnlyS;
                    if ((sproto & ProtoFlags.Block) != 0) proto |= ProtoFlags.BlockS;
                    if ((sproto & ProtoFlags.Base) != 0) proto |= ProtoFlags.BaseS;
                    if ((sproto & ProtoFlags.Ident) != 0) proto |= ProtoFlags.Ident;
                }

                string extraArg = null;
                if ((dproto & ProtoFlags.Udp) != 0)
                {
                    proto |= ProtoFlags.UdpD;
                    if ((dproto & ProtoFlags.V6) != 0) proto |= ProtoFlags.V6D;
                    if ((dproto & ProtoFlags.IpOnly) != 0) proto |= ProtoFlags.IpOnlyD;
                }
                else
                {
                    bool needExtra = false;
                    ProtoFlags dcmd = ProtoFlagsHelper.Command(dproto);
                    if (dcmd == ProtoFlags.CommandProxy) proto = (proto & ~ProtoFlags.CommandMask) | ProtoFlags.CommandProxy;
                    else if (dcmd == ProtoFlags.CommandPop) proto = (proto & ~ProtoFlags.CommandMask) | ProtoFlags.CommandPop;
                    else if (dcmd == ProtoFlags.CommandIHead) { proto = (proto & ~ProtoFlags.CommandMask) | ProtoFlags.CommandIHead; needExtra = true; }
                    else if (dcmd == ProtoFlags.CommandIHeads) { proto = (proto & ~ProtoFlags.CommandMask) | ProtoFlags.CommandIHeads; needExtra = true; }
                    else if (dcmd == ProtoFlags.CommandHealth) proto = (proto & ~ProtoFlags.CommandMask) | ProtoFlags.CommandHealth;
                    else if (dcmd == ProtoFlags.CommandIdentd) proto = (proto & ~ProtoFlags.CommandMask) | ProtoFlags.CommandIdentd;

                    if ((dproto & ProtoFlags.OHttp) != 0)
                    {
                        proto |= ProtoFlags.OHttpD;
                        needExtra = true;
                    }
                    if (needExtra)
                    {
                        if (tailTokens.Count < 1) throw new ArgumentException("Missing <request> or <header> for " + arg);
                        extraArg = tailTokens[0];
                        tailTokens.RemoveAt(0);
                    }
                    if ((dproto & ProtoFlags.Ssl) != 0) proto |= ProtoFlags.SslD;
                    if ((dproto & ProtoFlags.V6) != 0) proto |= ProtoFlags.V6D;
                    if ((dproto & ProtoFlags.IpOnly) != 0) proto |= ProtoFlags.IpOnlyD;
                    if ((dproto & ProtoFlags.Block) != 0) proto |= ProtoFlags.BlockD;
                    if ((dproto & ProtoFlags.Base) != 0) proto |= ProtoFlags.BaseD;
                    if ((dproto & ProtoFlags.NoBackup) != 0) proto |= ProtoFlags.NoBackup;
                }

                Stone st = BuildStone(stoneId++, dstParsed, srcParsed, proto, extraArg, tailTokens, cfg, logger);
                cfg.Stones.Add(st);
            }
        }

        private static Stone BuildStone(
            int id, ParsedDist dstParsed, ParsedDist srcParsed,
            ProtoFlags proto, string extraArg, List<string> xhostTokens,
            GlobalConfig cfg, StoneLogger logger)
        {
            Stone st = new Stone();
            st.ID = id;
            st.Proto = proto;
            st.ListenHost = srcParsed.Host;
            st.ListenIntf = srcParsed.Intf;
            st.ListenServ = srcParsed.Serv;
            st.DestHost = dstParsed.Host;
            st.DestServ = dstParsed.Serv;
            st.ExtraArg = extraArg;
            st.TimeoutSec = cfg.PairTimeoutSec;
            st.From = cfg.ConnectFrom;

            int sFam = ((proto & ProtoFlags.V6S) != 0) ? 6 : 4;
            st.ListenAddr = ResolveHostPort(srcParsed.Host, srcParsed.Serv, (proto & ProtoFlags.UdpS) != 0, sFam);
            st.ListenPort = st.ListenAddr.Port;

            ProtoFlags cmd = ProtoFlagsHelper.Command(proto);
            if (cmd == ProtoFlags.CommandProxy)
            {
                st.PortXHosts = new List<PortXHosts>(cfg.PortXHosts);
            }
            else if (cmd != ProtoFlags.CommandHealth && cmd != ProtoFlags.CommandIdentd)
            {
                int dFam = ((proto & ProtoFlags.V6D) != 0) ? 6 : 4;
                try
                {
                    DestAddr da = ResolveHostPort(dstParsed.Host, dstParsed.Serv, (proto & ProtoFlags.UdpD) != 0, dFam);
                    LBSet lb = HealthAndLB.FindLBSet(cfg.LBSets, da);
                    if (lb != null) st.Dsts.AddRange(lb.Dsts);
                    else st.Dsts.Add(da);
                }
                catch (Exception ex)
                {
                    if (logger != null)
                    {
                        logger.Message(StoneConstants.LogWarning, "stone {0}: deferred resolution for {1}:{2} ({3})",
                            id, dstParsed.Host, dstParsed.Serv, ex.Message);
                    }
                }
            }

            if ((proto & ProtoFlags.SslS) != 0)
            {
                SSLOpts copy = cfg.ServerOpts.Clone();
                TlsSupport.ExpandSSLFilePatterns(copy, srcParsed.Host, dstParsed.Host, logger, cfg.Debug);
                st.SslServer = TlsSupport.BuildStoneSSL(copy, true, logger, cfg.Debug);
                if (st.SslServer.LbMod > 0 && st.Dsts.Count > 0 && st.SslServer.LbMod > st.Dsts.Count)
                {
                    if (logger != null)
                    {
                        logger.Message(StoneConstants.LogWarning, "LB set ({0}) < lbmod ({1})", st.Dsts.Count, st.SslServer.LbMod);
                    }
                    st.SslServer.LbMod = st.Dsts.Count;
                }
            }
            if ((proto & ProtoFlags.SslD) != 0 || cmd == ProtoFlags.CommandProxy)
            {
                SSLOpts copy = cfg.ClientOpts.Clone();
                TlsSupport.ExpandSSLFilePatterns(copy, srcParsed.Host, dstParsed.Host, logger, cfg.Debug);
                st.SslClient = TlsSupport.BuildStoneSSL(copy, false, logger, cfg.Debug);
                if (string.IsNullOrEmpty(st.SslClient.Name) && cmd != ProtoFlags.CommandProxy)
                {
                    st.SslClient.Name = dstParsed.Host;
                }
            }

            int xFam = 4;
            if ((proto & ProtoFlags.V6S) != 0)
            {
                xFam = (string.IsNullOrEmpty(srcParsed.Host) && (proto & ProtoFlags.IpOnlyS) == 0) ? 0 : 6;
            }
            string debugPrefix = (cfg.Debug > 1) ? ("stone " + id + ": access by ") : null;
            st.XHosts = AclSupport.BuildXHosts(xhostTokens, xFam, logger, debugPrefix);

            if (cmd != ProtoFlags.CommandProxy && cmd != ProtoFlags.CommandHealth && cmd != ProtoFlags.CommandIdentd
                && (proto & ProtoFlags.NoBackup) == 0 && st.Dsts.Count > 0)
            {
                List<BackupRule> bs = new List<BackupRule>(st.Dsts.Count);
                bool found = false;
                for (int idx = 0; idx < st.Dsts.Count; idx++)
                {
                    BackupRule b = HealthAndLB.FindBackup(cfg.Backups, st.Dsts[idx]);
                    bs.Add(b);
                    if (b != null)
                    {
                        b.MarkUsed(1);
                        found = true;
                    }
                }
                if (found) st.Backups = bs;
            }

            return st;
        }

        public static string StoneSummary(Stone st)
        {
            string src = FormatEndpoint(st.ListenAddr, st.Proto, true);
            ProtoFlags cmd = ProtoFlagsHelper.Command(st.Proto);
            if (cmd == ProtoFlags.CommandProxy) return "stone " + st.ID + ": proxy <- " + src;
            if (cmd == ProtoFlags.CommandHealth) return "stone " + st.ID + ": health <- " + src;
            if (cmd == ProtoFlags.CommandIdentd) return "stone " + st.ID + ": identd <- " + src;

            string dst;
            lock (st.DstLock)
            {
                if (st.Dsts.Count > 0) dst = FormatEndpoint(st.Dsts[0], st.Proto, false);
                else dst = "(" + st.DestHost + ":" + st.DestServ + ")";
            }
            return "stone " + st.ID + ": " + dst + " <- " + src;
        }

        private static string FormatEndpoint(DestAddr addr, ProtoFlags proto, bool isSrc)
        {
            string baseStr = (addr != null) ? addr.ToString() : string.Empty;
            List<string> exts = new List<string>();
            if (isSrc)
            {
                if ((proto & ProtoFlags.UdpS) != 0) exts.Add("udp");
                if ((proto & ProtoFlags.SslS) != 0) exts.Add("ssl");
                if ((proto & ProtoFlags.OHttpS) != 0) exts.Add("http");
                if ((proto & ProtoFlags.BaseS) != 0) exts.Add("base");
                if ((proto & ProtoFlags.Ident) != 0) exts.Add("ident");
                if ((proto & ProtoFlags.V6S) != 0) exts.Add((proto & ProtoFlags.IpOnlyS) != 0 ? "v6only" : "v6");
            }
            else
            {
                if ((proto & ProtoFlags.UdpD) != 0) exts.Add("udp");
                if ((proto & ProtoFlags.SslD) != 0) exts.Add("ssl");
                if ((proto & ProtoFlags.OHttpD) != 0) exts.Add("http");
                if ((proto & ProtoFlags.BaseD) != 0) exts.Add("base");
                ProtoFlags cmd = ProtoFlagsHelper.Command(proto);
                if (cmd == ProtoFlags.CommandIHead) exts.Add("proxy");
                else if (cmd == ProtoFlags.CommandIHeads) exts.Add("mproxy");
                else if (cmd == ProtoFlags.CommandPop) exts.Add("apop");
                if ((proto & ProtoFlags.V6D) != 0) exts.Add("v6");
            }
            return (exts.Count > 0) ? (baseStr + "/" + string.Join(",", exts.ToArray())) : baseStr;
        }
    }
}
