// =============================================================================
// Program.cs
// stone (.NET Framework / C# 5.0 移植版) のエントリポイント。
// 引数・設定ファイル解析 → ヘルプ／サービス登録／DryRun 分岐 → PID 書込 →
// StoneServer 起動 → Ctrl+C (SIGINT) 待機・グレースフル停止までを制御する。
// =============================================================================
using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Threading;

namespace StoneDotNet
{
    /// <summary>
    /// コンソール／Windows サービス共通のエントリポイントとヘルプ表示クラス。
    /// </summary>
    public static class Program
    {
        /// <summary>
        /// -h / -h opt / -h stone / -h ssl のヘルプメッセージを標準エラー出力に表示する。
        /// </summary>
        private static void PrintHelp(string prog, string topic, StoneLogger logger)
        {
            logger.Message(StoneConstants.LogInfo, "stone {0}  http://www.gcd.org/sengoku/stone/", StoneConstants.Version);
            logger.Message(StoneConstants.LogInfo, "Copyright(C)1995-2016 by Hiroaki Sengoku <sengoku@gcd.org> (.NET Framework port)");
            logger.Message(StoneConstants.LogInfo, "using .NET Framework CLR {0} Schannel TLS", Environment.Version);

            if (topic == "opt")
            {
                Console.Error.Write(
                    "Usage: " + prog + " <opt>... <stone> [-- <stone>]...\n" +
                    "opt:  -C <file>         ; configuration file\n" +
                    "      -P <command>      ; preprocessor for config. file\n" +
                    "      -Q <options>      ; options for preprocessor\n" +
                    "      -N                ; configuration check only\n" +
                    "      -d                ; increase debug level\n" +
                    "      -p                ; packet dump\n" +
                    "      -n                ; numerical address\n" +
                    "      -u <max>          ; # of UDP sessions\n" +
                    "      -l                ; use Windows EventLog\n" +
                    "      -ll               ; write to stdout without timestamp\n" +
                    "      -L <file>         ; write log to <file>\n" +
                    "      -a <file>         ; write accounting to <file>\n" +
                    "      -i <file>         ; write process ID to <file>\n" +
                    "      -X <n>            ; size [byte] of Xfer buffer\n" +
                    "      -T <n>            ; timeout [sec] of TCP sessions\n" +
                    "      -A <n>            ; length of backlog\n" +
                    "      -r                ; reuse socket\n" +
                    "      -x <port>[,<port>][-<port>]... <xhost> --\n" +
                    "                        ; permit connecting to <xhost>:<port>\n" +
                    "      -s <send> <expect>... --\n" +
                    "                        ; health check script\n" +
                    "      -b <n> <master>:<port> <backup>:<port>\n" +
                    "                        ; check <master>:<port> every <n> sec\n" +
                    "                        ; use <backup>:<port>, if check failed\n" +
                    "      -B <host>:<port>... --\n" +
                    "                        ; load balancing hosts\n" +
                    "      -H <size>         ; cache addresses used in proxy\n" +
                    "      -I <host>[:<port>]; local end of its connections to\n" +
                    "      -q <SSL>          ; SSL client option\n" +
                    "      -z <SSL>          ; SSL server option\n" +
                    "                        ; `-h ssl' for <SSL>\n" +
                    "      -M install <name> ; install Windows service as <name>\n" +
                    "      -M remove <name>  ; remove Windows service <name>\n");
            }
            else if (topic == "stone")
            {
                Console.Error.Write(
                    "Usage: " + prog + " <opt>... <stone> [-- <stone>]...\n" +
                    "stone: <host>:<port> <sport> [<xhost>...]\n" +
                    "       proxy[/[v4only | v6only]] <sport> [<xhost>...]\n" +
                    "       health <sport> [<xhost>...]\n" +
                    "       identd <sport> [<xhost>...]\n" +
                    "       <host>:<port#>/http <sport> <Request-Line> [<xhost>...]\n" +
                    "       <host>:<port#>/proxy <sport> <header> [<xhost>...]\n" +
                    "       <host>:<port#>/mproxy <sport> <header> [<xhost>...]\n" +
                    "port:  <port#>[/<ext>[,<ext>]...]\n" +
                    "ext:   tcp | udp | ssl | v6 | apop | base | block | nobackup\n" +
                    "sport: [[<host>][%<intf>]:]<port#>[/<exts>[,<exts>]...]\n" +
                    "exts:  tcp | udp | ssl | v6 | v6only | http | base | block | ident\n" +
                    "xhost: <host>[/<ex>[,<ex>]...]\n" +
                    "ex:    <#bits> | p<mode#> | v4 | v6\n");
            }
            else if (topic == "ssl")
            {
                Console.Error.Write(
                    "opt:  -q <SSL>            ; SSL client option\n" +
                    "      -z <SSL>            ; SSL server option\n" +
                    "SSL:   default            ; reset to default\n" +
                    "       verbose            ; verbose mode\n" +
                    "       verify             ; require peer's certificate\n" +
                    "       verify,once        ; verify client's certificate only once\n" +
                    "       verify,ifany       ; verify client's certificate if any\n" +
                    "       verify,none        ; don't require peer's certificate\n" +
                    "       crl_check          ; lookup CRLs\n" +
                    "       crl_check_all      ; lookup CRLs for whole chain\n" +
                    "       uniq               ; check serial # of peer's certificate\n" +
                    "       re<n>=<regex>      ; verify depth <n> with <regex>\n" +
                    "       depth=<n>          ; set verification depth to <n>\n" +
                    "       tls1               ; just use TLSv1\n" +
                    "       tls1.1             ; just use TLSv1.1\n" +
                    "       tls1.2             ; just use TLSv1.2\n" +
                    "       tls1.3             ; just use TLSv1.3\n" +
                    "       ssl3               ; just use SSLv3\n" +
                    "       no_tls1            ; turn off TLSv1\n" +
                    "       no_tls1.1          ; turn off TLSv1.1\n" +
                    "       no_tls1.2          ; turn off TLSv1.2\n" +
                    "       no_tls1.3          ; turn off TLSv1.3\n" +
                    "       no_ssl3            ; turn off SSLv3\n" +
                    "       sni                ; Server Name Indication\n" +
                    "       servername=<str>   ; Server Name\n" +
                    "       shutdown=<mode>    ; accurate, nowait, unclean\n" +
                    "       passfile=<file>    ; password file\n" +
                    "       passfilepat=<file> ; password file pattern\n" +
                    "       key=<file>         ; PEM RSA key file\n" +
                    "       keypat=<file>      ; key file pattern\n" +
                    "       cert=<file>        ; PEM certificate file\n" +
                    "       certpat=<file>     ; certificate file pattern\n" +
                    "       certkey=<file>     ; combined PEM certificate & key file\n" +
                    "       certkeypat=<file>  ; certificate & key file pattern\n" +
                    "       CAfile=<file>      ; certificate file of CA\n" +
                    "       CApath=<dir>       ; dir of CAs\n" +
                    "       pfx=<file>         ; PKCS#12 (.pfx) file\n" +
                    "       pfxpat=<file>      ; PKCS#12 file pattern\n" +
                    "       store=<prop>       ; Windows Cert Store: \"SUBJ:<substr>\" or \"THUMB:<hex>\"\n" +
                    "       storeCA            ; trust CA certificates in Windows Cert Store\n" +
                    "       ignore             ; ignore certificate verification errors\n" +
                    "       lb<n>=<m>          ; load balancing based on CN\n");
            }
            else
            {
                Console.Error.Write(
                    "Usage: " + prog + " <opt>... <stone> [-- <stone>]...\n" +
                    "opt:  -h opt            ; help for <opt> more\n" +
                    "      -h stone          ; help for <stone>\n" +
                    "      -h ssl            ; help for <SSL>, see -q/-z opt\n");
            }
        }

        /// <summary>
        /// アプリケーションのエントリポイント。
        /// 未捕捉例外ハンドラを登録したうえで設定解析・サーバー起動・シグナル待機を行う。
        /// </summary>
        public static int Main(string[] args)
        {
            GlobalConfig cfg = new GlobalConfig();
            using (StoneLogger logger = new StoneLogger(delegate() { return cfg.Debug; }))
            {
                AppDomain.CurrentDomain.UnhandledException += delegate(object sender, UnhandledExceptionEventArgs e)
                {
                    logger.Message(StoneConstants.LogCrit, "Unhandled exception: {0}", e.ExceptionObject);
                };

                string progName = "stone";
                try
                {
                    string helpTopic = ConfigParser.ParseAllArgs(args, cfg, logger);
                    if (!string.IsNullOrEmpty(helpTopic))
                    {
                        PrintHelp(progName, helpTopic, logger);
                        return 1;
                    }
                }
                catch (Exception ex)
                {
                    logger.Message(StoneConstants.LogErr, "{0}", ex.Message);
                    PrintHelp(progName, "summary", logger);
                    return 1;
                }

                // Windows NT Service management (-M install / -M remove / -M run_svc)
                if (cfg.ServiceAction == "install")
                {
                    try
                    {
                        ServiceInstallerHelper.InstallService(cfg.ServiceName, args, logger);
                        return 0;
                    }
                    catch (Exception ex)
                    {
                        logger.Message(StoneConstants.LogErr, "{0}", ex.Message);
                        return 1;
                    }
                }
                if (cfg.ServiceAction == "remove")
                {
                    try
                    {
                        ServiceInstallerHelper.RemoveService(cfg.ServiceName, logger);
                        return 0;
                    }
                    catch (Exception ex)
                    {
                        logger.Message(StoneConstants.LogErr, "{0}", ex.Message);
                        return 1;
                    }
                }
                if (cfg.ServiceAction == "run_svc")
                {
                    ServiceBase.Run(new StoneWindowsService(cfg.ServiceName, cfg, logger));
                    return 0;
                }

                if (cfg.DryRun)
                {
                    for (int i = 0; i < cfg.Stones.Count; i++)
                    {
                        logger.Message(StoneConstants.LogInfo, "{0}", ConfigParser.StoneSummary(cfg.Stones[i]));
                    }
                    logger.Message(StoneConstants.LogInfo, "configuration check OK ({0} stone(s))", cfg.Stones.Count);
                    return 0;
                }

                if (!string.IsNullOrEmpty(cfg.PidFile))
                {
                    try
                    {
                        File.WriteAllText(cfg.PidFile, Process.GetCurrentProcess().Id.ToString() + Environment.NewLine);
                    }
                    catch (Exception ex)
                    {
                        logger.Message(StoneConstants.LogWarning, "Can't write pid file {0}: {1}", cfg.PidFile, ex.Message);
                    }
                }

                if (cfg.SyslogLevel > 0)
                {
                    logger.EnableEventLog("Stone", cfg.SyslogLevel);
                }

                logger.Message(StoneConstants.LogInfo, "start ({0}) [{1}]",
                    StoneConstants.Version, Process.GetCurrentProcess().Id);
                if (cfg.Debug > 0)
                {
                    logger.Message(StoneConstants.LogDebug, "Debug level: {0}", cfg.Debug);
                }

                StoneServer server = new StoneServer(cfg, logger);
                try
                {
                    server.Start();
                }
                catch (Exception ex)
                {
                    logger.Message(StoneConstants.LogErr, "{0}", ex.Message);
                    return 1;
                }

                ManualResetEvent exitEvent = new ManualResetEvent(false);
                Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e)
                {
                    e.Cancel = true;
                    logger.Message(StoneConstants.LogInfo, "SIGINT/Ctrl+C received. exiting");
                    server.Stop();
                    exitEvent.Set();
                };

                exitEvent.WaitOne();

                if (!string.IsNullOrEmpty(cfg.PidFile))
                {
                    try { File.Delete(cfg.PidFile); } catch { }
                }
                return 0;
            }
        }
    }
}
