// =============================================================================
// WindowsService.cs
// Windows NT サービス実行 (ServiceBase) およびサービス登録／削除ヘルパー。
// stone.c の -M run_svc <name> を純粋なマネージドコード (ServiceBase) で実装する。
// なお advapi32.dll の SCM API (CreateService 等) を直接呼び出す P/Invoke は、
// アンチウイルスのヒューリスティック誤検知を避けるため既定ビルドでは含めず、
// -M install / -M remove 実行時は Windows 標準の sc.exe コマンドを案内する。
// 組み込み登録が必要な場合のみ /define:ENABLE_SERVICE_INSTALL を指定してビルドする。
// =============================================================================
using System;
using System.Reflection;
#if ENABLE_SERVICE_INSTALL
using System.Runtime.InteropServices;
using System.Threading;
#endif
using System.ServiceProcess;
using System.Text;

namespace StoneDotNet
{
    /// <summary>
    /// Windows サービスとして稼働する際の ServiceBase 実装。
    /// 開始時に EventLog を有効化して StoneServer を起動し、停止・シャットダウン時に安全終了する。
    /// </summary>
    public sealed class StoneWindowsService : ServiceBase
    {
        private readonly GlobalConfig _cfg;
        private readonly StoneLogger _logger;
        private StoneServer _server;

        public StoneWindowsService(string serviceName, GlobalConfig cfg, StoneLogger logger)
        {
            ServiceName = serviceName;
            CanStop = true;
            CanShutdown = true;
            _cfg = cfg;
            _logger = logger;
        }

        protected override void OnStart(string[] args)
        {
            _logger.EnableEventLog(ServiceName, 1);
            _logger.Message(StoneConstants.LogInfo, "service start ({0}) [{1}]",
                StoneConstants.Version, System.Diagnostics.Process.GetCurrentProcess().Id);
            _server = new StoneServer(_cfg, _logger);
            _server.Start();
        }

        protected override void OnStop()
        {
            _logger.Message(StoneConstants.LogInfo, "service stopping: {0}", ServiceName);
            if (_server != null) _server.Stop();
        }

        protected override void OnShutdown()
        {
            OnStop();
        }
    }

    /// <summary>
    /// Windows サービス登録・削除ヘルパー。
    /// 既定ビルドでは P/Invoke (advapi32.dll) を排除して誤検知を防ぎ、Windows 標準の sc.exe 手順を案内する。
    /// /define:ENABLE_SERVICE_INSTALL 指定時は SCM API による直接登録・削除を有効化する。
    /// </summary>
    public static class ServiceInstallerHelper
    {
        private static string QuoteArg(string s)
        {
            if (s.IndexOf(' ') >= 0 || s.IndexOf('\t') >= 0)
            {
                return "\"" + s + "\"";
            }
            return s;
        }

        private static string BuildServiceCommandLine(string[] originalArgs)
        {
            string exePath = Assembly.GetExecutingAssembly().Location;
            StringBuilder cmd = new StringBuilder();
            cmd.Append(QuoteArg(exePath));
            int state = 0;
            for (int i = 0; i < originalArgs.Length; i++)
            {
                string tok = originalArgs[i];
                if (state == 0 && tok == "-M")
                {
                    state = 1;
                }
                else if (state == 1)
                {
                    if (tok == "install") tok = "run_svc";
                    state = 2;
                }
                cmd.Append(' ').Append(QuoteArg(tok));
            }
            return cmd.ToString();
        }

#if ENABLE_SERVICE_INSTALL
        private const uint SC_MANAGER_ALL_ACCESS = 0xF003F;
        private const uint SERVICE_ALL_ACCESS = 0xF01FF;
        private const uint SERVICE_WIN32_OWN_PROCESS = 0x00000010;
        private const uint SERVICE_DEMAND_START = 0x00000003;
        private const uint SERVICE_ERROR_NORMAL = 0x00000001;
        private const uint SERVICE_CONTROL_STOP = 0x00000001;
        private const uint SERVICE_STOP_PENDING = 0x00000003;
        private const uint SERVICE_STOPPED = 0x00000001;

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_STATUS
        {
            public uint dwServiceType;
            public uint dwCurrentState;
            public uint dwControlsAccepted;
            public uint dwWin32ExitCode;
            public uint dwServiceSpecificExitCode;
            public uint dwCheckPoint;
            public uint dwWaitHint;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenSCManager(string lpMachineName, string lpDatabaseName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateService(
            IntPtr hSCManager,
            string lpServiceName,
            string lpDisplayName,
            uint dwDesiredAccess,
            uint dwServiceType,
            uint dwStartType,
            uint dwErrorControl,
            string lpBinaryPathName,
            string lpLoadOrderGroup,
            IntPtr lpdwTagId,
            string lpDependencies,
            string lpServiceStartName,
            string lpPassword);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenService(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool ControlService(IntPtr hService, uint dwControl, ref SERVICE_STATUS lpServiceStatus);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatus(IntPtr hService, ref SERVICE_STATUS lpServiceStatus);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DeleteService(IntPtr hService);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CloseServiceHandle(IntPtr hSCObject);

        public static void InstallService(string serviceName, string[] originalArgs, StoneLogger logger)
        {
            string cmdLine = BuildServiceCommandLine(originalArgs);
            IntPtr scm = OpenSCManager(null, null, SC_MANAGER_ALL_ACCESS);
            if (scm == IntPtr.Zero)
            {
                throw new Exception("Can't open Service Control Manager err=" + Marshal.GetLastWin32Error());
            }
            try
            {
                string displayName = "Stone - " + serviceName;
                IntPtr svc = CreateService(
                    scm, serviceName, displayName,
                    SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                    cmdLine, null, IntPtr.Zero, "TcpIp\0\0", null, null);
                if (svc == IntPtr.Zero)
                {
                    throw new Exception("Can't install service " + serviceName + " err=" + Marshal.GetLastWin32Error());
                }
                CloseServiceHandle(svc);
                logger.Message(StoneConstants.LogInfo, "service installed: {0}", serviceName);
            }
            finally
            {
                CloseServiceHandle(scm);
            }
        }

        public static void RemoveService(string serviceName, StoneLogger logger)
        {
            IntPtr scm = OpenSCManager(null, null, SC_MANAGER_ALL_ACCESS);
            if (scm == IntPtr.Zero)
            {
                throw new Exception("Can't open Service Control Manager err=" + Marshal.GetLastWin32Error());
            }
            try
            {
                IntPtr svc = OpenService(scm, serviceName, SERVICE_ALL_ACCESS);
                if (svc == IntPtr.Zero)
                {
                    throw new Exception("Can't open service " + serviceName + " err=" + Marshal.GetLastWin32Error());
                }
                try
                {
                    SERVICE_STATUS st = new SERVICE_STATUS();
                    if (ControlService(svc, SERVICE_CONTROL_STOP, ref st))
                    {
                        while (QueryServiceStatus(svc, ref st) && st.dwCurrentState == SERVICE_STOP_PENDING)
                        {
                            Thread.Sleep(500);
                        }
                        if (st.dwCurrentState == SERVICE_STOPPED)
                        {
                            logger.Message(StoneConstants.LogInfo, "{0} stopped", serviceName);
                        }
                    }
                    if (!DeleteService(svc))
                    {
                        throw new Exception("Failed to remove service " + serviceName + " err=" + Marshal.GetLastWin32Error());
                    }
                    logger.Message(StoneConstants.LogInfo, "service removed: {0}", serviceName);
                }
                finally
                {
                    CloseServiceHandle(svc);
                }
            }
            finally
            {
                CloseServiceHandle(scm);
            }
        }
#else
        public static void InstallService(string serviceName, string[] originalArgs, StoneLogger logger)
        {
            string cmdLine = BuildServiceCommandLine(originalArgs);
            string escaped = cmdLine.Replace("\"", "\\\"");
            throw new NotSupportedException(
                "Built-in service installer is disabled in this build to avoid AV false positives. " +
                "Run as Administrator:\n" +
                "  sc.exe create " + QuoteArg(serviceName) + " binPath= \"" + escaped + "\" DisplayName= \"Stone - " + serviceName + "\" depend= TcpIp start= demand\n" +
                "(Or rebuild with /define:ENABLE_SERVICE_INSTALL)");
        }

        public static void RemoveService(string serviceName, StoneLogger logger)
        {
            throw new NotSupportedException(
                "Built-in service uninstaller is disabled in this build to avoid AV false positives. " +
                "Run as Administrator:\n" +
                "  sc.exe stop " + QuoteArg(serviceName) + "\n" +
                "  sc.exe delete " + QuoteArg(serviceName) + "\n" +
                "(Or rebuild with /define:ENABLE_SERVICE_INSTALL)");
        }
#endif
    }
}
