// =============================================================================
// Logger.cs
// stone 互換のログ出力・アカウンティングログ (-a)・Windows EventLog (-l)・
// パケットダンプ (-p / p<m>) を提供するスレッドセーフなロガー。
// 時刻フォーマットは System.DateTime を使用し、2038年問題が発生しない。
// =============================================================================
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

namespace StoneDotNet
{
    /// <summary>
    /// 複数スレッドから安全に呼び出せるログ／アカウンティング／パケットダンプ出力クラス。
    /// </summary>
    public sealed class StoneLogger : IDisposable
    {
        private static readonly string[] Months = new string[]
        {
            "Jan", "Feb", "Mar", "Apr", "May", "Jun",
            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
        };

        private readonly object _lock = new object();
        private readonly Func<int> _debugGetter;
        private TextWriter _outWriter;
        private StreamWriter _logFileWriter;
        private string _logFileName;
        private TextWriter _accWriter;
        private StreamWriter _accFileWriter;
        private string _accFileName;
        private int _syslogLevel;
        private EventLog _eventLog;

        public StoneLogger(Func<int> debugGetter)
        {
            _debugGetter = debugGetter;
            _outWriter = Console.Error;
        }

        public void SetLogFile(string path)
        {
            lock (_lock)
            {
                if (path == "-")
                {
                    CloseLogFileUnlocked();
                    _logFileName = null;
                    _outWriter = Console.Out;
                    return;
                }
                StreamWriter sw = new StreamWriter(
                    new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite),
                    Encoding.UTF8);
                sw.AutoFlush = true;
                CloseLogFileUnlocked();
                _logFileWriter = sw;
                _logFileName = path;
                _outWriter = sw;
            }
        }

        public void SetAccFile(string path)
        {
            lock (_lock)
            {
                if (path == "-")
                {
                    CloseAccFileUnlocked();
                    _accFileName = null;
                    _accWriter = Console.Out;
                    return;
                }
                StreamWriter sw = new StreamWriter(
                    new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite),
                    Encoding.UTF8);
                sw.AutoFlush = true;
                CloseAccFileUnlocked();
                _accFileWriter = sw;
                _accFileName = path;
                _accWriter = sw;
            }
        }

        public void ReopenFiles()
        {
            lock (_lock)
            {
                if (!string.IsNullOrEmpty(_logFileName))
                {
                    try
                    {
                        StreamWriter sw = new StreamWriter(
                            new FileStream(_logFileName, FileMode.Append, FileAccess.Write, FileShare.ReadWrite),
                            Encoding.UTF8);
                        sw.AutoFlush = true;
                        CloseLogFileUnlocked();
                        _logFileWriter = sw;
                        _outWriter = sw;
                    }
                    catch { }
                }
                if (!string.IsNullOrEmpty(_accFileName))
                {
                    try
                    {
                        StreamWriter sw = new StreamWriter(
                            new FileStream(_accFileName, FileMode.Append, FileAccess.Write, FileShare.ReadWrite),
                            Encoding.UTF8);
                        sw.AutoFlush = true;
                        CloseAccFileUnlocked();
                        _accFileWriter = sw;
                        _accWriter = sw;
                    }
                    catch { }
                }
            }
        }

        public void EnableEventLog(string sourceName, int syslogLevel)
        {
            lock (_lock)
            {
                _syslogLevel = syslogLevel;
                if (syslogLevel > 1)
                {
                    _outWriter = Console.Out;
                    return;
                }
                if (string.IsNullOrEmpty(sourceName)) sourceName = "Stone";
                try
                {
                    if (!EventLog.SourceExists(sourceName))
                    {
                        EventLog.CreateEventSource(sourceName, "Application");
                    }
                    _eventLog = new EventLog("Application", ".", sourceName);
                }
                catch
                {
                    // Lack of admin privileges to register EventLog source; fall back gracefully
                    _eventLog = null;
                }
            }
        }

        private static string FormatStoneTime(DateTime now)
        {
            string m = Months[now.Month - 1];
            return string.Format(
                CultureInfo.InvariantCulture,
                "{0} {1,2} {2:D2}:{3:D2}:{4:D2} ",
                m, now.Day, now.Hour, now.Minute, now.Second);
        }

        /// <summary>
        /// 例外チェーン（InnerException）と Win32/Schannel エラーコード (0x...) を1行に連結する。
        /// SSPI のエラー詳細を見落とさずにログ出力するために使用する。
        /// </summary>
        public static string FormatException(Exception ex)
        {
            if (ex == null) return string.Empty;
            StringBuilder sb = new StringBuilder();
            Exception cur = ex;
            int depth = 0;
            while (cur != null && depth < 8)
            {
                if (depth > 0) sb.Append(" -> ");
                sb.Append(cur.Message);
                System.ComponentModel.Win32Exception w32 = cur as System.ComponentModel.Win32Exception;
                if (w32 != null)
                {
                    sb.AppendFormat(CultureInfo.InvariantCulture, " (0x{0:X8})", w32.NativeErrorCode);
                }
                cur = cur.InnerException;
                depth++;
            }
            return sb.ToString();
        }

        public void Message(int pri, string format, params object[] args)
        {
            string msg = (args != null && args.Length > 0)
                ? string.Format(CultureInfo.InvariantCulture, format, args)
                : format;

            lock (_lock)
            {
                if (_eventLog != null && _syslogLevel == 1)
                {
                    try
                    {
                        EventLogEntryType et = EventLogEntryType.Information;
                        if (pri <= StoneConstants.LogErr) et = EventLogEntryType.Error;
                        else if (pri == StoneConstants.LogWarning) et = EventLogEntryType.Warning;
                        _eventLog.WriteEntry(msg, et);
                    }
                    catch { }
                    if (_logFileWriter == null) return;
                }

                if (_outWriter == null) return;

                try
                {
                    if (_syslogLevel > 1)
                    {
                        _outWriter.WriteLine(msg);
                    }
                    else
                    {
                        _outWriter.WriteLine(FormatStoneTime(DateTime.Now) + msg);
                    }
                }
                catch { }
            }
        }

        public void Account(int stonePort, int stoneId, string fromDisplay, string fromIp)
        {
            lock (_lock)
            {
                if (_accWriter == null) return;
                try
                {
                    string ts = FormatStoneTime(DateTime.Now);
                    _accWriter.WriteLine(string.Format(
                        CultureInfo.InvariantCulture,
                        "{0}{1}[{2}] {3}[{4}]",
                        ts, stonePort, stoneId, fromDisplay, fromIp));
                }
                catch { }
            }
        }

        /// <summary>
        /// stone.c の packet_dump() 互換形式でパケット内容を ASCII / HEX ダンプする。
        /// mode=1: 表示可能文字を 'c 形式、mode=2: 行単位 ASCII + 非表示 &lt;xx&gt;、mode&gt;=3: 8バイト HEX+ASCII。
        /// </summary>
        public void PacketDump(string head, byte[] data, int offset, int len, int mode)
        {
            mode &= 0xF;
            if (mode == 0 || data == null || len <= 0) return;
            int k = 0;
            for (int i = 0; i < len; )
            {
                int nb = 8;
                StringBuilder sb = new StringBuilder(128);
                int j = 0;
                if (mode <= 2)
                {
                    nb = 16;
                    sb.Append(' ');
                    for (j = 0; k <= j / 10 && i + j < len && sb.Length < StoneConstants.LongStrMax - 10; j++)
                    {
                        byte b = data[offset + i + j];
                        if (b >= (byte)' ' && b <= (byte)'~')
                        {
                            sb.Append((char)b);
                        }
                        else
                        {
                            sb.AppendFormat(CultureInfo.InvariantCulture, "<{0:x2}>", b);
                            if (b == (byte)'\n')
                            {
                                k = 0;
                                j++;
                                break;
                            }
                            if (b != (byte)'\t' && b != (byte)'\r' && b != 0x1b)
                            {
                                k++;
                            }
                        }
                    }
                }
                if (k > j / 10 || nb < 16)
                {
                    sb.Length = 0;
                    for (j = 0; j < nb && i + j < len; j++)
                    {
                        byte b = data[offset + i + j];
                        if (mode == 1 && b >= (byte)' ' && b <= (byte)'~')
                        {
                            sb.Append(" '");
                            sb.Append((char)b);
                        }
                        else
                        {
                            sb.AppendFormat(CultureInfo.InvariantCulture, " {0:x2}", b);
                            if (b == (byte)'\n') k = 0;
                            else k++;
                        }
                    }
                    if (nb < 16)
                    {
                        while (sb.Length < nb * 3 + 2) sb.Append(' ');
                        for (int idx = 0; idx < j; idx++)
                        {
                            byte b = data[offset + i + idx];
                            if (b >= (byte)' ' && b <= (byte)'~') sb.Append((char)b);
                            else sb.Append('.');
                        }
                    }
                }
                if (j == 0) j = 1;
                Message(StoneConstants.LogDebug, "{0}{1}", head, sb.ToString());
                i += j;
            }
        }

        private void CloseLogFileUnlocked()
        {
            if (_logFileWriter != null)
            {
                try { _logFileWriter.Dispose(); } catch { }
                _logFileWriter = null;
            }
        }

        private void CloseAccFileUnlocked()
        {
            if (_accFileWriter != null)
            {
                try { _accFileWriter.Dispose(); } catch { }
                _accFileWriter = null;
            }
        }

        public void Dispose()
        {
            lock (_lock)
            {
                CloseLogFileUnlocked();
                CloseAccFileUnlocked();
                if (_eventLog != null)
                {
                    try { _eventLog.Dispose(); } catch { }
                    _eventLog = null;
                }
            }
        }
    }
}
