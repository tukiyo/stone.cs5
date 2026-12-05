// =============================================================================
// Commands.cs
// stone の管理・診断用ビルトインサーバーの実装：
// - health サーバー: HELO / STAT / FREE / CLOCK / CVS_ID / CONFIG / STONE / LIMIT / QUIT / HTTP(GET/POST/HEAD)
// - identd サーバー: RFC 1413 照会に対してアクティブ中継接続を逆引きし "USERID : STONE : <port>" を応答
// =============================================================================
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace StoneDotNet
{
    public sealed partial class StoneServer
    {
        /// <summary>
        /// health モードのコマンド処理ループ。正常時は 2xx、閾値超過や不正コマンド時は 5xx を返す。
        /// CLOCK や LIMIT の時刻計算は 64bit long を用いるため 2038年以降も正確。
        /// </summary>
        private void HandleHealthConn(Stone st, Stream stream)
        {
            ByteLineReader br = new ByteLineReader(stream, StoneConstants.BufMax);
            Func<string, bool> writeOut = delegate(string msg)
            {
                try
                {
                    byte[] data = Encoding.ASCII.GetBytes(msg);
                    if ((st.Proto & ProtoFlags.BaseS) != 0)
                    {
                        data = StoneBase64.Encode(data, 0, data.Length);
                    }
                    ApplyStreamTimeouts(stream, st.TimeoutSec);
                    stream.Write(data, 0, data.Length);
                    stream.Flush();
                    return true;
                }
                catch
                {
                    return false;
                }
            };

            while (!_stopped)
            {
                ApplyStreamTimeouts(stream, st.TimeoutSec);
                string rawLine = br.ReadLineRaw();
                if (rawLine == null) return;
                string line = rawLine.TrimEnd('\r', '\n');
                string cmd, parm;
                SplitCommand(line, out cmd, out parm);
                string up = cmd.ToUpperInvariant();

                if (up == "HELO")
                {
                    string resp = string.Format(
                        "250 stone:{0} debug={1} stone={2} pair={3} trash=0 conn={4} origin={5}\r\n",
                        StoneConstants.Version, DebugLevel(), Cfg.Stones.Count,
                        Interlocked.Read(ref Stats.ActivePairs),
                        Interlocked.Read(ref Stats.ActiveConns),
                        Interlocked.Read(ref Stats.ActiveOrigins));
                    if (!writeOut(resp)) return;
                }
                else if (up == "STAT")
                {
                    string resp = string.Format(
                        "250 stone:{0} debug={1} async={2} mutex=0\r\n",
                        StoneConstants.Version, DebugLevel(),
                        Interlocked.Read(ref Stats.AsyncCount));
                    if (!writeOut(resp)) return;
                }
                else if (up == "FREE")
                {
                    string resp = string.Format(
                        "250 stone:{0} debug={1} fpair=0 nfexbuf=0 nfexbot=0 nfpktbuf=0\r\n",
                        StoneConstants.Version, DebugLevel());
                    if (!writeOut(resp)) return;
                }
                else if (up == "CLOCK")
                {
                    long now = StoneStats.UnixNow();
                    long est = now - Interlocked.Read(ref Stats.LastEstablishedUnix);
                    long rw = now - Interlocked.Read(ref Stats.LastReadWriteUnix);
                    string resp = string.Format(
                        "250 stone:{0} debug={1} now={2} established={3} readwrite={4}\r\n",
                        StoneConstants.Version, DebugLevel(), now, est, rw);
                    if (!writeOut(resp)) return;
                }
                else if (up == "CVS_ID")
                {
                    if (!writeOut(string.Format("200 stone {0} {1}\r\n", StoneConstants.Version, StoneConstants.CvsId))) return;
                }
                else if (up == "CONFIG")
                {
                    if (Cfg.ConfigArgs == null || Cfg.ConfigArgs.Count <= 1)
                    {
                        if (!writeOut("200 \r\n")) return;
                    }
                    else
                    {
                        for (int idx = 1; idx < Cfg.ConfigArgs.Count; idx++)
                        {
                            char sep = (idx == Cfg.ConfigArgs.Count - 1) ? ' ' : '-';
                            if (!writeOut("200" + sep + Cfg.ConfigArgs[idx] + "\n")) return;
                        }
                    }
                }
                else if (up == "STONE")
                {
                    for (int idx = 0; idx < Cfg.Stones.Count; idx++)
                    {
                        char sep = (idx == Cfg.Stones.Count - 1) ? ' ' : '-';
                        if (!writeOut("200" + sep + ConfigParser.StoneSummary(Cfg.Stones[idx]) + "\n")) return;
                    }
                }
                else if (up == "LIMIT")
                {
                    string sub, arg;
                    SplitCommand(parm, out sub, out arg);
                    int limitVal;
                    if (!int.TryParse(arg.Trim(), out limitVal))
                    {
                        if (!writeOut("500 Illegal LIMIT\r\n")) return;
                        continue;
                    }
                    long now = StoneStats.UnixNow();
                    long actual = 0;
                    string label = null;
                    string subUp = sub.ToUpperInvariant();
                    if (subUp == "PAIR") { actual = Interlocked.Read(ref Stats.ActivePairs); label = "pair"; }
                    else if (subUp == "CONN") { actual = Interlocked.Read(ref Stats.ActiveConns); label = "conn"; }
                    else if (subUp == "ESTABLISHED") { actual = now - Interlocked.Read(ref Stats.LastEstablishedUnix); label = "established"; }
                    else if (subUp == "READWRITE") { actual = now - Interlocked.Read(ref Stats.LastReadWriteUnix); label = "readwrite"; }
                    else if (subUp == "ASYNC") { actual = Interlocked.Read(ref Stats.AsyncCount); label = "async"; }

                    if (label == null)
                    {
                        if (!writeOut("500 Illegal LIMIT\r\n")) return;
                        continue;
                    }
                    if (actual < limitVal)
                    {
                        if (!writeOut(string.Format("200 {0}={1} is less than {2}\r\n", label, actual, limitVal))) return;
                    }
                    else
                    {
                        if (!writeOut(string.Format("500 {0}={1} is not less than {2}\r\n", label, actual, limitVal))) return;
                    }
                }
                else if (up == "QUIT")
                {
                    return;
                }
                else if (up == "GET" || up == "POST" || up == "HEAD")
                {
                    string hostVal = string.Empty;
                    while (true)
                    {
                        string hline = br.ReadLineRaw();
                        if (hline == null) break;
                        string ht = hline.TrimEnd('\r', '\n');
                        if (ht.Length == 0) break;
                        if (ht.StartsWith("HOST:", StringComparison.OrdinalIgnoreCase))
                        {
                            hostVal = ht.Substring(5).Trim() + " ";
                        }
                    }
                    if (!string.IsNullOrEmpty(parm))
                    {
                        Logger.Message(StoneConstants.LogInfo, "{0}{1} {2}", hostVal, up, parm);
                    }
                    if (!writeOut("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")) return;
                }
                else
                {
                    if (!string.IsNullOrEmpty(line))
                    {
                        Logger.Message(StoneConstants.LogErr, "Unknown health command: {0}", line);
                    }
                    return;
                }
            }
        }

        /// <summary>
        /// identd モードの RFC 1413 クエリ処理。照会元 IP とポート組から中継中セッションを特定する。
        /// </summary>
        private void HandleIdentdConn(Stone st, Socket rawClient, Stream stream)
        {
            ByteLineReader br = new ByteLineReader(stream, StoneConstants.BufMax);
            IPEndPoint peerEp = rawClient.RemoteEndPoint as IPEndPoint;
            IPAddress peerIp = (peerEp != null) ? peerEp.Address : null;

            while (!_stopped)
            {
                ApplyStreamTimeouts(stream, st.TimeoutSec);
                string rawLine = br.ReadLineRaw();
                if (rawLine == null) return;
                string line = rawLine.Trim();
                if (string.Equals(line, "QUIT", StringComparison.OrdinalIgnoreCase)) return;

                string[] parts = line.Split(',');
                if (parts.Length != 2) return;
                int cport, sport;
                if (!int.TryParse(parts[0].Trim(), out cport) || !int.TryParse(parts[1].Trim(), out sport) || peerIp == null)
                {
                    return;
                }

                string mesg = "ERROR : NO-USER";
                Stone matched = LookupIdentd(cport, peerIp, sport);
                if (matched != null)
                {
                    mesg = "USERID : STONE : " + matched.ListenPort.ToString();
                }
                if (DebugLevel() > 2)
                {
                    Logger.Message(StoneConstants.LogDebug, "identd {0} {1}:{2} {3}", cport, peerIp, sport, mesg);
                }
                byte[] outBytes = Encoding.ASCII.GetBytes(string.Format("{0} , {1} : {2}\r\n", cport, sport, mesg));
                ApplyStreamTimeouts(stream, st.TimeoutSec);
                stream.Write(outBytes, 0, outBytes.Length);
                stream.Flush();
            }
        }
    }
}
