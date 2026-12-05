// =============================================================================
// HealthAndLB.cs
// -s チャットヘルスチェック、-b マスター／バックアップ監視スレッド、
// および -B ロードバランシング／SSL lb<n>=<m>／遅延 DNS 再解決による宛先選択処理。
// 期限管理は DateTime.UtcNow (64bit) を使用し 2038年問題・49.7日問題の影響を受けない。
// =============================================================================
using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace StoneDotNet
{
    /// <summary>
    /// バックエンドの死活監視・フェイルオーバー・ロードバランシング宛先選択を提供する。
    /// </summary>
    public static class HealthAndLB
    {
        public static BackupRule FindBackup(List<BackupRule> backups, DestAddr addr)
        {
            if (backups == null || addr == null) return null;
            for (int i = 0; i < backups.Count; i++)
            {
                if (backups[i].Master.SameTarget(addr)) return backups[i];
            }
            return null;
        }

        public static LBSet FindLBSet(List<LBSet> sets, DestAddr addr)
        {
            if (sets == null || addr == null) return null;
            for (int i = 0; i < sets.Count; i++)
            {
                if (sets[i].Dsts.Count > 0 && sets[i].Dsts[0].SameTarget(addr)) return sets[i];
            }
            return null;
        }

        /// <summary>
        /// 指定宛先へ TCP 接続し、-s で定義された送受信チャットスクリプトを実行して死活判定する。
        /// </summary>
        public static bool RunHealthCheck(DestAddr addr, int timeoutSec, List<ChatStep> chat, StoneLogger logger, int debug)
        {
            int timeoutMs = (timeoutSec > 0 ? timeoutSec : 5) * 1000;
            Socket sock = null;
            try
            {
                sock = new Socket(addr.Family, SocketType.Stream, ProtocolType.Tcp);
                sock.SendTimeout = timeoutMs;
                sock.ReceiveTimeout = timeoutMs;

                IAsyncResult ar = sock.BeginConnect(addr.ToEndPoint(), null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false))
                {
                    if (debug > 8 && logger != null) logger.Message(StoneConstants.LogDebug, "health check: {0} timeout", addr.ToString());
                    return false;
                }
                sock.EndConnect(ar);

                if (chat != null)
                {
                    byte[] tmp = new byte[StoneConstants.BufMax / 2];
                    for (int i = 0; i < chat.Count; i++)
                    {
                        ChatStep step = chat[i];
                        if (step.Send != null && step.Send.Length > 0)
                        {
                            sock.Send(step.Send, 0, step.Send.Length, SocketFlags.None);
                        }
                        StringBuilder accum = new StringBuilder();
                        bool matched = false;
                        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
                        while (DateTime.UtcNow < deadline)
                        {
                            int n = sock.Receive(tmp, 0, tmp.Length, SocketFlags.None);
                            if (n <= 0) break;
                            accum.Append(Encoding.GetEncoding("ISO-8859-1").GetString(tmp, 0, n));
                            if (step.Expect.IsMatch(accum.ToString()))
                            {
                                matched = true;
                                break;
                            }
                            if (accum.Length > StoneConstants.BufMax / 2)
                            {
                                accum.Remove(0, accum.Length - StoneConstants.BufMax / 2);
                            }
                        }
                        if (!matched) return false;
                    }
                }
                return true;
            }
            catch (Exception ex)
            {
                if (logger != null)
                {
                    logger.Message(StoneConstants.LogErr, "health check: {0} err={1}", addr.ToString(), ex.Message);
                }
                return false;
            }
            finally
            {
                if (sock != null)
                {
                    try { sock.Shutdown(SocketShutdown.Both); } catch { }
                    try { sock.Close(); } catch { }
                }
            }
        }

        public static Thread StartBackupMonitor(
            List<BackupRule> backups, StoneStats stats, StoneLogger logger,
            Func<int> debugGetter, ManualResetEvent stopEvent)
        {
            if (backups == null || backups.Count == 0) return null;
            Thread t = new Thread(delegate()
            {
                while (!stopEvent.WaitOne(1000))
                {
                    DateTime now = DateTime.UtcNow;
                    for (int i = 0; i < backups.Count; i++)
                    {
                        BackupRule rule = backups[i];
                        if (!rule.TryBeginCheck(now)) continue;
                        BackupRule captured = rule;
                        ThreadPool.QueueUserWorkItem(delegate(object state)
                        {
                            Interlocked.Increment(ref stats.AsyncCount);
                            try
                            {
                                int dbg = (debugGetter != null) ? debugGetter() : 0;
                                bool ok = RunHealthCheck(captured.Check, captured.IntervalSec, captured.Chat, logger, dbg);
                                bool prevUnhealthy = captured.EndCheck(ok);
                                if (ok)
                                {
                                    if (logger != null && (dbg > 3 || (prevUnhealthy && dbg > 1)))
                                    {
                                        logger.Message(StoneConstants.LogDebug, "health check {0} success", captured.Check.ToString());
                                    }
                                }
                                else
                                {
                                    if (logger != null && (dbg > 3 || (!prevUnhealthy && dbg > 0)))
                                    {
                                        logger.Message(StoneConstants.LogDebug, "health check {0} fail", captured.Check.ToString());
                                    }
                                }
                            }
                            catch (Exception ex)
                            {
                                captured.EndCheck(false);
                                if (logger != null) logger.Message(StoneConstants.LogErr, "health check exception: {0}", ex.Message);
                            }
                            finally
                            {
                                Interlocked.Decrement(ref stats.AsyncCount);
                            }
                        });
                    }
                }
            });
            t.IsBackground = true;
            t.Name = "StoneBackupMonitor";
            t.Start();
            return t;
        }

        /// <summary>
        /// Stone への接続時に転送先アドレスを決定する。
        /// 優先順: (1) 未解決ホストの遅延 DNS 再解決 → (2) SSL lb&lt;n&gt;=&lt;m&gt; 固定分散 →
        /// (3) -B ラウンドロビン（異常バックアップをスキップ）→ (4) -b 異常時はバックアップ宛先へ切替。
        /// </summary>
        public static DestAddr SelectDestination(Stone st, CertMatchInfo certInfo, StoneLogger logger, int debug)
        {
            List<DestAddr> dsts;
            lock (st.DstLock)
            {
                dsts = st.Dsts;
            }
            if (dsts.Count == 0)
            {
                // Deferred DNS resolution retry (matches stone.c stone_dsts)
                int fam = ((st.Proto & ProtoFlags.V6D) != 0) ? 6 : 4;
                DestAddr da = ConfigParser.ResolveHostPort(st.DestHost, st.DestServ, (st.Proto & ProtoFlags.UdpD) != 0, fam);
                lock (st.DstLock)
                {
                    if (st.Dsts.Count == 0) st.Dsts.Add(da);
                    dsts = st.Dsts;
                }
            }

            int offset = -1;
            if (st.SslServer != null && certInfo != null)
            {
                int lbIdx;
                if (TlsSupport.ComputeSSLBOffset(st.SslServer, certInfo, out lbIdx) && lbIdx < dsts.Count)
                {
                    offset = lbIdx;
                    if (debug > 2 && logger != null) logger.Message(StoneConstants.LogDebug, "stone {0}: SSL lb={1}", st.ID, offset);
                }
            }

            if (offset < 0 && dsts.Count > 1)
            {
                int n = dsts.Count;
                int start = (int)(st.NextRoundRobin() % n);
                offset = start;
                if (st.Backups != null && st.Backups.Count == n)
                {
                    for (int i = 0; i < n; i++)
                    {
                        int cand = (start + i) % n;
                        BackupRule b = st.Backups[cand];
                        if (b == null || !b.IsUnhealthy)
                        {
                            offset = cand;
                            break;
                        }
                        if (debug > 8 && logger != null)
                        {
                            logger.Message(StoneConstants.LogDebug, "stone {0}: ofs={1} is unhealthy, skipped", st.ID, cand);
                        }
                    }
                }
            }
            if (offset < 0) offset = 0;

            DestAddr chosen = dsts[offset];
            if (st.Backups != null && st.Backups.Count > offset && st.Backups[offset] != null)
            {
                BackupRule b = st.Backups[offset];
                b.MarkUsed(2);
                if (b.IsUnhealthy) return b.Backup;
            }
            return chosen;
        }
    }
}
