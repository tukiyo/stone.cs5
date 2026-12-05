// =============================================================================
// UdpRelay.cs
// UDP→UDP 中継および UDP→TCP 2バイトビッグエンディアン長フレーム中継の実装。
// - 一時的な UDP 受信エラーでもリスナーを停止せず継続稼働する（stone.c recvUDP 準拠）
// - バックグラウンド回収スレッドにより無通信セッションを定期解放し長期稼働時のリークを防止
// - セッション数が -u (OriginMax) を超えた場合は最も古いセッション (LRU) を自動破棄
// =============================================================================
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace StoneDotNet
{
    public sealed partial class StoneServer
    {
        /// <summary>
        /// UDP リスナーのエントリポイント。宛先も UDP なら UDP→UDP、TCP なら UDP→TCP フレーム中継へ分岐する。
        /// </summary>
        private void ServeUdp(Stone st)
        {
            if ((st.Proto & ProtoFlags.UdpD) != 0)
            {
                ServeUdpToUdp(st);
            }
            else
            {
                ServeUdpToTcp(st);
            }
        }

        private void ServeUdpToUdp(Stone st)
        {
            // Background idle origin reaper (60s CONN_TIMEOUT)
            ManualResetEvent localDone = new ManualResetEvent(false);
            Thread reaper = new Thread(delegate()
            {
                while (!localDone.WaitOne(10000) && !_stopped)
                {
                    long cutoff = DateTime.UtcNow.AddMilliseconds(-StoneConstants.ConnTimeoutMs).Ticks;
                    lock (st.UdpLock)
                    {
                        List<string> expired = new List<string>();
                        foreach (KeyValuePair<string, UdpOrigin> kv in st.UdpOrigins)
                        {
                            if (Interlocked.Read(ref kv.Value.LastUsedTicks) < cutoff)
                            {
                                expired.Add(kv.Key);
                            }
                        }
                        for (int i = 0; i < expired.Count; i++)
                        {
                            UdpOrigin orig = st.UdpOrigins[expired[i]];
                            Interlocked.Exchange(ref orig.Closed, 1);
                            if (orig.PeerSocket != null) { try { orig.PeerSocket.Close(); } catch { } }
                            st.UdpOrigins.Remove(expired[i]);
                            Interlocked.Decrement(ref Stats.ActiveOrigins);
                        }
                    }
                }
            });
            reaper.IsBackground = true;
            reaper.Start();

            try
            {
                byte[] buf = new byte[65535];
                int backoffMs = 0;
                while (!_stopped)
                {
                    EndPoint remoteEp = new IPEndPoint(
                        (st.Proto & ProtoFlags.V6S) != 0 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                    int n;
                    try
                    {
                        n = st.UdpSocket.ReceiveFrom(buf, 0, buf.Length, SocketFlags.None, ref remoteEp);
                        backoffMs = 0;
                    }
                    catch (ObjectDisposedException)
                    {
                        return;
                    }
                    catch (SocketException sex)
                    {
                        if (_stopped || sex.SocketErrorCode == SocketError.Interrupted || sex.SocketErrorCode == SocketError.OperationAborted)
                        {
                            return;
                        }
                        backoffMs = (backoffMs == 0) ? 20 : Math.Min(backoffMs * 2, 1000);
                        Logger.Message(StoneConstants.LogErr, "stone {0}: UDP read error (continuing): {1}", st.ID, sex.Message);
                        if (_stopEvent.WaitOne(backoffMs)) return;
                        continue;
                    }
                    catch (Exception ex)
                    {
                        if (_stopped) return;
                        backoffMs = (backoffMs == 0) ? 20 : Math.Min(backoffMs * 2, 1000);
                        Logger.Message(StoneConstants.LogErr, "stone {0}: UDP read error (continuing): {1}", st.ID, ex.Message);
                        if (_stopEvent.WaitOne(backoffMs)) return;
                        continue;
                    }

                    IPEndPoint from = remoteEp as IPEndPoint;
                    if (from == null) continue;

                    XHost xh = AclSupport.CheckXHost(st.XHosts, from.Address, _defaultAllow);
                    if (xh == null)
                    {
                        if (DebugLevel() > 4) Logger.Message(StoneConstants.LogDebug, "{0} UDP: recvfrom denied {1}", st.ID, from.ToString());
                        continue;
                    }

                    UdpOrigin orig;
                    try
                    {
                        orig = GetOrCreateUdpOrigin(st, from, xh);
                    }
                    catch (Exception ex)
                    {
                        Logger.Message(StoneConstants.LogErr, "stone {0}: UDP origin error: {1}", st.ID, ex.Message);
                        continue;
                    }

                    Interlocked.Exchange(ref orig.LastUsedTicks, DateTime.UtcNow.Ticks);
                    try
                    {
                        orig.PeerSocket.Send(buf, 0, n, SocketFlags.None);
                        Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
                        if ((xh.Mode & 0xF) > 0)
                        {
                            Logger.PacketDump(st.ID + " UDP>:", buf, 0, n, xh.Mode);
                        }
                    }
                    catch (Exception ex)
                    {
                        Logger.Message(StoneConstants.LogErr, "{0} UDP>: sendto failed to {1}: {2}", st.ID, orig.DstEndPoint, ex.Message);
                    }
                }
            }
            finally
            {
                localDone.Set();
                localDone.Close();
            }
        }

        private UdpOrigin GetOrCreateUdpOrigin(Stone st, IPEndPoint from, XHost xh)
        {
            string key = from.ToString();
            lock (st.UdpLock)
            {
                UdpOrigin existing;
                if (st.UdpOrigins.TryGetValue(key, out existing) && Interlocked.CompareExchange(ref existing.Closed, 0, 0) == 0)
                {
                    existing.XHost = xh;
                    return existing;
                }

                // Evict oldest origin if at capacity (-u OriginMax)
                if (st.UdpOrigins.Count >= Cfg.OriginMax)
                {
                    string oldestKey = null;
                    long oldestTicks = long.MaxValue;
                    foreach (KeyValuePair<string, UdpOrigin> kv in st.UdpOrigins)
                    {
                        long ts = Interlocked.Read(ref kv.Value.LastUsedTicks);
                        if (ts < oldestTicks)
                        {
                            oldestTicks = ts;
                            oldestKey = kv.Key;
                        }
                    }
                    if (oldestKey != null)
                    {
                        UdpOrigin old = st.UdpOrigins[oldestKey];
                        Interlocked.Exchange(ref old.Closed, 1);
                        if (old.PeerSocket != null) { try { old.PeerSocket.Close(); } catch { } }
                        st.UdpOrigins.Remove(oldestKey);
                        Interlocked.Decrement(ref Stats.ActiveOrigins);
                    }
                }
            }

            DestAddr dstAddr = HealthAndLB.SelectDestination(st, null, Logger, DebugLevel());
            Socket peerSock = new Socket(dstAddr.Family, SocketType.Dgram, ProtocolType.Udp);
            DisableUdpConnReset(peerSock);
            if (st.From != null && st.From.Family == dstAddr.Family)
            {
                peerSock.Bind(st.From.ToEndPoint());
            }
            IPEndPoint dstEp = dstAddr.ToEndPoint();
            peerSock.Connect(dstEp);
            peerSock.ReceiveTimeout = StoneConstants.ConnTimeoutMs;

            UdpOrigin orig = new UdpOrigin();
            orig.Stone = st;
            orig.From = from;
            orig.PeerSocket = peerSock;
            orig.DstEndPoint = dstEp;
            orig.XHost = xh;
            orig.LastUsedTicks = DateTime.UtcNow.Ticks;

            lock (st.UdpLock)
            {
                st.UdpOrigins[key] = orig;
                Interlocked.Increment(ref Stats.ActiveOrigins);
            }

            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                try
                {
                    byte[] rbuf = new byte[65535];
                    while (!_stopped && Interlocked.CompareExchange(ref orig.Closed, 0, 0) == 0)
                    {
                        int rn = peerSock.Receive(rbuf, 0, rbuf.Length, SocketFlags.None);
                        if (rn <= 0) break;
                        Interlocked.Exchange(ref orig.LastUsedTicks, DateTime.UtcNow.Ticks);
                        st.UdpSocket.SendTo(rbuf, 0, rn, SocketFlags.None, orig.From);
                        Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
                        if (orig.XHost != null && (orig.XHost.Mode & 0xF) > 0)
                        {
                            Logger.PacketDump(st.ID + " UDP<:", rbuf, 0, rn, orig.XHost.Mode);
                        }
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref orig.Closed, 1);
                    try { peerSock.Close(); } catch { }
                    lock (st.UdpLock)
                    {
                        UdpOrigin cur;
                        if (st.UdpOrigins.TryGetValue(key, out cur) && cur == orig)
                        {
                            st.UdpOrigins.Remove(key);
                            Interlocked.Decrement(ref Stats.ActiveOrigins);
                        }
                    }
                }
            });

            return orig;
        }

        private void ServeUdpToTcp(Stone st)
        {
            ManualResetEvent localDone = new ManualResetEvent(false);
            Thread reaper = new Thread(delegate()
            {
                int idleSec = (st.TimeoutSec > 0) ? st.TimeoutSec : 60;
                while (!localDone.WaitOne(10000) && !_stopped)
                {
                    long cutoff = DateTime.UtcNow.AddSeconds(-idleSec).Ticks;
                    lock (st.UdpTcpLock)
                    {
                        List<string> expired = new List<string>();
                        foreach (KeyValuePair<string, UdpTcpSession> kv in st.UdpTcpSessions)
                        {
                            if (Interlocked.Read(ref kv.Value.LastUsedTicks) < cutoff)
                            {
                                expired.Add(kv.Key);
                            }
                        }
                        for (int i = 0; i < expired.Count; i++)
                        {
                            UdpTcpSession sess = st.UdpTcpSessions[expired[i]];
                            Interlocked.Exchange(ref sess.Closed, 1);
                            SafeClose(sess.TcpStream, sess.TcpSocket);
                            st.UdpTcpSessions.Remove(expired[i]);
                        }
                    }
                }
            });
            reaper.IsBackground = true;
            reaper.Start();

            try
            {
                byte[] buf = new byte[65535];
                int backoffMs = 0;
                while (!_stopped)
                {
                    EndPoint remoteEp = new IPEndPoint(
                        (st.Proto & ProtoFlags.V6S) != 0 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                    int n;
                    try
                    {
                        n = st.UdpSocket.ReceiveFrom(buf, 0, buf.Length, SocketFlags.None, ref remoteEp);
                        backoffMs = 0;
                    }
                    catch (ObjectDisposedException)
                    {
                        return;
                    }
                    catch (SocketException sex)
                    {
                        if (_stopped || sex.SocketErrorCode == SocketError.Interrupted || sex.SocketErrorCode == SocketError.OperationAborted)
                        {
                            return;
                        }
                        backoffMs = (backoffMs == 0) ? 20 : Math.Min(backoffMs * 2, 1000);
                        Logger.Message(StoneConstants.LogErr, "stone {0}: UDP->TCP read error (continuing): {1}", st.ID, sex.Message);
                        if (_stopEvent.WaitOne(backoffMs)) return;
                        continue;
                    }
                    catch (Exception ex)
                    {
                        if (_stopped) return;
                        backoffMs = (backoffMs == 0) ? 20 : Math.Min(backoffMs * 2, 1000);
                        Logger.Message(StoneConstants.LogErr, "stone {0}: UDP->TCP read error (continuing): {1}", st.ID, ex.Message);
                        if (_stopEvent.WaitOne(backoffMs)) return;
                        continue;
                    }

                    IPEndPoint from = remoteEp as IPEndPoint;
                    if (from == null) continue;
                    XHost xh = AclSupport.CheckXHost(st.XHosts, from.Address, _defaultAllow);
                    if (xh == null) continue;

                    UdpTcpSession sess;
                    try
                    {
                        sess = GetOrCreateUdpTcpSession(st, from, xh);
                    }
                    catch (Exception ex)
                    {
                        Logger.Message(StoneConstants.LogErr, "stone {0}: UDP->TCP connect error: {1}", st.ID, ex.Message);
                        continue;
                    }

                    Interlocked.Exchange(ref sess.LastUsedTicks, DateTime.UtcNow.Ticks);
                    byte[] frame = new byte[StoneConstants.UdpHeadLen + n];
                    frame[0] = (byte)((n >> 8) & 0xFF);
                    frame[1] = (byte)(n & 0xFF);
                    Buffer.BlockCopy(buf, 0, frame, StoneConstants.UdpHeadLen, n);

                    try
                    {
                        lock (sess.WriteLock)
                        {
                            ApplyStreamTimeouts(sess.TcpStream, st.TimeoutSec);
                            sess.TcpStream.Write(frame, 0, frame.Length);
                        }
                        Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
                        if ((xh.Mode & 0xF) > 0) Logger.PacketDump(st.ID + " UDP>TCP:", buf, 0, n, xh.Mode);
                    }
                    catch
                    {
                        Interlocked.Exchange(ref sess.Closed, 1);
                        SafeClose(sess.TcpStream, sess.TcpSocket);
                    }
                }
            }
            finally
            {
                localDone.Set();
                localDone.Close();
            }
        }

        private UdpTcpSession GetOrCreateUdpTcpSession(Stone st, IPEndPoint from, XHost xh)
        {
            string key = from.ToString();
            lock (st.UdpTcpLock)
            {
                UdpTcpSession existing;
                if (st.UdpTcpSessions.TryGetValue(key, out existing) && Interlocked.CompareExchange(ref existing.Closed, 0, 0) == 0)
                {
                    return existing;
                }
            }

            DestAddr dstAddr = HealthAndLB.SelectDestination(st, null, Logger, DebugLevel());
            Socket rawSock = DialTcp(st, dstAddr);
            Stream tcpStream;
            if ((st.Proto & ProtoFlags.SslD) != 0)
            {
                CertMatchInfo ignored;
                tcpStream = DialTls(rawSock, st.SslClient, st.DestHost, out ignored);
            }
            else
            {
                tcpStream = new NetworkStream(rawSock, false);
            }
            ApplyStreamTimeouts(tcpStream, st.TimeoutSec);

            UdpTcpSession sess = new UdpTcpSession();
            sess.Stone = st;
            sess.From = from;
            sess.TcpSocket = rawSock;
            sess.TcpStream = tcpStream;
            sess.XHost = xh;
            sess.LastUsedTicks = DateTime.UtcNow.Ticks;

            lock (st.UdpTcpLock)
            {
                st.UdpTcpSessions[key] = sess;
            }

            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                try
                {
                    byte[] hdr = new byte[StoneConstants.UdpHeadLen];
                    while (!_stopped && Interlocked.CompareExchange(ref sess.Closed, 0, 0) == 0)
                    {
                        ApplyStreamTimeouts(tcpStream, st.TimeoutSec);
                        if (!ReadFull(tcpStream, hdr, 0, StoneConstants.UdpHeadLen)) break;
                        int pktLen = (hdr[0] << 8) | hdr[1];
                        byte[] payload = new byte[pktLen];
                        if (pktLen > 0 && !ReadFull(tcpStream, payload, 0, pktLen)) break;
                        st.UdpSocket.SendTo(payload, 0, pktLen, SocketFlags.None, sess.From);
                        Interlocked.Exchange(ref sess.LastUsedTicks, DateTime.UtcNow.Ticks);
                        Interlocked.Exchange(ref Stats.LastReadWriteUnix, StoneStats.UnixNow());
                        if (sess.XHost != null && (sess.XHost.Mode & 0xF) > 0)
                        {
                            Logger.PacketDump(st.ID + " UDP<TCP:", payload, 0, pktLen, sess.XHost.Mode);
                        }
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref sess.Closed, 1);
                    SafeClose(tcpStream, rawSock);
                    lock (st.UdpTcpLock)
                    {
                        UdpTcpSession cur;
                        if (st.UdpTcpSessions.TryGetValue(key, out cur) && cur == sess)
                        {
                            st.UdpTcpSessions.Remove(key);
                        }
                    }
                }
            });

            return sess;
        }
    }
}
