// =============================================================================
// Acl.cs
// ホストアクセス制御 (<xhost> / CIDR / ドットネットマスク / "!" 否定トグル / p<m>),
// HTTP プロキシ用ポート別 ACL (-x), および DNS 名前解決キャッシュ (-H) の実装。
// =============================================================================
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace StoneDotNet
{
    /// <summary>
    /// IPv4 / IPv6 / IPv4射影IPv6アドレスのアクセス許可・拒否判定ロジック（stone.c 準拠）。
    /// </summary>
    public static class AclSupport
    {
        /// <summary>
        /// &lt;xhost&gt;/&lt;ext&gt; のスラッシュ以降を解析する。
        /// プレフィックス長 (0..128), ドット表記ネットマスク, v4/v6, p&lt;m&gt; (ダンプモード) に対応。
        /// </summary>
        public static void ParseXHostExt(
            string host, string extStr, int family,
            out int mbits, out int mode, out int outFamily)
        {
            mbits = -1;
            mode = 0;
            outFamily = family;
            string[] parts = extStr.Split(',');
            for (int idx = 0; idx < parts.Length; idx++)
            {
                string part = parts[idx];
                if (string.IsNullOrEmpty(part))
                {
                    throw new ArgumentException("Unknown extension in " + host + "/" + extStr);
                }
                if (part == "v4")
                {
                    outFamily = 4;
                    continue;
                }
                if (part == "v6")
                {
                    outFamily = 6;
                    continue;
                }
                if (part[0] == 'p')
                {
                    if (part.Length == 1)
                    {
                        mode = 1;
                    }
                    else
                    {
                        int m;
                        if (!int.TryParse(part.Substring(1), out m))
                        {
                            throw new ArgumentException("Unknown extension " + part + " in " + host + "/" + extStr);
                        }
                        mode = m;
                    }
                    continue;
                }
                if (part.IndexOf('.') >= 0)
                {
                    IPAddress maskIp;
                    if (!IPAddress.TryParse(part, out maskIp) || maskIp.AddressFamily != AddressFamily.InterNetwork)
                    {
                        throw new ArgumentException("Invalid netmask " + part + " in " + host + "/" + extStr);
                    }
                    byte[] b = maskIp.GetAddressBytes();
                    uint maskVal = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                    int bits = 0;
                    uint tmp = maskVal;
                    while (bits < 32 && tmp != 0)
                    {
                        if ((tmp & 0x80000000u) == 0)
                        {
                            throw new ArgumentException("netmask by bits pattern is deprecated: " + host + "/" + part);
                        }
                        tmp <<= 1;
                        bits++;
                    }
                    outFamily = 4;
                    mbits = bits;
                    continue;
                }
                int num;
                if (!int.TryParse(part, out num) || num < 0 || num > 128)
                {
                    throw new ArgumentException("Unknown extension " + part + " in " + host + "/" + extStr);
                }
                mbits = num;
                if (mbits > 32) outFamily = 6;
            }
        }

        public static List<XHost> BuildXHosts(List<string> tokens, int defaultFamily, StoneLogger logger, string debugPrefix)
        {
            List<XHost> result = new List<XHost>();
            if (tokens == null || tokens.Count == 0) return result;

            bool allow = true;
            int family = defaultFamily;
            for (int i = 0; i < tokens.Count; i++)
            {
                string tok = tokens[i];
                if (tok == "!")
                {
                    XHost neg = new XHost();
                    neg.Negate = true;
                    neg.MBits = -1;
                    result.Add(neg);
                    allow = !allow;
                    continue;
                }
                string host = tok;
                int mbits = -1;
                int mode = 0;
                int curFamily = family;
                int slash = tok.IndexOf('/');
                if (slash >= 0)
                {
                    host = tok.Substring(0, slash);
                    string ext = tok.Substring(slash + 1);
                    ParseXHostExt(host, ext, curFamily, out mbits, out mode, out curFamily);
                    family = curFamily;
                }

                int resolvedFamily;
                IPAddress ip = ResolveHostIP(host, curFamily, out resolvedFamily);
                if (mbits < 0)
                {
                    mbits = (resolvedFamily == 4) ? 32 : 128;
                }

                XHost xh = new XHost();
                xh.IP = ip;
                xh.MBits = mbits;
                xh.Family = resolvedFamily;
                xh.Mode = mode;
                result.Add(xh);

                if (logger != null && !string.IsNullOrEmpty(debugPrefix))
                {
                    logger.Message(StoneConstants.LogDebug, "{0}{1}/{2} is {3}",
                        debugPrefix, ip.ToString(), mbits, allow ? "permitted" : "denied");
                }
            }
            return result;
        }

        public static IPAddress ResolveHostIP(string host, int family, out int resolvedFamily)
        {
            IPAddress parsed;
            if (IPAddress.TryParse(host, out parsed))
            {
                if (parsed.AddressFamily == AddressFamily.InterNetwork)
                {
                    resolvedFamily = 4;
                    return parsed;
                }
                resolvedFamily = 6;
                return parsed;
            }

            IPAddress[] addrs = Dns.GetHostAddresses(host);
            if (addrs == null || addrs.Length == 0)
            {
                throw new Exception("Cannot resolve host: " + host);
            }
            for (int i = 0; i < addrs.Length; i++)
            {
                if (family == 4 && addrs[i].AddressFamily == AddressFamily.InterNetwork)
                {
                    resolvedFamily = 4;
                    return addrs[i];
                }
                if (family == 6 && addrs[i].AddressFamily == AddressFamily.InterNetworkV6)
                {
                    resolvedFamily = 6;
                    return addrs[i];
                }
            }
            if (family == 0)
            {
                // Prefer IPv4 if available, otherwise first address
                for (int i = 0; i < addrs.Length; i++)
                {
                    if (addrs[i].AddressFamily == AddressFamily.InterNetwork)
                    {
                        resolvedFamily = 4;
                        return addrs[i];
                    }
                }
                resolvedFamily = (addrs[0].AddressFamily == AddressFamily.InterNetworkV6) ? 6 : 4;
                return addrs[0];
            }
            throw new Exception("No matching IPv" + family + " address found for host: " + host);
        }

        public static IPAddress ExtractIPv4(IPAddress ip)
        {
            if (ip == null) return null;
            if (ip.AddressFamily == AddressFamily.InterNetwork) return ip;
            byte[] b = ip.GetAddressBytes();
            // Check ::ffff:a.b.c.d (IPv4-mapped IPv6)
            if (b.Length == 16)
            {
                bool mapped = true;
                for (int i = 0; i < 10; i++)
                {
                    if (b[i] != 0) { mapped = false; break; }
                }
                if (mapped && b[10] == 0xff && b[11] == 0xff)
                {
                    return new IPAddress(new byte[] { b[12], b[13], b[14], b[15] });
                }
            }
            return null;
        }

        /// <summary>
        /// clientIp が xhosts ルールで許可されるかを判定する。
        /// 許可時は該当 XHost（ダンプモード等を保持）、拒否時は null を返す。
        /// "!" トークンが現れるたびに許可／拒否モードが反転する（stone.c checkXhost 互換）。
        /// </summary>
        public static XHost CheckXHost(List<XHost> xhosts, IPAddress clientIp, XHost defaultAllow)
        {
            if (xhosts == null || xhosts.Count == 0) return defaultAllow;
            bool match = true;
            for (int i = 0; i < xhosts.Count; i++)
            {
                XHost xh = xhosts[i];
                if (xh.Negate || xh.MBits < 0)
                {
                    match = !match;
                    continue;
                }
                if (clientIp == null) continue;
                if (IpMatchesXHost(clientIp, xh))
                {
                    return match ? xh : null;
                }
            }
            return !match ? defaultAllow : null;
        }

        private static bool IpMatchesXHost(IPAddress ip, XHost xh)
        {
            if (xh.Family == 4)
            {
                IPAddress ip4 = ExtractIPv4(ip);
                IPAddress xip4 = ExtractIPv4(xh.IP);
                if (ip4 == null || xip4 == null) return false;
                if (xh.MBits == 0) return true;
                return PrefixEqual(ip4.GetAddressBytes(), xip4.GetAddressBytes(), xh.MBits);
            }
            if (ip.AddressFamily != AddressFamily.InterNetworkV6) return false;
            if (xh.IP == null || xh.IP.AddressFamily != AddressFamily.InterNetworkV6) return false;
            if (xh.MBits == 0) return true;
            return PrefixEqual(ip.GetAddressBytes(), xh.IP.GetAddressBytes(), xh.MBits);
        }

        private static bool PrefixEqual(byte[] a, byte[] b, int mbits)
        {
            if (a.Length != b.Length) return false;
            int fullBytes = mbits / 8;
            int remBits = mbits % 8;
            for (int i = 0; i < fullBytes; i++)
            {
                if (a[i] != b[i]) return false;
            }
            if (remBits > 0)
            {
                byte mask = (byte)(0xFF << (8 - remBits));
                if ((a[fullBytes] & mask) != (b[fullBytes] & mask)) return false;
            }
            return true;
        }

        public static XHost CheckPortXHosts(
            List<PortXHosts> rules, IPAddress dstIp, int dstPort,
            XHost defaultAllow, out bool portMatched)
        {
            if (rules == null || rules.Count == 0)
            {
                portMatched = true;
                return defaultAllow;
            }
            for (int i = 0; i < rules.Count; i++)
            {
                PortXHosts rule = rules[i];
                bool matched = false;
                for (int j = 0; j < rule.Ports.Count; j++)
                {
                    XPortRange pr = rule.Ports[j];
                    if (pr.From <= dstPort && dstPort <= pr.End)
                    {
                        matched = true;
                        break;
                    }
                }
                if (!matched) continue;
                portMatched = true;
                return CheckXHost(rule.XHosts, dstIp, defaultAllow);
            }
            portMatched = false;
            return null;
        }
    }

    /// <summary>
    /// HTTP プロキシモード用のスレッドセーフな DNS 解決キャッシュ (-H &lt;size&gt;)。
    /// 有効期限は DateTime.UtcNow (64bit) + 180秒で管理する。
    /// </summary>
    public sealed class AddrCache
    {
        private sealed class CacheEntry
        {
            public DestAddr Addr;
            public DateTime ExpiresUtc;
        }

        private readonly object _lock = new object();
        private readonly int _maxSize;
        private readonly Dictionary<string, CacheEntry> _map;

        public AddrCache(int maxSize)
        {
            _maxSize = maxSize;
            if (maxSize > 0)
            {
                _map = new Dictionary<string, CacheEntry>(maxSize);
            }
        }

        public DestAddr Resolve(string host, string port, int family)
        {
            if (_maxSize <= 0 || _map == null)
            {
                return ConfigParser.ResolveHostPort(host, port, false, family);
            }
            string key = family.ToString() + "|" + host + "|" + port;
            DateTime now = DateTime.UtcNow;
            lock (_lock)
            {
                CacheEntry entry;
                if (_map.TryGetValue(key, out entry) && now < entry.ExpiresUtc)
                {
                    return entry.Addr;
                }
            }
            DestAddr resolved = ConfigParser.ResolveHostPort(host, port, false, family);
            lock (_lock)
            {
                if (_map.Count >= _maxSize)
                {
                    List<string> toRemove = new List<string>();
                    foreach (KeyValuePair<string, CacheEntry> kv in _map)
                    {
                        if (now >= kv.Value.ExpiresUtc) toRemove.Add(kv.Key);
                    }
                    for (int i = 0; i < toRemove.Count; i++) _map.Remove(toRemove[i]);
                    if (_map.Count >= _maxSize)
                    {
                        foreach (string k in _map.Keys)
                        {
                            _map.Remove(k);
                            break;
                        }
                    }
                }
                CacheEntry ne = new CacheEntry();
                ne.Addr = resolved;
                ne.ExpiresUtc = now.AddSeconds(StoneConstants.CacheTtlSeconds);
                _map[key] = ne;
            }
            return resolved;
        }
    }
}
