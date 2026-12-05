// =============================================================================
// EscapeAndBase64.cs
// /http・/proxy・/mproxy のエスケープ展開 (strnparse 互換),
// -s ヘルスチェック送信文字列のバイナリ変換 (str2bin 互換),
// および /base 用の stone 独自ストリーミング Base64 エンコーダ／デコーダ。
// =============================================================================
using System;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace StoneDotNet
{
    /// <summary>
    /// エスケープ展開時に参照する接続コンテキスト（ピアアドレス・ident ユーザー・証明書キャプチャ）。
    /// </summary>
    public sealed class EscapeContext
    {
        public EndPoint PeerAddr;
        public EndPoint OrigDstAddr;
        public string IdentUser;
        public CertMatchInfo CertMatch;
    }

    /// <summary>
    /// stone.c の strnparse / str2bin 互換のエスケープ展開ユーティリティ。
    /// \n \r \t \\ \a \A \d \D \U \0..\9 および条件分岐 \?N&lt;then&gt;\:&lt;else&gt;\/ を展開する。
    /// </summary>
    public static class EscapeSupport
    {
        public static string ExpandEscapes(string tmpl, EscapeContext ctx)
        {
            if (string.IsNullOrEmpty(tmpl)) return string.Empty;
            int pos = 0;
            return ExpandTerm(tmpl, ref pos, ctx, '\0', true);
        }

        private static string ExpandTerm(string s, ref int pos, EscapeContext ctx, char term, bool emit)
        {
            StringBuilder sb = new StringBuilder();
            while (pos < s.Length)
            {
                char c = s[pos++];
                if (c == '\\')
                {
                    if (pos >= s.Length)
                    {
                        if (emit) sb.Append('\\');
                        break;
                    }
                    char nc = s[pos++];
                    if (term != '\0' && nc == term) break;

                    int cond = -1;
                    if (nc == '?')
                    {
                        cond = 0;
                        if (pos < s.Length) nc = s[pos++];
                        else break;
                    }
                    if (nc >= '0' && nc <= '9')
                    {
                        int idx = nc - '0';
                        string val = string.Empty;
                        if (ctx != null && ctx.CertMatch != null && idx < ctx.CertMatch.Matches.Length)
                        {
                            val = ctx.CertMatch.Matches[idx] ?? string.Empty;
                        }
                        if (cond >= 0)
                        {
                            if (!string.IsNullOrEmpty(val)) cond = 1;
                            if (cond > 0)
                            {
                                string thenStr = ExpandTerm(s, ref pos, ctx, ':', emit);
                                ExpandTerm(s, ref pos, ctx, '/', false);
                                if (emit) sb.Append(thenStr);
                            }
                            else
                            {
                                ExpandTerm(s, ref pos, ctx, ':', false);
                                string elseStr = ExpandTerm(s, ref pos, ctx, '/', emit);
                                if (emit) sb.Append(elseStr);
                            }
                        }
                        else if (emit)
                        {
                            sb.Append(val);
                        }
                        continue;
                    }

                    switch (nc)
                    {
                        case 'n': if (emit) sb.Append('\n'); break;
                        case 'r': if (emit) sb.Append('\r'); break;
                        case 't': if (emit) sb.Append('\t'); break;
                        case 'a': if (emit) sb.Append(FormatAddr(ctx != null ? ctx.PeerAddr : null, false)); break;
                        case 'A': if (emit) sb.Append(FormatAddr(ctx != null ? ctx.PeerAddr : null, true)); break;
                        case 'd': if (emit) sb.Append(FormatAddr(ctx != null ? ctx.OrigDstAddr : null, false)); break;
                        case 'D': if (emit) sb.Append(FormatAddr(ctx != null ? ctx.OrigDstAddr : null, true)); break;
                        case 'U':
                            if (emit && ctx != null && !string.IsNullOrEmpty(ctx.IdentUser))
                            {
                                sb.Append(ctx.IdentUser);
                            }
                            break;
                        case 'u':
                        case 'g':
                        case 'G':
                            // Unix peer credentials not applicable on Windows
                            break;
                        default:
                            if (emit) sb.Append(nc);
                            break;
                    }
                    continue;
                }
                if (emit) sb.Append(c);
            }
            return sb.ToString();
        }

        private static string FormatAddr(EndPoint ep, bool withPort)
        {
            IPEndPoint ipep = ep as IPEndPoint;
            if (ipep == null)
            {
                return withPort ? "0.0.0.0:0" : "0.0.0.0";
            }
            if (!withPort) return ipep.Address.ToString();
            if (ipep.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                return "[" + ipep.Address.ToString() + "]:" + ipep.Port.ToString();
            }
            return ipep.Address.ToString() + ":" + ipep.Port.ToString();
        }

        public static byte[] ParseChatSend(string s)
        {
            List<byte> outBytes = new List<byte>(s.Length);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\\')
                {
                    i++;
                    if (i >= s.Length)
                    {
                        outBytes.Add((byte)'\\');
                        break;
                    }
                    switch (s[i])
                    {
                        case 'n': outBytes.Add((byte)'\n'); break;
                        case 'r': outBytes.Add((byte)'\r'); break;
                        case 't': outBytes.Add((byte)'\t'); break;
                        case '0':
                            int oct = 0;
                            for (int k = 0; k < 3 && i + 1 < s.Length; k++)
                            {
                                char ch = s[i + 1];
                                if (ch >= '0' && ch <= '7')
                                {
                                    oct = oct * 8 + (ch - '0');
                                    i++;
                                }
                                else break;
                            }
                            outBytes.Add((byte)(oct & 0xFF));
                            break;
                        case 'x':
                            int hex = 0;
                            for (int k = 0; k < 2 && i + 1 < s.Length; k++)
                            {
                                char ch = s[i + 1];
                                int d;
                                if (ch >= '0' && ch <= '9') d = ch - '0';
                                else if (ch >= 'a' && ch <= 'f') d = ch - 'a' + 10;
                                else if (ch >= 'A' && ch <= 'F') d = ch - 'A' + 10;
                                else break;
                                hex = hex * 16 + d;
                                i++;
                            }
                            outBytes.Add((byte)(hex & 0xFF));
                            break;
                        default:
                            outBytes.Add((byte)s[i]);
                            break;
                    }
                    continue;
                }
                outBytes.Add((byte)c);
            }
            return outBytes.ToArray();
        }
    }

    /// <summary>
    /// stone.c の baseEncode / baseDecode と完全に互換のストリーミング Base64 コーデック。
    /// エンコード末尾に区切り用 '=' を必ず付与し、デコード時はチャンク境界をまたぐ 1〜3 文字の端数を保持する。
    /// </summary>
    public static class StoneBase64
    {
        private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        private const byte XX = 255;
        private const byte EQ = 254;
        private static readonly byte[] IndexTable;

        static StoneBase64()
        {
            IndexTable = new byte[256];
            for (int i = 0; i < 256; i++) IndexTable[i] = XX;
            for (int i = 0; i < Alphabet.Length; i++) IndexTable[(byte)Alphabet[i]] = (byte)i;
            IndexTable[(byte)'='] = EQ;
        }

        public static byte[] Encode(byte[] src, int offset, int len)
        {
            if (src == null || len <= 0) return new byte[0];
            List<byte> outBuf = new List<byte>(((len + 2) / 3) * 4 + 1);
            for (int i = 0; i < len; i += 3)
            {
                int rem = len - i;
                byte c1 = src[offset + i];
                byte c2 = (rem >= 2) ? src[offset + i + 1] : (byte)0;
                byte c3 = (rem >= 3) ? src[offset + i + 2] : (byte)0;

                outBuf.Add((byte)Alphabet[c1 >> 2]);
                outBuf.Add((byte)Alphabet[((c1 & 0x03) << 4) | ((c2 & 0xF0) >> 4)]);
                outBuf.Add((rem >= 2) ? (byte)Alphabet[((c2 & 0x0F) << 2) | ((c3 & 0xC0) >> 6)] : (byte)'=');
                outBuf.Add((rem >= 3) ? (byte)Alphabet[c3 & 0x3F] : (byte)'=');
            }
            if (outBuf[outBuf.Count - 1] != (byte)'=')
            {
                outBuf.Add((byte)'=');
            }
            return outBuf.ToArray();
        }

        public sealed class Decoder
        {
            private readonly byte[] _rem = new byte[4];
            private int _n;

            public byte[] Decode(byte[] src, int offset, int len)
            {
                List<byte> outBuf = new List<byte>((len + _n) * 3 / 4 + 3);
                byte[] c = new byte[4];
                int j = 0;
                for (int k = 0; k < _n; k++)
                {
                    byte v = IndexTable[_rem[k]];
                    if (v == XX) continue;
                    if (j == 0 && v == EQ) continue;
                    c[j] = v;
                    _rem[j] = _rem[k];
                    j++;
                }
                for (int i = 0; i < len; i++)
                {
                    byte b = src[offset + i];
                    byte v = IndexTable[b];
                    if (v == XX) continue;
                    if (j == 0 && v == EQ) continue;
                    c[j] = v;
                    _rem[j] = b;
                    j++;
                    if (j == 4)
                    {
                        j = 0;
                        outBuf.Add((byte)((c[0] << 2) | ((c[1] & 0x30) >> 4)));
                        if (c[2] == EQ) continue;
                        outBuf.Add((byte)(((c[1] & 0x0F) << 4) | ((c[2] & 0x3C) >> 2)));
                        if (c[3] == EQ) continue;
                        outBuf.Add((byte)(((c[2] & 0x03) << 6) | c[3]));
                    }
                }
                _n = j;
                return outBuf.ToArray();
            }
        }
    }
}
