// SharpTURN
// Copyright (C) 2026 Lukas Volf, assisted by Claude Code
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

using System;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace SharpTURN
{
    /// <summary>
    /// The peers of a TURN server's own process (<see cref="TurnServerOptions.LocalPeer"/>): of a server of them alone, its
    /// relays are of no socket - the data of its clients handed to them of a call, and theirs to its clients of
    /// <see cref="ITurnLocalRelay.SendFromPeer"/>, of no datagram over the loopback either way.
    /// </summary>
    public interface ITurnLocalPeer
    {
        /// <summary>Whether <paramref name="peer"/> is one of these peers' endpoints; of port 0, whether its address is of any of them.</summary>
        bool IsLocal(IPEndPoint peer);

        /// <summary>
        /// A client's datagram to <paramref name="peer"/>, of its relayed transport address <paramref name="relayed"/>: the
        /// bytes the caller's again once this returns.
        /// </summary>
        void Deliver(IPEndPoint peer, IPEndPoint relayed, byte[] buffer, int offset, int count);

        /// <summary>The server's relays, given once, as the server is made.</summary>
        void Attach(ITurnLocalRelay relay);
    }

    /// <summary>The relays of a TURN server of local peers, as its peers send to its clients.</summary>
    public interface ITurnLocalRelay
    {
        /// <summary>Whether <paramref name="address"/> is a relayed transport address of the server's, as its clients are told of it.</summary>
        bool IsRelayed(IPEndPoint address);

        /// <summary>
        /// A datagram of <paramref name="peer"/> to the client of the relayed transport address <paramref name="relayed"/>, of
        /// the permission and channel of the peer the client sent to there - <paramref name="peer"/> of none yet - as a
        /// datagram of a relay of a socket is: false of no such relay, or of no permission of the peer.
        /// </summary>
        bool SendFromPeer(IPEndPoint relayed, IPEndPoint peer, ReadOnlySpan<byte> data);

        /// <summary>
        /// As <see cref="SendFromPeer(IPEndPoint, IPEndPoint, ReadOnlySpan{byte})"/>, of the datagram framed where it is: the
        /// <see cref="TurnServer.FramingRoom"/> bytes before <paramref name="offset"/> and the <see cref="TurnServer.FramingTail"/>
        /// after the datagram the relay's to write its header and padding in until this returns - of no copy of it. Of less
        /// room, of a copy.
        /// </summary>
        bool SendFromPeer(IPEndPoint relayed, IPEndPoint peer, byte[] buffer, int offset, int count);
    }

    /// <summary>
    /// Long-term credentials of a secret shared of the TURN server and the service that hands them out, of no user kept
    /// (draft-uberti-behave-turn-rest, coturn's "use-auth-secret"): the username "&lt;expiry, Unix seconds&gt;:&lt;name&gt;", the
    /// password the Base64 of its HMAC-SHA1 of the secret. The server takes any of them until its expiry.
    /// </summary>
    public static class TurnRestCredentials
    {
        /// <summary>
        /// A username good for <paramref name="lifetime"/>, of <paramref name="name"/> - of none, a random one - and its
        /// password, of <paramref name="secret"/>.
        /// </summary>
        public static string Create(string secret, TimeSpan lifetime, out string password, string name = null)
        {
            if (string.IsNullOrEmpty(secret))
                throw new ArgumentException("The secret is empty.", nameof(secret));
            if (name == null)
            {
                byte[] random = new byte[9];
                using (var rng = RandomNumberGenerator.Create())
                    rng.GetBytes(random);
                name = Convert.ToBase64String(random).Replace('+', '-').Replace('/', '_');
            }
            long expiry = DateTimeOffset.UtcNow.Add(lifetime).ToUnixTimeSeconds();
            string username = expiry.ToString(CultureInfo.InvariantCulture) + ":" + name;
            password = Password(secret, username);
            return username;
        }

        /// <summary>The password of <paramref name="username"/>, of <paramref name="secret"/>, whether it expired or not.</summary>
        public static string Password(string secret, string username)
        {
            if (string.IsNullOrEmpty(secret))
                throw new ArgumentException("The secret is empty.", nameof(secret));
            if (username == null)
                throw new ArgumentNullException(nameof(username));
            using (var hmac = new HMACSHA1(Encoding.UTF8.GetBytes(secret)))
                return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(username)));
        }

        /// <summary>
        /// Of <see cref="SharpSTUN.StunServerOptions.FindPassword"/>: of a username of <paramref name="secret"/>'s that has not
        /// expired, its password; of one expired, or not of an expiry, null.
        /// </summary>
        public static Func<string, string> FindPassword(string secret)
        {
            if (string.IsNullOrEmpty(secret))
                throw new ArgumentException("The secret is empty.", nameof(secret));
            return username =>
            {
                int colon = username.IndexOf(':');
                string expiry = colon < 0 ? username : username.Substring(0, colon);
                if (!long.TryParse(expiry, NumberStyles.None, CultureInfo.InvariantCulture, out long seconds)
                    || seconds < DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                    return null;
                return Password(secret, username);
            };
        }
    }
}
