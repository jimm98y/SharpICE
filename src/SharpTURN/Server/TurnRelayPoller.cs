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
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace SharpTURN
{
    /// <summary>
    /// The peers' datagrams of the relays of UDP, of a thread of a few hundred relays' sockets: each of them waited on at once
    /// (select), and each one ready read of all it holds, of no blocking - not a read of each socket of its own pending,
    /// whose completion woke a thread of the pool of each datagram, two switches of a thread of each. Of a server of many
    /// relays, of a datagram now and then each, its threads stay awake and read many of them of each wait. Of .NET 8 and
    /// later, of no allocation of each datagram: its sender's address read into one SocketAddress, the endpoint of each made
    /// once; before, of an endpoint of each.
    /// </summary>
    internal sealed class TurnRelayPoller : IDisposable
    {
        // the relays of one thread: of select, of the sockets it scans of each wait
        internal const int MaxRelays = 512;

        private readonly object _sync = new object();
        private readonly Dictionary<Socket, Action<IPEndPoint, byte[], int>> _relays = new Dictionary<Socket, Action<IPEndPoint, byte[], int>>();
        private readonly Socket _wake;
        private readonly EndPoint _wakeEndPoint;
        private readonly Thread _thread;
        private readonly int _room;
        private volatile Socket[] _sockets = Array.Empty<Socket>();
        private volatile bool _disposed;

        /// <param name="room">The bytes before each datagram, of the header written there, and after it.</param>
        public TurnRelayPoller(int room)
        {
            _room = room;
            // of a relay added or removed: the wait ended, of the sockets as they are now
            _wake = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            _wake.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            _wake.Blocking = false;
            _wakeEndPoint = _wake.LocalEndPoint;
            // of no relay yet, its own socket: select takes no list of none
            _sockets = new[] { _wake };
            // of a priority above the others', as of the listeners' (StunServer.ListenUdp): of the datagrams of hundreds of relays
            _thread = new Thread(Run) { IsBackground = true, Name = "TURN relays", Priority = ThreadPriority.AboveNormal };
            _thread.Start();
        }

        public int Count
        {
            get { lock (_sync) return _relays.Count; }
        }

        /// <summary>A relay's socket, its datagrams handed to <paramref name="received"/> - the peer, the buffer, the count at the room - on this thread.</summary>
        public void Add(Socket socket, Action<IPEndPoint, byte[], int> received)
        {
            socket.Blocking = false;
            lock (_sync)
            {
                _relays[socket] = received;
                Rebuild();
            }
            Wake();
        }

        /// <summary>A relay's socket, of no more reads: before it is disposed.</summary>
        public void Remove(Socket socket)
        {
            lock (_sync)
            {
                if (!_relays.Remove(socket))
                    return;
                Rebuild();
            }
            Wake();
        }

        private void Rebuild()
        {
            var sockets = new Socket[_relays.Count + 1];
            _relays.Keys.CopyTo(sockets, 0);
            sockets[sockets.Length - 1] = _wake;
            _sockets = sockets;
        }

        private void Wake()
        {
            try
            {
                _wake.SendTo(new byte[1], _wakeEndPoint);
            }
            catch (Exception ex) when (ex is SocketException || ex is ObjectDisposedException)
            {
            }
        }

        private void Run()
        {
            byte[] buffer = new byte[_room + ushort.MaxValue + _room];
#if NET8_0_OR_GREATER
            var address = new SocketAddress(AddressFamily.InterNetwork);
            var address6 = new SocketAddress(AddressFamily.InterNetworkV6);
            // the peers of the relays, of their addresses: one endpoint of each, made once
            var endPoints = new Dictionary<SocketAddress, IPEndPoint>();
#else
            var any = new IPEndPoint(IPAddress.Any, 0);
            var any6 = new IPEndPoint(IPAddress.IPv6Any, 0);
#endif
            var ready = new List<Socket>(MaxRelays + 1);
            while (!_disposed)
            {
                ready.Clear();
                ready.AddRange(_sockets);
                try
                {
                    // of a second at most: of a socket closed under the wait, the next of the sockets as they are
                    Socket.Select(ready, null, null, 1_000_000);
                }
                catch (Exception ex) when (ex is ObjectDisposedException || ex is SocketException || ex is ArgumentException)
                {
                    // of a socket closed under the wait, of no thread's end of it: the next wait of the sockets as they are
                    Thread.Sleep(1);
                    continue;
                }

                foreach (var socket in ready)
                {
                    if (socket == _wake)
                    {
                        Drain(_wake, buffer);
                        continue;
                    }
                    Action<IPEndPoint, byte[], int> received;
                    lock (_sync)
                    {
                        if (!_relays.TryGetValue(socket, out received))
                            continue;
                    }
#if NET8_0_OR_GREATER
                    var from = socket.AddressFamily == AddressFamily.InterNetworkV6 ? address6 : address;
#endif
                    // all it holds, of no blocking: of a socket of a burst, of one wait
                    while (true)
                    {
                        int count;
                        IPEndPoint peer;
                        try
                        {
#if NET8_0_OR_GREATER
                            count = socket.ReceiveFrom(buffer.AsSpan(_room, ushort.MaxValue), SocketFlags.None, from);
                            peer = PeerOf(endPoints, from, socket.AddressFamily);
#else
                            EndPoint sender = socket.AddressFamily == AddressFamily.InterNetworkV6 ? any6 : any;
                            count = socket.ReceiveFrom(buffer, _room, ushort.MaxValue, SocketFlags.None, ref sender);
                            peer = (IPEndPoint)sender;
                            if (peer.Address.IsIPv4MappedToIPv6)
                                peer = new IPEndPoint(peer.Address.MapToIPv4(), peer.Port);
#endif
                        }
                        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.WouldBlock)
                        {
                            break;
                        }
                        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset || ex.SocketErrorCode == SocketError.MessageSize)
                        {
                            continue;
                        }
                        catch (Exception ex) when (ex is SocketException || ex is ObjectDisposedException)
                        {
                            break;
                        }
                        try
                        {
                            received(peer, buffer, count);
                        }
                        catch (Exception)
                        {
                            // a datagram's of a client gone: the others' as they are
                        }
                        // the next of it only of one there: of a read of a socket emptied, its WouldBlock thrown and caught - of
                        //  a socket of a datagram of each wait, as a rule, of each datagram - cost more than the read of it
                        try
                        {
                            if (socket.Available == 0)
                                break;
                        }
                        catch (Exception ex) when (ex is SocketException || ex is ObjectDisposedException)
                        {
                            break;
                        }
                    }
                }
            }
        }

#if NET8_0_OR_GREATER
        private static IPEndPoint PeerOf(Dictionary<SocketAddress, IPEndPoint> endPoints, SocketAddress address, AddressFamily family)
        {
            if (endPoints.TryGetValue(address, out var endPoint))
                return endPoint;
            if (endPoints.Count >= 65536)
                endPoints.Clear();
            var key = new SocketAddress(address.Family, address.Size);
            address.Buffer.Span.Slice(0, address.Size).CopyTo(key.Buffer.Span);
            var any = new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            endPoint = (IPEndPoint)any.Create(key);
            if (endPoint.Address.IsIPv4MappedToIPv6)
                endPoint = new IPEndPoint(endPoint.Address.MapToIPv4(), endPoint.Port);
            endPoints[key] = endPoint;
            return endPoint;
        }
#endif

        private static void Drain(Socket socket, byte[] buffer)
        {
            while (true)
            {
                try
                {
                    socket.Receive(buffer);
                }
                catch (Exception ex) when (ex is SocketException || ex is ObjectDisposedException)
                {
                    return;
                }
            }
        }

        public void Dispose()
        {
            _disposed = true;
            Wake();
            _thread.Join(TimeSpan.FromSeconds(2));
            _wake.Dispose();
        }
    }
}
