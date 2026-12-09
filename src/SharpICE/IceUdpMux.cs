// SharpICE
// Copyright (C) 2026 Lukas Volf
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

using SharpSTUN;
using SharpTURN;
using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SharpICE
{
    /// <summary>
    /// One UDP port of the host candidates of every agent given it (<see cref="IceAgentOptions.UdpMux"/>): of each local
    /// address, one socket bound to it of the port, shared - a firewall or a NAT of one port forwarded, not of a range, and of
    /// no socket of each agent. Of each datagram, the agent it is of: of a check (a STUN Binding request), the agent of the
    /// ufrag of its USERNAME, and of the address it came of, that agent's from then; of a STUN response, the agent whose
    /// request it answers, of its transaction; of anything else - DTLS, RTP, RTCP, indications - the agent of the address it
    /// came of. Each agent's datagrams are handled in order, of one at a time, as of a socket of its own. TCP and relayed
    /// candidates are of their own as without it.
    /// <para>
    /// Of a TURN server of the process given it as its <see cref="TurnServerOptions.LocalPeer"/>, its peers: the datagrams its
    /// clients relay to an address of the mux's - of a host candidate, or of a public address of one - handed to the agents
    /// of a call, as of the relayed address, and the agents' to a relayed address of it handed to the server, of no socket.
    /// </para>
    /// </summary>
    public sealed class IceUdpMux : IDisposable, ITurnLocalPeer
    {
        // of a datagram, at most: a jumbo frame's, as of an agent's own socket
        internal const int MaxDatagram = 9216;

        // the datagrams' buffers, received into of a socket's loop and returned of the agents' work items: a pool of their own,
        //  of buckets under a lock - the shared pool's of each thread and core missed of each buffer rented of one thread and
        //  returned of another, and allocated; of at most the datagrams queued at once kept. Of a datagram of no more than
        //  SmallDatagram, a copy of a buffer of its size queued, the socket's of 16 KB received into again: of 1000 viewers,
        //  their feedback of a few hundred bytes each, a stall of the thread pool queued more than 1024, each past them a
        //  new 16 KB - 790 MB of 45 s. The buffers made only as they are needed, of the most ever queued at once
        internal static readonly ArrayPool<byte> DatagramBuffers = ArrayPool<byte>.Create(16384, 8192);

        // of a datagram of no more than this, a copy queued: of RTP of a path's MTU, of STUN, of RTCP
        internal const int SmallDatagram = 2048;

        // a buffer of the pool of a datagram of the count's bytes of the buffer: of no more than SmallDatagram, of one of its size
        internal static byte[] RentFor(int count) => DatagramBuffers.Rent(count <= SmallDatagram ? SmallDatagram : MaxDatagram);

        private readonly object _sync = new object();
        private readonly Dictionary<IPAddress, MuxSocket> _sockets = new Dictionary<IPAddress, MuxSocket>();
        // the public addresses of a NAT of one to one the agents told of, of the socket of each: of a TURN server's client,
        //  a peer of them too
        private readonly ConcurrentDictionary<IPAddress, MuxSocket> _public = new ConcurrentDictionary<IPAddress, MuxSocket>();
        private ITurnLocalRelay _relay;
        private bool _disposed;

        /// <param name="port">The port of every local address; of 0, one the first address is given, of all of them then.</param>
        public IceUdpMux(int port)
        {
            if (port < 0 || port > IPEndPoint.MaxPort)
                throw new ArgumentOutOfRangeException(nameof(port));
            Port = port;
        }

        /// <summary>The port; of one asked of 0, that of the first socket bound, once one is.</summary>
        public int Port { get; private set; }

        /// <summary>The local endpoints bound, of the addresses of the agents that gathered of it.</summary>
        public IReadOnlyList<IPEndPoint> LocalEndPoints
        {
            get
            {
                lock (_sync)
                {
                    var endPoints = new List<IPEndPoint>();
                    foreach (var socket in _sockets.Values)
                        endPoints.Add(socket.LocalEndPoint);
                    return endPoints;
                }
            }
        }

        /// <summary>Of a trace given, what it does: sockets bound, datagrams of no agent.</summary>
        public Action<string> Trace { get; set; }

        // the socket of a local address, bound of the port at its first agent
        internal MuxSocket GetSocket(IPAddress address)
        {
            lock (_sync)
            {
                if (_disposed)
                    throw new ObjectDisposedException(nameof(IceUdpMux));
                if (_sockets.TryGetValue(address, out var existing))
                    return existing;
                var socket = new MuxSocket(this, address, Port);
                if (Port == 0)
                    Port = socket.LocalEndPoint.Port;
                _sockets[address] = socket;
                Trace?.Invoke($"Bound {socket.LocalEndPoint}");
                socket.Start();
                return socket;
            }
        }

        // the TURN server of the process's relays, of one attached
        internal ITurnLocalRelay Relay => Volatile.Read(ref _relay);

        private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

        private MuxSocket SocketOf(IPAddress address)
        {
            address = Normalize(address);
            lock (_sync)
            {
                if (_sockets.TryGetValue(address, out var socket))
                    return socket;
            }
            return _public.TryGetValue(address, out var of) ? of : null;
        }

        /// <inheritdoc/>
        bool ITurnLocalPeer.IsLocal(IPEndPoint peer) => peer != null && (peer.Port == 0 || peer.Port == Port) && SocketOf(peer.Address) != null;

        /// <inheritdoc/>
        void ITurnLocalPeer.Deliver(IPEndPoint peer, IPEndPoint relayed, byte[] buffer, int offset, int count)
        {
            if (peer == null || relayed == null || buffer == null || count > MaxDatagram || peer.Port != Port)
                return;
            var socket = SocketOf(peer.Address);
            if (socket == null)
                return;
            // of the pool, the agent's once queued: the server's buffer its own again at once
            var copy = RentFor(count);
            Buffer.BlockCopy(buffer, offset, copy, 0, count);
            if (!socket.Dispatch(copy, count, relayed))
                DatagramBuffers.Return(copy);
        }

        /// <inheritdoc/>
        void ITurnLocalPeer.Attach(ITurnLocalRelay relay)
        {
            if (Interlocked.CompareExchange(ref _relay, relay, null) != null && !ReferenceEquals(Volatile.Read(ref _relay), relay))
                throw new InvalidOperationException("The mux is the local peer of a TURN server already.");
        }

        public void Dispose()
        {
            List<MuxSocket> sockets;
            lock (_sync)
            {
                if (_disposed)
                    return;
                _disposed = true;
                sockets = new List<MuxSocket>(_sockets.Values);
                _sockets.Clear();
            }
            foreach (var socket in sockets)
                socket.Socket.Dispose();
        }

        /// <summary>
        /// The socket of one local address, of the port, and what it routes its datagrams of: the agents of their ufrags, of the
        /// addresses they checked or were checked of, and of the transactions of their requests.
        /// </summary>
        internal sealed class MuxSocket
        {
            // a transaction's agent is kept this long after its request: past STUN's retransmissions (RFC 8489 6.2.1: 39.5 s)
            // of the tests, shorter
            internal long TransactionLifetime = Stopwatch.Frequency * 45;
            internal long SweepInterval = Stopwatch.Frequency * 10;

            private readonly IceUdpMux _mux;
            private readonly ConcurrentDictionary<string, Entry> _byUfrag = new ConcurrentDictionary<string, Entry>(StringComparer.Ordinal);
            private readonly ConcurrentDictionary<IPEndPoint, Entry> _byEndPoint = new ConcurrentDictionary<IPEndPoint, Entry>();
            // of a lock, not concurrent: a ConcurrentDictionary made a node of each request, of 500 viewers' checks of consent
            //  some a second; a Dictionary's entries of those removed are its next. Its expired, of the sweep's, a list of its own
            private readonly Dictionary<StunTransactionKey, (Entry Entry, long At)> _byTransaction = new Dictionary<StunTransactionKey, (Entry, long)>();
            private readonly List<StunTransactionKey> _expired = new List<StunTransactionKey>();
            // of _byTransaction held
            private long _lastSweep = Stopwatch.GetTimestamp();

#if NET9_0_OR_GREATER
            private readonly ConcurrentDictionary<string, Entry>.AlternateLookup<ReadOnlySpan<char>> _byUfragOfChars;
#endif

            public MuxSocket(IceUdpMux mux, IPAddress address, int port)
            {
                _mux = mux;
#if NET9_0_OR_GREATER
                _byUfragOfChars = _byUfrag.GetAlternateLookup<ReadOnlySpan<char>>();
#endif
                Socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                try
                {
                    // of every agent's peers: their bursts of all, of one socket, not of one each
                    Socket.ReceiveBufferSize = 8 << 20;
                    Socket.SendBufferSize = 8 << 20;
                    // Windows reports an ICMP port unreachable of a datagram sent before as a reset of the next receive: of one
                    //  peer gone, the socket of all of them
                    if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                    {
                        const int SIO_UDP_CONNRESET = -1744830452;
                        Socket.IOControl(SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, null);
                    }
                    Socket.Bind(new IPEndPoint(address, port));
                    LocalEndPoint = (IPEndPoint)Socket.LocalEndPoint;
                }
                catch
                {
                    Socket.Dispose();
                    throw;
                }
            }

            public Socket Socket { get; }

            public IPEndPoint LocalEndPoint { get; }

            public void Start() => Task.Run(ReceiveLoopAsync);

            // a public address an agent told of of this socket's port
            public void AddPublic(IPAddress address) => _mux._public.TryAdd(Normalize(address), this);

            // of the relayed address of the TURN server of the process, its relay; else null
            public ITurnLocalRelay RelayOf(IPEndPoint to)
            {
                var relay = _mux.Relay;
                return relay != null && relay.IsRelayed(to) ? relay : null;
            }

            // an agent's base of this socket, routed to of its ufrag from now
            public Entry Add(IceAgent agent, IceAgent.LocalBase local, string ufrag)
            {
                var entry = new Entry(this, agent, local, ufrag);
                _byUfrag[ufrag] = entry;
                return entry;
            }

            public void SetUfrag(Entry entry, string ufrag)
            {
                string old = entry.Ufrag;
                entry.Ufrag = ufrag;
                if (old != null)
                    ((ICollection<KeyValuePair<string, Entry>>)_byUfrag).Remove(new KeyValuePair<string, Entry>(old, entry));
                if (ufrag != null && !entry.Removed)
                    _byUfrag[ufrag] = entry;
            }

            public void Remove(Entry entry)
            {
                entry.Removed = true;
                if (entry.Ufrag != null)
                    ((ICollection<KeyValuePair<string, Entry>>)_byUfrag).Remove(new KeyValuePair<string, Entry>(entry.Ufrag, entry));
                foreach (var pair in _byEndPoint)
                {
                    if (pair.Value == entry)
                        ((ICollection<KeyValuePair<IPEndPoint, Entry>>)_byEndPoint).Remove(pair);
                }
                lock (_byTransaction)
                {
                    foreach (var pair in _byTransaction)
                    {
                        if (pair.Value.Entry == entry)
                            _expired.Add(pair.Key);
                    }
                    RemoveExpired();
                }
            }

            // of _byTransaction held: the keys of _expired removed of it
            private void RemoveExpired()
            {
                for (int i = 0; i < _expired.Count; i++)
                    _byTransaction.Remove(_expired[i]);
                _expired.Clear();
            }

            // of a STUN request an agent sends: its response is that agent's
            public void Expect(Entry entry, byte[] bytes, int length)
            {
                var datagram = new ReadOnlySpan<byte>(bytes, 0, length);
                if (length < StunMessage.HeaderLength || !StunMessage.IsStun(datagram) || (datagram[0] & 0x01) != 0 || (datagram[1] & 0x10) != 0)
                    return; // not a request: of no response
                long now = Stopwatch.GetTimestamp();
                var key = new StunTransactionKey(datagram.Slice(8, StunMessage.TransactionIdLength));
                lock (_byTransaction)
                {
                    _byTransaction[key] = (entry, now);
                    if (now - _lastSweep > SweepInterval)
                    {
                        _lastSweep = now;
                        foreach (var pair in _byTransaction)
                        {
                            if (now - pair.Value.At > TransactionLifetime)
                                _expired.Add(pair.Key);
                        }
                        RemoveExpired();
                    }
                }
            }

            private async Task ReceiveLoopAsync()
            {
                var receiver = new UdpReceiver(Socket);
                // of the pool: a datagram of an agent handed to it in the buffer it was received into, of no copy - the next
                //  received into another
                var buffer = DatagramBuffers.Rent(MaxDatagram);
                while (true)
                {
                    int count;
                    try
                    {
                        count = await receiver.ReceiveAsync(buffer, 0, MaxDatagram).ConfigureAwait(false);
                    }
                    catch (ObjectDisposedException)
                    {
                        return;
                    }
                    catch (SocketException ex)
                    {
                        if (_mux._disposed)
                            return;
                        // a datagram larger than the buffer, or a reset of a port unreachable: the next
                        _mux.Trace?.Invoke($"Receive on {LocalEndPoint}: {ex.SocketErrorCode}");
                        continue;
                    }

                    try
                    {
                        if (count <= SmallDatagram)
                        {
                            // of a copy of its size: the buffer of 16 KB received into again
                            var copy = DatagramBuffers.Rent(SmallDatagram);
                            Buffer.BlockCopy(buffer, 0, copy, 0, count);
                            if (!Dispatch(copy, count, receiver.RemoteEndPoint))
                                DatagramBuffers.Return(copy);
                        }
                        else if (Dispatch(buffer, count, receiver.RemoteEndPoint))
                            buffer = DatagramBuffers.Rent(MaxDatagram);
                    }
                    catch (Exception ex)
                    {
                        _mux.Trace?.Invoke($"Datagram from {receiver.RemoteEndPoint} failed: {ex}");
                    }
                }
            }

            // a datagram of a buffer of the pool, to its agent: of true, the agent's from now; of false, of none, the caller's still
            public bool Dispatch(byte[] buffer, int count, IPEndPoint from)
            {
                var entry = Route(new ReadOnlySpan<byte>(buffer, 0, count), from);
                return entry != null && entry.Enqueue(buffer, count, from);
            }

            // the agent a datagram is of, or null of none
            private Entry Route(ReadOnlySpan<byte> datagram, IPEndPoint from)
            {
                if (StunMessage.IsStun(datagram) && datagram.Length >= StunMessage.HeaderLength)
                {
                    bool request = (datagram[0] & 0x01) == 0 && (datagram[1] & 0x10) == 0;
                    bool response = (datagram[0] & 0x01) != 0;
                    if (response)
                    {
                        // of its transaction; the address of a check it answers, the agent's from then
                        var key = new StunTransactionKey(datagram.Slice(8, StunMessage.TransactionIdLength));
                        (Entry Entry, long At) expected;
                        bool found;
                        lock (_byTransaction)
                            found = _byTransaction.TryGetValue(key, out expected);
                        if (found && !expected.Entry.Removed)
                            return expected.Entry;
                        return _byEndPoint.TryGetValue(from, out var known) ? known : null;
                    }
                    if (request && StunView.TryParse(datagram, out var message) && message.Method == StunMethod.Binding
                        && message.TryGetAttribute(StunAttributeType.Username, out var username))
                    {
                        // "<recipient's ufrag>:<sender's ufrag>" (RFC 8445 7.2.2): the recipient's is the agent's
                        int colon = username.IndexOf((byte)':');
                        var recipient = colon < 0 ? username : username.Slice(0, colon);
                        if (FindUfrag(recipient, out var entry))
                        {
                            // of a peer's address taken by another session since - a port of the client's used again - this one's
                            if (!_byEndPoint.TryGetValue(from, out var known) || known != entry)
                                _byEndPoint[from] = entry;
                            return entry;
                        }
                        _mux.Trace?.Invoke($"A check of {from} of the ufrag {Encoding.UTF8.GetString(recipient.ToArray())}, of no agent");
                        return null;
                    }
                }
                return _byEndPoint.TryGetValue(from, out var of) ? of : null;
            }

            // the agent of a ufrag as a check's USERNAME has it: on .NET 9 and later of its characters on the stack, of no string
            //  of each check (ufrags are of ice-chars, ASCII, of 4 to 256: RFC 8839 5.4)
            private bool FindUfrag(ReadOnlySpan<byte> ufrag, out Entry entry)
            {
#if NET9_0_OR_GREATER
                if (ufrag.Length <= 256)
                {
                    Span<char> chars = stackalloc char[256];
                    int count = Encoding.UTF8.GetChars(ufrag, chars);
                    return _byUfragOfChars.TryGetValue(chars.Slice(0, count), out entry);
                }
#endif
                return _byUfrag.TryGetValue(Encoding.UTF8.GetString(ufrag.ToArray()), out entry);
            }

            // of a response of a check of the agent's, of the address it answered of: written only of one new, the map read of
            //  every datagram
            public void Learn(Entry entry, IPEndPoint from)
            {
                if (!entry.Removed && (!_byEndPoint.TryGetValue(from, out var known) || known != entry))
                    _byEndPoint[from] = entry;
            }
        }

        /// <summary>
        /// An agent's base of a mux socket: its datagrams queued, and handled in order of one work item at a time, as of the
        /// loop of a socket of its own.
        /// </summary>
        internal sealed class Entry
#if NETCOREAPP3_0_OR_GREATER
            : IThreadPoolWorkItem
#endif
        {
            // of the datagrams queued and not handled yet, at most: past them dropped, as of a socket's buffer full - of a peer
            //  that floods its own agent, or one of a ufrag it knows, of no end each held a buffer of the pool of up to 16 KB
            internal const int MaxQueued = 512;

            private readonly ConcurrentQueue<(byte[] Buffer, int Count, IPEndPoint From)> _queue = new ConcurrentQueue<(byte[], int, IPEndPoint)>();
            private int _queued;
            private int _scheduled;

            public Entry(MuxSocket socket, IceAgent agent, IceAgent.LocalBase local, string ufrag)
            {
                Socket = socket;
                Agent = agent;
                Base = local;
                Ufrag = ufrag;
            }

            public MuxSocket Socket { get; }
            public IceAgent Agent { get; }
            public IceAgent.LocalBase Base { get; }
            public string Ufrag { get; set; }
            public volatile bool Removed;

            public void Expect(byte[] bytes, int length) => Socket.Expect(this, bytes, length);

#if !NETCOREAPP3_0_OR_GREATER
            // of no closure of each work item
            private static readonly WaitCallback s_execute = state => ((Entry)state).Execute();
#endif

            // the datagram of a buffer of the pool, the agent's from now - returned once handled - of true; of false, the caller's still
            public bool Enqueue(byte[] buffer, int count, IPEndPoint from)
            {
                if (Removed)
                    return false;
                if (Interlocked.Increment(ref _queued) > MaxQueued)
                {
                    Interlocked.Decrement(ref _queued);
                    return false;
                }
                _queue.Enqueue((buffer, count, from));
                if (Interlocked.Exchange(ref _scheduled, 1) == 0)
                {
#if NETCOREAPP3_0_OR_GREATER
                    ThreadPool.UnsafeQueueUserWorkItem(this, preferLocal: false);
#else
                    ThreadPool.UnsafeQueueUserWorkItem(s_execute, this);
#endif
                }
                return true;
            }

            public void Execute()
            {
                while (true)
                {
                    while (_queue.TryDequeue(out var datagram))
                    {
                        try
                        {
                            if (!Removed)
                                Agent.OnMuxDatagram(this, datagram.Buffer, datagram.Count, datagram.From);
                        }
                        catch (Exception ex)
                        {
                            Agent.TraceMux($"Datagram from {datagram.From} failed: {ex}");
                        }
                        finally
                        {
                            DatagramBuffers.Return(datagram.Buffer);
                            Interlocked.Decrement(ref _queued);
                        }
                    }
                    Volatile.Write(ref _scheduled, 0);
                    // of one queued after the queue was found empty, before the flag was cleared: handled of this item still
                    if (_queue.IsEmpty || Interlocked.Exchange(ref _scheduled, 1) != 0)
                        return;
                }
            }
        }
    }
}
