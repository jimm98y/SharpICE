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

using SharpSTUN;
using SharpTURN;
using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace SharpTURN
{
    public sealed class TurnServerOptions
    {
        /// <summary>
        /// The options of the STUN server underneath: its realm and users - of the long-term credentials TURN is to require
        /// (RFC 8656 5) - its certificate, its alternate servers. A Binding request is answered of no credentials, as of a
        /// server of STUN.
        /// </summary>
        public StunServerOptions Stun { get; set; } = new StunServerOptions { AuthenticateBinding = false, Software = "SharpTURNServer" };

        /// <summary>
        /// The address of the IPv4 relayed transport addresses; of none, the address a client's 5-tuple is of, or - of a listener
        /// of any address - the first IPv4 one of an interface that is up.
        /// </summary>
        public IPAddress RelayAddress { get; set; }

        /// <summary>
        /// The address of the IPv6 relayed transport addresses; of none, the address of IPv6 a client's 5-tuple is of, of a
        /// listener of one, else none: IPv6 relays are not allocated then (440).
        /// </summary>
        public IPAddress RelayAddressV6 { get; set; }

        /// <summary>
        /// The address a relayed transport address is told of to the client, of a server behind a NAT that maps its relays'
        /// ports alike; of none, the relay's own.
        /// </summary>
        public IPAddress AdvertisedRelayAddress { get; set; }

        /// <summary>The ports of the relays: of the dynamic range, as RFC 8656 7.2 recommends.</summary>
        public int PortMin { get; set; } = 49152;
        public int PortMax { get; set; } = 65535;

        /// <summary>The lifetime of an allocation, and the longest a client may ask for (RFC 8656 7.2: an hour at most).</summary>
        public TimeSpan DefaultLifetime { get; set; } = TurnConstants.DefaultLifetime;
        public TimeSpan MaxLifetime { get; set; } = TurnConstants.MaxLifetime;

        /// <summary>How many allocations a user may have at once - its EVEN-PORT reservations of them; more are answered 486.</summary>
        public int MaxAllocationsPerUser { get; set; } = 10;

        /// <summary>How many allocations - and reservations - the server has at most, of all its users; more are answered 508.</summary>
        public int MaxAllocations { get; set; } = 1000;

        /// <summary>
        /// How many allocations - and reservations - the clients of one address have at most at once; more are answered 486. Of
        /// credentials made of each client's asking (<see cref="TurnRestCredentials"/>), of a user each, the quota of each user
        /// holds no client back: one could take every allocation of <see cref="MaxAllocations"/>. Of clients behind one NAT, more.
        /// No limit by default.
        /// </summary>
        public int MaxAllocationsPerAddress { get; set; } = int.MaxValue;

        /// <summary>How many peers' addresses an allocation may have permissions of at once; more are answered 508.</summary>
        public int MaxPermissionsPerAllocation { get; set; } = 128;

        /// <summary>
        /// Whether a client of TCP or TLS may have a TCP allocation (RFC 6062): a relay of TCP, of connections to and of its
        /// peers. Of false, one asked for is answered 442.
        /// </summary>
        public bool AllowTcpAllocations { get; set; } = true;

        /// <summary>
        /// How many connections of peers a TCP allocation has at most at once - those being made, and those waiting for their
        /// ConnectionBind, too: a Connect past them is answered 508, a peer that connects past them closed.
        /// </summary>
        public int MaxConnectionsPerAllocation { get; set; } = 32;

        /// <summary>
        /// Whether data may be relayed to and of a peer: of one refused, its permission or channel is answered 403 and a Send
        /// indication to it dropped (RFC 8656 10.2, 11.2, 12.2). Of its default, <see cref="TurnPeers.IsPublic(IPEndPoint)"/>:
        /// public unicast addresses alone, as a server is not to reach its own network; of a server for a private network,
        /// one of the peers it is to reach. Of any, the server's own listeners and relays are refused, of a loop.
        /// </summary>
        public Func<IPEndPoint, bool> AllowPeer { get; set; } = TurnPeers.IsPublic;

        /// <summary>
        /// Whether to relay of no credentials, of a <see cref="StunServerOptions.Realm"/> of none: an open relay, of anyone's -
        /// of a spoofed source over UDP too - which RFC 8656 5 forbids. Of false, the default, a server of no realm is refused.
        /// </summary>
        public bool AllowUnauthenticated { get; set; }

        /// <summary>
        /// The peers of the server's own process, of a server of them alone: of one given, each relay of UDP a port of
        /// <see cref="PortMin"/> to <see cref="PortMax"/> of no socket - its clients' data handed to the peers of a call, and
        /// theirs to the clients of <see cref="ITurnLocalRelay.SendFromPeer"/>, the server's own. A permission or channel of
        /// any other peer is answered 403 (in place of <see cref="AllowPeer"/>), TCP allocations 442, and EVEN-PORT's
        /// reservations 508.
        /// </summary>
        public ITurnLocalPeer LocalPeer { get; set; }

        /// <summary>What it does, a line at a time, of anything given.</summary>
        public Action<string> Trace { get; set; }
    }

    /// <summary>
    /// A TURN server (RFC 8656) of UDP allocations, over UDP, TCP, TLS and DTLS between the client and it - the transports of
    /// <see cref="StunServer"/>, which it answers Binding requests of too. Of each allocation, a relay of UDP of its own - or
    /// two, of IPv4 and IPv6 - its permissions and channels; the peers' data relayed to the client as Data indications, or as
    /// ChannelData of a channel bound to the peer. Of a client of TCP or TLS, a TCP allocation too (RFC 6062): a relay of TCP,
    /// of a connection to a peer of each Connect, and of each peer of a permission that connects to it, each relayed as it is
    /// over a data connection of the client's of its own, of a ConnectionBind.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Of Allocate: REQUESTED-TRANSPORT of UDP alone (442), REQUESTED-ADDRESS-FAMILY (440), ADDITIONAL-ADDRESS-FAMILY of a dual
    /// allocation, its partial failure of ADDRESS-ERROR-CODE, EVEN-PORT and its reservation of the next port of a
    /// RESERVATION-TOKEN held 30 seconds, DONT-FRAGMENT, LIFETIME, and a quota of each user (486). A retransmitted Allocate is
    /// answered again, as one of another transaction of the 5-tuple is answered 437. A request of an allocation of other
    /// credentials than the ones it was made of is answered 441; one of no allocation, 437.
    /// </para>
    /// <para>
    /// An allocation of TCP or TLS ends with its connection; one of UDP or DTLS, with its lifetime. ICMP errors the relays get
    /// are not told of: the system does not say of which peer they are.
    /// </para>
    /// <para>
    /// Of a TCP allocation (RFC 6062): of a control connection of TCP or TLS alone (400), of no DONT-FRAGMENT, EVEN-PORT,
    /// RESERVATION-TOKEN or ADDITIONAL-ADDRESS-FAMILY (400). A Connect is answered once its connection, of the relayed
    /// address, is made - 30 seconds at most - of a CONNECTION-ID, or 447; one to a peer a connection is of already, 446. A
    /// peer that connects of no permission is closed, else told of a ConnectionAttempt. A peer's connection of no
    /// ConnectionBind in 30 seconds is closed; until it, what the peer sends is left in its socket, of TCP's own window. Each
    /// data connection closes with its peer's, and the other way round, and all of them with the allocation.
    /// </para>
    /// </remarks>
    public sealed class TurnServer : IDisposable, ITurnLocalRelay
    {
        public static readonly TimeSpan PermissionLifetime = TurnConstants.PermissionLifetime;
        public static readonly TimeSpan ChannelLifetime = TurnConstants.ChannelLifetime;
        private static readonly TimeSpan ReservationLifetime = TimeSpan.FromSeconds(30);

        private sealed class Relay
        {
            // of UDP, its socket; of TCP, the listener of its peers' connections
            public Socket Socket;
            public TcpListener Listener;
            public UdpSender Sender;
            // the DF bit the socket is of now: set again only as a Send indication's DONT-FRAGMENT changes it
            public bool DontFragment;
            public IPEndPoint EndPoint;
            public IPEndPoint Advertised;
            public DateTime Expires;
            public AddressFamily Family => EndPoint.AddressFamily;
            // of a relay of the local peers, of no socket: the peer its client sent to first, whose its peers' data is told
            //  to be - of a peer of two endpoints, a host's and a public one, of the one the client's checks answered of
            public bool IsVirtual;
            public IPEndPoint LocalPeer;
            // of a relay of UDP of a socket: the thread its datagrams are read of
            public TurnRelayPoller Poller;
        }

        private sealed class Channel
        {
            public ushort Number;
            public IPEndPoint Peer;
            public DateTime Expires;
        }

        private sealed class Allocation
        {
            public string Key;
            public StunServerConnection Connection;
            public string Username;
            // the client's address, of its quota
            public IPAddress Address;
            public byte[] TransactionId;
            public byte[] ReservationToken;
            public (int Code, string Reason)? AddressError;
            public readonly List<Relay> Relays = new List<Relay>();
            public readonly Dictionary<IPAddress, DateTime> Permissions = new Dictionary<IPAddress, DateTime>();
            public readonly Dictionary<ushort, Channel> Channels = new Dictionary<ushort, Channel>();
            public bool Closed;

            // of a TCP allocation (RFC 6062): its relay of TCP, and its peers' connections, of their CONNECTION-IDs
            public bool IsTcp;
            public readonly Dictionary<uint, TcpPeer> Connections = new Dictionary<uint, TcpPeer>();

            public Relay RelayOf(AddressFamily family)
            {
                foreach (var relay in Relays)
                {
                    if (relay.Family == family)
                        return relay;
                }
                return null;
            }

            // the channels of each peer: of the peer of each datagram a relay gets, at once, not of a scan of every channel
            private readonly Dictionary<IPEndPoint, Channel> _channelsOfPeer = new Dictionary<IPEndPoint, Channel>();

            public Channel ChannelOf(IPEndPoint peer) => _channelsOfPeer.TryGetValue(peer, out var channel) ? channel : null;

            public void AddChannel(Channel channel)
            {
                if (Channels.TryGetValue(channel.Number, out var old))
                    _channelsOfPeer.Remove(old.Peer);
                Channels[channel.Number] = channel;
                _channelsOfPeer[channel.Peer] = channel;
            }

            public void RemoveChannel(ushort number)
            {
                if (Channels.TryGetValue(number, out var channel))
                {
                    Channels.Remove(number);
                    _channelsOfPeer.Remove(channel.Peer);
                }
            }

            // of the datagrams relayed to the client, read of no lock - of every peer's datagram, of many threads at once, as of
            //  a call's agents each sending of its own: the permissions and the channels of each peer as of their last change,
            //  copied of each change under the lock (Publish), as they change of a request now and then, not of each datagram
            public sealed class Paths
            {
                public Dictionary<IPAddress, DateTime> Permissions = new Dictionary<IPAddress, DateTime>();
                public Dictionary<IPEndPoint, Channel> ChannelsOfPeer = new Dictionary<IPEndPoint, Channel>();
                // of the client's datagrams to its peers, of no lock either: its channels of their numbers, and its relays
                public Dictionary<ushort, Channel> Channels = new Dictionary<ushort, Channel>();
                public Relay[] Relays = Array.Empty<Relay>();

                public Relay RelayOf(AddressFamily family)
                {
                    foreach (var relay in Relays)
                    {
                        if (relay.Family == family)
                            return relay;
                    }
                    return null;
                }
            }

            private Paths _paths = new Paths();

            public Paths Current => Volatile.Read(ref _paths);

            // under the lock, of each change of Permissions or of the channels
            public void Publish() => Volatile.Write(ref _paths, new Paths
            {
                Permissions = new Dictionary<IPAddress, DateTime>(Permissions),
                ChannelsOfPeer = new Dictionary<IPEndPoint, Channel>(_channelsOfPeer),
                Channels = new Dictionary<ushort, Channel>(Channels),
                Relays = Relays.ToArray(),
            });
        }

        // a peer's connection of a TCP allocation: being made of a Connect, waiting for its ConnectionBind, or bound - relayed
        // as it is to a data connection of the client's
        private sealed class TcpPeer
        {
            public uint Id;
            public Allocation Allocation;
            public IPEndPoint Peer;
            public TcpClient Client;
            // of a Connect, until its connection is made
            public bool Connecting;
            // since when it waits for its ConnectionBind
            public DateTime Waiting;
            public bool Bound;
            public Stream Data;
            public bool Closed;
        }

        private sealed class Reservation
        {
            public Socket Socket;
            public DateTime Expires;
            public string Username;
            public IPAddress Address;
        }

        // of the quotas, under the lock: the allocations, reservations and allocations being made of each user and each
        //  client's address - counted as each is taken and let go, not of a scan of all of them of each Allocate
        private readonly Dictionary<string, int> _heldOfUser = new Dictionary<string, int>();
        private readonly Dictionary<IPAddress, int> _heldOfAddress = new Dictionary<IPAddress, int>();

        private void Hold(string user, IPAddress address, int delta)
        {
            if (user != null)
                Adjust(_heldOfUser, user, delta);
            if (address != null)
                Adjust(_heldOfAddress, address, delta);
        }

        private static void Adjust<T>(Dictionary<T, int> counts, T key, int delta)
        {
            counts.TryGetValue(key, out int count);
            count += delta;
            if (count <= 0)
                counts.Remove(key);
            else
                counts[key] = count;
        }

        private static int Count<T>(Dictionary<T, int> counts, T key) => key != null && counts.TryGetValue(key, out int count) ? count : 0;

        private readonly TurnServerOptions _options;
        private readonly StunServer _stun;
        private readonly object _sync = new object();
        private readonly Dictionary<string, Allocation> _allocations = new Dictionary<string, Allocation>();
        private readonly Dictionary<string, Reservation> _reservations = new Dictionary<string, Reservation>();
        // the peers' connections of every TCP allocation, of their CONNECTION-IDs, of a ConnectionBind to find
        private readonly Dictionary<uint, TcpPeer> _tcpPeers = new Dictionary<uint, TcpPeer>();
        // Relay ports are drawn from a CSPRNG (RFC 6056 port randomisation, RFC 8656 7.2), so they can't be predicted.
        private static readonly RandomNumberGenerator PortRandom = RandomNumberGenerator.Create();

        // A uniform integer in [min, max] (max inclusive), by rejection sampling.
        private static int RandomPort(int min, int max)
        {
            uint range = (uint)(max - min) + 1;
            uint limit = uint.MaxValue - uint.MaxValue % range;
            byte[] bytes = new byte[4];
            while (true)
            {
                lock (PortRandom)
                    PortRandom.GetBytes(bytes);
                uint value = BitConverter.ToUInt32(bytes, 0);
                if (value < limit)
                    return min + (int)(value % range);
            }
        }

        // a TCP relay's port taken of one server at a time, of this process: as it is bound of reuse, of a probe of it first
        private static readonly object TcpBinding = new object();
        private readonly Timer _timer;

        public TurnServer(TurnServerOptions options = null)
        {
            _options = options ?? new TurnServerOptions();
            if (_options.Stun.Realm == null && !_options.AllowUnauthenticated)
                throw new ArgumentException("A TURN server takes long-term credentials (RFC 8656 5): a realm and its users, or AllowUnauthenticated of an open relay.", nameof(options));
            // of TURN's attributes, and its Allocate redirected as a Binding is
            _options.Stun.IsKnownAttribute = TurnAttributeType.IsKnownOfTurn;
            _options.Stun.RedirectedMethods.Add(TurnMethod.Allocate);
            _stun = new StunServer(_options.Stun)
            {
                RequestHandler = OnRequest,
                IndicationHandler = OnIndication,
                DataHandler = OnChannelData,
            };
            _stun.ConnectionClosed += (s, connection) => Remove(connection.Key, "its connection ended");
            _timer = new Timer(_ => Sweep(), null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
            _options.LocalPeer?.Attach(this);
        }

        // of local peers: the relays of no socket, of the relayed transport addresses their clients are told of, read of every
        //  datagram of a peer's; and the ports they hold, of each address
        private readonly System.Collections.Concurrent.ConcurrentDictionary<IPEndPoint, (Allocation Allocation, Relay Relay)> _virtualRelays
            = new System.Collections.Concurrent.ConcurrentDictionary<IPEndPoint, (Allocation, Relay)>();
        private readonly HashSet<IPEndPoint> _virtualPorts = new HashSet<IPEndPoint>();

        private bool IsLocalOnly => _options.LocalPeer != null;

        /// <summary>The STUN server underneath, of its listeners.</summary>
        public StunServer Stun => _stun;

        public IPEndPoint ListenUdp(IPEndPoint endPoint) => Listening(_stun.ListenUdp(endPoint));
        public IPEndPoint ListenTcp(IPEndPoint endPoint) => Listening(_stun.ListenTcp(endPoint));
        public IPEndPoint ListenTls(IPEndPoint endPoint) => Listening(_stun.ListenTls(endPoint));
        public IPEndPoint ListenDtls(IPEndPoint endPoint) => Listening(_stun.ListenDtls(endPoint));

        // the listeners' endpoints: peers no relay is to reach, of a loop of the server's own
        private readonly List<IPEndPoint> _listeners = new List<IPEndPoint>();

        private IPEndPoint Listening(IPEndPoint endPoint)
        {
            lock (_sync)
                _listeners.Add(endPoint);
            return endPoint;
        }

        // the addresses of this host's interfaces, and the IPv4 address of the first that is up and not the loopback - of the
        //  relayed addresses of a server of no RelayAddress: read again each minute, as they change, not of each Allocate, as
        //  reading them takes tens of milliseconds on Windows, of the one thread of a listener of UDP that every client waits on
        private static readonly object HostAddressesSync = new object();
        private static HashSet<IPAddress> _hostAddresses;
        private static IPAddress _interfaceIPv4;
        private static DateTime _hostAddressesRead;

        private static HashSet<IPAddress> HostAddresses
        {
            get
            {
                lock (HostAddressesSync)
                {
                    ReadHostAddresses();
                    return _hostAddresses;
                }
            }
        }

        private static IPAddress InterfaceIPv4
        {
            get
            {
                lock (HostAddressesSync)
                {
                    ReadHostAddresses();
                    return _interfaceIPv4;
                }
            }
        }

        // under HostAddressesSync
        private static void ReadHostAddresses()
        {
            if (_hostAddresses != null && DateTime.UtcNow - _hostAddressesRead <= TimeSpan.FromMinutes(1))
                return;
            var addresses = new HashSet<IPAddress>();
            IPAddress interfaceIPv4 = null;
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    var unicasts = nic.GetIPProperties().UnicastAddresses;
                    foreach (var unicast in unicasts)
                        addresses.Add(Normalize(unicast.Address));
                    if (interfaceIPv4 == null && nic.OperationalStatus == OperationalStatus.Up && nic.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                        interfaceIPv4 = unicasts.Select(u => u.Address).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
                }
            }
            catch (NetworkInformationException)
            {
            }
            _hostAddresses = addresses;
            _interfaceIPv4 = interfaceIPv4;
            _hostAddressesRead = DateTime.UtcNow;
        }

        private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

        // Whether a peer endpoint belongs to the server itself (RFC 8656 21.2.3), so must not be relayed to:
        // - the unspecified addresses (on Linux, they reach the host);
        // - the server's listeners;
        // - any port of the host's own addresses (its interfaces, relay addresses and advertised address), since any host
        //   service listens there, firewalled from the outside or not; the one exception is a live relay of the same
        //   protocol on that very address and port, so that two clients of one server can relay to each other.
        // On the loopback only the listeners are refused here: the default policy refuses the rest, and a policy that
        // allows it (as tests do) means it.
        private bool IsOwn(IPEndPoint peer, bool tcp)
        {
            var address = Normalize(peer.Address);
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
                return true;
            bool loopback = IPAddress.IsLoopback(address);
            var hostAddresses = HostAddresses;
            bool host = !loopback && (hostAddresses.Contains(address) || address.Equals(_options.RelayAddress) || address.Equals(_options.RelayAddressV6)
                || address.Equals(_options.AdvertisedRelayAddress));
            lock (_sync)
            {
                foreach (var listener in _listeners)
                {
                    if (listener.Port == peer.Port && ((loopback || host) && (listener.Address.Equals(IPAddress.Any) || listener.Address.Equals(IPAddress.IPv6Any)) || Normalize(listener.Address).Equals(address)))
                        return true;
                }
                return host && !IsRelay(address, peer.Port, tcp, hostAddresses);
            }
        }

        // Under the lock: whether address:port is a live relay of any allocation, of the given protocol (a TCP relay's
        // listener, or a UDP relay's socket), on the relay's own address or the one it advertises.
        private bool IsRelay(IPAddress address, int port, bool tcp, HashSet<IPAddress> hostAddresses)
        {
            foreach (var allocation in _allocations.Values)
            {
                foreach (var relay in allocation.Relays)
                {
                    if ((relay.Listener != null) != tcp)
                        continue;
                    if (Matches(relay.EndPoint, address, port, hostAddresses) || Matches(relay.Advertised, address, port, hostAddresses))
                        return true;
                }
            }
            return false;
        }

        // a relay bound to an unspecified address is on every host address
        private bool Matches(IPEndPoint relay, IPAddress address, int port, HashSet<IPAddress> hostAddresses)
        {
            if (relay.Port != port)
                return false;
            var relayAddress = Normalize(relay.Address);
            if (relayAddress.Equals(IPAddress.Any) || relayAddress.Equals(IPAddress.IPv6Any))
                return hostAddresses.Contains(address) || address.Equals(_options.AdvertisedRelayAddress);
            return relayAddress.Equals(address);
        }

        // Whether the peer may be relayed to, over UDP or (for Connect) TCP: not the server's own, and allowed by the options.
        private bool IsAllowed(IPEndPoint peer, bool tcp = false)
        {
            if (peer == null)
                return false;
            // of local peers, those alone: the host's own, which IsOwn refuses, are what they are
            if (IsLocalOnly)
                return !tcp && _options.LocalPeer.IsLocal(new IPEndPoint(Normalize(peer.Address), peer.Port));
            if (IsOwn(peer, tcp))
                return false;
            return _options.AllowPeer == null || _options.AllowPeer(peer);
        }

        // whether a permission of the address may be installed: of its address alone, as a permission is of no port (RFC 8656
        // 9) - of the unspecified addresses never; of the default policy, of a public address, as TurnPeers.IsPublic of an
        // endpoint refuses port 0, which a permission's XOR-PEER-ADDRESS is of
        private bool IsAllowedPermission(IPAddress address)
        {
            address = Normalize(address);
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
                return false;
            if (IsLocalOnly)
                return _options.LocalPeer.IsLocal(new IPEndPoint(address, 0));
            if (_options.AllowPeer == null)
                return true;
            return _options.AllowPeer.Method == ((Func<IPEndPoint, bool>)TurnPeers.IsPublic).Method
                ? TurnPeers.IsPublic(address)
                : _options.AllowPeer(new IPEndPoint(address, 0));
        }

        /// <summary>The allocations there are.</summary>
        public int AllocationCount
        {
            get { lock (_sync) return _allocations.Count; }
        }

        private void Trace(string message) => _options.Trace?.Invoke(message);

        #region Requests

        private StunMessage OnRequest(StunServerRequest request)
        {
            switch (request.Message.Method)
            {
                case TurnMethod.Allocate:
                    return Allocate(request);
                case TurnMethod.Refresh:
                    return OfAllocation(request, Refresh);
                case TurnMethod.CreatePermission:
                    return OfAllocation(request, CreatePermission);
                case TurnMethod.ChannelBind:
                    return OfAllocation(request, ChannelBind);
                case TurnMethod.Connect:
                    return OfAllocation(request, Connect);
                case TurnMethod.ConnectionBind:
                    return ConnectionBind(request);
                default:
                    return null;
            }
        }

        // a request of the 5-tuple's allocation, of the credentials it was made of (RFC 8656 5)
        private StunMessage OfAllocation(StunServerRequest request, Func<StunServerRequest, Allocation, StunMessage> handler)
        {
            Allocation allocation;
            lock (_sync)
                _allocations.TryGetValue(request.Connection.Key, out allocation);
            if (allocation == null || allocation.Closed)
                return request.Error(TurnErrorCode.AllocationMismatch, "Allocation Mismatch");
            if (_options.Stun.Realm != null && allocation.Username != request.Username)
                return request.Error(TurnErrorCode.WrongCredentials, "Wrong Credentials");
            return handler(request, allocation);
        }

        private StunMessage Allocate(StunServerRequest request)
        {
            var message = request.Message;
            string key = request.Connection.Key;
            lock (_sync)
            {
                // a retransmission of the transaction that made it answered again; another of the 5-tuple, 437 (RFC 8656 7.2)
                if (_allocations.TryGetValue(key, out var existing) && !existing.Closed)
                {
                    return existing.TransactionId.SequenceEqual(message.TransactionId)
                        ? Allocated(request, existing)
                        : request.Error(TurnErrorCode.AllocationMismatch, "Allocation Mismatch");
                }
            }

            byte? transport = message.GetRequestedTransport();
            if (transport == null)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            bool tcp = transport == TurnConstants.Tcp;
            if (tcp)
            {
                // of a TCP allocation (RFC 6062 5.1): of a control connection of TCP or TLS, of none of what a relay of UDP is of;
                // of one relayed address, its control connection its own
                if (!_options.AllowTcpAllocations)
                    return request.Error(TurnErrorCode.UnsupportedTransportProtocol, "Unsupported Transport Protocol");
                if (!request.Connection.IsStream)
                    return request.Error(StunErrorCode.BadRequest, "Bad Request");
                if (message.HasAttribute(TurnAttributeType.DontFragment) || message.HasAttribute(TurnAttributeType.EvenPort)
                    || message.HasAttribute(TurnAttributeType.ReservationToken) || message.HasAttribute(TurnAttributeType.AdditionalAddressFamily))
                    return request.Error(StunErrorCode.BadRequest, "Bad Request");
            }
            else if (transport != TurnConstants.Udp)
            {
                return request.Error(TurnErrorCode.UnsupportedTransportProtocol, "Unsupported Transport Protocol");
            }

            var token = message.GetAttribute(TurnAttributeType.ReservationToken);
            bool? evenPort = message.GetEvenPort();
            var requestedFamily = message.GetAddressFamily(TurnAttributeType.RequestedAddressFamily);
            var additionalFamily = message.GetAddressFamily(TurnAttributeType.AdditionalAddressFamily);
            bool reserveNext = evenPort == true;
            if (token != null && (evenPort != null || requestedFamily != null || additionalFamily != null))
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            if (requestedFamily != null && additionalFamily != null)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            if (reserveNext && additionalFamily != null)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            if (additionalFamily != null && additionalFamily != AddressFamily.InterNetworkV6)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            // of local peers: relays of UDP of no socket, of no port of another to reserve
            if (IsLocalOnly && tcp)
                return request.Error(TurnErrorCode.UnsupportedTransportProtocol, "Unsupported Transport Protocol");
            if (IsLocalOnly && (token != null || reserveNext))
                return request.Error(TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");

            // the family asked for, IPv4 of none (RFC 8656 7.2)
            var family = requestedFamily ?? AddressFamily.InterNetwork;
            if (family == AddressFamily.Unknown)
                return request.Error(TurnErrorCode.AddressFamilyNotSupported, "Address Family not Supported");
            if (token == null && RelayAddressOf(family, request.Connection) == null)
                return request.Error(TurnErrorCode.AddressFamilyNotSupported, "Address Family not Supported");

            var clientAddress = Normalize(request.Connection.RemoteEndPoint.Address);
            lock (_sync)
            {
                // the reservations of EVEN-PORT ports too, as each holds a port as an allocation does; and the allocations
                // being made of other connections now, whose sockets are being bound outside the lock, that Allocates at once
                // of many connections take no more than the quotas
                if (Count(_heldOfUser, request.Username) >= _options.MaxAllocationsPerUser)
                    return request.Error(TurnErrorCode.AllocationQuotaReached, "Allocation Quota Reached");
                if (Count(_heldOfAddress, clientAddress) >= _options.MaxAllocationsPerAddress)
                    return request.Error(TurnErrorCode.AllocationQuotaReached, "Allocation Quota Reached");
                if (_allocations.Count + _reservations.Count + _pending >= _options.MaxAllocations)
                    return request.Error(TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");
                _pending++;
                Hold(request.Username, clientAddress, 1);
            }
            StunMessage response = null;
            try
            {
                response = AllocateRelays(request, message, key, tcp, token, evenPort, reserveNext, family, additionalFamily, clientAddress);
                return response;
            }
            finally
            {
                lock (_sync)
                {
                    _pending--;
                    // the slot the allocation holds from now, given back as it ends; of one not made, at once
                    if (response == null || response.Class != StunMessageClass.SuccessResponse)
                        Hold(request.Username, clientAddress, -1);
                }
            }
        }

        // the allocations being made now, of their quota's slot taken before their sockets are bound
        private int _pending;

        // of the slot of the quotas taken: the relays bound, and the allocation of them
        private StunMessage AllocateRelays(StunServerRequest request, StunMessage message, string key, bool tcp, StunAttribute token, bool? evenPort, bool reserveNext,
            AddressFamily family, AddressFamily? additionalFamily, IPAddress clientAddress)
        {
            DateTime expires = DateTime.UtcNow + Lifetime(message, false);
            var allocation = new Allocation
            {
                Key = key,
                Connection = request.Connection,
                Username = request.Username,
                Address = clientAddress,
                TransactionId = message.TransactionId,
                IsTcp = tcp,
            };

            if (tcp)
            {
                var listener = BindTcp(RelayAddressOf(family, request.Connection));
                if (listener == null)
                    return request.Error(TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");
                allocation.Relays.Add(MakeTcpRelay(listener, expires));
            }
            else if (token != null)
            {
                // of a port reserved of an EVEN-PORT before
                Reservation reservation;
                lock (_sync)
                {
                    string tokenKey = Convert.ToBase64String(token.Value);
                    if (_reservations.TryGetValue(tokenKey, out reservation))
                    {
                        _reservations.Remove(tokenKey);
                        Hold(reservation.Username, reservation.Address, -1);
                    }
                }
                if (reservation == null || reservation.Expires < DateTime.UtcNow)
                {
                    reservation?.Socket.Dispose();
                    return request.Error(TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");
                }
                allocation.Relays.Add(MakeRelay(reservation.Socket, expires));
            }
            else if (IsLocalOnly)
            {
                var relay = MakeVirtualRelay(RelayAddressOf(family, request.Connection), evenPort != null, expires);
                if (relay == null)
                    return request.Error(TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");
                allocation.Relays.Add(relay);
                if (additionalFamily != null)
                {
                    var v6 = RelayAddressOf(AddressFamily.InterNetworkV6, request.Connection);
                    var second = v6 != null ? MakeVirtualRelay(v6, false, expires) : null;
                    if (second != null)
                        allocation.Relays.Add(second);
                    else
                        allocation.AddressError = v6 == null ? (TurnErrorCode.AddressFamilyNotSupported, "Address Family not Supported") : (TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");
                }
            }
            else
            {
                var address = RelayAddressOf(family, request.Connection);
                Socket reserved = null;
                var socket = evenPort != null ? BindEven(address, reserveNext, out reserved) : Bind(address);
                if (socket == null)
                    return request.Error(TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");
                allocation.Relays.Add(MakeRelay(socket, expires));
                if (reserved != null)
                {
                    byte[] value = new byte[8];
                    using (var random = RandomNumberGenerator.Create())
                        random.GetBytes(value);
                    allocation.ReservationToken = value;
                    lock (_sync)
                    {
                        _reservations[Convert.ToBase64String(value)] = new Reservation { Socket = reserved, Expires = DateTime.UtcNow + ReservationLifetime, Username = request.Username, Address = clientAddress };
                        Hold(request.Username, clientAddress, 1);
                    }
                }

                // the IPv6 relay of a dual allocation, or the reason there is none (RFC 8656 7.2 step 9)
                if (additionalFamily != null)
                {
                    var v6 = RelayAddressOf(AddressFamily.InterNetworkV6, request.Connection);
                    var second = v6 != null ? Bind(v6) : null;
                    if (second != null)
                        allocation.Relays.Add(MakeRelay(second, expires));
                    else
                        allocation.AddressError = v6 == null ? (TurnErrorCode.AddressFamilyNotSupported, "Address Family not Supported") : (TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");
                }
            }

            lock (_sync)
            {
                _allocations[key] = allocation;
                allocation.Publish();
            }
            foreach (var relay in allocation.Relays)
            {
                if (relay.IsVirtual)
                    _virtualRelays[relay.Advertised] = (allocation, relay);
                else if (relay.Listener != null)
                    _ = AcceptPeersAsync(allocation, relay);
                else
                    StartRelay(allocation, relay);
            }
            Trace($"Allocated {(tcp ? "TCP " : "")}{string.Join(", ", allocation.Relays.Select(r => r.EndPoint))} for {request.Connection.RemoteEndPoint} of {allocation.Username}");
            return Allocated(request, allocation);
        }

        private StunMessage Allocated(StunServerRequest request, Allocation allocation)
        {
            var response = request.Success();
            foreach (var relay in allocation.Relays)
                response.AddXorAddress(relay.Advertised, TurnAttributeType.XorRelayedAddress);
            response.AddLifetime(allocation.Relays.Max(r => r.Expires) - DateTime.UtcNow);
            if (allocation.ReservationToken != null)
                response.AddAttribute(TurnAttributeType.ReservationToken, allocation.ReservationToken);
            response.AddXorAddress(request.Connection.RemoteEndPoint);
            // of IPv6, the family not allocated (RFC 8656 18.12)
            if (allocation.AddressError != null)
                response.AddAddressError(AddressFamily.InterNetworkV6, allocation.AddressError.Value.Code, allocation.AddressError.Value.Reason);
            return response;
        }

        private StunMessage Refresh(StunServerRequest request, Allocation allocation)
        {
            var message = request.Message;
            List<Relay> relays;
            var requestedFamily = message.GetAddressFamily(TurnAttributeType.RequestedAddressFamily);
            lock (_sync)
            {
                relays = allocation.Relays.ToList();
                if (requestedFamily != null)
                {
                    relays = relays.Where(r => r.Family == requestedFamily.Value).ToList();
                    if (relays.Count == 0)
                        return request.Error(TurnErrorCode.PeerAddressFamilyMismatch, "Peer Address Family Mismatch");
                }
            }

            var lifetime = Lifetime(message, true);
            var response = request.Success();
            if (lifetime == TimeSpan.Zero)
            {
                foreach (var relay in relays)
                    RemoveRelay(allocation, relay, "deleted by its client");
                response.AddLifetime(TimeSpan.Zero);
                return response;
            }
            lock (_sync)
            {
                foreach (var relay in relays)
                    relay.Expires = DateTime.UtcNow + lifetime;
            }
            response.AddLifetime(lifetime);
            return response;
        }

        private StunMessage CreatePermission(StunServerRequest request, Allocation allocation)
        {
            var peers = request.Message.GetXorAddresses(TurnAttributeType.XorPeerAddress);
            if (peers.Count == 0 || peers.Any(p => p == null))
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            lock (_sync)
            {
                if (peers.Any(p => allocation.RelayOf(p.AddressFamily) == null))
                    return request.Error(TurnErrorCode.PeerAddressFamilyMismatch, "Peer Address Family Mismatch");
            }
            // of each address alone, as a permission is of no port (RFC 8656 9.1)
            if (peers.Any(p => !IsAllowedPermission(p.Address)))
                return request.Error(TurnErrorCode.Forbidden, "Forbidden");
            lock (_sync)
            {
                // of the addresses the peers' datagrams are of: an IPv4 address mapped to IPv6 as the IPv4 one
                var addresses = peers.Select(p => Normalize(p.Address)).Distinct().ToList();
                int added = addresses.Count(a => !allocation.Permissions.ContainsKey(a));
                if (allocation.Permissions.Count + added > _options.MaxPermissionsPerAllocation)
                    return request.Error(TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");
                foreach (var address in addresses)
                    allocation.Permissions[address] = DateTime.UtcNow + PermissionLifetime;
                allocation.Publish();
            }
            return request.Success();
        }

        private StunMessage ChannelBind(StunServerRequest request, Allocation allocation)
        {
            // of a TCP allocation, no channels: its data goes over connections of their own (RFC 6062 3)
            if (allocation.IsTcp)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            var message = request.Message;
            ushort? number = message.GetChannelNumber();
            var peer = message.GetXorAddress(TurnAttributeType.XorPeerAddress);
            if (number == null || peer == null)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            // of the endpoint the peer's datagrams are of: an IPv4 address mapped to IPv6 as the IPv4 one
            peer = new IPEndPoint(Normalize(peer.Address), peer.Port);
            ushort channel = number.Value;
            if (channel < TurnConstants.MinChannel || channel > TurnConstants.MaxChannel)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            lock (_sync)
            {
                if (allocation.RelayOf(peer.AddressFamily) == null)
                    return request.Error(TurnErrorCode.PeerAddressFamilyMismatch, "Peer Address Family Mismatch");
            }
            if (!IsAllowed(peer))
                return request.Error(TurnErrorCode.Forbidden, "Forbidden");

            lock (_sync)
            {
                if (!allocation.Permissions.ContainsKey(peer.Address) && allocation.Permissions.Count >= _options.MaxPermissionsPerAllocation)
                    return request.Error(TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");
                // the channel bound to another peer, or the peer to another channel (RFC 8656 12.2)
                if (allocation.Channels.TryGetValue(channel, out var bound) && !bound.Peer.Equals(peer))
                    return request.Error(StunErrorCode.BadRequest, "Bad Request");
                var other = allocation.ChannelOf(peer);
                if (other != null && other.Number != channel)
                    return request.Error(StunErrorCode.BadRequest, "Bad Request");

                allocation.AddChannel(new Channel { Number = channel, Peer = peer, Expires = DateTime.UtcNow + ChannelLifetime });
                allocation.Permissions[peer.Address] = DateTime.UtcNow + PermissionLifetime;
                allocation.Publish();
            }
            return request.Success();
        }

        // the lifetime asked for, of the default and the maximum (RFC 8656 7.2, 8.2): of a Refresh of 0, 0
        private TimeSpan Lifetime(StunMessage message, bool refresh)
        {
            TimeSpan? asked = message.GetLifetime();
            if (refresh && asked == TimeSpan.Zero)
                return TimeSpan.Zero;
            if (asked == null)
                return _options.DefaultLifetime;
            var lifetime = asked.Value < _options.MaxLifetime ? asked.Value : _options.MaxLifetime;
            return lifetime > _options.DefaultLifetime ? lifetime : _options.DefaultLifetime;
        }

        #endregion // Requests

        #region Relays

        private IPAddress RelayAddressOf(AddressFamily family, StunServerConnection connection)
        {
            if (family == AddressFamily.InterNetworkV6)
            {
                // of none given, of a listener of an address of IPv6 of its own, it
                var own = connection.LocalEndPoint.Address;
                return _options.RelayAddressV6
                    ?? (own.AddressFamily == AddressFamily.InterNetworkV6 && !own.Equals(IPAddress.IPv6Any) && !own.IsIPv6LinkLocal ? own : null);
            }
            if (_options.RelayAddress != null)
                return _options.RelayAddress;
            var local = connection.LocalEndPoint.Address;
            // of local peers, not of the loopback a client connected over: no agent of a host's candidates pairs with it,
            //  as a peer of an interface's would
            if (local.AddressFamily == AddressFamily.InterNetwork && !local.Equals(IPAddress.Any) && !(IsLocalOnly && IPAddress.IsLoopback(local)))
                return local;
            var address = InterfaceIPv4;
            if (address != null)
                return address;
            // of a host of the loopback alone, it after all
            return IPAddress.IsLoopback(local) && local.AddressFamily == AddressFamily.InterNetwork ? local : null;
        }

        private Relay MakeRelay(Socket socket, DateTime expires)
        {
            var endPoint = (IPEndPoint)socket.LocalEndPoint;
            var advertised = _options.AdvertisedRelayAddress != null && endPoint.AddressFamily == _options.AdvertisedRelayAddress.AddressFamily
                ? new IPEndPoint(_options.AdvertisedRelayAddress, endPoint.Port)
                : endPoint;
            return new Relay { Socket = socket, Sender = new UdpSender(socket), EndPoint = endPoint, Advertised = advertised, Expires = expires };
        }

        // of local peers: a relay of a port of the range at random, held of no socket - no datagram comes to it, its peers'
        //  data handed to it of SendFromPeer - of null of none free
        private Relay MakeVirtualRelay(IPAddress address, bool even, DateTime expires)
        {
            if (address == null)
                return null;
            for (int attempt = 0; attempt < 64; attempt++)
            {
                int port = RandomPort(_options.PortMin, _options.PortMax);
                if (even)
                    port &= ~1;
                if (port < _options.PortMin)
                    continue;
                var endPoint = new IPEndPoint(address, port);
                lock (_sync)
                {
                    if (!_virtualPorts.Add(endPoint))
                        continue;
                }
                var advertised = _options.AdvertisedRelayAddress != null && address.AddressFamily == _options.AdvertisedRelayAddress.AddressFamily
                    ? new IPEndPoint(_options.AdvertisedRelayAddress, port)
                    : endPoint;
                return new Relay { EndPoint = endPoint, Advertised = advertised, Expires = expires, IsVirtual = true };
            }
            return null;
        }

        // a port of the range at random (RFC 6056), as RFC 8656 7.2 recommends
        private Socket Bind(IPAddress address)
        {
            for (int attempt = 0; attempt < 64; attempt++)
            {
                int port;
                port = RandomPort(_options.PortMin, _options.PortMax);
                var socket = TryBind(address, port);
                if (socket != null)
                    return socket;
            }
            return null;
        }

        // an even port, and of a reservation, the odd one after it too
        private Socket BindEven(IPAddress address, bool reserveNext, out Socket next)
        {
            next = null;
            for (int attempt = 0; attempt < 64; attempt++)
            {
                int port;
                port = RandomPort(_options.PortMin, Math.Max(_options.PortMin, _options.PortMax - 1)) & ~1;
                if (port < _options.PortMin || port + (reserveNext ? 1 : 0) > _options.PortMax)
                    continue;
                var socket = TryBind(address, port);
                if (socket == null)
                    continue;
                if (!reserveNext)
                    return socket;
                next = TryBind(address, port + 1);
                if (next != null)
                    return socket;
                socket.Dispose();
            }
            return null;
        }

        private static Socket TryBind(IPAddress address, int port)
        {
            // Windows binds a specific address over a port another socket holds of the wildcard, and the datagrams to that
            //  address are the relay's from then, not their owner's - of a client of this host, of an ephemeral port of the
            //  relays' range, its server's answers. Of a port of the wildcard taken, another: Linux refuses that bind itself
            if (Environment.OSVersion.Platform == PlatformID.Win32NT && !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any)
                && IsWildcardTaken(address.AddressFamily, port))
                return null;
            var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                socket.ExclusiveAddressUse = true;
                socket.Bind(new IPEndPoint(address, port));
                if (Environment.OSVersion.Platform == PlatformID.Win32NT)
                {
                    // Windows reports an ICMP port unreachable of a datagram sent before as a reset of the next receive
                    const int SIO_UDP_CONNRESET = -1744830452;
                    socket.IOControl(SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, null);
                }
                return socket;
            }
            catch (SocketException)
            {
                socket.Dispose();
                return null;
            }
        }

        // whether a socket holds the port of the wildcard address of the family: of a probe of it, exclusive, let go at once
        private static bool IsWildcardTaken(AddressFamily family, int port)
        {
            using (var probe = new Socket(family, SocketType.Dgram, ProtocolType.Udp))
            {
                try
                {
                    probe.ExclusiveAddressUse = true;
                    probe.Bind(new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, port));
                    return false;
                }
                catch (SocketException)
                {
                    return true;
                }
            }
        }

        // a peer's datagram of count bytes at offset of the buffer - of RelayRoom before it and FramingTail after it - to the
        //  client of the allocation, of a permission of its
        //  address - of ChannelData of a channel bound to the peer, else of a Data indication - framed where it is; false of none
        private bool ToClient(Allocation allocation, IPEndPoint peer, byte[] buffer, int offset, int count)
        {
            // of more than a Data indication's 16 bit length takes, framed: dropped, as no client could read it
            if (TurnIndication.Size(peer, count, false) - StunMessage.HeaderLength > ushort.MaxValue)
                return false;
            // of no lock: of the agents of a call each sending of its own thread, the server's lock taken of each datagram held
            //  them up of each other's
            if (Volatile.Read(ref allocation.Closed))
                return false;
            var paths = allocation.Current;
            DateTime now = DateTime.UtcNow;
            if (!paths.Permissions.TryGetValue(peer.Address, out DateTime until) || until < now)
                return false;
            if (paths.ChannelsOfPeer.TryGetValue(peer, out var channel) && channel.Expires < now)
                channel = null;

            int start, length;
            if (channel != null)
            {
                start = offset - StunFraming.ChannelDataHeaderLength;
                length = TurnChannelData.Frame(buffer.AsSpan(start), channel.Number, count, allocation.Connection.IsStream);
            }
            else
            {
                start = offset - TurnIndication.HeaderSize(peer);
                length = TurnIndication.Frame(buffer.AsSpan(start), TurnMethod.Data, peer, count);
            }
            allocation.Connection.Send(buffer, start, length);
            return true;
        }

        /// <inheritdoc/>
        public bool IsRelayed(IPEndPoint address) => address != null && _virtualRelays.ContainsKey(address);

        /// <inheritdoc/>
        public bool SendFromPeer(IPEndPoint relayed, IPEndPoint peer, ReadOnlySpan<byte> data)
        {
            if (!LocalPathOf(relayed, peer, out var allocation, out var from))
                return false;
            // of the header written before it, of the most an indication of IPv6 takes, and the padding after it
            byte[] framed = ArrayPool<byte>.Shared.Rent(RelayRoom + data.Length + FramingTail);
            try
            {
                data.CopyTo(framed.AsSpan(RelayRoom));
                return ToClient(allocation, from, framed, RelayRoom, data.Length);
            }
            catch (Exception ex) when (ex is ObjectDisposedException || ex is IOException || ex is SocketException)
            {
                return false;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(framed);
            }
        }

        /// <inheritdoc/>
        public bool SendFromPeer(IPEndPoint relayed, IPEndPoint peer, byte[] buffer, int offset, int count)
        {
            if (buffer == null)
                throw new ArgumentNullException(nameof(buffer));
            if (offset < 0 || count < 0 || count > buffer.Length - offset)
                throw new ArgumentOutOfRangeException(nameof(count));
            // of too little room around it: of a copy
            if (offset < RelayRoom || buffer.Length - offset - count < FramingTail)
                return SendFromPeer(relayed, peer, new ReadOnlySpan<byte>(buffer, offset, count));
            if (!LocalPathOf(relayed, peer, out var allocation, out var from))
                return false;
            try
            {
                return ToClient(allocation, from, buffer, offset, count);
            }
            catch (Exception ex) when (ex is ObjectDisposedException || ex is IOException || ex is SocketException)
            {
                return false;
            }
        }

        // the allocation of a relayed address of no socket, and the peer its client sent to there - its answers of that
        //  endpoint, whichever of the peer's sends them
        private bool LocalPathOf(IPEndPoint relayed, IPEndPoint peer, out Allocation allocation, out IPEndPoint from)
        {
            allocation = null;
            from = null;
            if (relayed == null || !_virtualRelays.TryGetValue(relayed, out var of))
                return false;
            allocation = of.Allocation;
            from = Volatile.Read(ref of.Relay.LocalPeer) ?? peer;
            return from != null;
        }

        /// <summary>
        /// The bytes before a peer's datagram its header is written in, of <see cref="SendFromPeer(IPEndPoint, IPEndPoint, byte[],
        /// int, int)"/>: of a Data indication of a peer of IPv6 - a message's header, an XOR-PEER-ADDRESS's and DATA's own -
        /// the most of any.
        /// </summary>
        public const int FramingRoom = 48;

        /// <summary>The bytes after it its padding is written in: of DATA, or of ChannelData over a stream, to 4 bytes.</summary>
        public const int FramingTail = 3;

        private const int RelayRoom = FramingRoom;

        // a Send indication: to a peer of a permission, of the DF bit of a DONT-FRAGMENT (RFC 8656 11.2)
        private void OnIndication(StunMessage indication, StunServerConnection connection)
        {
            if (indication.Method != TurnMethod.Send)
                return;
            var peer = indication.GetXorAddress(TurnAttributeType.XorPeerAddress);
            var data = indication.GetAttribute(TurnAttributeType.Data);
            if (peer == null || data == null)
                return;
            if (!IsAllowed(peer))
                return;
            var allocation = AllocationOf(connection);
            if (allocation != null)
                SendToPeer(allocation, peer, data.Value, 0, data.Value.Length, indication.HasAttribute(TurnAttributeType.DontFragment), true);
        }

        // the allocation of a connection's 5-tuple, open: of the one found of it before, kept on it, of no lock and no lookup of
        //  its key of each datagram - of one thread of every client's datagrams, its share of each of them
        private Allocation AllocationOf(StunServerConnection connection)
        {
            if (Volatile.Read(ref connection.State) is Allocation known && !Volatile.Read(ref known.Closed))
                return known;
            Allocation allocation;
            lock (_sync)
                _allocations.TryGetValue(connection.Key, out allocation);
            if (allocation == null || allocation.Closed)
                return null;
            Volatile.Write(ref connection.State, allocation);
            return allocation;
        }

        // ChannelData of the client's: of a channel bound, to its peer (RFC 8656 12.6)
        private void OnChannelData(StunServerConnection connection, byte[] buffer, int offset, int count)
        {
            if (!TurnChannelData.TryRead(buffer, offset, count, out ushort number, out int dataOffset, out int length))
                return;
            var allocation = AllocationOf(connection);
            if (allocation == null || !allocation.Current.Channels.TryGetValue(number, out var channel) || channel.Expires < DateTime.UtcNow)
                return;
            SendToPeer(allocation, channel.Peer, buffer, dataOffset, length, false, false);
        }

        // of no lock: of the allocation's paths as of their last change (Allocation.Publish)
        private void SendToPeer(Allocation allocation, IPEndPoint peer, byte[] buffer, int offset, int count, bool dontFragment, bool checkPermission)
        {
            if (Volatile.Read(ref allocation.Closed))
                return;
            var paths = allocation.Current;
            var relay = paths.RelayOf(peer.AddressFamily);
            // of a relay of TCP, nothing of a Send indication: its data goes over connections of their own
            if (relay == null || relay.Socket == null && !relay.IsVirtual)
                return;
            if (checkPermission && (!paths.Permissions.TryGetValue(peer.Address, out DateTime until) || until < DateTime.UtcNow))
                return;
            // the first peer its client sent to, whose its peers' answers are told to be of
            if (relay.IsVirtual && Volatile.Read(ref relay.LocalPeer) == null)
                Interlocked.CompareExchange(ref relay.LocalPeer, peer, null);
            if (relay.IsVirtual)
            {
                // of a call, of no socket: of the relayed address the client was told of, as the peer's datagram would be of it
                try
                {
                    _options.LocalPeer.Deliver(peer, relay.Advertised, buffer, offset, count);
                }
                catch (Exception ex)
                {
                    Trace($"Delivery to {peer} failed: {ex.Message}");
                }
                return;
            }
            try
            {
                // the DF bit set again only as a Send indication's DONT-FRAGMENT changes it; of one connection's datagrams,
                //  of one thread at a time
                if (relay.Family == AddressFamily.InterNetwork && relay.DontFragment != dontFragment)
                {
                    lock (relay)
                    {
                        relay.Socket.DontFragment = dontFragment;
                        relay.DontFragment = dontFragment;
                    }
                }
                relay.Sender.SendTo(buffer, offset, count, peer);
            }
            catch (Exception ex) when (ex is SocketException || ex is ObjectDisposedException)
            {
            }
        }

        #endregion // Relays

        #region TCP allocations

        private Relay MakeTcpRelay(TcpListener listener, DateTime expires)
        {
            var endPoint = (IPEndPoint)listener.LocalEndpoint;
            var advertised = _options.AdvertisedRelayAddress != null && endPoint.AddressFamily == _options.AdvertisedRelayAddress.AddressFamily
                ? new IPEndPoint(_options.AdvertisedRelayAddress, endPoint.Port)
                : endPoint;
            return new Relay { Listener = listener, EndPoint = endPoint, Advertised = advertised, Expires = expires };
        }

        // a listener of TCP of a port of the range at random: its port the one the connections of Connect are made of too, the
        // relayed address their peers see (RFC 6062 5.2)
        private TcpListener BindTcp(IPAddress address)
        {
            if (address == null)
                return null;
            for (int attempt = 0; attempt < 64; attempt++)
            {
                int port;
                port = RandomPort(_options.PortMin, _options.PortMax);
                lock (TcpBinding)
                {
                    // of a port no socket has: one of reuse is bound over another's of reuse - another relay's - which would
                    // take its peers' connections
                    if (!IsFreeTcpPort(address, port))
                        continue;
                    var listener = new TcpListener(address, port);
                    try
                    {
                        // a port of a listener bound again - of a connection of Connect - of the address reused of both; of
                        // Windows, of a listener not of its exclusive use, as .NET's is of it there
                        if (Environment.OSVersion.Platform == PlatformID.Win32NT)
                            listener.ExclusiveAddressUse = false;
                        listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                        listener.Start();
                        return listener;
                    }
                    catch (SocketException)
                    {
                        listener.Stop();
                    }
                }
            }
            return null;
        }

        // whether a socket of no reuse is bound of the port: of none of anyone's - a listener of reuse too - on it
        private static bool IsFreeTcpPort(IPAddress address, int port)
        {
            using (var probe = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
            {
                try
                {
                    probe.Bind(new IPEndPoint(address, port));
                    return true;
                }
                catch (SocketException)
                {
                    return false;
                }
            }
        }

        // under the lock: a peer's connection of the allocation, of a CONNECTION-ID of none other's
        private TcpPeer AddTcpPeer(Allocation allocation, IPEndPoint peer, TcpClient client, bool connecting)
        {
            byte[] value = new byte[4];
            uint id;
            using (var random = RandomNumberGenerator.Create())
            {
                do
                {
                    random.GetBytes(value);
                    id = BinaryPrimitives.ReadUInt32BigEndian(value);
                }
                while (id == 0 || _tcpPeers.ContainsKey(id));
            }
            var tcpPeer = new TcpPeer { Id = id, Allocation = allocation, Peer = peer, Client = client, Connecting = connecting, Waiting = DateTime.UtcNow };
            allocation.Connections[id] = tcpPeer;
            _tcpPeers[id] = tcpPeer;
            return tcpPeer;
        }

        // the peers' connections to the relayed address: of a permission of their address, told of to the client of a
        // ConnectionAttempt; else closed as they are accepted (RFC 6062 5.3)
        private async Task AcceptPeersAsync(Allocation allocation, Relay relay)
        {
            while (true)
            {
                TcpClient client;
                try
                {
                    client = await relay.Listener.AcceptTcpClientAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is ObjectDisposedException || ex is InvalidOperationException)
                {
                    return;
                }
                catch (SocketException)
                {
                    if (allocation.Closed)
                        return;
                    continue;
                }

                IPEndPoint peer;
                try
                {
                    var remote = (IPEndPoint)client.Client.RemoteEndPoint;
                    peer = new IPEndPoint(Normalize(remote.Address), remote.Port);
                }
                catch (Exception ex) when (ex is SocketException || ex is ObjectDisposedException)
                {
                    client.Dispose();
                    continue;
                }

                TcpPeer accepted = null;
                string refused = null;
                lock (_sync)
                {
                    if (allocation.Closed)
                        refused = "its allocation ended";
                    else if (!allocation.Permissions.TryGetValue(peer.Address, out DateTime until) || until < DateTime.UtcNow)
                        refused = "of no permission";
                    else if (allocation.Connections.Count >= _options.MaxConnectionsPerAllocation)
                        refused = $"{_options.MaxConnectionsPerAllocation} connections already";
                    else if (allocation.Connections.Values.Any(c => c.Peer.Equals(peer)))
                        refused = "a connection of the peer's already";
                    else
                        accepted = AddTcpPeer(allocation, peer, client, false);
                }
                if (accepted == null)
                {
                    Trace($"Connection of {peer} to {relay.EndPoint} closed: {refused}");
                    client.Dispose();
                    if (allocation.Closed)
                        return;
                    continue;
                }

                var attempt = new StunMessage(TurnMethod.ConnectionAttempt, StunMessageClass.Indication)
                    .AddXorAddress(peer, TurnAttributeType.XorPeerAddress)
                    .AddConnectionId(accepted.Id);
                if (_options.Stun.Software != null)
                    attempt.AddString(StunAttributeType.Software, _options.Stun.Software);
                if (allocation.Connection.Send(attempt.ToBytes(null, false)))
                    Trace($"Connection {accepted.Id} of {peer} to {relay.EndPoint}: told of to {allocation.Connection.RemoteEndPoint}");
                else
                    CloseTcpPeer(accepted, "its client's control connection ended");
            }
        }

        // a Connect (RFC 6062 5.2): a connection to the peer of the relayed address, answered once it is made, of its
        // CONNECTION-ID, or once it failed, 447; one of a peer the allocation has a connection of already, 446
        private StunMessage Connect(StunServerRequest request, Allocation allocation)
        {
            if (!allocation.IsTcp)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            var peer = request.Message.GetXorAddress(TurnAttributeType.XorPeerAddress);
            if (peer == null)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            peer = new IPEndPoint(Normalize(peer.Address), peer.Port);
            Relay relay;
            lock (_sync)
                relay = allocation.RelayOf(peer.AddressFamily);
            if (relay == null)
                return request.Error(TurnErrorCode.PeerAddressFamilyMismatch, "Peer Address Family Mismatch");
            if (!IsAllowed(peer, tcp: true))
                return request.Error(TurnErrorCode.Forbidden, "Forbidden");

            TcpPeer pending;
            lock (_sync)
            {
                if (allocation.Closed)
                    return request.Error(TurnErrorCode.AllocationMismatch, "Allocation Mismatch");
                // one connection of a peer's transport address, being made, waiting or bound (RFC 6062 3, 5.2)
                if (allocation.Connections.Values.Any(c => c.Peer.Equals(peer)))
                    return request.Error(TurnErrorCode.ConnectionAlreadyExists, "Connection Already Exists");
                if (allocation.Connections.Count >= _options.MaxConnectionsPerAllocation)
                    return request.Error(TurnErrorCode.InsufficientCapacity, "Insufficient Capacity");
                pending = AddTcpPeer(allocation, peer, null, true);
            }
            _ = ConnectPeerAsync(request, relay, pending);
            // answered of the connection, once it is made or it failed
            return null;
        }

        private async Task ConnectPeerAsync(StunServerRequest request, Relay relay, TcpPeer pending)
        {
            var socket = new Socket(pending.Peer.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            string failure = null;
            try
            {
                // of the relayed address, its listener's port (RFC 6062 5.2)
                socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                socket.Bind(relay.EndPoint);
                var connect = socket.ConnectAsync(pending.Peer);
                if (await Task.WhenAny(connect, Task.Delay(TurnConstants.ConnectTimeout)).ConfigureAwait(false) != connect)
                    throw new SocketException((int)SocketError.TimedOut);
                await connect.ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is SocketException || ex is ObjectDisposedException)
            {
                failure = ex.Message;
            }

            StunMessage response = null;
            lock (_sync)
            {
                if (failure == null && !pending.Closed && !pending.Allocation.Closed)
                {
                    pending.Client = new TcpClient { Client = socket };
                    pending.Connecting = false;
                    pending.Waiting = DateTime.UtcNow;
                    response = request.Success().AddConnectionId(pending.Id);
                }
                else
                {
                    failure ??= "its allocation ended";
                }
            }
            if (response == null)
            {
                socket.Dispose();
                CloseTcpPeer(pending, "its Connect failed: " + failure);
                response = request.Error(TurnErrorCode.ConnectionTimeoutOrFailure, "Connection Timeout or Failure");
            }
            else
            {
                Trace($"Connection {pending.Id} of {relay.EndPoint} to {pending.Peer}");
            }
            request.Respond(response);
        }

        // a ConnectionBind (RFC 6062 5.4): a new connection of the client's - not its control connection - of the credentials
        // of the allocation, of the CONNECTION-ID of a peer's connection waiting; relayed to it as it is once answered
        private StunMessage ConnectionBind(StunServerRequest request)
        {
            var connection = request.Connection;
            if (!connection.IsStream)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            uint? id = request.Message.GetConnectionId();
            if (id == null)
                return request.Error(StunErrorCode.BadRequest, "Bad Request");
            TcpPeer peer;
            lock (_sync)
            {
                if (_allocations.ContainsKey(connection.Key))
                    return request.Error(StunErrorCode.BadRequest, "Bad Request");
                // of a CONNECTION-ID of no connection waiting, or of another user's: the connection closed once answered, that
                // no one guesses the IDs of others' connections over it, one after another
                if (!_tcpPeers.TryGetValue(id.Value, out peer) || peer.Bound || peer.Connecting || peer.Closed || peer.Allocation.Closed)
                {
                    connection.Handoff = Closing;
                    return request.Error(StunErrorCode.BadRequest, "Bad Request");
                }
                if (_options.Stun.Realm != null && peer.Allocation.Username != request.Username)
                {
                    connection.Handoff = Closing;
                    return request.Error(TurnErrorCode.WrongCredentials, "Wrong Credentials");
                }
                peer.Bound = true;
            }
            connection.Handoff = stream => RelayTcpAsync(peer, stream);
            Trace($"Connection {peer.Id} of {peer.Peer} bound to {connection.RemoteEndPoint}");
            return request.Success();
        }

        // a connection taken over of nothing: closed once the response before is sent
        private static Task Closing(Stream stream) => Task.CompletedTask;

        // a peer's connection and the client's data connection of it, each relayed to the other as it is - what the peer sent
        // before, left in its socket, first - until either ends, which ends the other (RFC 6062 5.4, 5.5)
        private async Task RelayTcpAsync(TcpPeer peer, Stream data)
        {
            NetworkStream peerStream;
            lock (_sync)
            {
                if (peer.Closed)
                    return;
                peer.Data = data;
                peerStream = peer.Client.GetStream();
            }
            try
            {
                var toPeer = CopyAsync(data, peerStream);
                var toClient = CopyAsync(peerStream, data);
                await Task.WhenAny(toPeer, toClient).ConfigureAwait(false);
            }
            finally
            {
                CloseTcpPeer(peer, "its connection ended");
            }
        }

        // of TCP's own flow control: what is not written is not read either (RFC 6062 3)
        private static async Task CopyAsync(Stream from, Stream to)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(16384);
            try
            {
                while (true)
                {
                    int read = await from.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                    if (read == 0)
                        return;
                    await to.WriteAsync(buffer, 0, read).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is IOException || ex is ObjectDisposedException || ex is SocketException || ex is InvalidOperationException)
            {
            }
            finally
            {
                // of what TLS decrypted: cleared, before the pool hands it to anything else
                ArrayPool<byte>.Shared.Return(buffer, true);
            }
        }

        private void CloseTcpPeer(TcpPeer peer, string why)
        {
            TcpClient client;
            Stream data;
            lock (_sync)
            {
                if (peer.Closed)
                    return;
                peer.Closed = true;
                peer.Allocation.Connections.Remove(peer.Id);
                _tcpPeers.Remove(peer.Id);
                client = peer.Client;
                data = peer.Data;
            }
            client?.Dispose();
            try
            {
                data?.Dispose();
            }
            catch (Exception ex) when (ex is IOException || ex is ObjectDisposedException || ex is SocketException)
            {
            }
            Trace($"Connection {peer.Id} of {peer.Peer} closed: {why}");
        }

        #endregion // TCP allocations

        #region Lifetimes

        // what expired: relays and the allocations of none left, permissions, channels, reservations
        // of a timer's thread: whatever a round of it throws - a handler's, a stream's - ends that round alone, never the process
        private void Sweep()
        {
            try
            {
                SweepOnce();
            }
            catch (Exception ex)
            {
                Trace($"Sweep failed: {ex.Message}");
            }
        }

        private void SweepOnce()
        {
            var expired = new List<(Allocation, Relay)>();
            var released = new List<Socket>();
            List<TcpPeer> unbound;
            lock (_sync)
            {
                DateTime now = DateTime.UtcNow;
                // the peers' connections of no ConnectionBind in time (RFC 6062 5.2, 5.3)
                unbound = _tcpPeers.Values.Where(p => !p.Bound && !p.Connecting && now - p.Waiting > TurnConstants.ConnectionBindTimeout).ToList();
                foreach (var allocation in _allocations.Values)
                {
                    expired.AddRange(allocation.Relays.Where(r => r.Expires <= now).Select(r => (allocation, r)));
                    bool changed = false;
                    foreach (var address in allocation.Permissions.Where(p => p.Value <= now).Select(p => p.Key).ToList())
                        changed |= allocation.Permissions.Remove(address);
                    foreach (var number in allocation.Channels.Where(c => c.Value.Expires <= now).Select(c => c.Key).ToList())
                    {
                        allocation.RemoveChannel(number);
                        changed = true;
                    }
                    if (changed)
                        allocation.Publish();
                }
                foreach (var token in _reservations.Where(r => r.Value.Expires <= now).Select(r => r.Key).ToList())
                {
                    var reservation = _reservations[token];
                    released.Add(reservation.Socket);
                    _reservations.Remove(token);
                    Hold(reservation.Username, reservation.Address, -1);
                }
            }
            foreach (var peer in unbound)
                CloseTcpPeer(peer, "no ConnectionBind of it in time");
            foreach (var (allocation, relay) in expired)
                RemoveRelay(allocation, relay, "expired");
            foreach (var socket in released)
                socket.Dispose();
        }

        private void RemoveRelay(Allocation allocation, Relay relay, string why)
        {
            bool last;
            Socket reserved = null;
            List<TcpPeer> connections = null;
            lock (_sync)
            {
                if (!allocation.Relays.Remove(relay))
                    return;
                if (relay.IsVirtual)
                {
                    ((ICollection<KeyValuePair<IPEndPoint, (Allocation, Relay)>>)_virtualRelays).Remove(new KeyValuePair<IPEndPoint, (Allocation, Relay)>(relay.Advertised, (allocation, relay)));
                    _virtualPorts.Remove(relay.EndPoint);
                }
                last = allocation.Relays.Count == 0;
                // of a TCP allocation, its peers' connections, and the client's data connections of them, with it (RFC 6062 5.5)
                if (last)
                    connections = allocation.Connections.Values.ToList();
                // its permissions and channels with it (RFC 8656 8.1)
                foreach (var address in allocation.Permissions.Keys.Where(a => a.AddressFamily == relay.Family).ToList())
                    allocation.Permissions.Remove(address);
                foreach (var channel in allocation.Channels.Values.Where(c => c.Peer.AddressFamily == relay.Family).ToList())
                    allocation.RemoveChannel(channel.Number);
                allocation.Publish();
                if (last)
                {
                    allocation.Closed = true;
                    if (_allocations.TryGetValue(allocation.Key, out var current) && current == allocation)
                        _allocations.Remove(allocation.Key);
                    Hold(allocation.Username, allocation.Address, -1);
                    // the port it reserved of EVEN-PORT, of no other allocation taken yet, released with it
                    if (allocation.ReservationToken != null && _reservations.TryGetValue(Convert.ToBase64String(allocation.ReservationToken), out var reservation))
                    {
                        _reservations.Remove(Convert.ToBase64String(allocation.ReservationToken));
                        Hold(reservation.Username, reservation.Address, -1);
                        reserved = reservation.Socket;
                    }
                }
            }
            // of no more reads of it before it is closed
            if (relay.Poller != null && relay.Socket != null)
                relay.Poller.Remove(relay.Socket);
            relay.Socket?.Dispose();
            relay.Listener?.Stop();
            reserved?.Dispose();
            if (connections != null)
            {
                foreach (var connection in connections)
                    CloseTcpPeer(connection, "its allocation ended");
            }
            Trace($"Relay {relay.EndPoint} of {allocation.Connection.RemoteEndPoint} {why}");
        }

        private void Remove(string key, string why)
        {
            Allocation allocation;
            lock (_sync)
            {
                if (!_allocations.TryGetValue(key, out allocation))
                    return;
            }
            foreach (var relay in allocation.Relays.ToList())
                RemoveRelay(allocation, relay, why);
        }

        #endregion // Lifetimes

        // the threads of the relays' datagrams, of TurnRelayPoller.MaxRelays each, made as relays are
        private readonly List<TurnRelayPoller> _pollers = new List<TurnRelayPoller>();

        // a relay of UDP: its peers' datagrams read of a thread of many relays
        private void StartRelay(Allocation allocation, Relay relay)
        {
            TurnRelayPoller poller;
            lock (_pollers)
            {
                poller = _pollers.Find(p => p.Count < TurnRelayPoller.MaxRelays);
                if (poller == null)
                {
                    poller = new TurnRelayPoller(RelayRoom);
                    _pollers.Add(poller);
                }
                relay.Poller = poller;
                poller.Add(relay.Socket, (peer, buffer, count) => ToClient(allocation, peer, buffer, RelayRoom, count));
            }
        }

        public void Dispose()
        {
            _timer.Dispose();
            _stun.Dispose();
            List<Allocation> allocations;
            List<Reservation> reservations;
            lock (_sync)
            {
                allocations = _allocations.Values.ToList();
                reservations = _reservations.Values.ToList();
                _reservations.Clear();
            }
            foreach (var allocation in allocations)
                Remove(allocation.Key, "closed");
            foreach (var reservation in reservations)
                reservation.Socket.Dispose();
            lock (_pollers)
            {
                foreach (var poller in _pollers)
                    poller.Dispose();
                _pollers.Clear();
            }
        }
    }
}
