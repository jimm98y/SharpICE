using SharpSTUN;
using SharpTURN;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace SharpICE.Tests
{
    /// <summary>
    /// A TURN server whose <see cref="TurnServerOptions.LocalPeer"/> is an <see cref="IceUdpMux"/>: a remote agent of its relay
    /// alone connects to an agent of the mux, the data relayed between them in-process - no relay socket bound - and peers
    /// other than the mux's refused. And the credentials of a secret (<see cref="TurnRestCredentials"/>).
    /// </summary>
    [TestClass]
    public class TestTurnLocalPeer
    {
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
        private const string Secret = "the secret";
        private const string Realm = "example.org";

        private static TurnServerOptions ServerOptions(IceUdpMux mux) => new TurnServerOptions
        {
            Stun = new StunServerOptions
            {
                Realm = Realm,
                FindPassword = TurnRestCredentials.FindPassword(Secret),
                AuthenticateBinding = false,
            },
            RelayAddress = IPAddress.Loopback,
            LocalPeer = mux,
        };

        private static IceAgentOptions Loopback(IceRole role, IceUdpMux mux = null) => new IceAgentOptions
        {
            Role = role,
            IncludeLoopback = true,
            AddressFilter = address => IPAddress.IsLoopback(address) && address.AddressFamily == AddressFamily.InterNetwork,
            UdpMux = mux,
        };

        private static IceAgentOptions Relayed(IceRole role, string uri)
        {
            var options = Loopback(role);
            options.RelayOnly = true;
            string username = TurnRestCredentials.Create(Secret, TimeSpan.FromMinutes(5), out string password);
            options.TurnServers.Add(new IceTurnServer { Uri = uri, Username = username, Password = password });
            return options;
        }

        private static async Task Until(Func<bool> condition, Func<string> what)
        {
            DateTime deadline = DateTime.UtcNow + Timeout;
            while (!condition())
            {
                if (DateTime.UtcNow > deadline)
                    Assert.Fail(what());
                await Task.Delay(20);
            }
        }

        private static async Task Connect(IceAgent a, IceAgent b)
        {
            await a.GatherCandidatesAsync();
            await b.GatherCandidatesAsync();
            a.SetRemoteCredentials(b.LocalUfrag, b.LocalPassword);
            b.SetRemoteCredentials(a.LocalUfrag, a.LocalPassword);
            foreach (var candidate in b.LocalCandidates)
                a.AddRemoteCandidate(candidate.ToString());
            foreach (var candidate in a.LocalCandidates)
                b.AddRemoteCandidate(candidate.ToString());
            a.Start();
            b.Start();
            await Until(() => a.SelectedPair?.Nominated == true && b.SelectedPair?.Nominated == true, () => $"Not connected: {a.State} {a.SelectedPair}, {b.State} {b.SelectedPair}");
        }

        [TestMethod]
        [DataRow("udp")]
        [DataRow("tcp")]
        public async Task AnAgentOfTheMuxIsReachedOfTheRelayInProcess(string transport)
        {
            using var mux = new IceUdpMux(0);
            using var turn = new TurnServer(ServerOptions(mux));
            var listener = transport == "udp" ? turn.ListenUdp(new IPEndPoint(IPAddress.Loopback, 0)) : turn.ListenTcp(new IPEndPoint(IPAddress.Loopback, 0));
            using var server = new IceAgent(Loopback(IceRole.Controlled, mux));
            using var viewer = new IceAgent(Relayed(IceRole.Controlling, $"turn:127.0.0.1:{listener.Port}?transport={transport}"));

            await Connect(viewer, server);

            Assert.AreEqual(IceCandidateType.Relayed, viewer.SelectedPair.Local.Type);
            var relayed = viewer.SelectedPair.Local.EndPoint;
            Assert.AreEqual(relayed, server.SelectedPair.RemoteEndPoint, "the server's peer is the relayed address");
            Assert.AreEqual(mux.Port, server.SelectedPair.LocalEndPoint.Port);
            Assert.IsTrue(turn.IsRelayed(relayed));

            // of no socket: its port free to bind
            using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                probe.Bind(relayed);

            var toServer = new List<string>();
            var toViewer = new List<string>();
            server.DataReceived += (s, e) => { lock (toServer) toServer.Add(Encoding.UTF8.GetString(e.Buffer, e.Offset, e.Count)); };
            viewer.DataReceived += (s, e) => { lock (toViewer) toViewer.Add(Encoding.UTF8.GetString(e.Buffer, e.Offset, e.Count)); };
            for (int i = 0; i < 20; i++)
            {
                byte[] up = Encoding.UTF8.GetBytes($"up {i}");
                byte[] down = Encoding.UTF8.GetBytes($"down {i}");
                Assert.IsTrue(viewer.Send(up, 0, up.Length));
                Assert.IsTrue(server.Send(down, 0, down.Length), "of the array");
                Assert.IsTrue(server.Send(new ReadOnlySpan<byte>(down)), "of a span");
                // framed where it is, of the room around it; of none, of a copy
                byte[] roomy = new byte[IceAgent.SendRoom + down.Length + IceAgent.SendTail];
                down.CopyTo(roomy, IceAgent.SendRoom);
                Assert.IsTrue(server.SendInPlace(roomy, IceAgent.SendRoom, down.Length), "in place");
                Assert.IsTrue(server.SendInPlace(down, 0, down.Length), "of no room");
            }
            await Until(() => { lock (toServer) lock (toViewer) return toServer.Count == 20 && toViewer.Count == 80; }, () => $"relayed {toServer.Count} up, {toViewer.Count} down");
            CollectionAssert.AreEqual(Enumerable.Range(0, 20).Select(i => $"up {i}").ToList(), toServer);
            CollectionAssert.AreEquivalent(Enumerable.Range(0, 20).SelectMany(i => Enumerable.Repeat($"down {i}", 4)).ToList(), toViewer);
        }

        [TestMethod]
        public void TheRoomOfAFrameInPlaceIsOfTheLargestHeader()
        {
            Assert.AreEqual(TurnIndication.HeaderSize(new IPEndPoint(IPAddress.IPv6Any, 0)), TurnServer.FramingRoom);
            Assert.IsGreaterThanOrEqualTo(StunFraming.ChannelDataHeaderLength, TurnServer.FramingRoom);
        }

        [TestMethod]
        public async Task ARelayedCandidateTrickledAfterItsChecksIsTaken()
        {
            using var mux = new IceUdpMux(0);
            using var turn = new TurnServer(ServerOptions(mux));
            var udp = turn.ListenUdp(new IPEndPoint(IPAddress.Loopback, 0));
            using var server = new IceAgent(Loopback(IceRole.Controlled, mux));
            using var viewer = new IceAgent(Relayed(IceRole.Controlling, $"turn:127.0.0.1:{udp.Port}"));
            await server.GatherCandidatesAsync();
            await viewer.GatherCandidatesAsync();
            server.SetRemoteCredentials(viewer.LocalUfrag, viewer.LocalPassword);
            viewer.SetRemoteCredentials(server.LocalUfrag, server.LocalPassword);
            // the server's candidates to the viewer alone: the server learns the viewer's relayed one of its checks first,
            //  as of a browser that trickles it after them
            foreach (var candidate in server.LocalCandidates)
                viewer.AddRemoteCandidate(candidate.ToString());
            server.Start();
            viewer.Start();
            await Until(() => server.SelectedPair != null, () => $"Not connected: {server.State}, {viewer.State}");
            Assert.AreEqual(IceCandidateType.PeerReflexive, server.SelectedPair.Remote.Type);

            var relayed = viewer.LocalCandidates.Single(c => c.Type == IceCandidateType.Relayed);
            Assert.IsTrue(server.AddRemoteCandidate(relayed.ToString()), "known already, and used");
            Assert.AreEqual(IceCandidateType.Relayed, server.SelectedPair.Remote.Type, "of its signalled type from now on");
            Assert.IsTrue(server.AddRemoteCandidate(relayed.ToString()), "again");
        }

        [TestMethod]
        public async Task PeersOtherThanTheMuxsAreRefused()
        {
            using var mux = new IceUdpMux(0);
            using var turn = new TurnServer(ServerOptions(mux));
            var udp = turn.ListenUdp(new IPEndPoint(IPAddress.Loopback, 0));
            // the mux's socket of the loopback, as an agent of it binds it
            using var server = new IceAgent(Loopback(IceRole.Controlled, mux));
            await server.GatherCandidatesAsync();

            string username = TurnRestCredentials.Create(Secret, TimeSpan.FromMinutes(5), out string password);
            using var client = new TurnClient(new StunClientOptions { Username = username, Password = password });
            await client.ConnectAsync("turn:127.0.0.1:" + udp.Port);
            await client.AllocateAsync();
            Assert.AreEqual(1, turn.AllocationCount);

            await client.CreatePermissionAsync(IPAddress.Loopback);
            var error = await Assert.ThrowsExactlyAsync<TurnException>(() => client.CreatePermissionAsync(IPAddress.Parse("8.8.8.8")));
            Assert.AreEqual(TurnErrorCode.Forbidden, error.Code);
            error = await Assert.ThrowsExactlyAsync<TurnException>(() => client.BindChannelAsync(new IPEndPoint(IPAddress.Loopback, mux.Port == 1 ? 2 : 1)));
            Assert.AreEqual(TurnErrorCode.Forbidden, error.Code, "of the mux's address, but not its port");
            await client.BindChannelAsync(new IPEndPoint(IPAddress.Loopback, mux.Port));

            // of a relay of no socket: of TCP, none
            using var tcpClient = new TurnClient(new StunClientOptions { Username = username, Password = password });
            var tcp = turn.ListenTcp(new IPEndPoint(IPAddress.Loopback, 0));
            await tcpClient.ConnectAsync($"turn:127.0.0.1:{tcp.Port}?transport=tcp");
            error = await Assert.ThrowsExactlyAsync<TurnException>(() => tcpClient.AllocateAsync(new TurnAllocateOptions { Tcp = true }));
            Assert.AreEqual(TurnErrorCode.UnsupportedTransportProtocol, error.Code);
        }

        [TestMethod]
        public async Task CredentialsOfTheSecretAreTakenUntilTheyExpire()
        {
            using var mux = new IceUdpMux(0);
            using var turn = new TurnServer(ServerOptions(mux));
            var udp = turn.ListenUdp(new IPEndPoint(IPAddress.Loopback, 0));

            async Task<bool> Allocates(string username, string password)
            {
                using var client = new TurnClient(new StunClientOptions
                {
                    Username = username,
                    Password = password,
                    InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(200),
                    MaxTransmissions = 3,
                });
                await client.ConnectAsync("turn:127.0.0.1:" + udp.Port);
                try
                {
                    await client.AllocateAsync();
                    return true;
                }
                catch (Exception ex) when (ex is TurnException || ex is StunException)
                {
                    return false;
                }
            }

            string username = TurnRestCredentials.Create(Secret, TimeSpan.FromMinutes(5), out string password);
            Assert.IsTrue(await Allocates(username, password));

            string expired = TurnRestCredentials.Create(Secret, TimeSpan.FromMinutes(-1), out string expiredPassword);
            Assert.IsFalse(await Allocates(expired, expiredPassword), "expired");
            Assert.IsFalse(await Allocates(username, TurnRestCredentials.Password("another secret", username)), "of another secret");
            Assert.IsFalse(await Allocates("not-an-expiry", TurnRestCredentials.Password(Secret, "not-an-expiry")), "of no expiry");

            Assert.AreEqual(TurnRestCredentials.Password(Secret, username), TurnRestCredentials.FindPassword(Secret)(username));
            StringAssert.EndsWith(TurnRestCredentials.Create(Secret, TimeSpan.Zero, out _, "viewer"), ":viewer");
        }
    }
}
