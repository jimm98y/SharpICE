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
    /// Agents of one <see cref="IceUdpMux"/>: their host candidates of its one port, each connected to a peer of its own on
    /// the loopback, the data of each its peer's alone - of a check, of its ufrag; of a response, of its transaction; of the
    /// rest, of the address - and of one agent restarted or closed, the others as they were.
    /// </summary>
    [TestClass]
    public class TestIceUdpMux
    {
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

        private static IceAgentOptions Loopback(IceRole role, IceUdpMux mux = null) => new IceAgentOptions
        {
            Role = role,
            IncludeLoopback = true,
            AddressFilter = address => IPAddress.IsLoopback(address) && address.AddressFamily == AddressFamily.InterNetwork,
            UdpMux = mux,
        };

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

        // what each of the agents receives, of its own
        private static Dictionary<IceAgent, List<string>> Collect(IEnumerable<IceAgent> agents)
        {
            var received = new Dictionary<IceAgent, List<string>>();
            foreach (var agent in agents)
            {
                var list = new List<string>();
                received[agent] = list;
                agent.DataReceived += (s, e) => { lock (list) list.Add(Encoding.UTF8.GetString(e.Buffer, e.Offset, e.Count)); };
            }
            return received;
        }

        private static void Send(IceAgent from, string text)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(text);
            Assert.IsTrue(from.Send(bytes, 0, bytes.Length));
        }

        [TestMethod]
        public async Task AgentsOfOnePortEachReceiveTheirPeersAlone()
        {
            using var mux = new IceUdpMux(0);
            const int count = 4;
            var servers = Enumerable.Range(0, count).Select(_ => new IceAgent(Loopback(IceRole.Controlled, mux))).ToArray();
            var peers = Enumerable.Range(0, count).Select(_ => new IceAgent(Loopback(IceRole.Controlling))).ToArray();
            try
            {
                for (int i = 0; i < count; i++)
                    await Connect(peers[i], servers[i]);

                // one port of all of them, the mux's
                Assert.AreNotEqual(0, mux.Port);
                Assert.IsTrue(servers.All(s => s.LocalCandidates.All(c => c.Port == mux.Port)), string.Join(", ", servers.SelectMany(s => s.LocalCandidates)));
                Assert.AreEqual(1, mux.LocalEndPoints.Count);

                var received = Collect(servers.Concat(peers));
                for (int i = 0; i < count; i++)
                {
                    Send(peers[i], $"to server {i}");
                    Send(servers[i], $"to peer {i}");
                }
                await Until(() => servers.Concat(peers).All(a => { lock (received[a]) return received[a].Count == 1; }), () => "each of one datagram");
                for (int i = 0; i < count; i++)
                {
                    CollectionAssert.AreEqual(new[] { $"to server {i}" }, received[servers[i]]);
                    CollectionAssert.AreEqual(new[] { $"to peer {i}" }, received[peers[i]]);
                }

                // an ICE restart of one: of its new ufrag, its peer's checks routed to it still; the others as they were
                servers[1].Restart();
                peers[1].Restart();
                var restartedPair = servers[1].SelectedPair;
                servers[1].SetRemoteCredentials(peers[1].LocalUfrag, peers[1].LocalPassword);
                peers[1].SetRemoteCredentials(servers[1].LocalUfrag, servers[1].LocalPassword);
                foreach (var candidate in servers[1].LocalCandidates)
                    peers[1].AddRemoteCandidate(candidate.ToString());
                foreach (var candidate in peers[1].LocalCandidates)
                    servers[1].AddRemoteCandidate(candidate.ToString());
                await Until(() => servers[1].SelectedPair != restartedPair && servers[1].SelectedPair?.Nominated == true && peers[1].SelectedPair?.Nominated == true,
                    () => $"Not restarted: {servers[1].State} {servers[1].SelectedPair}");

                // one closed: the shared socket the others' still
                servers[0].Close();
                foreach (var list in received.Values)
                    lock (list) list.Clear();
                for (int i = 1; i < count; i++)
                {
                    Send(peers[i], $"again to server {i}");
                    Send(servers[i], $"again to peer {i}");
                }
                await Until(() => Enumerable.Range(1, count - 1).All(i => { lock (received[servers[i]]) lock (received[peers[i]]) return received[servers[i]].Count == 1 && received[peers[i]].Count == 1; }), () => "the others' after one closed");
                for (int i = 1; i < count; i++)
                {
                    CollectionAssert.AreEqual(new[] { $"again to server {i}" }, received[servers[i]]);
                    CollectionAssert.AreEqual(new[] { $"again to peer {i}" }, received[peers[i]]);
                }
            }
            finally
            {
                foreach (var agent in servers.Concat(peers))
                    agent.Dispose();
            }
        }

        [TestMethod]
        public async Task DatagramsOfNoAgentAreDropped()
        {
            using var mux = new IceUdpMux(0);
            using var server = new IceAgent(Loopback(IceRole.Controlled, mux));
            using var peer = new IceAgent(Loopback(IceRole.Controlling));
            await Connect(peer, server);
            var received = Collect(new[] { server });

            // of an address no check came of, and of a check of a ufrag of no agent: nothing
            using var stranger = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            stranger.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var to = new IPEndPoint(IPAddress.Loopback, mux.Port);
            stranger.SendTo(Encoding.UTF8.GetBytes("not of a peer"), to);
            var check = SharpSTUN.StunClient.CreateBindingRequest(null);
            check.Attributes.Add(new SharpSTUN.StunAttribute(SharpSTUN.StunAttributeType.Username, Encoding.UTF8.GetBytes("nobody:x")));
            stranger.SendTo(check.ToBytes(), to);

            Send(peer, "of the peer");
            await Until(() => { lock (received[server]) return received[server].Count >= 1; }, () => "the peer's datagram");
            await Task.Delay(200);
            CollectionAssert.AreEqual(new[] { "of the peer" }, received[server]);
        }
    }
}
