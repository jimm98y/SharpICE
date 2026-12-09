using SharpSTUN;
using SharpTURN;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;

namespace SharpICE.Tests
{
    /// <summary>
    /// What a client of the TURN server or the mux may not take from the others: a client of TCP that stops reading blocks no
    /// writer (StreamSender), the clients of one address have no more than their share of the allocations, and an agent of
    /// the mux no more than its share of the queue.
    /// </summary>
    [TestClass]
    public class TestRelayHardening
    {
        private static (TcpClient Reader, TcpClient Writer) ConnectedPair()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var reader = new TcpClient();
            reader.Client.ReceiveBufferSize = 8 * 1024;
            reader.Connect((IPEndPoint)listener.LocalEndpoint);
            var writer = listener.AcceptTcpClient();
            writer.Client.SendBufferSize = 8 * 1024;
            listener.Stop();
            return (reader, writer);
        }

        [TestMethod]
        public void ASenderOfAClientThatStopsReadingBlocksNoCallerAndCloses()
        {
            var (reader, writer) = ConnectedPair();
            using (reader)
            using (writer)
            {
                int closed = 0;
                using var sender = new StreamSender(writer.GetStream(), () => { Interlocked.Exchange(ref closed, 1); writer.Dispose(); }, TimeSpan.FromSeconds(1));
                byte[] chunk = new byte[64 * 1024];
                long slowest = 0;
                // 4 MB to a client that reads nothing: past the socket's buffers and the sender's queue
                for (int i = 0; i < 64; i++)
                {
                    var watch = Stopwatch.StartNew();
                    try
                    {
                        sender.Send(chunk, 0, chunk.Length);
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }
                    slowest = Math.Max(slowest, watch.ElapsedMilliseconds);
                }
                Assert.IsLessThan(200L, slowest, "a send waited on the client");
                Assert.IsGreaterThan(0L, sender.Dropped, "past the queue, dropped");

                // of no progress past its timeout: the connection closed
                var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
                while (Volatile.Read(ref closed) == 0 && DateTime.UtcNow < deadline)
                    Thread.Sleep(50);
                Assert.AreEqual(1, Volatile.Read(ref closed), "the stalled connection was not closed");
            }
        }

        [TestMethod]
        public async Task ASenderWritesInOrderAndDrains()
        {
            var (reader, writer) = ConnectedPair();
            using (reader)
            using (writer)
            {
                using var sender = new StreamSender(writer.GetStream(), writer.Dispose, TimeSpan.FromSeconds(5));
                var expected = new MemoryStream();
                var random = new Random(1);
                var received = new MemoryStream();
                var reading = Task.Run(async () =>
                {
                    var buffer = new byte[4096];
                    var stream = reader.GetStream();
                    int read;
                    while (received.Length < 200 * 1500 && (read = await stream.ReadAsync(buffer, 0, buffer.Length)) > 0)
                        received.Write(buffer, 0, read);
                });
                for (int i = 0; i < 200; i++)
                {
                    byte[] message = new byte[1500];
                    random.NextBytes(message);
                    expected.Write(message, 0, message.Length);
                    sender.Send(message, 0, message.Length);
                }
                var drained = sender.DrainAsync();
                Assert.AreSame(drained, await Task.WhenAny(drained, Task.Delay(TimeSpan.FromSeconds(10))), "not drained");
                Assert.AreSame(reading, await Task.WhenAny(reading, Task.Delay(TimeSpan.FromSeconds(10))), "not all read");
                CollectionAssert.AreEqual(expected.ToArray(), received.ToArray());
                Assert.AreEqual(0L, sender.Dropped);
            }
        }

        [TestMethod]
        public async Task TheClientsOfAnAddressHaveNoMoreThanTheirShareOfTheAllocations()
        {
            const string secret = "the secret";
            using var server = new TurnServer(new TurnServerOptions
            {
                Stun = new StunServerOptions { Realm = "example.org", FindPassword = TurnRestCredentials.FindPassword(secret), AuthenticateBinding = false },
                RelayAddress = IPAddress.Loopback,
                AllowPeer = peer => true,
                MaxAllocationsPerAddress = 2,
            });
            var udp = server.ListenUdp(new IPEndPoint(IPAddress.Loopback, 0));

            // of credentials of their own each, as a WHEP endpoint hands them out: the quota of each user holds none back
            async Task<TurnClient> Allocate()
            {
                string user = TurnRestCredentials.Create(secret, TimeSpan.FromMinutes(5), out string password);
                var client = new TurnClient(new StunClientOptions { Username = user, Password = password, InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(200), MaxTransmissions = 3 });
                await client.ConnectAsync("turn:127.0.0.1:" + udp.Port);
                await client.AllocateAsync();
                return client;
            }

            var first = await Allocate();
            using var second = await Allocate();
            var error = await Assert.ThrowsExactlyAsync<TurnException>(Allocate);
            Assert.AreEqual(TurnErrorCode.AllocationQuotaReached, error.Code);

            // of one let go, its slot given back
            await first.DeallocateAsync();
            first.Dispose();
            using var third = await Allocate();
            Assert.AreEqual(2, server.AllocationCount);
        }

        [TestMethod]
        public async Task AnAgentOfTheMuxHasNoMoreThanItsShareOfTheQueue()
        {
            using var mux = new IceUdpMux(0);
            using var agent = new IceAgent(new IceAgentOptions
            {
                IncludeLoopback = true,
                AddressFilter = address => IPAddress.IsLoopback(address) && address.AddressFamily == AddressFamily.InterNetwork,
                UdpMux = mux,
            });
            await agent.GatherCandidatesAsync();
            var bases = (System.Collections.IList)typeof(IceAgent).GetField("_bases", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(agent);
            var entry = bases.Cast<IceAgent.LocalBase>().Select(b => b.Mux).Single(m => m != null);

            // its work item held off, as of an agent behind: the queue fills, and past its share the datagrams are refused
            typeof(IceUdpMux.Entry).GetField("_scheduled", BindingFlags.NonPublic | BindingFlags.Instance).SetValue(entry, 1);
            var from = new IPEndPoint(IPAddress.Loopback, 40000);
            for (int i = 0; i < IceUdpMux.Entry.MaxQueued; i++)
                Assert.IsTrue(entry.Enqueue(IceUdpMux.DatagramBuffers.Rent(IceUdpMux.MaxDatagram), 100, from), $"datagram {i}");
            byte[] past = IceUdpMux.DatagramBuffers.Rent(IceUdpMux.MaxDatagram);
            Assert.IsFalse(entry.Enqueue(past, 100, from), "past its share");
            IceUdpMux.DatagramBuffers.Return(past);

            // its queue handled: room again
            typeof(IceUdpMux.Entry).GetField("_scheduled", BindingFlags.NonPublic | BindingFlags.Instance).SetValue(entry, 0);
            entry.Execute();
            Assert.IsTrue(entry.Enqueue(IceUdpMux.DatagramBuffers.Rent(IceUdpMux.MaxDatagram), 100, from), "after the queue was handled");
        }

#if NET
        [TestMethod]
        public async Task TheChecksOfAnAgentOfTheMuxAllocateNothing()
        {
            using var mux = new IceUdpMux(0);
            using var agent = new IceAgent(new IceAgentOptions
            {
                IncludeLoopback = true,
                AddressFilter = address => IPAddress.IsLoopback(address) && address.AddressFamily == AddressFamily.InterNetwork,
                UdpMux = mux,
            });
            await agent.GatherCandidatesAsync();
            var bases = (System.Collections.IList)typeof(IceAgent).GetField("_bases", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(agent);
            var entry = bases.Cast<IceAgent.LocalBase>().Select(b => b.Mux).Single(m => m != null);
            var setIdle = (Action<bool>)Delegate.CreateDelegate(typeof(Action<bool>), agent, typeof(IceAgent).GetMethod("SetIdle", BindingFlags.NonPublic | BindingFlags.Instance));

            // a Binding request of its transaction ID of the number
            byte[] request = new byte[StunMessage.HeaderLength];
            request[1] = 0x01;
            request[4] = 0x21; request[5] = 0x12; request[6] = 0xA4; request[7] = 0x42;
            void Checks(int first)
            {
                for (int id = first; id < first + 200; id++)
                {
                    System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(request.AsSpan(16), id);
                    entry.Expect(request, request.Length);
                }
                setIdle(true);
                setIdle(false);
            }

            // each request's transaction expired of the next: the sweep's of each, the entries let go of the next ones'
            entry.Socket.TransactionLifetime = 0;
            entry.Socket.SweepInterval = -1;
            Checks(0);
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int round = 1; round <= 10; round++)
                Checks(round * 1000);
            Assert.AreEqual(0, GC.GetAllocatedBytesForCurrentThread() - before);
            var transactions = (System.Collections.ICollection)typeof(IceUdpMux.MuxSocket).GetField("_byTransaction", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(entry.Socket);
            Assert.IsLessThanOrEqualTo(1, transactions.Count, "the expired swept");
        }
#endif
    }
}
