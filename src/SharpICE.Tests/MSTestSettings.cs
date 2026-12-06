using System;
using System.Threading;

[assembly: Parallelize(Scope = ExecutionScope.MethodLevel)]

namespace SharpICE.Tests
{
    [TestClass]
    public static class TestAssembly
    {
        /// <summary>
        /// The tests run in parallel on thread-pool threads and block them waiting, while the agents' timers, receives and
        /// continuations need pool threads of their own. The pool adds threads slowly when they are all busy, on .NET
        /// Framework by about two a second, so an agent could do nothing for seconds - its checks late, a TCP pair
        /// answering before the UDP one; starting with enough threads avoids that.
        /// </summary>
        [AssemblyInitialize]
        public static void Initialize(TestContext context)
        {
            ThreadPool.GetMinThreads(out int workers, out int io);
            int wanted = Math.Max(64, Environment.ProcessorCount * 4);
            ThreadPool.SetMinThreads(Math.Max(workers, wanted), Math.Max(io, wanted));
        }
    }
}
