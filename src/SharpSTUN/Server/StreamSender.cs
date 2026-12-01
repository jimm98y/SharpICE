// SharpSTUN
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
using System.Buffers;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace SharpSTUN
{
    /// <summary>
    /// The writes to a client's stream of TCP or TLS, of no caller blocked: each copied to a buffer of the pool and queued, and
    /// written in order of one writer at a time - as TLS takes no two at once - asynchronously. Of a client that reads too slowly,
    /// what is past <see cref="MaxQueuedBytes"/> dropped, as a datagram past a socket's full buffer: a TURN server's relay
    /// writing to a client that stopped reading blocked, of a write of up to its timeout, every other relay of its thread.
    /// A write of no progress past its timeout closes the connection, as the socket's own send timeout did.
    /// </summary>
    internal sealed class StreamSender : IDisposable
    {
        /// <summary>The bytes queued and not written yet, at most: of media relayed at 5 Mbit/s, most of a second.</summary>
        public const int MaxQueuedBytes = 512 * 1024;

        private readonly Stream _stream;
        private readonly Action _close;
        private readonly long _timeout;
        private readonly Queue<(byte[] Buffer, int Count)> _queue = new Queue<(byte[], int)>();
        private readonly Timer _watchdog;
        private int _queuedBytes;
        private bool _writing;
        private bool _closed;
        // when the write under way began, of the watchdog; 0 of none
        private long _writeSince;
        private TaskCompletionSource<bool> _drained;

        /// <param name="close">Closes the connection: of a write that failed, or made no progress past <paramref name="timeout"/>.</param>
        public StreamSender(Stream stream, Action close, TimeSpan timeout)
        {
            _stream = stream;
            _close = close;
            _timeout = (long)(Math.Max(1, timeout.TotalMilliseconds) * Stopwatch.Frequency / 1000);
            _watchdog = new Timer(s => ((StreamSender)s).Check(), this, 1000, 1000);
        }

        /// <summary>The bytes dropped of the queue full, of the tests.</summary>
        internal long Dropped;

        /// <summary>
        /// The bytes queued to be written, the caller's again at once. Of a connection closed, an <see cref="ObjectDisposedException"/>;
        /// of the queue full, dropped.
        /// </summary>
        public void Send(byte[] data, int offset, int count)
        {
            lock (_queue)
            {
                if (_closed)
                    throw new ObjectDisposedException(nameof(StreamSender));
                if (_queuedBytes + count > MaxQueuedBytes)
                {
                    Dropped += count;
                    return;
                }
                byte[] copy = ArrayPool<byte>.Shared.Rent(Math.Max(1, count));
                Buffer.BlockCopy(data, offset, copy, 0, count);
                _queue.Enqueue((copy, count));
                _queuedBytes += count;
                if (_writing)
                    return;
                _writing = true;
            }
            _ = WriteAsync();
        }

        // of the queue, in order, until it is empty: of the caller's thread as far as the writes complete at once
        private async Task WriteAsync()
        {
            while (true)
            {
                (byte[] Buffer, int Count) item;
                lock (_queue)
                {
                    if (_closed || _queue.Count == 0)
                    {
                        _writing = false;
                        _drained?.TrySetResult(true);
                        _drained = null;
                        return;
                    }
                    item = _queue.Dequeue();
                }
                bool failed = false;
                try
                {
                    Volatile.Write(ref _writeSince, Stopwatch.GetTimestamp());
#if NET8_0_OR_GREATER
                    await _stream.WriteAsync(item.Buffer.AsMemory(0, item.Count)).ConfigureAwait(false);
#else
                    await _stream.WriteAsync(item.Buffer, 0, item.Count).ConfigureAwait(false);
#endif
                }
                catch (Exception)
                {
                    failed = true;
                }
                finally
                {
                    Volatile.Write(ref _writeSince, 0);
                    ArrayPool<byte>.Shared.Return(item.Buffer);
                    lock (_queue)
                        _queuedBytes -= item.Count;
                }
                if (failed)
                {
                    // of the connection gone, or of a write closed under it of the watchdog: the rest let go
                    Dispose();
                    _close();
                }
            }
        }

        // of a write of no progress past the timeout: the connection closed, which ends the write
        private void Check()
        {
            long since = Volatile.Read(ref _writeSince);
            if (since != 0 && Stopwatch.GetTimestamp() - since > _timeout)
                _close();
        }

        /// <summary>Completes once what is queued now is written - before the stream is taken over - or the connection closed.</summary>
        public Task DrainAsync()
        {
            lock (_queue)
            {
                if (_closed || !_writing)
                    return Task.CompletedTask;
                return (_drained ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
            }
        }

        public void Dispose()
        {
            lock (_queue)
            {
                if (_closed)
                    return;
                _closed = true;
                while (_queue.Count > 0)
                    ArrayPool<byte>.Shared.Return(_queue.Dequeue().Buffer);
                _queuedBytes = 0;
                _drained?.TrySetResult(false);
                _drained = null;
            }
            _watchdog.Dispose();
        }
    }
}
