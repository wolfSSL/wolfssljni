/* WolfSSLSocketPoller.java
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

package com.wolfssl;

import java.io.FileDescriptor;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.channels.CancelledKeyException;
import java.nio.channels.IllegalSelectorException;
import java.nio.channels.SelectableChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.spi.SelectorProvider;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;

/**
 * Uses a shared {@link Selector} to wake callers when a socket is ready
 * for reading or writing. Waiting outside JNI lets virtual threads release
 * their carrier threads. Callers perform all socket I/O and TLS processing.
 */
final class WolfSSLSocketPoller {

    /* Start each selector on first use. */
    private static final Group[] groups =
        new Group[WolfSSLSession.IO_PARALLELISM];

    /* A 100 ms interval keeps the average delay in detecting Socket.close()
     * near 50 ms while limiting the CPU cost of scanning retained sockets. */
    private static final long OWNER_CHECK_MS = 100;
    private static final long IDLE_NANOS = TimeUnit.SECONDS.toNanos(1);
    private static int next;

    /* Look up newer JDK methods before taking any handshake locks. */
    private static final class Adapter {

        final Method select;
        final Method wrap;
        final Constructor<?> closer;
        final Constructor<Thread> thread;

        @SuppressWarnings("deprecation")
        Adapter() throws ReflectiveOperationException {

            this.select = Selector.class.getMethod("select", Consumer.class,
                long.class);

            Class<?> type = Class.forName(
                "jdk.nio.Channels$SelectableChannelCloser");
            this.wrap = Class.forName("jdk.nio.Channels").getMethod(
                "readWriteSelectableChannel", FileDescriptor.class, type);
            this.closer = Proxy.getProxyClass(type.getClassLoader(), type)
                .getConstructor(InvocationHandler.class);
            this.thread = Thread.class.getConstructor(ThreadGroup.class,
                Runnable.class, String.class, long.class, boolean.class);
        }
    }

    private static final Adapter adapter;

    static {
        Adapter jdk = null;

        try {
            /* jdk.nio.Channels rejects custom selector providers. */
            Class<?> prov = SelectorProvider.provider().getClass();
            if (prov.getClassLoader() == null) {
                jdk = new Adapter();
            } else {
                logUnavailable("custom selector provider " + prov.getName());
            }
        } catch (ClassNotFoundException e) {
            logUnavailable("jdk.net is missing or not resolved");
        } catch (ReflectiveOperationException | SecurityException e) {
            logUnavailable(e.toString());
        }

        adapter = jdk;
    }

    /* Choose one log for poller messages. Prefer JSSE when both JSSE
     * and JNI debugging are enabled. */
    private static WolfSSLDebug.Component debugComponent() {
        if (WolfSSLDebug.DEBUG) {
            return WolfSSLDebug.Component.JSSE;
        }

        return WolfSSLDebug.Component.JNI;
    }

    /* Log why this runtime cannot use Java polling. */
    private static void logUnavailable(String reason) {
        WolfSSLDebug.log(WolfSSLSocketPoller.class, debugComponent(),
            WolfSSLDebug.INFO, () -> "Java polling unavailable: " + reason);
    }

    /* Return true if the JDK selector adapter loaded. Individual sockets
     * may still fail to register. */
    static boolean isAvailable() {
        return adapter != null;
    }

    /* Keep one Waiter per concurrent operation. Both read() and write() can
     * wait for the same event during a TLS key update. */
    private static final class Waiter {
        Thread thread;
        volatile int op;
        Waiter next;
    }

    private final Waiter waiters = new Waiter();
    private final SelectionKey key;
    private final Socket owner;
    private final Runnable onClose;
    private final Group group;
    private final CompletableFuture<Void> released = new CompletableFuture<>();
    private volatile boolean closed;

    /* Release the set of retained sockets when the selector exits. */
    private static final class Group {

        final Set<WolfSSLSocketPoller> retained = ConcurrentHashMap.newKeySet();
        final Selector selector;
        private Thread watcher;

        Group() throws IOException {
            this.selector = Selector.open();
        }

        /* Add the socket to the group's watch list. The caller must hold the
         * WolfSSLSocketPoller class lock so the watcher cannot exit. Start the
         * watcher before registering the socket. If startup fails, there is
         * no key to cancel. */
        private void retain(WolfSSLSocketPoller socket) {
            retained.add(socket);
            if (watcher == null) {
                startWatcher();
            }
        }

        /* Start the watcher shared by all retained sockets in this group. */
        private void startWatcher() {
            this.watcher = startWorker(this::watchOwners,
                "wolfJSSE socket watcher");
        }

        /* Check periodically for closed sockets, notify their pollers. Closing
         * original socket may leave selector waiting on the duplicate fd. */
        void watchOwners() {
            try {
                while (!retained.isEmpty()) {
                    try {
                        Thread.sleep(OWNER_CHECK_MS);
                    } catch (InterruptedException e) {
                        /* Keep watching while there are retained sockets. */
                    }

                    for (WolfSSLSocketPoller socket : retained) {
                        if (socket.owner.isClosed()) {
                            socket.ownerClosed();
                        }
                    }
                }
            } finally {
                synchronized (WolfSSLSocketPoller.class) {
                    this.watcher = null;
                    /* Restart if a scan failed or retain() added a socket. */
                    if (!retained.isEmpty()) {
                        startWatcher();
                    }
                }
            }
        }
    }

    /* Create an unstarted daemon platform thread for the given task, or
     * return null if creation fails. Pass false so the shared worker does
     * not inherit the caller's thread locals or context class loader. */
    private static Thread newWorker(Runnable task, String name) {
        try {
            Thread thread = adapter.thread.newInstance(null, task, name,
                0L, false);
            thread.setDaemon(true);
            return thread;
        } catch (ReflectiveOperationException | SecurityException e) {
            return null;
        }
    }

    /* Start and return a selector or watcher thread. If creation fails, throw
     * UnsupportedOperationException so the caller can use streams. */
    private static Thread startWorker(Runnable task, String name) {

        Thread thread = newWorker(task, name);
        if (thread == null) {
            throw new UnsupportedOperationException(name + " unavailable");
        }
        thread.start();
        return thread;
    }

    /* Create a group for this slot and start its selector thread. Close the
     * selector if the thread fails to start. */
    private static Group startSelector(int slot) throws IOException {

        Group group = new Group();

        try {
            startWorker(() -> run(group, slot), "wolfJSSE socket selector");
            return group;
        } catch (RuntimeException | Error e) {
            group.selector.close();
            throw e;
        }
    }

    /* Register fd with a shared selector. When fd is a duplicate, watch the
     * original socket and run onClose if the caller closes it. */
    WolfSSLSocketPoller(FileDescriptor fd, Socket socket, Runnable onClose)
        throws IOException {

        this.owner = (onClose == null) ? null : socket;
        this.onClose = onClose;

        try {
            /* Release the descriptor only after deregistration. */
            Object handler = adapter.closer.newInstance(
                (InvocationHandler)(proxy, method, args) -> {
                    switch (method.getName()) {
                        case "implReleaseChannel":
                            channelReleased();
                            break;
                        case "equals":
                            return proxy == args[0];
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        case "toString":
                            return "wolfJSSE channel closer";
                    }
                    return null;
                });

            SelectableChannel channel =
                (SelectableChannel)adapter.wrap.invoke(null, fd, handler);
            channel.configureBlocking(false);

            synchronized (WolfSSLSocketPoller.class) {
                /* Reuse the last selector for sequential connections. */
                if (groups[next] != null &&
                    !groups[next].selector.keys().isEmpty()) {
                    next = (next + 1) % groups.length;
                }

                int slot = next;
                if (groups[slot] == null) {
                    groups[slot] = startSelector(slot);
                }
                this.group = groups[slot];

                /* The watcher must wait for register() to finish before
                 * it can cancel this socket. */
                synchronized (this) {
                    try {
                        if (this.owner != null) {
                            this.group.retain(this);
                        }
                        this.key = channel.register(this.group.selector, 0,
                            this);

                    } catch (IOException | RuntimeException | Error e) {
                        this.closed = true;
                        if (this.owner != null) {
                            this.group.retained.remove(this);
                        }
                        throw e;
                    }
                }
            }

        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof UnsupportedOperationException ||
                cause instanceof SecurityException) {
                /* Socket streams may be allowed without descriptor access. */
                throw new UnsupportedOperationException(cause);
            }
            throw new IOException("Cannot register socket", cause);

        } catch (ReflectiveOperationException | IllegalSelectorException e) {
            throw new UnsupportedOperationException(e);
        }
    }

    /* Notify close() when the JDK finishes deregistering the channel. */
    private void channelReleased() {

        this.released.complete(null);

        /* select() may have already returned from the wakeup in cancel().
         * Wake it again to start the idle timer after the last key is gone. */
        Selector selector = this.group.selector;
        if (selector.isOpen() && selector.keys().isEmpty()) {
            selector.wakeup();
        }
    }

    /* Tell the socket's poller which operations can proceed. */
    private static void onReady(SelectionKey key) {
        try {
            ((WolfSSLSocketPoller)key.attachment()).ready(key.readyOps());
        } catch (CancelledKeyException e) {
            /* A concurrent close() already woke the waiters. */
        }
    }

    /* Dispatch read and write events to the group's pollers. Close selector
     * after a full idle interval with no registered sockets. If the loop
     * fails, cancel all pending waits in the group. */
    private static void run(Group group, int slot) {

        Selector selector = group.selector;

        try {
            /* Avoid allocating an entry in the selected key set for each
             * socket ready for I/O. */
            Consumer<SelectionKey> handler = WolfSSLSocketPoller::onReady;
            Object[] args = { handler, 0L };
            long idleUntil = 0;

            while (true) {
                /* Keep the same idle timeout across wakeups. */
                if (!selector.keys().isEmpty()) {
                    idleUntil = 0;
                    args[1] = 0L;
                } else {
                    long now = System.nanoTime();
                    if (idleUntil == 0) {
                        idleUntil = now + IDLE_NANOS;
                    }
                    args[1] = Math.max(1L, TimeUnit.NANOSECONDS.toMillis(
                        idleUntil - now));
                }

                adapter.select.invoke(selector, args);

                /* Clear any interrupt so the next select() can block. */
                Thread.interrupted();

                if (idleUntil != 0 && System.nanoTime() - idleUntil >= 0) {
                    synchronized (WolfSSLSocketPoller.class) {
                        if (selector.keys().isEmpty()) {
                            groups[slot] = null;
                            return;
                        }
                    }
                }
            }

        } catch (ReflectiveOperationException e) {
            /* invoke() wraps failures from select() and onReady(). */
            Throwable cause = (e.getCause() != null) ? e.getCause() : e;
            WolfSSLDebug.log(WolfSSLSocketPoller.class, debugComponent(),
                WolfSSLDebug.ERROR, () -> "Socket selector stopped: " + cause);

        } finally {
            /* Stop new registrations even if select() threw an Error. */
            synchronized (WolfSSLSocketPoller.class) {
                if (groups[slot] == group) {
                    groups[slot] = null;
                }
            }

            try {
                for (SelectionKey key : selector.keys()) {
                    try {
                        ((WolfSSLSocketPoller)key.attachment()).cancel();
                    } catch (RuntimeException e) {
                        /* Continue cancelling the remaining keys. */
                    }
                }
            } finally {
                try {
                    selector.close();
                } catch (IOException ignored) {
                    /* Selector is no longer in use. */
                }
            }
        }
    }

    /* Wake all threads waiting for the reported operations. Stop watching
     * those operations until a caller requests them again. */
    private synchronized void ready(int ops) {

        if (!closed) {
            key.interestOps(key.interestOps() & ~ops);
        }

        for (Waiter waiter = waiters; waiter != null; waiter = waiter.next) {
            if ((ops & waiter.op) != 0) {
                waiter.op = 0;
                LockSupport.unpark(waiter.thread);
            }
        }
    }

    /* Wait until the socket is readable (WANT_READ) or writable (WANT_WRITE).
     * Specify the timeout in milliseconds, or zero to wait indefinitely. */
    void await(int error, int timeout) throws IOException {

        int op = (error == WolfSSL.SSL_ERROR_WANT_READ) ?
            SelectionKey.OP_READ : SelectionKey.OP_WRITE;
        Waiter waiter = this.waiters;

        synchronized (this) {
            if (closed || (owner != null && owner.isClosed())) {
                throw new SocketException("Socket is closed");
            }

            while (waiter.thread != null) {
                if (waiter.next == null) {
                    waiter.next = new Waiter();
                }
                waiter = waiter.next;
            }

            key.interestOps(key.interestOps() | op);
            waiter.thread = Thread.currentThread();
            waiter.op = op;
            key.selector().wakeup();
        }

        boolean interrupted = false;
        try {
            long deadline = System.nanoTime() +
                TimeUnit.MILLISECONDS.toNanos(timeout);

            while (waiter.op != 0) {
                /* Platform socket I/O keeps waiting across interrupts.
                 * Clear the flag while parked to avoid spinning. */
                if (Thread.interrupted()) {
                    interrupted = true;
                    if (WolfSSLSession.isVirtualThread()) {
                        throw new SocketException("Socket I/O interrupted");
                    }
                }

                if (timeout == 0) {
                    LockSupport.park(this);
                } else {
                    long remaining = deadline - System.nanoTime();
                    if (remaining <= 0) {
                        throw new SocketTimeoutException(
                            "Socket I/O timed out");
                    }
                    LockSupport.parkNanos(this, remaining);
                }
            }

            if (closed || (owner != null && owner.isClosed())) {
                throw new SocketException("Socket is closed");
            }

        } finally {
            synchronized (this) {
                boolean pending = (waiter.op != 0);
                waiter.op = 0;
                waiter.thread = null;

                /* On timeout or interrupt, keep only the events that
                 * other threads are still waiting for. */
                if (pending && !closed) {
                    int ops = 0;
                    for (Waiter other = waiters; other != null;
                         other = other.next) {
                        ops |= other.op;
                    }
                    key.interestOps(ops);
                }
            }

            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /* If no worker is available, the watcher runs the close callback. */
    private static final ThreadPoolExecutor closers = new ThreadPoolExecutor(
        0, WolfSSLSession.IO_PARALLELISM, IDLE_NANOS, TimeUnit.NANOSECONDS,
        new SynchronousQueue<>(),
        task -> newWorker(task, "wolfJSSE socket closer"),
        new ThreadPoolExecutor.CallerRunsPolicy());

    /* Cancel pending waits when the caller closes the original socket. Run
     * onClose outside the lock because it may call close(). */
    private void ownerClosed() {

        synchronized (this) {
            if (closed) {
                return;
            }
            cancel();
        }

        closers.execute(this.onClose);
    }

    /* Wake all waiters and ask the selector to deregister the channel. Return
     * without waiting because the selector thread can call cancel(). */
    synchronized void cancel() {

        if (!this.closed) {
            this.closed = true;
            if (this.owner != null) {
                this.group.retained.remove(this);
            }

            ready(SelectionKey.OP_READ | SelectionKey.OP_WRITE);
            try {
                key.channel().close();
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
            key.selector().wakeup();
        }
    }

    /* Stop polling and wait for the JDK to deregister the channel. The caller
     * can then close or reuse the file descriptor. */
    void close() {
        cancel();
        this.released.join();
    }
}
