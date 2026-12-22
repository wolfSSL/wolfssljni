/* WolfSSLSocket.java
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

package com.wolfssl.provider.jsse;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.ref.WeakReference;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketAddress;
import java.net.SocketTimeoutException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.function.BiFunction;
import java.util.List;
import java.util.Arrays;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.locks.ReentrantLock;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.security.cert.CertificateEncodingException;

import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLException;

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLByteBufferIORecvCallback;
import com.wolfssl.WolfSSLByteBufferIOSendCallback;
import com.wolfssl.WolfSSLDebug;
import com.wolfssl.WolfSSLException;
import com.wolfssl.WolfSSLIOSendCallback;
import com.wolfssl.WolfSSLIORecvCallback;
import com.wolfssl.WolfSSLALPNSelectCallback;
import com.wolfssl.WolfSSLJNIException;
import com.wolfssl.WolfSSLSession;


/**
 * wolfSSL implementation of SSLSocket
 *
 * @author wolfSSL
 */
/* Cleaner tracks the socket without exposing it to the cleanup action. */
@SuppressWarnings("this-escape")
public class WolfSSLSocket extends SSLSocket {

    private WolfSSLAuthStore authStore = null;

    /* WOLFSSL_CTX reference, passed down to this class */
    private com.wolfssl.WolfSSLContext ctx = null;

    /* WOLFSSL reference, created in this class */
    private volatile WolfSSLSession ssl = null;
    private SocketCleanup cleanup;
    private WolfSSLParameters params = null;
    private WolfSSLEngineHelper EngineHelper = null;

    /* Alias which this socket loaded cert/key from, kept after close() */
    private volatile String localCertAlias = null;

    private Socket socket = null;
    private boolean autoClose;
    private boolean accepted;

    private WolfSSLInputStream inStream;
    private WolfSSLOutputStream outStream;

    /* Track active I/O operations to prevent use-after-free */
    private final AtomicInteger activeOperations = new AtomicInteger(0);

    /* Set when close() starts tearing down this socket, so an I/O operation
     * still running at close() time frees the session when it exits. */
    private volatile boolean closeRequested = false;
    private volatile boolean abortRequested;

    private ArrayList<HandshakeCompletedListener> hsListeners = null;

    /** TLS handshake initialization called */
    protected volatile boolean handshakeInitCalled = false;
    /** TLS handshake has been started */
    protected volatile boolean handshakeStarted = false;
    /** TLS handshake has completed */
    protected volatile boolean handshakeComplete = false;
    /** Connection to peer has closed */
    protected volatile boolean connectionClosed = false;

    /* Select the I/O path by JDK support. An application can pass the
     * socket to a virtual thread after the handshake. */
    private static final boolean JAVA_IO =
        WolfSSLSession.supportsVirtualThreads();
    private static final boolean JAVA_POLL =
        WolfSSLSession.supportsJavaPolling();
    private volatile BufferedIO bufferedIO;

    /* Save the error from transfer() separately for each stream. */
    private int readError;
    private int writeError;

    /* Applications may hold the socket monitor during a handshake. */
    private Object stateLock;
    private ReentrantLock handshakeLock;
    private final ReentrantLock closeLock = new ReentrantLock();

    /* protect read/write/connect/accept from multiple threads simultaneously
     * accessing WolfSSLSession object / WOLFSSL struct */
    private final Object ioLock = new Object();

    /* lock for get/set of SO timeout */
    private Object timeoutLock;

    /* Limit each read() on a retained Socket so close() can stop it. */
    private static final int READ_SLICE_MS = 100;
    private static final int MAX_READ_SLICE_MS = 1000;
    private static final int CLOSE_WAIT_MS = 200;
    private static final int DEFAULT_ALERT_WAIT_MS = 100;

    /* Application timeout to restore after read() */
    private int savedTimeout = -1;

    private boolean isInitialized = false;

    /** ALPN selector callback, if set */
    protected volatile
        BiFunction<SSLSocket, List<String>, String> alpnSelector = null;

    /* true if client, otherwise false */
    private boolean isClientMode = false;

    /**
     * Create new WolfSSLSocket object
     *
     * @param context WolfSSLContext to use with this SSLSocket
     * @param authStore WolfSSLAuthStore to use with this SSLSocket
     * @param params WolfSSLParameters to use with this SSLSocket
     * @param clientMode true if this is a client socket, otherwise false
     *
     * @throws IOException if initialization fails
     */
    public WolfSSLSocket(com.wolfssl.WolfSSLContext context,
           WolfSSLAuthStore authStore, WolfSSLParameters params,
           boolean clientMode)
        throws IOException {

        super();
        this.ctx = context;
        this.authStore = authStore;
        this.params = params.copy();
        this.autoClose = true;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "creating new WolfSSLSocket(clientMode: " +
            String.valueOf(clientMode) + ")");

        try {
            initSSL();

            EngineHelper = new WolfSSLEngineHelper(this.ssl, this.authStore,
                this.params);
            EngineHelper.setUseClientMode(clientMode);
            this.isClientMode = clientMode;

        } catch (WolfSSLException e) {
            throw new IOException(e);
        }
    }

    /**
     * Create new WolfSSLSocket object
     *
     * @param context WolfSSLContext to use with this SSLSocket
     * @param authStore WolfSSLAuthStore to use with this SSLSocket
     * @param params WolfSSLParameters to use with this SSLSocket
     * @param clientMode true if this is a client socket, otherwise false
     * @param host InetAddress of peer hostname
     * @param port port of peer
     *
     * @throws IOException if initialization fails
     */
    public WolfSSLSocket(com.wolfssl.WolfSSLContext context,
            WolfSSLAuthStore authStore, WolfSSLParameters params,
            boolean clientMode, InetAddress host, int port)
            throws IOException {

        super(host, port);
        this.ctx = context;
        this.authStore = authStore;
        this.params = params.copy();
        this.autoClose = true;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "creating new WolfSSLSocket(clientMode: " +
            String.valueOf(clientMode) + ", InetAddress, port: " +
            port + ")");

        try {
            initSSL();

            EngineHelper = new WolfSSLEngineHelper(this.ssl, this.authStore,
                this.params, port, host);
            EngineHelper.setUseClientMode(clientMode);
            this.isClientMode = clientMode;

        } catch (WolfSSLException e) {
            throw new IOException(e);
        }
   }

    /**
     * Create new WolfSSLSocket object
     *
     * @param context WolfSSLContext to use with this SSLSocket
     * @param authStore WolfSSLAuthStore to use with this SSLSocket
     * @param params WolfSSLParameters to use with this SSLSocket
     * @param clientMode true if this is a client socket, otherwise false
     * @param address InetAddress of peer hostname
     * @param port port of peer
     * @param localAddress local InetAddress to use for SSLSocket
     * @param localPort local port to use for SSLSocket
     *
     * @throws IOException if initialization fails
     */
    public WolfSSLSocket(com.wolfssl.WolfSSLContext context,
            WolfSSLAuthStore authStore, WolfSSLParameters params,
            boolean clientMode, InetAddress address, int port,
            InetAddress localAddress, int localPort)
            throws IOException {

        super(address, port, localAddress, localPort);
        this.ctx = context;
        this.authStore = authStore;
        this.params = params.copy();
        this.autoClose = true;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "creating new WolfSSLSocket(clientMode: " +
            String.valueOf(clientMode) + ", InetAddress, port: " +
            port + ", InetAddress, localPort: " + localPort + ")");

        try {
            initSSL();

            EngineHelper = new WolfSSLEngineHelper(this.ssl, this.authStore,
                this.params, port, address);
            EngineHelper.setUseClientMode(clientMode);
            this.isClientMode = clientMode;

        } catch (WolfSSLException e) {
            throw new IOException(e);
        }
    }

    /**
     * Create new WolfSSLSocket object
     *
     * @param context WolfSSLContext to use with this SSLSocket
     * @param authStore WolfSSLAuthStore to use with this SSLSocket
     * @param params WolfSSLParameters to use with this SSLSocket
     * @param clientMode true if this is a client socket, otherwise false
     * @param host String of peer hostname
     * @param port port of peer
     *
     * @throws IOException if initialization fails
     */
    public WolfSSLSocket(com.wolfssl.WolfSSLContext context,
            WolfSSLAuthStore authStore, WolfSSLParameters params,
            boolean clientMode, String host, int port)
            throws IOException {

        super(host, port);
        this.ctx = context;
        this.authStore = authStore;
        this.params = params.copy();
        this.autoClose = true;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "creating new WolfSSLSocket(clientMode: " +
            String.valueOf(clientMode) + ", host: " +
            WolfSSLDebug.sanitizeForLog(host) + ", port: " +
            port + ")");

        try {
            initSSL();

            EngineHelper = new WolfSSLEngineHelper(this.ssl, this.authStore,
                this.params, port, host);
            EngineHelper.setUseClientMode(clientMode);
            this.isClientMode = clientMode;

        } catch (WolfSSLException e) {
            throw new IOException(e);
        }
    }

    /**
     * Create new WolfSSLSocket object
     *
     * @param context WolfSSLContext to use with this SSLSocket
     * @param authStore WolfSSLAuthStore to use with this SSLSocket
     * @param params WolfSSLParameters to use with this SSLSocket
     * @param clientMode true if this is a client socket, otherwise false
     * @param host InetAddress of peer hostname
     * @param port port of peer
     * @param localHost local InetAddress to use for SSLSocket
     * @param localPort local port to use for SSLSocket
     *
     * @throws IOException if initialization fails
     */
    public WolfSSLSocket(com.wolfssl.WolfSSLContext context,
            WolfSSLAuthStore authStore, WolfSSLParameters params,
            boolean clientMode, String host, int port, InetAddress localHost,
            int localPort)
            throws IOException {

        super(host, port, localHost, localPort);
        this.ctx = context;
        this.authStore = authStore;
        this.params = params.copy();
        this.autoClose = true;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "creating new WolfSSLSocket(clientMode: " +
            String.valueOf(clientMode) + ", host: " +
            WolfSSLDebug.sanitizeForLog(host) + ", port: " +
            port + ", InetAddress, locaPort: " + localPort + ")");

        try {
            initSSL();

            EngineHelper = new WolfSSLEngineHelper(this.ssl, this.authStore,
                this.params, port, host);
            EngineHelper.setUseClientMode(clientMode);
            this.isClientMode = clientMode;

        } catch (WolfSSLException e) {
            throw new IOException(e);
        }
    }

    /**
     * Create new WolfSSLSocket object layered over an existing Socket
     * connected to the named host, at the given port.
     *
     * host/port refer to logical peer, but Socket could be connected to
     * a proxy.
     *
     * @param context WolfSSLContext to use with this SSLSocket
     * @param authStore WolfSSLAuthStore to use with this SSLSocket
     * @param params WolfSSLParameters to use with this SSLSocket
     * @param clientMode true if this is a client socket, otherwise false
     * @param s existing connected Socket
     * @param host String with peer hostname
     * @param port port of peer
     * @param autoClose automatically close wrapped Socket when finished
     *
     * @throws IOException if initialization fails
     */
    public WolfSSLSocket(com.wolfssl.WolfSSLContext context,
            WolfSSLAuthStore authStore, WolfSSLParameters params,
            boolean clientMode, Socket s, String host, int port,
            boolean autoClose) throws IOException {

        super();
        this.ctx = context;
        this.authStore = authStore;
        this.params = params.copy();
        this.socket = s;
        this.autoClose = autoClose;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "creating new WolfSSLSocket(clientMode: " +
            String.valueOf(clientMode) + ", Socket, host: " +
            WolfSSLDebug.sanitizeForLog(host) +
            ", port: " + port + ", autoClose: " +
            String.valueOf(autoClose) + ")");

        if (s == null) {
            throw new NullPointerException("Socket is null");
        }

        /* socket should already be connected */
        if (!s.isConnected()) {
            throw new IOException("Socket is not connected");
        }

        try {
            initSSL();

            EngineHelper = new WolfSSLEngineHelper(this.ssl, this.authStore,
                this.params, port, host);
            EngineHelper.setUseClientMode(clientMode);
            this.isClientMode = clientMode;

        } catch (WolfSSLException e) {
            throw new IOException(e);
        }
    }

    /**
     * Create a WolfSSLSocket for an accepted connection.
     * Closing this SSLSocket also closes the underlying Socket.
     *
     * @param context WolfSSLContext to use with this SSLSocket
     * @param authStore WolfSSLAuthStore to use with this SSLSocket
     * @param params WolfSSLParameters to use with this SSLSocket
     * @param clientMode true for TLS client mode, false for server mode
     * @param s connected Socket accepted by WolfSSLServerSocket
     *
     * @throws IOException if s is not connected or initialization fails
     */
    WolfSSLSocket(com.wolfssl.WolfSSLContext context,
        WolfSSLAuthStore authStore, WolfSSLParameters params,
        boolean clientMode, Socket s) throws IOException {

        this(context, authStore, params, clientMode, s, true);
        this.accepted = true;
    }

    /**
     * Create new WolfSSLSocket object layered over an existing Socket.
     *
     * @param context WolfSSLContext to use with this SSLSocket
     * @param authStore WolfSSLAuthStore to use with this SSLSocket
     * @param params WolfSSLParameters to use with this SSLSocket
     * @param clientMode true if this is a client socket, otherwise false
     * @param s existing connected Socket
     * @param autoClose automatically close wrapped Socket when finished
     *
     * @throws IOException if initialization fails
     */
    public WolfSSLSocket(com.wolfssl.WolfSSLContext context,
            WolfSSLAuthStore authStore, WolfSSLParameters params,
            boolean clientMode, Socket s, boolean autoClose)
            throws IOException {

        super();
        this.ctx = context;
        this.authStore = authStore;
        this.params = params.copy();
        this.socket = s;
        this.autoClose = autoClose;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "creating new WolfSSLSocket(clientMode: " +
            String.valueOf(clientMode) + ", Socket, autoClose: " +
            String.valueOf(autoClose) + ")");

        if (!s.isConnected()) {
            throw new IOException("Socket is not connected");
        }

        try {
            initSSL();

            EngineHelper = new WolfSSLEngineHelper(this.ssl, this.authStore,
                this.params, s.getPort(), s.getInetAddress());
            EngineHelper.setUseClientMode(clientMode);
            this.isClientMode = clientMode;

        } catch (WolfSSLException e) {
            throw new IOException(e);
        }
    }

    /**
     * Create new WolfSSLSocket object layered over an existing Socket,
     * only a server mode Socket. Use pre-consumed InputStream data
     * if provided.
     *
     * @param context WolfSSLContext to use with this SSLSocket
     * @param authStore WolfSSLAuthStore to use with this SSLSocket
     * @param params WolfSSLParameters to use with this SSLSocket
     * @param s existing connected Socket
     * @param consumed pre-consumed Socket data to use for this SSLSocket
     * @param autoClose automatically close wrapped Socket when finished
     *
     * @throws IOException if initialization fails
     */
    public WolfSSLSocket(com.wolfssl.WolfSSLContext context,
            WolfSSLAuthStore authStore, WolfSSLParameters params, Socket s,
            InputStream consumed, boolean autoClose) throws IOException {

        super();
        this.ctx = context;
        this.authStore = authStore;
        this.params = params.copy();
        this.socket = s;
        this.autoClose = autoClose;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "creating new WolfSSLSocket(Socket, InputStream, " +
            "autoClose: " + String.valueOf(autoClose) + ")");

        if (s == null ) {
            throw new NullPointerException("Socket is null");
        }

        if (!s.isConnected()) {
            throw new IOException("Socket is not connected");
        }

        try {
            initSSL();

            EngineHelper = new WolfSSLEngineHelper(this.ssl, this.authStore,
                this.params, s.getPort(), s.getInetAddress());
            EngineHelper.setUseClientMode(false);
            this.isClientMode = false;

            if (consumed != null) {
                this.ssl.setIOReadCtx(new ConsumedRecvCtx(s, consumed));
            }

        } catch (WolfSSLException | WolfSSLJNIException e) {
            throw new IOException(e);
        }
    }

    /**
     * Create new internal WolfSSLSession object for use with this SSLSocket.
     *
     * @throws WolfSSLException on error creating WolfSSLSession
     */
    private void initSSL() throws WolfSSLException {

        /* Older JDKs synchronize Socket.close() and getSoTimeout() on
         * the Socket itself. Use the same lock for a direct SSLSocket. */
        if (JAVA_IO || this.socket != null) {
            this.stateLock = new Object();
            this.timeoutLock = new Object();
            this.handshakeLock = new ReentrantLock();
        } else {
            this.stateLock = this;
            this.timeoutLock = this;
        }

        /* Java waits can be cancelled without an interrupt pipe. */
        this.ssl = new WolfSSLSession(this.ctx, !JAVA_IO);
        if (SocketCleanup.cleaner != null) {
            this.cleanup = new SocketCleanup(this, this.ssl);
        }

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "created new native WOLFSSL");
    }

    /* Use Cleaner to free the native WOLFSSL if an unclosed SSLSocket
     * becomes unreachable, even when finalization is disabled.
     *
     * JNI holds a global reference to the WolfSSLSession until freeSSL()
     * runs. Register the SSLSocket with Cleaner and keep only the session
     * here so the SSLSocket can be garbage collected.
     *
     * Normal close removes this cleanup action after freeing the session.
     * If finalize() already freed the session, freeSSL() does nothing. */
    private static final class SocketCleanup implements Runnable {

        private static Object cleaner;
        private static Method register;
        private static Method clean;

        private WolfSSLSession session;
        private Object entry;

        static {
            try {
                Class<?> type = Class.forName("java.lang.ref.Cleaner");
                register = type.getMethod("register", Object.class,
                    Runnable.class);
                clean = Class.forName("java.lang.ref.Cleaner$Cleanable")
                    .getMethod("clean");
                cleaner = type.getMethod("create").invoke(null);
            } catch (ReflectiveOperationException | SecurityException e) {
                /* Java 8 uses finalize(). */
            }
        }

        SocketCleanup(Socket owner, WolfSSLSession session) {

            this.session = session;

            try {
                this.entry = register.invoke(cleaner, owner, this);
            } catch (ReflectiveOperationException e) {
                /* Fall back to finalize(). */
            }
        }

        @Override
        public void run() {
            if (this.session != null) {
                try {
                    this.session.freeSSL();
                } catch (Exception e) {
                    /* JNI can also throw an undeclared WolfSSLException. */
                    WolfSSLDebug.log(WolfSSLSocket.class, WolfSSLDebug.ERROR,
                        () -> "freeSSL: " + e);
                }
            }
        }

        /* Clear the session first since clean() also invokes run(). */
        void remove() {
            this.session = null;
            if (this.entry != null) {
                try {
                    clean.invoke(this.entry);
                } catch (ReflectiveOperationException e) {
                    /* The session was already freed. */
                }
            }
        }
    }

    /**
     * Load the socket credentials once while holding stateLock.
     *
     * @throws IOException if initialization fails
     */
    private void checkAndInitSSLSocket() throws IOException {

        if (isInitialized) {
            return;
        }

        try {
            /* Load private key and cert chain from WolfSSLAuthStore */
            if (EngineHelper != null) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "loading private key and cert chain");

                if (this.socket != null) {
                    EngineHelper.loadKeyAndCertChain(this.socket, null);
                } else {
                    EngineHelper.loadKeyAndCertChain(this, null);
                }
                this.localCertAlias = EngineHelper.getLocalCertAlias();

            } else {
                throw new WolfSSLException(
                    "EngineHelper null, cannot load key and cert chain");
            }

            isInitialized = true;

        } catch (WolfSSLException | CertificateEncodingException |
                 IOException e) {
            throw new IOException(e);
        }
    }

    /* Callback that aborts the SSLSocket when the caller closes the
     * underlying Socket.
     *
     * With autoClose=false, closing the Socket may not wake the selector
     * waiting on a duplicate file descriptor. The poller cancels pending
     * waits before running this callback. If I/O is still active, the
     * last operation finishes the abort.
     *
     * Use a weak reference so the poller can hold this callback without
     * keeping the SSLSocket alive. */
    private static final class OwnerClose extends WeakReference<WolfSSLSocket>
        implements Runnable {

        OwnerClose(WolfSSLSocket socket) {
            super(socket);
        }

        @Override
        public void run() {

            WolfSSLSocket socket = get();
            if (socket != null) {
                /* If I/O is active, the last operation finishes the abort. */
                socket.abortRequested = true;
                if (socket.activeOperations.get() == 0) {
                    socket.closeQuietly(true, null);
                }
            }
        }
    }

    /* Choose the transport once, before the first handshake step. */
    private void configureIO()
        throws IOException, WolfSSLException, WolfSSLJNIException {

        Socket transport = this;
        ConsumedRecvCtx consumed = (ConsumedRecvCtx)this.ssl.getIOReadCtx();
        boolean callerSupplied = false;
        boolean reuseBuffers = true;
        int ret;

        if (this.socket != null) {
            transport = this.socket;
            callerSupplied = !this.accepted;
            reuseBuffers = (transport.getClass() == Socket.class);
        }

        if (JAVA_IO) {
            boolean usePolling = JAVA_POLL;

            /* Poll a caller-supplied Socket only when autoClose is false.
             * Otherwise let the JDK interrupt stream I/O on close(). */
            if (callerSupplied && this.autoClose) {
                usePolling = false;
            }

            /* A custom input stream may block or retain the read buffer. */
            if (consumed != null && !consumed.inMemory) {
                usePolling = false;
                reuseBuffers = false;
            }

            if (usePolling) {
                OwnerClose onClose = null;
                ConsumedRecvCallback preRead = null;
                boolean registered;

                if (callerSupplied) {
                    onClose = new OwnerClose(this);
                }
                if (consumed != null) {
                    preRead = new ConsumedRecvCallback();
                }

                registered = this.ssl.setFdForPolling(transport, onClose,
                    preRead);
                if (registered) {
                    return;
                }
            }

            /* Use the Socket streams when Java polling is unavailable. */
            BufferedIO io = new BufferedIO(reuseBuffers);
            io.consumed = consumed;
            this.bufferedIO = io;
            this.ssl.setIORecvByteBuffer(io);
            this.ssl.setIOSendByteBuffer(io);
            return;
        }

        /* Keep native polling and the original callbacks on older JDKs. */
        if (consumed != null) {
            this.ssl.setIORecv(new ConsumedRecvCallback());
        }
        ret = this.ssl.setFd(transport);
        if (ret == WolfSSL.SSL_SUCCESS || consumed != null) {
            return;
        }
        if (this.socket == null) {
            throw new WolfSSLException("Failed to set native Socket fd");
        }

        this.ssl.setIOSend(new SocketSendCallback());
        this.ssl.setIOWriteCtx(new SocketSendCtx(this.socket));
        this.ssl.setIORecv(new SocketRecvCallback());
        this.ssl.setIOReadCtx(new SocketRecvCtx(this.socket));
    }

    /**
     * Returns unique SocketChannel object assiciated with this socket.
     */
    @Override
    public final SocketChannel getChannel() {
        if (this.socket != null) {
            return this.socket.getChannel();
        } else {
            return super.getChannel();
        }
    }

    /**
     * Get the address of the remote peer.
     */
    @Override
    public final InetAddress getInetAddress() {
        if (this.socket != null) {
            return this.socket.getInetAddress();
        } else {
            return super.getInetAddress();
        }
    }

    /**
     * Get the local address the socket is bound to.
     */
    @Override
    public final InetAddress getLocalAddress() {
        if (this.socket != null) {
            return this.socket.getLocalAddress();
        } else {
            return super.getLocalAddress();
        }
    }

    /**
     * Get remote port number used by this socket.
     */
    @Override
    public final int getPort() {
        if (this.socket != null) {
            return this.socket.getPort();
        } else {
            return super.getPort();
        }
    }

    /**
     * Get local port number used by this socket.
     */
    @Override
    public final int getLocalPort() {
        if (this.socket != null) {
            return this.socket.getLocalPort();
        } else {
            return super.getLocalPort();
        }
    }

    /**
     * Tests if SO_KEEPALIVE is enabled on this socket.
     */
    @Override
    public final boolean getKeepAlive() throws SocketException {
        if (this.socket != null) {
            return this.socket.getKeepAlive();
        } else {
            return super.getKeepAlive();
        }
    }

    /**
     * Tests if SO_REUSEADDR is enabled on this socket.
     */
    @Override
    public final boolean getReuseAddress() throws SocketException {
        if (this.socket != null) {
            return this.socket.getReuseAddress();
        } else {
            return super.getReuseAddress();
        }
    }

    /**
     * Return address of the endpoint that this socket is bound to,
     * or null if not bound yet.
     */
    @Override
    public final SocketAddress getLocalSocketAddress() {
        if (this.socket != null) {
            return this.socket.getLocalSocketAddress();
        } else {
            return super.getLocalSocketAddress();
        }
    }

    /**
     * Tests if OOBINLINE is enabled.
     */
    @Override
    public final boolean getOOBInline() throws SocketException {
        if (this.socket != null) {
            return this.socket.getOOBInline();
        } else {
            return super.getOOBInline();
        }
    }

    /**
     * Gets the value of the SO_RCVBUF option for this socket.
     */
    @Override
    public final int getReceiveBufferSize() throws SocketException {
        if (this.socket != null) {
            return this.socket.getReceiveBufferSize();
        } else {
            return super.getReceiveBufferSize();
        }
    }

    /**
     * Returns the address of the remote endpoint, or null if not connected.
     */
    @Override
    public final SocketAddress getRemoteSocketAddress() {
        if (this.socket != null) {
            return this.socket.getRemoteSocketAddress();
        } else {
            return super.getRemoteSocketAddress();
        }
    }

    /**
     * Gets the value of the SO_SNDBUF option for this socket.
     */
    @Override
    public final int getSendBufferSize() throws SocketException {
        if (this.socket != null) {
            return this.socket.getSendBufferSize();
        } else {
            return super.getSendBufferSize();
        }
    }

    /**
     * Gets the value of the SO_SNDBUF option for this socket. This setting
     * only affects socket close.
     * @return -1 if option is disabled, otherwise int value
     */
    @Override
    public final int getSoLinger() throws SocketException {
        if (this.socket != null) {
            return this.socket.getSoLinger();
        } else {
            return super.getSoLinger();
        }
    }

    /**
     * Tests if TCP_NODELAY is enabled.
     */
    @Override
    public final boolean getTcpNoDelay() throws SocketException {
        if (this.socket != null) {
            return this.socket.getTcpNoDelay();
        } else {
            return super.getTcpNoDelay();
        }
    }

    /**
     * Gets traffic class or type of service in IP header.
     */
    @Override
    public final int getTrafficClass() throws SocketException {
        if (this.socket != null) {
            return this.socket.getTrafficClass();
        } else {
            return super.getTrafficClass();
        }
    }

    /**
     * Returns the binding state for this socket.
     */
    @Override
    public final boolean isBound() {
        if (this.socket != null) {
            return this.socket.isBound();
        } else {
            return super.isBound();
        }
    }

    /**
     * Returns the closed state of the socket.
     */
    @Override
    public final boolean isClosed() {
        return this.connectionClosed ||
            (this.socket == null ? super.isClosed() : this.socket.isClosed());
    }

    /**
     * Returns the connection state of this socket.
     */
    @Override
    public final boolean isConnected() {
        if (this.socket != null) {
            return this.socket.isConnected();
        } else {
            return super.isConnected();
        }
    }

    /**
     * Returns whether the read-half of the socket connection is closed.
     */
    @Override
    public final boolean isInputShutdown() {
        if (this.socket != null) {
            return this.socket.isInputShutdown();
        } else {
            return super.isInputShutdown();
        }
    }

    /**
     * Returns whether the write-half of the socket connection is closed.
     */
    @Override
    public final boolean isOutputShutdown() {
        if (this.socket != null) {
            return this.socket.isOutputShutdown();
        } else {
            return super.isOutputShutdown();
        }
    }

    /**
     * Send one byte of urgent data on the socket.
     * Not supported by SSLSockets at this point.
     */
    @Override
    public final void sendUrgentData(int data) throws IOException {
        throw new SocketException(
            "sendUrgentData() not supported by WolfSSLSocket");
    }

    /**
     * Enable/disable SO_KEEPALIVE.
     */
    @Override
    public final void setKeepAlive(boolean on) throws SocketException {
        if (this.socket != null) {
            this.socket.setKeepAlive(on);
        } else {
            super.setKeepAlive(on);
        }
    }

    /**
     * Enable/disable SO_KEEPALIVE.
     * Enable/disable OOBINLINE (receipt of TCP urgent data). This option
     * is disabled by default. Setting OOBInline does not have any effect
     * on WolfSSLSocket since SSLSocket does not support sending urgent data.
     */
    @Override
    public final void setOOBInline(boolean on) throws SocketException {
        throw new SocketException("setOOBInline is ineffective, as sending " +
            "urgent data is not supported with SSLSocket");
    }

    /**
     * Set performance preferences for this socket.
     */
    @Override
    public final void setPerformancePreferences(int connectionTime,
            int latency, int bandwidth) {
        if (this.socket != null) {
            this.socket.setPerformancePreferences(connectionTime,
                    latency, bandwidth);
        } else {
            super.setPerformancePreferences(connectionTime, latency,
                    bandwidth);
        }
    }

    /**
     * Sets the SO_RCVBUF option to the specified value for this Socket.
     */
    @Override
    public final void setReceiveBufferSize(int size) throws SocketException {
        if (this.socket != null) {
            this.socket.setReceiveBufferSize(size);
        } else {
            super.setReceiveBufferSize(size);
        }
    }

    /**
     * Enable/disable the SO_REUSEADDR socket option.
     */
    @Override
    public final void setReuseAddress(boolean on) throws SocketException {
        if (this.socket != null) {
            this.socket.setReuseAddress(on);
        } else {
            super.setReuseAddress(on);
        }
    }

    /**
     * Sets the SO_SNDBUF option to the specified value for this Socket.
     */
    @Override
    public final void setSendBufferSize(int size) throws SocketException {
        if (this.socket != null) {
            this.socket.setSendBufferSize(size);
        } else {
            super.setSendBufferSize(size);
        }
    }

    /**
     * Enable/disable SO_LINGER with specified linger time in seconds.
     */
    @Override
    public final void setSoLinger(boolean on, int linger)
        throws SocketException {
        if (this.socket != null) {
            this.socket.setSoLinger(on, linger);
        } else {
            super.setSoLinger(on, linger);
        }
    }

    /**
     * Enable/disable TCP_NODELAY on this Socket.
     */
    @Override
    public final void setTcpNoDelay(boolean on) throws SocketException {
        if (this.socket != null) {
            this.socket.setTcpNoDelay(on);
        } else {
            super.setTcpNoDelay(on);
        }
    }

    /**
     * Sets traffic class or type-of-service octet in the IP header for packets
     * sent from this Socket.
     */
    @Override
    public final void setTrafficClass(int tc) throws SocketException {
        if (this.socket != null) {
            this.socket.setTrafficClass(tc);
        } else {
            super.setTrafficClass(tc);
        }
    }

    /**
     * shutdownInput() not supported with SSLSocket, matches OpenJDK behavior.
     */
    @Override
    public final void shutdownInput() throws IOException {
        throw new UnsupportedOperationException(
            "shutdownInput() not supported by wolfSSLSocket");
    }

    /**
     * shutdownOutput() not supported with SSLSocket, matches OpenJDK behavior.
     */
    @Override
    public final void shutdownOutput() throws IOException {
        throw new UnsupportedOperationException(
            "shutdownOutput() not supported by wolfSSLSocket");
    }

    /**
     * Returns the supported cipher suite list for this socket, and that
     * have been compiled into native wolfSSL library.
     *
     * @return array of supported cipher suite Strings
     */
    @Override
    public String[] getSupportedCipherSuites() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSupportedCipherSuites()");

        /* getAllCiphers() is a static method, calling directly on class */
        return WolfSSLEngineHelper.getAllCiphers();
    }

    /**
     * Returns array of enabled cipher suites for this Socket.
     * This array is pre-populated by wolfJSSE with the cipher suites
     * supported by the native wolfSSL library

     * @return array of enabled cipher suite Strings
     */
    @Override
    public String[] getEnabledCipherSuites() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getEnabledCipherSuites()");

        synchronized (stateLock) {
            return isClosed() ? null : EngineHelper.getCiphers();
        }
    }

    /**
     * Sets the cipher suites enabled for this SSLSocket.
     *
     * Note: the jdk.tls.disabledAlgorithms security property is applied to
     * protocols and key sizes, but not to cipher suites. Cipher suites
     * disabled only through that property may still be negotiated.
     *
     * @param suites array of cipher suites to enable for this Socket
     *
     * @throws IllegalArgumentException when suites array contains
     *         cipher suites unsupported by native wolfSSL
     */
    @Override
    public void setEnabledCipherSuites(String[] suites)
        throws IllegalArgumentException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setEnabledCipherSuites()");

        /* Use a lambda to share locking and close checks across setters. */
        updateHandshakeParameters(() -> {
            EngineHelper.setCiphers(suites);
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "enabled cipher suites set to: " +
                Arrays.toString(this.params.getCipherSuites()));
        });
    }

    /**
     * Returns the most recent application protocol value negotiated
     * during the SSL/TLS handshake by ALPN.
     *
     * Not marked at @Override since this API was added as of
     * Java SE 8 Maintenance Release 3, and Java 7 SSLSocket will not
     * have this.
     *
     * @return String representating the application protocol negotiated
     */
    public String getApplicationProtocol() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getApplicationProtocol()");

        synchronized (stateLock) {
            return isClosed() ? "" :
                EngineHelper.getAlpnSelectedProtocolString();
        }
    }

    /**
     * Returns the application protocol value negotiated on a handshake
     * currently in progress.
     *
     * After the handshake has finished, this will return null. To get the
     * ALPN protocol negotiated during the handshake, after it has completed,
     * call getApplicationProtocol().
     *
     * Not marked at @Override since this API was added as of
     * Java SE 8 Maintenance Release 3, and Java 7 SSLSocket will not
     * have this.
     *
     * @return String representating the application protocol negotiated
     */
    public String getHandshakeApplicationProtocol() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getHandshakeApplicationProtocol()");

        synchronized (stateLock) {
            if (!isClosed() && this.handshakeStarted &&
                !this.handshakeComplete) {
                return EngineHelper.getAlpnSelectedProtocolString();
            }

            return null;
        }
    }

    /**
     * Returns the callback that selects an application protocol during the
     * SSL/TLS handshake.
     *
     * @return the callback function, or null if no callback has been set
     */
    public BiFunction<SSLSocket,List<String>,String>
        getHandshakeApplicationProtocolSelector() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getHandshakeApplicationProtocolSelector()");

        return this.alpnSelector;
    }

    /**
     * Registers a callback function that selects an application protocol
     * value for the SSL/TLS handshake.
     *
     * Usage of this callback will override any values set by
     * SSLParameters.setApplicationProtocols().
     *
     * Callback argument descriptions:
     *
     *    SSLSocket - the current SSLSocket, allows for inspection by the
     *                callback if needed
     *    List&lt;String&gt; - List of Strings representing application protocol
     *                   names sent by the peer
     *    String - Result of the callback is an application protocol
     *             name String, or null if none of the peer's protocols
     *             are acceptable. If return value is an empty String,
     *             ALPN will not be used.
     *
     * @param selector callback used to select ALPN protocol for handshake
     */
    public void setHandshakeApplicationProtocolSelector(
        BiFunction<SSLSocket, List<String>, String> selector) {

        /* Use a lambda to share locking and close checks across setters. */
        updateHandshakeParameters(() -> setAlpnSelector(selector));
    }

    /* Install the native ALPN callback before saving the Java selector. */
    private void setAlpnSelector(
        BiFunction<SSLSocket, List<String>, String> selector) {

        final int ret;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setHandshakeApplicationProtocolSelector()");

        if (selector != null) {
            try {
                ret = this.ssl.setAlpnSelectCb(
                    new ALPNSelectCallback(this), null);
                if (ret != WolfSSL.SSL_SUCCESS) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "Native setAlpnSelectCb() failed, ret = " + ret +
                        ", not setting selector");
                    return;
                }

                /* called from within ALPNSelectCallback during the handshake */
                this.alpnSelector = selector;

            } catch (WolfSSLJNIException e) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "Exception while calling ssl.setAlpnSelectCb, " +
                    "not setting");
            }
        }
        else {
            /* Unregister the native callback and clear the Java selector. */
            try {
                if (this.ssl != null) {
                    this.ssl.unsetAlpnSelectCb();
                }
            } catch (IllegalStateException | WolfSSLJNIException e) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "Exception while clearing ALPN select callback");
            }
            this.alpnSelector = null;
        }
    }

    /* The native session must not keep an abandoned socket alive. */
    private static final class ALPNSelectCallback
        extends WeakReference<WolfSSLSocket>
        implements WolfSSLALPNSelectCallback {

        ALPNSelectCallback(WolfSSLSocket socket) {
            super(socket);
        }

        @Override
        public int alpnSelectCallback(WolfSSLSession ssl, String[] out,
            String[] in, Object arg) {

            WolfSSLSocket sock = get();
            List<String> peerProtos = new ArrayList<String>();
            final String selected;

            if (sock == null || sock.alpnSelector == null) {
                return WolfSSL.SSL_TLSEXT_ERR_NOACK;
            }

            if (in.length == 0) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "peer protocol list is 0 inside alpnSelectCallback");
                return WolfSSL.SSL_TLSEXT_ERR_ALERT_FATAL;
            }

            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "ALPN protos sent by peer: " + Arrays.toString(in));

            for (String s: in) {
                peerProtos.add(s);
            }
            selected = sock.alpnSelector.apply(sock, peerProtos);

            if (selected == null) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "ALPN protocol string is null, no peer match");
                return WolfSSL.SSL_TLSEXT_ERR_ALERT_FATAL;
            }
            else {
                if (selected.isEmpty()) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "ALPN not being used, selected proto empty");
                    return WolfSSL.SSL_TLSEXT_ERR_NOACK;
                }

                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "ALPN protocol selected by callback: " + selected);
                out[0] = selected;
                return WolfSSL.SSL_TLSEXT_ERR_OK;

            }
        }
    }

    /**
     * Returns array of protocols supported by this SSLSocket.
     *
     * @return String array containing supported SSL/TLS protocols
     */
    @Override
    public String[] getSupportedProtocols() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSupportedProtocols()");

        /* returns all protocol version supported by native wolfSSL.
        /* getAllProtocols() is a static method, calling directly on class */
        return WolfSSLEngineHelper.getAllProtocols();
    }

    /**
     * Returns SSL/TLS protocols enabled for this SSLSocket.
     *
     * @return String array containing enabled protocols
     */
    @Override
    public String[] getEnabledProtocols() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getEnabledProtocols()");

        synchronized (stateLock) {
            return isClosed() ? null : EngineHelper.getProtocols();
        }
    }

    /**
     * Sets the SSL/TLS protocols enabled on this SSLSocket.
     *
     * @param protocols String array of SSL/TLS protocols to enable
     *
     * @throws IllegalArgumentException when protocols array contains
     *         protocols unsupported by native wolfSSL
     */
    @Override
    public void setEnabledProtocols(String[] protocols)
        throws IllegalArgumentException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setEnabledProtocols()");

        updateHandshakeParameters(() -> {
            EngineHelper.setProtocols(protocols);
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "enabled protocols set to: " +
                Arrays.toString(this.params.getProtocols()));
        });
    }

    /**
     * Set ALPN extension protocol for this session.
     * Calls native SSL_set_alpn_protos() at native level. Format starts with
     * length, where length does not include length byte itself. Example format:
     *
     * Non-standard JSSE API, needed for Android compatibility. Some frameworks
     * such as OkHttp expect this API to be here.
     *
     * byte[] p = "http/1.1".getBytes();
     *
     * @param alpnProtos ALPN protocols, encoded as byte array vector
     */
    public void setAlpnProtocols(byte[] alpnProtos) {
        updateHandshakeParameters(() ->
            EngineHelper.setAlpnProtocols(alpnProtos));
    }

    /**
     * Return ALPN protocol established for this session.
     * Calls native SSL_get0_alpn_selected().
     *
     * Non-standard JSSE API, needed for Android compatibility. Some frameworks
     * such as OkHttp expect this API to be here.
     *
     * @return byte array representation of selected protocol, starting with
     *         length byte. Length does not include length byte itself.
     */
    public byte[] getAlpnSelectedProtocol() {
        synchronized (stateLock) {
            return isClosed() ? null : EngineHelper.getAlpnSelectedProtocol();
        }
    }

    /**
     * Create the SSL_NULL_WITH_NULL_NULL session that getSession() returns
     * when this socket is closed or its handshake failed.
     *
     * The session's local certificates are the ones this socket loaded.
     *
     * @return new invalid session
     */
    private WolfSSLImplementSSLSession createInvalidSession() {

        WolfSSLImplementSSLSession ses =
            new WolfSSLImplementSSLSession(this.authStore);
        ses.setLocalCertAlias(this.localCertAlias);

        return ses;
    }

    /**
     * Returns the SSLSession in use by this SSLSocket.
     *
     * @return SSLSession object, otherwise null if not handshaking or
     *         Socket has not progressed enough to create the session
     */
    @Override
    public SSLSession getSession() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSession()");

        if (this.isClosed()) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "SSLSocket has been closed, returning invalid session");

            /* return invalid session object with cipher suite
             * "SSL_NULL_WITH_NULL_NULL" */
            return createInvalidSession();
        }

        try {
            /* try to do handshake if not completed yet,
             * handles synchronization */
            if (this.handshakeComplete == false) {
                this.startHandshake();
            }
        } catch (Exception e) {
            /* Log error, but continue. Session returned will be empty */
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "Handshake attempt failed in SSLSocket.getSession()");

            /* close SSLSocket */
            try {
                close();
            } catch (Exception ex) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "close attempt failed in SSLSocket.getSession(): " +
                    ex);
            }

            /* return invalid session object with cipher suite
             * "SSL_NULL_WITH_NULL_NULL" */
            return createInvalidSession();
        }

        synchronized (stateLock) {
            return this.connectionClosed ? createInvalidSession() :
                EngineHelper.getSession();
        }
    }

    /**
     * Returns the SSLSession being constructed during the SSL/TLS handshake.
     *
     * Unlike SSLSocket.getSession(), this does not start the handshake
     * automatically if it has not been done yet.
     *
     * @return null if not handshaking yet or handshake is not far enough
     *         to have a SSLSession. Otherwise, returns the SSLSession
     *         being negotiated with peer.
     */
    @Override
    public SSLSession getHandshakeSession() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getHandshakeSession()");

        synchronized (stateLock) {
            return (!this.handshakeStarted || isClosed()) ? null :
                EngineHelper.getSession();
        }
    }

    /**
     * Registers a HandshakeCompletedListener with this SSLSocket.
     *
     * The handshake completed listener will be notified when the SSL/TLS
     * handshake on this Socket has completed.
     *
     * @param listener the handshake listener to register
     *
     * @throws IllegalArgumentException when listener is null
     */
    @Override
    public void addHandshakeCompletedListener(
        HandshakeCompletedListener listener) throws IllegalArgumentException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered addHandshakeCompletedListener()");

        if (listener == null) {
            throw new IllegalArgumentException(
                "HandshakeCompletedListener is null");
        }

        synchronized (stateLock) {
            if (hsListeners == null) {
                hsListeners = new ArrayList<HandshakeCompletedListener>();
            }

            hsListeners.add(listener);
        }
        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "registered new HandshakeCompletedListener");
    }

    /**
     * Removes a registered HandshakeCompletedListener from this SSLSocket.
     *
     * @param listener the listener to be removed
     *
     * @throws IllegalArgumentException if listener is null, or has not
     *         been registered wit this Socket
     */
    @Override
    public void removeHandshakeCompletedListener(
        HandshakeCompletedListener listener) throws IllegalArgumentException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered removeHandshakeCompletedListener()");

        if (listener == null) {
            throw new IllegalArgumentException(
                "HandshakeCompletedListener is null");
        }

        synchronized (stateLock) {
            if (hsListeners != null) {
                boolean removed = hsListeners.remove(listener);
                if (removed == false) {
                    throw new IllegalArgumentException(
                        "HandshakeCompletedListener not a registered listener");
                }
            }
        }
        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "removed HandshakeCompletedListener");
    }

    /**
     * Begins the SSL/TLS handshake on this SSLSocket.
     *
     * @throws IOException if a network error occurs
     */
    @Override
    public void startHandshake() throws IOException {
        runHandshake(false);
    }

    /* Treat the socket as closed as soon as a close or abort is requested.
     * Active I/O may delay cleanup of the native session. */
    private void checkOpen(String message) throws SocketException {
        if (closeRequested || connectionClosed || abortRequested) {
            throw new SocketException(message);
        }
    }

    /* Before reading or writing application data, complete the initial
     * handshake or wait for another thread to finish it. */
    private void ensureHandshake() throws IOException {

        checkOpen("Socket is closed");
        if (this.handshakeComplete) {
            return;
        }

        runHandshake(true);
    }

    /* For an implicit handshake from read() or write(), honor SO_TIMEOUT
     * and thread interrupts while waiting for the lock. An explicit call
     * to startHandshake() waits until the lock is available. */
    private void lockHandshake(boolean implicit) throws IOException {

        if (!implicit) {
            handshakeLock.lock();
            return;
        }
        if (handshakeLock.tryLock()) {
            return;
        }

        int timeout = getSoTimeout();
        try {
            if (timeout == 0) {
                handshakeLock.lockInterruptibly();
            } else if (!handshakeLock.tryLock(timeout, TimeUnit.MILLISECONDS)) {
                throw new SocketTimeoutException(
                    "Timed out waiting for handshake");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SocketException("Interrupted waiting for handshake");
        }
    }

    /* Run one handshake at a time on this socket. Skip an implicit handshake
     * if another thread completed it while we waited.
     *
     * Mark the handshake complete and release the locks before notifying
     * listeners so they can call read() or write() on this socket. */
    private void runHandshake(boolean implicit) throws IOException {

        HandshakeCompletedListener[] listeners;
        HandshakeCompletedEvent event;

        if (handshakeLock != null) {
            lockHandshake(implicit);
        }

        enterIOOperation();
        try {
            if (handshakeLock != null && !doHandshake(implicit)) {
                return;
            }

            synchronized (stateLock) {
                /* Direct sockets on older JDKs hold stateLock throughout. */
                if (handshakeLock == null && !doHandshake(implicit)) {
                    return;
                }

                checkOpen("Connection already shutdown");
                this.handshakeComplete = true;

                /* Session getters can log while holding the session lock.
                 * Call them before log() takes the debug lock. */
                if (WolfSSLDebug.DEBUG) {
                    SSLSession session = EngineHelper.getSession();
                    String protocol = session.getProtocol();
                    String cipher = session.getCipherSuite();
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "SSL/TLS protocol version: " + protocol);
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "SSL/TLS cipher suite: " + cipher);
                }

                if (hsListeners == null || hsListeners.isEmpty()) {
                    return;
                }

                event = new HandshakeCompletedEvent(this,
                    EngineHelper.getSession());
                listeners = hsListeners.toArray(
                    new HandshakeCompletedListener[hsListeners.size()]);
            }
        } finally {
            if (handshakeLock != null) {
                handshakeLock.unlock();
            }
            exitIOOperation();
        }

        for (HandshakeCompletedListener listener : listeners) {
            listener.handshakeCompleted(event);
        }
    }

    /* Perform the TLS handshake, retrying as the socket becomes ready for
     * I/O. Only the thread that completes it returns true and notifies
     * listeners.
     *
     * The implicit flag is true for read() or write() and false for
     * startHandshake(). Skip an implicit handshake if another thread already
     * completed the initial handshake. */
    private boolean doHandshake(boolean implicit) throws IOException {

        int err;
        boolean first = true;

        try {
            synchronized (stateLock) {
                if ((implicit && this.handshakeComplete) || !beginHandshake()) {
                    return false;
                }
            }

            /* With Java I/O, wait for the socket outside stateLock. */
            do {
                synchronized (stateLock) {
                    err = handshakeStep(first);
                }
                first = false;
            } while (retryIO(err, true, this.bufferedIO));

            return true;

        } catch (IOException | RuntimeException | Error e) {
            if (this.handshakeStarted) {
                closeQuietly(!(e instanceof IOException), e);
            }
            throw e;
        }
    }

    /* Return false if the completed handshake still has a valid session.
     * Otherwise, set up I/O and TLS parameters once under stateLock. */
    private boolean beginHandshake() throws IOException {

        if (!isConnected()) {
            throw new SocketException("Socket is not connected");
        }

        checkOpen("Connection already shutdown");

        if (this.handshakeComplete && getSession().isValid()) {
            return false;
        }

        checkAndInitSSLSocket();
        this.handshakeStarted = true;
        if (!this.handshakeInitCalled) {
            try {
                configureIO();
            } catch (WolfSSLException | WolfSSLJNIException e) {
                throw new SSLException(e);
            }

            EngineHelper.initHandshake(this);
            this.handshakeInitCalled = true;
        }

        return true;
    }

    /* Start or resume the native handshake. Return SSL_ERROR_NONE on success.
     * WANT_READ and WANT_WRITE tell the caller which socket event to wait for
     * before retrying. */
    @SuppressWarnings("deprecation")
    private int handshakeStep(boolean first) throws IOException {

        checkOpen("Connection already shutdown");

        int timeout = getSoTimeout();
        int err;

        /* A repeated handshake can overlap an established stream. */
        synchronized (ioLock) {
            int ret;

            try {
                ret = first ? EngineHelper.doHandshake(0, timeout) :
                    EngineHelper.continueHandshake(0, timeout);
            } catch (WolfSSLException e) {
                throw new SSLException("Handshake failed: " +
                    e.getMessage(), e);
            }

            if (ret == WolfSSL.SSL_SUCCESS) {
                return WolfSSL.SSL_ERROR_NONE;
            }
            err = this.ssl.getError(ret);
        }

        if (err == WolfSSL.SSL_ERROR_WANT_READ ||
            err == WolfSSL.SSL_ERROR_WANT_WRITE) {
            return err;
        }

        SSLHandshakeException failure = new SSLHandshakeException(
            WolfSSL.getErrorString(err) + " (error code: " + err +
            ", TID " + Thread.currentThread().getId() + ")");
        Exception cause = EngineHelper.getLastVerifyException();
        if (cause != null) {
            failure.initCause(cause);
        }

        throw failure;
    }

    /* Apply a handshake setting only while the socket is open. */
    private void updateHandshakeParameters(Runnable update) {

        ReentrantLock lock = null;

        /* runHandshake() takes handshakeLock before stateLock. If this
         * thread already holds stateLock, waiting for handshakeLock
         * could cause a deadlock. */
        if (handshakeLock != null && !Thread.holdsLock(stateLock)) {
            lock = handshakeLock;
            lock.lock();
        }

        try {
            synchronized (stateLock) {
                if (!closeRequested && !connectionClosed && !isClosed()) {
                    update.run();
                } else {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "SSLSocket closed, ignoring handshake setting");
                }
            }
        } finally {
            if (lock != null) {
                lock.unlock();
            }
        }
    }

    /**
     * Sets the SSLSocket to use client or server mode.
     *
     * This must be called before the handshake begins on this Socket.
     *
     * @param mode true for client mode, false for server mode
     *
     * @throws IllegalArgumentException if caller tries to set the mode
     *         after the handshake has begun
     */
    @Override
    public void setUseClientMode(boolean mode) throws IllegalArgumentException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setUseClientMode()");

        synchronized (stateLock) {
            if (!this.isClosed()) {
                EngineHelper.setUseClientMode(mode);
            }
            this.isClientMode = mode;
        }
        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "socket client mode set to: " + mode);
    }

    /**
     * Return the client mode of this SSLSocket.
     *
     * @return true if in client mode, otherwise false for server mode
     */
    @Override
    public boolean getUseClientMode() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getUseClientMode()");

        synchronized (stateLock) {
            return this.isClientMode;
        }
    }

    /**
     * Configures the SSLSocket to require client authentication.
     *
     * Only useful in server mode. Similar to setWantClientAuth(), but
     * if a client does not provide a cert/method for the server to
     * authenticate it, the connection will fail.
     *
     * @param need true sets client auth requirement, otherwise false
     */
    @Override
    public void setNeedClientAuth(boolean need) {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setNeedClientAuth(need: " + String.valueOf(need) + ")");

        updateHandshakeParameters(() -> EngineHelper.setNeedClientAuth(need));
    }

    /**
     * Return if mandatory client authentication is set for this SSLSocket.
     *
     * @return true if Socket has been configured to require client auth,
     *         otherwise false
     */
    @Override
    public boolean getNeedClientAuth() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getNeedClientAuth()");

        synchronized (stateLock) {
            return !isClosed() && EngineHelper.getNeedClientAuth();
        }
    }

    /**
     * Configures the SSLSocket to request client authentication, but not
     * require it.
     *
     * Similar to setNeedClientAuth(), but the handshake does not abort
     * if the client does not send a certificate back.
     *
     * @param want true to enable server to request certificate from client,
     *        false if client auth should be disabled
     */
    @Override
    public void setWantClientAuth(boolean want) {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setWantClientAuth(want: " + String.valueOf(want) + ")");

        updateHandshakeParameters(() -> EngineHelper.setWantClientAuth(want));
    }

    /**
     * Returns true if SSLSocket will request client authentication.
     *
     * "want" client auth indicates that a server socket will request
     * that the client sends a certificate to authenticate itself, but
     * the server will not abort the handshake if the client does not
     * send it.
     *
     * @return true if Socket will request client auth, false otherwise
     */
    @Override
    public boolean getWantClientAuth() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getWantClientAuth()");

        synchronized (stateLock) {
            return !isClosed() && EngineHelper.getWantClientAuth();
        }
    }

    /**
     * Enables this SSLSocket to create new sessions.
     *
     * If this is set to false, and there are not sessions to resume,
     * this Socket will not be allowed to create new sessions.
     *
     * @param flag true to allow session creation, otherwise false
     */
    @Override
    public void setEnableSessionCreation(boolean flag) {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setEnableSessionCreation(flag: " + flag + ")");

        updateHandshakeParameters(() ->
            EngineHelper.setEnableSessionCreation(flag));
    }

    /**
     * Returns whether this SSLSocket can create new sessions.
     *
     * @return true if this Socket can create new sessions, otherwise false
     */
    @Override
    public boolean getEnableSessionCreation() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getEnableSessionCreation()");

        synchronized (stateLock) {
            return !isClosed() && EngineHelper.getEnableSessionCreation();
        }
    }

    /**
     * Enables use of session tickets with this session. Disabled by default.
     *
     * @param useTickets true to enable session tickets, otherwise false
     */
    public void setUseSessionTickets(boolean useTickets) {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setUseSessionTickets(flag: " + useTickets + ")");

        updateHandshakeParameters(() ->
            EngineHelper.setUseSessionTickets(useTickets));
    }

    /**
     * Return the InputStream associated with this SSLSocket.
     *
     * @return InputStream for this Socket
     *
     * @throws IOException if InputStream is not able to be returned
     */
    @Override
    public InputStream getInputStream() throws IOException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getInputStream()");

        synchronized (stateLock) {
            if (closeRequested || isClosed()) {
                throw new SocketException("Socket has been closed");
            }
            checkAndInitSSLSocket();
            if (!isConnected()) {
                throw new SocketException("Socket is not connected");
            }

            if (inStream == null) {
                inStream = new WolfSSLInputStream(ssl, this);
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "created WolfSSLInputStream");
            }

            return inStream;
        }
    }

    /**
     * Return the OutputStream associated with this SSLSocket.
     *
     * @return OutputStream for this Socket
     *
     * @throws IOException if OutputStream is not able to be returned
     */
    @Override
    public OutputStream getOutputStream() throws IOException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getOutputStream()");

        synchronized (stateLock) {
            if (closeRequested || isClosed()) {
                throw new SocketException("Socket has been closed");
            }

            checkAndInitSSLSocket();
            if (!isConnected()) {
                throw new SocketException("Socket is not connected");
            }

            if (outStream == null) {
                outStream = new WolfSSLOutputStream(ssl, this);
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "created WolfSSLOutputStream");
            }

            return outStream;
        }
    }

    /**
     * Set the SO_TIMEOUT with specified timeout in milliseconds.
     * Must be called prior to socket operations to have an effect.
     *
     * @param timeout Read timeout in milliseconds, or 0 for infinite
     *
     * @throws SocketException if there is an error setting the timeout value
     */
    @Override
    public void setSoTimeout(int timeout) throws SocketException {
        /* timeoutLock synchronizes get/set of timeout */
        synchronized (timeoutLock) {
            if (this.savedTimeout >= 0 && timeout >= 0) {
                this.savedTimeout = timeout;
            } else if (this.socket != null) {
                this.socket.setSoTimeout(timeout);
            } else {
                super.setSoTimeout(timeout);
            }
        }
    }

    /**
     * Get the SO_TIMEOUT value, in milliseconds.
     *
     * @return Timeout value in milliseconds, or 0 if disabled/infinite
     *
     * @throws SocketException if there is an error getting timeout value
     */
    @Override
    public int getSoTimeout() throws SocketException {
        /* timeoutLock synchronizes get/set of timeout */
        synchronized (timeoutLock) {
            if (this.savedTimeout >= 0) {
                return this.savedTimeout;
            }
            if (this.socket != null) {
                return this.socket.getSoTimeout();
            } else {
                return super.getSoTimeout();
            }
        }
    }

    /**
     * Set the SSLParameters for this SSLSocket.
     *
     * Note: wolfJSSE does not support SSLParameters algorithm constraints.
     * Any value set via SSLParameters.setAlgorithmConstraints() is ignored
     * and not enforced during negotiation.
     *
     * @param params SSLParameters to set for this SSLSocket object
     */
    @Override
    public void setSSLParameters(SSLParameters params) {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setSSLParameters()");

        if (params != null) {
            updateHandshakeParameters(() ->
                WolfSSLParametersHelper.importParams(params, this.params));
        }
    }

    /**
     * Gets the SSLParameters for this SSLSocket.
     *
     * @return SSLParameters for this SSLSocket object.
     */
    @Override
    public SSLParameters getSSLParameters() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSSLParameters()");

        synchronized (stateLock) {
            return WolfSSLParametersHelper.decoupleParams(this.params);
        }
    }

    /**
     * Has the underlying WOLFSSL / WolfSSLSession been resumed / reused.
     * This calls down to native wolfSSL_session_reused()
     *
     * NON-STANDARD API, not part of JSSE. Must cast SSLSocket back
     * to WolfSSLSocke to use.
     *
     * @return true if session has been resumed, otherwise false
     * @throws SSLException if native JNI call fails or underlying
     *         WolfSSLSession has been freed
     */
    public boolean sessionResumed() throws SSLException {
        synchronized (stateLock) {
            try {
                return this.ssl != null && this.ssl.sessionReused() == 1;
            } catch (IllegalStateException | WolfSSLJNIException e) {
                throw new SSLException(e);
            }
        }
    }

    /**
     * Helper method to track entry into an I/O operation.
     * Increments the active operation counter to prevent premature freeSSL().
     */
    private void enterIOOperation() {
        activeOperations.incrementAndGet();
    }

    /**
     * Helper method to safely exit an I/O operation.
     * Must be called for every successful enterIOOperation().
     */
    private void exitIOOperation() {

        /* Only the last I/O operation needs to finish a pending close(). */
        if (activeOperations.decrementAndGet() != 0) {
            return;
        }

        if (closeRequested) {
            try {
                freeSSLIfInactive();
            } catch (IllegalStateException | WolfSSLJNIException |
                     WolfSSLException e) {
                /* close() has already returned to the application here,
                 * so log the failure instead of propagating it. */
                WolfSSLDebug.log(getClass(), WolfSSLDebug.ERROR,
                    () -> "exception freeing this.ssl on I/O exit: " + e);
            }
        } else if (abortRequested && !connectionClosed) {
            closeQuietly(true, null);
        }
    }

    /**
     * Free the native session if close() was requested and nothing can still
     * use it: no threads in poll/select, streams closed, no active I/O op.
     * Releases the interruptFds[] pipe early instead of waiting for finalize().
     * Takes stateLock then ioLock (matching close()) to order the free
     * against other this.ssl readers and free at most once.
     *
     * May run on an I/O thread exiting read()/write(), where it can block
     * briefly on stateLock behind a concurrent close().
     *
     * Failures are left to the caller: close() reports them to the
     * application as IOException, the I/O exit path has no caller left to
     * report to and logs them instead.
     *
     * @throws IllegalStateException if the native session has already been
     *         freed
     * @throws WolfSSLJNIException if the native free fails
     * @throws WolfSSLException if the native free fails, which the JNI layer
     *         raises in place of WolfSSLJNIException
     */
    private void freeSSLIfInactive()
        throws IllegalStateException, WolfSSLJNIException, WolfSSLException {

        /* No free pending. Free clears the flag, so a closed socket short
         * circuits here too. */
        if (!closeRequested) {
            return;
        }

        synchronized (stateLock) {
            synchronized (ioLock) {
                if (this.ssl == null) {
                    closeRequested = false;
                    return;
                }

                /* Some thread could still be using the session. */
                final int polled = this.ssl.getThreadsBlockedInPoll();
                final int active = activeOperations.get();
                final boolean streamsClosed =
                    inStream == null && outStream == null;
                if ((polled != 0) || !streamsClosed || (active != 0)) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "deferring freeing this.ssl, poll: " +
                        polled + ", streamsClosed: " + streamsClosed +
                        ", active: " + active);
                    return;
                }

                /* Close ConsumedRecvCtx data streams before free */
                Object readCtx = this.ssl.getIOReadCtx();
                if (readCtx instanceof ConsumedRecvCtx) {
                    try {
                        ((ConsumedRecvCtx)readCtx).closeDataStreams();
                    } catch (IOException ioe) {
                        WolfSSLDebug.log(getClass(), WolfSSLDebug.ERROR,
                            () -> "error closing ConsumedRecvCtx " +
                            "streams: " + ioe);
                    }
                }

                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "freeing this.ssl from freeSSLIfInactive()");
                this.ssl.freeSSL();
                if (this.cleanup != null) {
                    this.cleanup.remove();
                    this.cleanup = null;
                }
                this.ssl = null;
                this.bufferedIO = null;
                closeRequested = false;
            }
        }
    }

    /**
     * Closes this SSLSocket.
     *
     * If autoClose is true, also close the underlying Socket. Otherwise
     * finish all pending I/O before reusing the Socket. The last read()
     * or write() may still need to send close_notify.
     * <p>
     * TLS shutdown is best effort. For native and selector I/O, a positive
     * SO_LINGER limits the wait to send close_notify.
     * <p>
     * For Java streams, zero SO_LINGER skips the alert. With autoClose=true,
     * positive SO_LINGER limits the combined wait for the current write and
     * the alert. If linger is disabled, the limit is 100 ms. With
     * autoClose=false, a stalled write can block indefinitely even with
     * positive SO_LINGER.
     * <p>
     * A native session free that fails is reported as IOException once this
     * socket is otherwise closed and its transport released. One deferred to
     * an I/O thread still running here cannot report back to this caller and
     * is logged there instead. See freeSSLIfInactive().
     *
     * @throws IOException upon error closing the connection
     */
    @Override
    public void close() throws IOException {

        /* Release the Socket if its constructor fails before TLS setup. */
        if (closeLock == null) {
            super.close();
            return;
        }

        /* A callback in JNI still needs the session and descriptor. */
        if (Thread.holdsLock(ioLock)) {
            abortRequested = true;
            if (!JAVA_IO && !closeRequested && !connectionClosed) {
                WolfSSLSession session = this.ssl;
                if (session != null) {
                    session.interruptBlockedIO();
                }
            }
            return;
        }

        /* A concurrent close() may need a lock held by this thread. */
        BufferedIO io = this.bufferedIO;
        boolean wait = true;

        if (Thread.holdsLock(this) || Thread.holdsLock(stateLock)) {
            wait = false;
        } else if (io != null && io.sendLock.isHeldByCurrentThread()) {
            wait = false;
        }

        close(false, wait);
    }

    /* A failed I/O operation or deferred abort must not wait for another
     * close(). Preserve the original failure, if any. */
    private void closeQuietly(boolean abort, Throwable cause) {
        try {
            close(abort, false);
        } catch (IOException | RuntimeException e) {
            if (cause != null && e != cause) {
                cause.addSuppressed(e);
            }
        }
    }

    /* Limit the wait for a reader. A virtual thread in close() may also
     * pin the only carrier available to a writer or another close(). */
    private static boolean lockForClose(ReentrantLock lock, boolean reader) {

        if (lock.tryLock()) {
            return true;
        }
        if (!reader && !WolfSSLSession.isVirtualThread()) {
            lock.lock();
            return true;
        }

        try {
            return lock.tryLock(CLOSE_WAIT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /* Close the socket once, keeping the session alive through shutdown.
     * If abort is true, skip TLS shutdown. If wait is false, return
     * immediately when another thread is already closing this socket. */
    private void close(boolean abort, boolean wait) throws IOException {

        WolfSSLSession session;
        BufferedIO io;
        boolean locked = false;

        /* Save the interrupt status so a pending interrupt does not
         * cancel socket I/O during close(). */
        boolean interrupted = JAVA_IO && Thread.interrupted();

        try {
            if (wait) {
                locked = lockForClose(closeLock, false);
            } else {
                locked = closeLock.tryLock();
            }

            if (!locked) {
                return;
            }

            synchronized (stateLock) {
                if (closeRequested || connectionClosed) {
                    return;
                }

                enterIOOperation();
                closeRequested = true;
                session = this.ssl;
                io = this.bufferedIO;
            }

            try {
                if (session == null) {
                    return;
                }
                if (!JAVA_IO) {
                    session.interruptBlockedIO();
                }

                if (io != null && !this.autoClose) {
                    /* Let read() restore SO_TIMEOUT on a retained Socket. */
                    if (this.socket.getClass() == Socket.class &&
                        lockForClose(io.recvLock, true)) {
                        io.recvLock.unlock();
                    }

                    /* Wait for write() even if we skip close_notify. */
                    if (lockForClose(io.sendLock, false)) {
                        io.sendLock.unlock();
                    }
                }

                if (!abort && !abortRequested && !isClosed()) {
                    shutdown(session, io);
                }
            } finally {
                finishClose(session);
            }
        } finally {
            if (locked) {
                closeLock.unlock();
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /* Stop polling before restoring blocking mode or closing the socket.
     * Mark the SSLSocket closed even if the underlying close() fails. */
    private void finishClose(WolfSSLSession session) throws IOException {

        try {
            try {
                if (session != null && JAVA_POLL) {
                    session.stopPolling();
                }
            } finally {
                if (session != null && !isClosed()) {
                    /* Wait for native I/O to finish before changing the fd. */
                    synchronized (ioLock) {
                        session.restoreFdBlocking();
                    }
                }
            }
        } finally {
            try {
                /* JDK 8 Socket.close() calls isClosed(). Set connectionClosed
                 * only after closing the underlying Socket. */
                if (this.autoClose) {
                    if (this.socket != null) {
                        this.socket.close();
                    } else {
                        super.close();
                    }
                }
            } finally {
                synchronized (stateLock) {
                    closeLocked();
                }
            }
        }
    }

    /* Clear the socket state under stateLock. If I/O is still active,
     * the last operation frees the native session when it exits. */
    private void closeLocked() throws IOException {

        /* Mark the socket closed before freeSSLIfInactive() clears
         * closeRequested. */
        this.connectionClosed = true;
        activeOperations.decrementAndGet();
        this.inStream = null;
        this.outStream = null;

        synchronized (ioLock) {
            try {
                if (this.ssl != null) {
                    if (EngineHelper != null && this.handshakeComplete) {
                        EngineHelper.unsetVerifyCallback();
                    }
                    freeSSLIfInactive();
                }
            } catch (IllegalStateException | WolfSSLJNIException |
                     WolfSSLException e) {
                throw new IOException(e);
            } finally {
                if (EngineHelper != null) {
                    EngineHelper.clearObjectState();
                    EngineHelper = null;
                }
            }
        }
    }

    /* Shut down TLS before finishClose() releases the transport. After a
     * successful handshake, save the client session for resumption and try to
     * send close_notify.
     *
     * Wait for Java I/O outside synchronized blocks. With a selector, retry
     * WANT_WRITE only when SO_LINGER is positive and time remains.
     *
     * When io is non-null, flush queued alerts to the Java stream unless
     * SO_LINGER is zero. With autoClose=false, the last I/O operation may send
     * the alert after close() returns.
     */
    private void shutdown(WolfSSLSession session, BufferedIO io) {

        int linger;

        if (!this.handshakeComplete && io == null) {
            return;
        }

        if (io != null && io.failure != null) {
            return;
        }

        try {
            linger = getSoLinger();
        } catch (SocketException e) {
            linger = -1;
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "Treating SO_LINGER as disabled: " + e);
        }

        try {
            if (this.handshakeComplete) {
                if (io != null && this.autoClose && getUseClientMode()) {
                    stageTicket(session, io);
                }
                synchronized (stateLock) {
                    synchronized (ioLock) {
                        if (getUseClientMode() && EngineHelper != null) {
                            EngineHelper.saveSession();
                        }
                    }
                }

                /* shutdownSSL() treats 0 as no timeout. Pass -1 to skip
                 * the wait when SO_LINGER is disabled or 0. */
                int timeout = (linger > 0) ?
                    (int)TimeUnit.SECONDS.toMillis(linger) : -1;
                long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(linger);

                while (true) {
                    synchronized (ioLock) {
                        int ret = session.shutdownSSL(timeout);
                        if (!JAVA_POLL || io != null || linger <= 0 ||
                            ret >= 0 || session.getError(ret) !=
                                WolfSSL.SSL_ERROR_WANT_WRITE) {
                            break;
                        }
                    }

                    timeout = (int)TimeUnit.NANOSECONDS.toMillis(
                        end - System.nanoTime());
                    if (timeout <= 0) {
                        break;
                    }
                    session.waitForIO(WolfSSL.SSL_ERROR_WANT_WRITE, timeout);
                }
            }

            /* A failed handshake may also have queued a fatal alert. */
            if (io != null && linger != 0) {
                if (this.autoClose) {
                    flushAlert(io, linger);
                } else {
                    io.alertPending = true;
                    flushRetainedAlert(io);
                }
            }
        } catch (IOException e) {
            /* A failed alert must not prevent transport cleanup. */
        }
    }

    /* If close() timed out, send the alert once the last read() or write() has
     * finished and SO_TIMEOUT has been restored. */
    private void flushRetainedAlert(BufferedIO io) {

        if (io.recvLock.isLocked() ||
            io.sendLock.isHeldByCurrentThread() ||
            !io.sendLock.tryLock()) {
            return;
        }

        boolean interrupted = Thread.interrupted();
        try {
            if (io.alertPending) {
                io.alertPending = false;
                flushOutput(io, true);
            }
        } catch (IOException | RuntimeException e) {
            /* Keep the original I/O result. */
        } finally {
            io.sendLock.unlock();
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /**
     * Buffer one TLS 1.3 record so wolfSSL can process a session ticket when
     * saveSession() runs during close(). The ticket may have arrived after
     * the client's last read().
     *
     * Use available() and the record length to avoid waiting for more data.
     * Only do this on a plain Socket we own since we cannot put the header
     * back on the InputStream if the rest of the record has not arrived.
     *
     * @param session client session to check for an existing TLS 1.3 ticket
     * @param io socket buffers used to read the header and hold the record
     *           for wolfSSL's next receive callback
     */
    private void stageTicket(WolfSSLSession session, BufferedIO io) {

        InputStream in;
        ByteBuffer record;
        byte[] header;
        int available, bytesRead, length, size;

        /* Only trust available() on a plain JDK socket. */
        if (io.start < 0) {
            return;
        }
        if (!io.recvLock.tryLock()) {
            return;
        }

        try {
            if (this.socket == null) {
                in = super.getInputStream();
            } else {
                in = this.socket.getInputStream();
            }

            available = in.available();
            header = io.header.array();
            if (available < header.length) {
                return;
            }
            if (!EngineHelper.getSession().isValid()) {
                return;
            }
            if (WolfSSLUtil.sessionCacheDisabled()) {
                return;
            }

            synchronized (ioLock) {
                if (io.input != null || io.recvError != 0 ||
                    io.consumed != null) {
                    return;
                }
                if (session.hasSessionTicket()) {
                    return;
                }
                if (session.getShutdown() != 0) {
                    return;
                }
                if (!"TLSv1.3".equals(session.getVersion())) {
                    return;
                }
            }

            io.header.clear();
            bytesRead = in.read(header);
            if (bytesRead != header.length) {
                return;
            }

            length = Short.toUnsignedInt(io.header.getShort(
                WolfSSL.TLS_RECORD_LEN_HI_OFF));
            size = header.length + length;
            if (size > available || size > BufferedIO.MAX_CACHED_SIZE) {
                return;
            }

            record = io.acquire(size);
            record.put(header);
            bytesRead = in.read(record.array(), header.length, length);
            record.position(0);
            record.limit(header.length + Math.max(0, bytesRead));

            synchronized (ioLock) {
                io.input = record;
            }
        } catch (IOException | WolfSSLJNIException e) {
            /* A missing ticket must not prevent shutdown. */
        } finally {
            io.recvLock.unlock();
        }
    }

    /* Flush queued TLS records during close() on the Java stream path with
     * autoClose=true. Native wolfSSL generates the alert and passes it to
     * BufferedIO.sendCallback(), which queues the bytes for Java to write
     * outside JNI.
     *
     * Only JDKs with virtual threads use this path. For a plain Socket, the
     * caller (virtual or platform thread) writes the records. A shared timer
     * calls shutdownOutput() if the write stalls. If the timer is not running,
     * a platform worker can flush the records instead.
     *
     * A custom OutputStream can pin a virtual thread's carrier. Run these
     * writes on a bounded pool of platform threads, separate from the timer. */
    private static final class AlertFlushTask extends FutureTask<Void> {

        private static final int IDLE_SECONDS = 10;
        private static final int MAX_WORKERS = 8;

        /* If no worker is free to flush the alert, the pool sets this flag
         * on the calling thread. flushAlert() can then wait for a worker or
         * the timer without allocating an exception. */
        private boolean busy;

        private static final ScheduledThreadPoolExecutor timer =
            new ScheduledThreadPoolExecutor(1, task ->
                newWorker(task, "wolfJSSE alert timer"));

        /* Hand writes directly to workers without queuing them past close. */
        private static final ThreadPoolExecutor pool = new ThreadPoolExecutor(
            0, MAX_WORKERS, IDLE_SECONDS, TimeUnit.SECONDS,
            new SynchronousQueue<>(), task -> {
                Thread thread = newWorker(task, "wolfJSSE alert sender");
                if (thread == null) {
                    /* Do not wait for a worker that cannot be created. */
                    throw new RejectedExecutionException();
                }
                return thread;
            },
            (task, executor) -> ((AlertFlushTask)task).busy = true);

        static {
            timer.setRemoveOnCancelPolicy(true);
            timer.setKeepAliveTime(IDLE_SECONDS, TimeUnit.SECONDS);
            timer.allowCoreThreadTimeOut(true);
        }

        AlertFlushTask(WolfSSLSocket socket, BufferedIO io) {
            super(() -> {
                socket.flushOutput(io, true);
                return null;
            });
        }

        /* Create an unstarted daemon platform thread for the alert timer or
         * sender. Pass false so the worker does not inherit the caller's
         * thread locals. Return null if creation fails. */
        private static Thread newWorker(Runnable task, String name) {

            try {
                Thread thread = Thread.class.getConstructor(ThreadGroup.class,
                    Runnable.class, String.class, long.class, boolean.class)
                    .newInstance(null, task, name, 0L, false);
                thread.setDaemon(true);
                return thread;
            } catch (ReflectiveOperationException | SecurityException e) {
                return null;
            }
        }
    }

    /* Unblock a plain socket write when the alert deadline expires. */
    private void stopAlertWrite() {
        try {
            if (this.socket == null) {
                super.shutdownOutput();
            } else {
                this.socket.shutdownOutput();
            }
        } catch (IOException e) {
            /* The caller may already have closed the socket. */
        }
    }

    /**
     * Flush the final TLS alert before closing a Socket we own. One deadline
     * covers the current write, any queued application records, and the alert.
     *
     * @param io socket buffers and write lock used to flush queued TLS records
     * @param linger SO_LINGER in seconds. When disabled (-1), the timeout
     *               is {@value #DEFAULT_ALERT_WAIT_MS} ms. The caller skips
     *               this method when SO_LINGER is zero.
     *
     * @throws IOException if writing directly to the Socket fails
     */
    private void flushAlert(BufferedIO io, int linger) throws IOException {

        long timeout, end, remaining;
        Future<?> stop = null;
        Future<?> pending = null;

        synchronized (ioLock) {
            /* A callback closing its own write cannot wait for a worker. */
            if (io.output.isEmpty() || io.sendLock.isHeldByCurrentThread()) {
                return;
            }
        }

        if (linger > 0) {
            timeout = TimeUnit.SECONDS.toNanos(linger);
        } else {
            timeout = TimeUnit.MILLISECONDS.toNanos(DEFAULT_ALERT_WAIT_MS);
        }
        end = System.nanoTime() + timeout;

        try {
            if (!io.sendLock.tryLock(timeout, TimeUnit.NANOSECONDS)) {
                return;
            }
            io.sendLock.unlock();

            remaining = end - System.nanoTime();
            if (remaining <= 0) {
                return;
            }

            /* Write directly to a plain Socket. The timer calls
             * shutdownOutput() if the write blocks too long. */
            if (this.socket == null || this.socket.getClass() == Socket.class) {
                stop = AlertFlushTask.timer.schedule(
                    this::stopAlertWrite, remaining, TimeUnit.NANOSECONDS);
                if (AlertFlushTask.timer.getPoolSize() != 0) {
                    flushOutput(io, true);
                    return;
                }
            }

            /* Use a worker for custom streams or while the timer starts. */
            AlertFlushTask task = new AlertFlushTask(this, io);
            AlertFlushTask.pool.execute(task);
            pending = task;

            boolean waitForTimer = task.busy && stop != null;
            if (waitForTimer) {
                /* Once this task runs, the timer can stop a plain write. */
                pending = AlertFlushTask.timer.submit(() -> { });
            } else if (task.busy) {
                /* Custom streams must wait for a free worker. */
                remaining = end - System.nanoTime();
                if (!AlertFlushTask.pool.getQueue().offer(task, remaining,
                    TimeUnit.NANOSECONDS)) {
                    return;
                }
            }

            pending.get(end - System.nanoTime(), TimeUnit.NANOSECONDS);
            if (waitForTimer && end - System.nanoTime() > 0) {
                flushOutput(io, true);
            }

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (RejectedExecutionException | ExecutionException |
                 TimeoutException e) {
            /* Alert delivery is best effort. */
        } finally {
            if (pending != null) {
                pending.cancel(true);
            }
            if (stop != null) {
                stop.cancel(false);
            }
        }
    }

    /**
     * Bind socket to local address.
     */
    @Override
    public void bind(SocketAddress bindpoint) throws IOException {
        if (this.socket != null) {
            this.socket.bind(bindpoint);
        } else {
            super.bind(bindpoint);
        }
    }

    /**
     * Connects the underlying Socket associated with this SSLSocket.
     *
     * Also called by super.connect(SocketAddress).
     *
     * @param endpoint address of peer to connect underlying socket to
     * @param timeout timeout value to set for underlying Socket connection
     *
     * @throws IOException upon error connecting Socket
     */
    @Override
    public void connect(SocketAddress endpoint, int timeout)
        throws IOException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered connect(SocketAddress endpoint, int timeout / " +
            timeout + " ms)");

        if (!(endpoint instanceof InetSocketAddress)) {
            throw new IllegalArgumentException(
                "endpoint is not of type InetSocketAddress");
        }

        /* Socket's constructor can call connect() before initSSL(). */
        if (stateLock == null) {
            super.connect(endpoint, timeout);
            return;
        }

        /* Wait for connect() to finish before starting the handshake. */
        if (handshakeLock != null) {
            handshakeLock.lock();
            try {
                connectTransport(endpoint, timeout);
            } finally {
                handshakeLock.unlock();
            }
        } else {
            synchronized (stateLock) {
                connectTransport(endpoint, timeout);
            }
        }
    }

    /* Connect the underlying Socket, save the peer's host, port, and address,
     * and load local credentials before the TLS handshake starts.
     *
     * Recheck the socket state after connect() returns. A concurrent close()
     * may have cleared EngineHelper while connect() was blocked. */
    private void connectTransport(SocketAddress endpoint, int timeout)
        throws IOException {

        if (closeRequested || connectionClosed) {
            throw new SocketException("Socket is closed");
        }

        if (this.socket != null) {
            this.socket.connect(endpoint, timeout);
        } else {
            super.connect(endpoint, timeout);
        }

        synchronized (stateLock) {
            if (closeRequested || connectionClosed) {
                throw new SocketException("Socket is closed");
            }

            /* Preserve the original hostname for SNI and verification. */
            InetSocketAddress address = (InetSocketAddress)endpoint;
            EngineHelper.setHostAndPort(address.getHostString(),
                address.getPort());
            EngineHelper.setPeerAddress(address.getAddress());
            checkAndInitSSLSocket();
        }
    }

    @SuppressWarnings({"deprecation", "removal"})
    @Override
    protected synchronized void finalize() throws Throwable {
        if (this.ssl != null) {
            Object readCtx = this.ssl.getIOReadCtx();
            if (readCtx != null &&
                readCtx instanceof ConsumedRecvCtx) {
                ConsumedRecvCtx rctx = (ConsumedRecvCtx)readCtx;
                rctx.closeDataStreams();
            }
            this.ssl.freeSSL();
            this.ssl = null;
            this.EngineHelper = null;
            this.params = null;
        }
        super.finalize();
    }

    /* Buffer TLS records for one Socket on the Java stream path.
     *
     * On JDKs with virtual threads, configureIO() uses these callbacks for
     * caller-supplied Sockets with autoClose=true, custom pre-read streams,
     * and any Socket that cannot use a Java selector. The selector and
     * native I/O paths leave bufferedIO null.
     *
     * receiveCallback() supplies buffered input or returns WANT_READ.
     * sendCallback() queues output from wolfSSL. After JNI returns,
     * fillInput() and flushOutput() read and write the streams so a virtual
     * thread can wait for I/O without pinning its carrier in JNI. */
    private static final class BufferedIO
        implements WolfSSLByteBufferIORecvCallback,
                   WolfSSLByteBufferIOSendCallback {

        /* Allow 1 KiB for record overhead. Larger writes bypass the cache. */
        private static final int MAX_CACHED_SIZE =
            WolfSSL.MAX_RECORD_SIZE + 1024;

        /* Check only a few entries in the shared cache per callback. */
        private static final int CACHE_SLOTS = 32;
        private static final int PROBES = 4;
        private static final AtomicReferenceArray<ByteBuffer> cache =
            new AtomicReferenceArray<>(CACHE_SLOTS);

        private final int start;
        private final ArrayDeque<ByteBuffer> output = new ArrayDeque<>(2);
        private final ReentrantLock sendLock = new ReentrantLock();
        private final ReentrantLock recvLock = new ReentrantLock();

        /* A reader parked between TLS records needs only the header. */
        private final ByteBuffer header =
            ByteBuffer.allocate(WolfSSL.TLS_RECORD_HEADER_LEN);
        private ByteBuffer input;
        private int requested;
        private int recvError;
        private volatile boolean alertPending;
        private ConsumedRecvCtx consumed;

        private volatile Throwable failure;

        BufferedIO(boolean reuse) {
            if (reuse) {
                /* Spread sockets across the cache to reduce contention. */
                int hash = System.identityHashCode(this);
                this.start = Math.floorMod(hash, cache.length());
            } else {
                /* Custom streams may keep the byte array passed to write(). */
                this.start = -1;
            }
        }

        /* Check a few slots for a large enough record buffer before
         * allocating one for this request. */
        private ByteBuffer acquire(int size) {

            if (start >= 0 && size <= MAX_CACHED_SIZE) {
                for (int i = 0; i < PROBES; i++) {
                    int slot = (start + i) % cache.length();
                    ByteBuffer buf = cache.get(slot);

                    if (buf != null && buf.capacity() >= size &&
                        cache.compareAndSet(slot, buf, null)) {
                        return buf;
                    }
                }
            }

            return ByteBuffer.allocate(size);
        }

        /* Clear used bytes before caching a record buffer. Prefer larger
         * buffers since they can also satisfy smaller requests. */
        private void release(ByteBuffer buf) {

            if (buf == header || start < 0 ||
                buf.capacity() > MAX_CACHED_SIZE) {
                return;
            }

            Arrays.fill(buf.array(), 0, buf.limit(), (byte)0);
            buf.clear();

            for (int i = 0; i < PROBES; i++) {
                int slot = (start + i) % cache.length();
                ByteBuffer cached = cache.get(slot);

                if ((cached == null || cached.capacity() < buf.capacity()) &&
                    cache.compareAndSet(slot, cached, buf)) {
                    break;
                }
            }
        }

        /* Report the original write failure to other readers and writers. */
        private void checkOutput() throws IOException {
            if (failure != null) {
                throw new IOException("TLS output failed", failure);
            }
        }

        /* Pass buffered bytes, EOF or a peer reset to wolfSSL. Return
         * WANT_READ when fillInput() needs to read more outside JNI. */
        @Override
        public int receiveCallback(WolfSSLSession ssl, ByteBuffer buf, int sz,
            Object ctx) {

            if (this.recvError != 0) {
                return this.recvError;
            }
            if (this.input == null) {
                /* Save the size for fillInput(). The native buffer is
                 * valid only until this callback returns. */
                this.requested = Math.min(sz, MAX_CACHED_SIZE);
                return WolfSSL.WOLFSSL_CBIO_ERR_WANT_READ;
            }

            int len = Math.min(sz, this.input.remaining());
            buf.put(this.input.array(), this.input.position(), len);
            this.input.position(this.input.position() + len);
            if (!this.input.hasRemaining()) {
                release(this.input);
                this.input = null;
            }

            return len;
        }

        /* Copy the record for flushOutput() before the native buffer
         * expires on return from this callback. */
        @Override
        public int sendCallback(WolfSSLSession ssl, ByteBuffer buf, int sz,
            Object ctx) {

            ByteBuffer record = acquire(sz);
            record.put(buf);
            record.flip();
            this.output.add(record);

            return sz;
        }
    }

    /* Report EOF and peer resets to wolfSSL the same way for buffered I/O
     * and ConsumedRecvCallback. Let the caller handle other I/O errors. */
    private static int readSocketStream(InputStream in, byte[] buf, int len)
        throws IOException {

        try {
            int ret = in.read(buf, 0, len);
            if (ret == -1) {
                WolfSSLDebug.log(WolfSSLSocket.class, WolfSSLDebug.INFO,
                    () -> "end of stream on Socket InputStream");
                return WolfSSL.WOLFSSL_CBIO_ERR_CONN_CLOSE;
            }
            return ret;

        } catch (SocketException e) {
            String msg = e.getMessage();
            /* The JDK rethrows a peer reset on every subsequent read. */
            if (msg == null || !msg.contains("Connection reset")) {
                throw e;
            }
            WolfSSLDebug.log(WolfSSLSocket.class, WolfSSLDebug.INFO,
                () -> "peer reset on Socket InputStream");
            return WolfSSL.WOLFSSL_CBIO_ERR_CONN_RST;
        }
    }

    /* Read in timed intervals when autoClose is false so SSLSocket.close()
     * can stop the read without closing the caller's Socket. */
    private int readWithCloseChecks(InputStream in, byte[] buf, int len)
        throws IOException {

        int timeout, slice;

        synchronized (timeoutLock) {
            if (closeRequested || connectionClosed) {
                throw new SocketException("Socket is closed");
            }

            timeout = this.socket.getSoTimeout();
            slice = (timeout == 0) ? READ_SLICE_MS :
                Math.min(timeout, READ_SLICE_MS);
            this.socket.setSoTimeout(slice);
            this.savedTimeout = timeout;
        }

        try {
            long end = System.nanoTime() +
                TimeUnit.MILLISECONDS.toNanos(timeout);

            while (!closeRequested && !connectionClosed) {
                try {
                    return readSocketStream(in, buf, len);
                } catch (SocketTimeoutException e) {
                    /* Increase the interval on idle sockets to reduce
                     * exceptions without exceeding SO_TIMEOUT. */
                    int next = Math.min(2 * slice, MAX_READ_SLICE_MS);
                    if (timeout != 0) {
                        long remaining = TimeUnit.NANOSECONDS.toMillis(
                            end - System.nanoTime());
                        if (remaining <= 0) {
                            throw e;
                        }
                        next = (int)Math.min(remaining, next);
                    }
                    if (next != slice) {
                        this.socket.setSoTimeout(next);
                        slice = next;
                    }
                }
            }
            throw new SocketException("Socket is closed");
        } finally {
            synchronized (timeoutLock) {
                int restore = this.savedTimeout;
                this.savedTimeout = -1;
                if (!this.socket.isClosed()) {
                    this.socket.setSoTimeout(restore);
                }
            }
        }
    }

    /* Read the bytes requested by receiveCallback() without holding
     * ioLock so a writer can make progress while the read blocks. */
    private void fillInput(BufferedIO io) throws IOException {

        io.recvLock.lock();
        try {
            int requested;

            synchronized (ioLock) {
                if (closeRequested || connectionClosed) {
                    throw new SocketException("Socket is closed");
                }
                if (io.input != null || io.recvError != 0 ||
                    io.requested == 0) {
                    return;
                }
                requested = io.requested;
                io.requested = 0;
            }

            ByteBuffer buf = (requested <= io.header.capacity()) ?
                io.header : io.acquire(requested);
            buf.clear();
            buf.limit(requested);

            /* Read the bytes passed to createSocket() first. */
            int ret = -1;
            if (io.consumed != null) {
                ret = io.consumed.getConsumedDataStream().read(buf.array(),
                    0, requested);
                if (ret < 0) {
                    io.consumed.closeDataStreams();
                    io.consumed = null;
                }
            }

            if (ret < 0) {
                InputStream in = (this.socket == null) ?
                    super.getInputStream() : this.socket.getInputStream();
                if (closeRequested || connectionClosed) {
                    throw new SocketException("Socket is closed");
                }

                ret = (!this.autoClose &&
                    this.socket.getClass() == Socket.class) ?
                    readWithCloseChecks(in, buf.array(), requested) :
                    readSocketStream(in, buf.array(), requested);
            }

            synchronized (ioLock) {
                if (ret > 0) {
                    buf.limit(ret);
                    io.input = buf;
                } else {
                    io.recvError = ret;
                    io.release(buf);
                }
            }
        } finally {
            io.recvLock.unlock();
        }
    }

    /* Write queued TLS records in order outside ioLock. During close,
     * allow the final alert to reach a retained socket. */
    private void flushOutput(BufferedIO io, boolean closing)
        throws IOException {

        io.sendLock.lock();
        try {
            while (true) {
                ByteBuffer buf;

                synchronized (ioLock) {
                    if (closing ? (this.autoClose && connectionClosed) :
                        (closeRequested || connectionClosed)) {
                        throw new SocketException("Socket is closed");
                    }
                    io.checkOutput();
                    buf = io.output.poll();
                }
                if (buf == null) {
                    return;
                }

                try {
                    OutputStream out = (this.socket == null) ?
                        super.getOutputStream() : this.socket.getOutputStream();

                    if (buf.limit() == buf.capacity()) {
                        /* Preserve bulk write overrides on custom streams. */
                        out.write(buf.array());
                    } else {
                        out.write(buf.array(), 0, buf.limit());
                    }

                    /* A wrapped stream may buffer even the ClientHello. */
                    if (this.socket != null &&
                        this.socket.getClass() != Socket.class) {
                        out.flush();
                    }

                } catch (IOException | RuntimeException | Error e) {
                    /* A partial TLS record cannot be retried safely. */
                    synchronized (ioLock) {
                        io.failure = e;
                        io.output.clear();
                    }
                    throw e;
                } finally {
                    io.release(buf);
                }
            }
        } finally {
            io.sendLock.unlock();
        }
    }

    /* Wait for socket readiness or handle stream I/O outside JNI.
     * Flush queued output when requested, even on success. Return true
     * if the caller needs to retry the same TLS operation. */
    private boolean retryIO(int err, boolean flush, BufferedIO io)
        throws IOException {

        if (abortRequested) {
            throw new SocketException("Socket is closed");
        }

        boolean retry = (err == WolfSSL.SSL_ERROR_WANT_READ) ||
            (err == WolfSSL.SSL_ERROR_WANT_WRITE);

        if (JAVA_IO && io == null && retry) {
            WolfSSLSession session = this.ssl;
            if (session == null || closeRequested || connectionClosed) {
                throw new SocketException("Socket is closed");
            }

            int timeout = getSoTimeout();
            if (this.autoClose) {
                session.waitForIO(err, timeout);
            } else {
                /* Let close() release the duplicate fd while we wait.
                 * Check for close() again before the next native call. */
                exitIOOperation();
                try {
                    session.waitForIO(err, timeout);
                } finally {
                    enterIOOperation();
                }
            }
        } else if (io != null) {
            try {
                if (flush) {
                    flushOutput(io, false);
                }
                if (err == WolfSSL.SSL_ERROR_WANT_READ) {
                    fillInput(io);
                }
            } catch (IOException e) {
                if (io.failure == null &&
                    (closeRequested || connectionClosed)) {
                    throw new SocketException("Socket is closed");
                }
                throw e;
            } finally {
                if (io.alertPending) {
                    flushRetainedAlert(io);
                }
            }
        }

        return retry;
    }

    /* Hold ioLock across each native call and getError(). Release it
     * before waiting so read() and write() can make progress together. */
    private int transfer(byte[] b, int off, int len, boolean write)
        throws IOException {

        BufferedIO io = this.bufferedIO;
        int remaining = len;

        do {
            int ret, err;
            boolean flush;

            synchronized (ioLock) {
                checkOpen("Socket is closed");

                /* Only wait for the writer if read() queued output. */
                int queued = 0;
                if (io != null) {
                    io.checkOutput();
                    queued = io.output.size();
                }

                WolfSSLSession session = this.ssl;
                ret = write ? session.write(b, off,
                    Math.min(remaining, WolfSSL.MAX_RECORD_SIZE), 0) :
                    session.read(b, off, len, 0);
                err = session.getError(ret);
                flush = io != null && io.output.size() != queued;
            }

            try {
                if (retryIO(err, flush, io)) {
                    continue;
                }
            } catch (IOException | RuntimeException | Error e) {
                /* read() can also request close() or send a partial record. */
                if (write || abortRequested ||
                    (io != null && io.failure != null) ||
                    (e instanceof SocketException &&
                     Thread.currentThread().isInterrupted() &&
                     WolfSSLSession.isVirtualThread())) {
                    closeQuietly(true, e);
                }
                throw e;
            }

            if (!write) {
                this.readError = err;
                return ret;
            }

            this.writeError = err;
            if (ret <= 0) {
                return ret;
            }
            off += ret;
            remaining -= ret;
        } while (remaining > 0);

        return len;
    }

    /**
     * wolfSSL send callback context, used with SocketSendCallback to
     * gain access to the underlying Socket object.
     */
    static class SocketSendCtx {
        private Socket sock = null;

        public SocketSendCtx(Socket s) {
            this.sock = s;
        }

        public Socket getSocket() {
            return this.sock;
        }
    }

    /**
     * wolfSSL receive callback context, used with SocketRecvCallback to
     * gain access to the underlying Socket object.
     */
    static class SocketRecvCtx {
        private Socket sock = null;

        public SocketRecvCtx(Socket s) {
            this.sock = s;
        }

        public Socket getSocket() {
            return this.sock;
        }
    }

    /**
     * wolfSSL send callback used when WolfSSLSocket is created
     * based on an existing Java Socket object, where that Socket is not
     * of type java.net.Socket.
     *
     * This is needed in non java.net.Socket cases since not all those
     * subclasses contain an internal file descriptor (fd), or alternatively
     * expect the calling application to do I/O using the InputStream and
     * OutputStream of the Socket */
    static class SocketSendCallback implements WolfSSLIOSendCallback {

        /**
         * I/O send callback method.
         * This method acts as the I/O send callback to be used with wolfSSL.
         *
         * @param ssl  the current SSL session object from which the callback
         *             was initiated.
         * @param buf  buffer containing data to be sent to the peer.
         * @param sz   size of data in buffer "<b>buf</b>"
         * @param ctx  I/O context to be used.
         * @return     the number of bytes sent, or an error.
         */
        public int sendCallback(WolfSSLSession ssl,
            byte[] buf, int sz, Object ctx) {

            SocketSendCtx sendCtx = (SocketSendCtx)ctx;
            Socket sock = sendCtx.getSocket();
            OutputStream outStream = null;

            if (sock == null) {
                return WolfSSL.WOLFSSL_CBIO_ERR_GENERAL;
            }

            if (!sock.isConnected() || sock.isClosed()) {
                return WolfSSL.WOLFSSL_CBIO_ERR_CONN_CLOSE;
            }

            try {
                outStream = sock.getOutputStream();
                outStream.write(buf, 0, sz);

            } catch (IOException e) {
                if (sock.isClosed()) {
                    return WolfSSL.WOLFSSL_CBIO_ERR_CONN_CLOSE;
                }
                return WolfSSL.WOLFSSL_CBIO_ERR_GENERAL;

            } catch (NullPointerException |
                     IndexOutOfBoundsException e) {
                return WolfSSL.WOLFSSL_CBIO_ERR_GENERAL;
            }

            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "sent " + sz + " bytes");
            return sz;
        }
    }

    /**
     * wolfSSL receive callback used when WolfSSLSocket is created
     * based on an existing Java Socket object, where that Socket is not
     * of type java.net.Socket.
     *
     * This is needed in non java.net.Socket cases since not all those
     * subclasses contain an internal file descriptor (fd), or alternatively
     * expect the calling application to do I/O using the InputStream and
     * OutputStream of the Socket */
    static class SocketRecvCallback implements WolfSSLIORecvCallback {

        /**
         * I/O receive callback method.
         * This method acts as the I/O receive callback to be used with wolfSSL.
         *
         * @param ssl  the current SSL session object from which the callback
         *             was initiated.
         * @param buf  buffer in which the application should place data which
         *             has been received from the peer.
         * @param sz   size of buffer, <b>buf</b>
         * @param ctx  I/O context to be used.
         * @return     the number of bytes read, or an error.
         */
        public int receiveCallback(WolfSSLSession ssl,
            byte[] buf, int sz, Object ctx) {

            final int ret;
            SocketRecvCtx recvCtx = (SocketRecvCtx)ctx;
            Socket sock = recvCtx.getSocket();
            InputStream inStream = null;

            if (sock == null) {
                return WolfSSL.WOLFSSL_CBIO_ERR_GENERAL;
            }

            if (!sock.isConnected() || sock.isClosed()) {
                return WolfSSL.WOLFSSL_CBIO_ERR_CONN_CLOSE;
            }

            try {
                /* Try reading from stream, returns -1 on end of stream.
                 * Blocks until data is available, end of stream is reached,
                 * or an exception is thrown. */
                inStream = sock.getInputStream();
                ret = inStream.read(buf, 0, sz);
                if (ret == -1) {
                    return WolfSSL.WOLFSSL_CBIO_ERR_CONN_CLOSE;
                }

            } catch (IOException e) {
                if (sock.isClosed()) {
                    return WolfSSL.WOLFSSL_CBIO_ERR_CONN_CLOSE;
                }
                return WolfSSL.WOLFSSL_CBIO_ERR_GENERAL;

            } catch (NullPointerException |
                     IndexOutOfBoundsException e) {
                return WolfSSL.WOLFSSL_CBIO_ERR_GENERAL;
            }

            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "received " + ret + " bytes");
            return ret;
        }
    }

    /**
     * wolfSSL receive callback context, used with ConsumedRecvCallback to
     * gain access to underlying Socket and InputStream objects.
     */
    static class ConsumedRecvCtx {
        private Socket s = null;
        private final boolean inMemory;
        private DataInputStream consumed = null;
        private DataInputStream sockStream = null;

        public ConsumedRecvCtx(Socket s, InputStream in) {
            this.s = s;
            this.inMemory = in.getClass() == ByteArrayInputStream.class;
            this.consumed = new DataInputStream(in);
        }

        public synchronized DataInputStream getSocketDataStream()
            throws IOException {

            if (this.s != null) {
                if (this.sockStream == null) {
                    this.sockStream =
                        new DataInputStream(this.s.getInputStream());
                }
                return this.sockStream;
            }
            else {
                return null;
            }
        }

        public synchronized DataInputStream getConsumedDataStream() {
            return this.consumed;
        }

        public synchronized void closeDataStreams()
            throws IOException {
            if (consumed != null) {
                consumed.close();
                consumed = null;
            }
            if (sockStream != null) {
                sockStream.close();
                sockStream = null;
            }
        }
    }

    /**
     * wolfSSL receive callback used when WolfSSLSocket is created based
     * on an existing Socket and existing InputStream with data to read.
     *
     * This callback will read all data from the pre-existing/populated
     * InputStream first, then start reading from the Socket proper.
     */
    static class ConsumedRecvCallback implements WolfSSLIORecvCallback {

        @Override
        public int receiveCallback(WolfSSLSession ssl, byte[] buf,
            int sz, Object ctx) {

            int ret = 0;

            try {
                ConsumedRecvCtx context = (ConsumedRecvCtx)ctx;
                DataInputStream consumed = context.getConsumedDataStream();

                int available = (consumed == null) ? 0 : consumed.available();
                if (available > 0) {
                    ret = consumed.read(buf, 0, Math.min(sz, available));
                    if (ret < 0) {
                        return 0;
                    }
                } else if (JAVA_IO) {
                    /* Only a plain ByteArrayInputStream reaches JNI here. */
                    context.closeDataStreams();
                    return WolfSSL.WOLFSSL_CBIO_ERR_WANT_READ;
                } else {
                    DataInputStream current = context.getSocketDataStream();

                    try {
                        ret = readSocketStream(current, buf, sz);
                    } catch (SocketException se) {
                        /* A non-blocking Socket may need more data. */
                        return WolfSSL.WOLFSSL_CBIO_ERR_WANT_READ;
                    }
                }
            } catch (IOException e) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.ERROR,
                    () -> "error reading from Socket InputStream");
                ret = WolfSSL.WOLFSSL_CBIO_ERR_GENERAL;
            }

            /* return size read, or error */
            return ret;
        }
    }

    static class WolfSSLInputStream extends InputStream {

        private final WolfSSLSession ssl;
        private final WolfSSLSocket socket;
        private final ReentrantLock lock = new ReentrantLock();

        public WolfSSLInputStream(WolfSSLSession ssl, WolfSSLSocket socket) {
            this.ssl = ssl;
            this.socket = socket;
        }

        @Override
        public void close() throws IOException {
            this.socket.close();
        }

        @Override
        public int read() throws IOException {

            int ret;
            byte[] data = new byte[1];

            try {
                ret = this.read(data, 0, 1);

                /* check for end of stream and other errors */
                if (ret < 0) {
                    return ret;
                }

            } catch (NullPointerException ne) {
                throw new IOException(ne);

            } catch (IndexOutOfBoundsException ioe) {
                throw new IndexOutOfBoundsException(ioe.toString());
            }

            return (data[0] & 0xFF);
        }

        @Override
        public int read(byte[] b) throws NullPointerException, IOException {
            return this.read(b, 0, b.length);
        }

        @Override
        public int read(byte[] b, int off, int len)
            throws NullPointerException, IndexOutOfBoundsException,
                   IOException {

            final int ret;

            if (b == null) {
                throw new NullPointerException("Input array is null");
            }

            if (socket.closeRequested || socket.connectionClosed) {
                throw new SocketException("Socket is closed");
            }

            if (off < 0 || len < 0 || len > (b.length - off)) {
                throw new IndexOutOfBoundsException(
                    "Array index out of bounds");
            }
            if (len == 0) {
                return 0;
            }

            socket.ensureHandshake();

            /* Enter I/O op before state checks below, so close() either
             * defers ssl.freeSSL() until this read exits or the checks
             * below throw before the SSL session is used */
            lock.lock();
            socket.enterIOOperation();

            try {
                /* check if socket is closed */
                if (socket.closeRequested || socket.isClosed()) {
                    throw new SocketException("Socket is closed");
                }

                int err;
                int timeout = !JAVA_IO ? socket.getSoTimeout() : 0;

                if (WolfSSLDebug.DEBUG) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "ssl.read() socket timeout = " + timeout);
                }

                try {
                    if (!JAVA_IO) {
                        ret = ssl.read(b, off, len, timeout);
                        err = ssl.getError(ret);
                    } else {
                        ret = socket.transfer(b, off, len, false);
                        err = socket.readError;
                    }

                    if (WolfSSLDebug.DEBUG) {
                        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                            () -> "ssl.read(off: " + off + ", len: " + len +
                            ") ret = " + ret + ", err = " + err);
                    }

                    /* check for end of stream */
                    if ((err == WolfSSL.SSL_ERROR_ZERO_RETURN) ||
                        ((err == WolfSSL.SSL_ERROR_SOCKET_PEER_CLOSED) &&
                         (ret == 0))) {
                        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                            () -> "ssl.read() got SSL_ERROR_ZERO_RETURN, " +
                            err + ", end of stream");

                        /* End of stream */
                        return -1;
                    }

                    if (ret < 0) {
                        /* other errors besides end of stream or WANT_READ
                         * are treated as I/O errors and throw an exception */
                        String errStr = WolfSSL.getErrorString(err);
                        if (err == WolfSSL.SOCKET_ERROR_E) {
                            /* Socket error, indicate to caller by returning
                             * end of stream */
                            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                                () -> "Native wolfSSL_read() error: " +
                                errStr + " (error code: " + err + "ret: " +
                                ret + "), end of stream");
                            return -1;

                        } else {
                            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                                () -> "Native wolfSSL_read() error: " +
                                errStr + " (error code: " + err + ", ret: " +
                                ret + ")");
                            throw new IOException("Native wolfSSL_read() " +
                                "error: " + errStr + " (error code: " + err +
                                ", ret: " + ret + ")");
                        }
                    }

                } catch (SocketException e) {
                    /* ssl.read() can throw SocketException from select/poll()
                     * if fd closed or peer shut down connection. */
                    String msg = e.getMessage();
                    if (msg != null &&
                        (msg.contains("fd closed during") ||
                         msg.contains("disconnected during"))) {
                        /* end of stream */
                        return -1;
                    }
                    throw e;

                } catch (IllegalStateException e) {
                    /* SSLSocket.close() may have already called freeSSL(),
                     * thus causing a 'WolfSSLSession object has been freed'
                     * IllegalStateException to be thrown from
                     * WolfSSLSession.read(). Return as a SocketException. */
                    throw new SocketException(e.getMessage());
                }
            } finally {
                /* Exit I/O operation */
                lock.unlock();
                socket.exitIOOperation();
            }

            /* return number of bytes read */
            return ret;
        }
    } /* end WolfSSLInputStream inner class */

    static class WolfSSLOutputStream extends OutputStream {

        private final WolfSSLSession ssl;
        private final WolfSSLSocket socket;
        private final ReentrantLock lock = new ReentrantLock();

        public WolfSSLOutputStream(WolfSSLSession ssl, WolfSSLSocket socket) {
            this.ssl = ssl;
            this.socket = socket;
        }

        @Override
        public void close() throws IOException {
            this.socket.close();
        }

        @Override
        public void write(int b) throws IOException {
            byte[] data = new byte[1];
            data[0] = (byte)(b & 0xFF);

            this.write(data, 0, 1);
        }

        @Override
        public void write(byte[] b) throws IOException {
            this.write(b, 0, b.length);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {

            int ret;

            if (b == null) {
                throw new NullPointerException("Input array is null");
            }

            if (socket.closeRequested || socket.connectionClosed) {
                throw new SocketException("Socket is closed");
            }

            if (off < 0 || len < 0 || len > (b.length - off)) {
                throw new IndexOutOfBoundsException(
                    "Array index out of bounds");
            }
            if (len == 0) {
                return;
            }

            socket.ensureHandshake();

            /* Enter I/O op before state checks below, so close() either
             * defers ssl.freeSSL() until this write exits or the checks
             * below throw before the SSL session is used */
            lock.lock();
            socket.enterIOOperation();

            try {
                /* check if socket is closed */
                if (socket.closeRequested || socket.isClosed()) {
                    throw new SocketException("Socket is closed");
                }

                int err;
                int timeout = !JAVA_IO ? socket.getSoTimeout() : 0;

                if (WolfSSLDebug.DEBUG) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "ssl.write() socket timeout = " + timeout);
                }

                /* Scope the freed-session catch to ssl.write() only, so a
                 * close() racing an implicit handshake above propagates
                 * unchanged */
                try {
                    if (!JAVA_IO) {
                        ret = ssl.write(b, off, len, timeout);
                        err = ssl.getError(ret);
                    } else {
                        ret = socket.transfer(b, off, len, true);
                        err = socket.writeError;
                    }

                    if (WolfSSLDebug.DEBUG) {
                        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                            () -> "ssl.write(off: " + off + ", len: " + len +
                            ") returned ret = " + ret + ", err = " + err);
                    }

                    /* check for end of stream */
                    if (err == WolfSSL.SSL_ERROR_ZERO_RETURN) {
                        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                            () -> "ssl.write() got SSL_ERROR_ZERO_RETURN, " +
                            "end of stream");

                        /* check to see if we received a close notify alert.
                         * if so, throw SocketException since peer has closed
                         * the connection */
                        if (ssl.gotCloseNotify() == true) {
                            throw new SocketException(
                                "Peer closed connection");
                        }
                    }

                    if (ret < 0) {
                        /* A blocked write() fails when close() from another
                         * thread closes the transport. Report that as a
                         * closed socket, matching the check above. */
                        if (socket.closeRequested || socket.isClosed()) {
                            throw new SocketException("Socket is closed");
                        }

                        /* print error description string */
                        String errStr = WolfSSL.getErrorString(err);
                        throw new IOException(
                            "Native wolfSSL_write() error: " + errStr +
                            " (ret: " + ret + ", error code: " + err + ")");
                    }

                } catch (IllegalStateException e) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                                     () -> "got IllegalStateException: " + e +
                                     ", throwing IOException");
                    throw new IOException(e);
                }
            } finally {
                /* Exit I/O operation */
                lock.unlock();
                socket.exitIOOperation();
            }
        }
    } /* end WolfSSLOutputStream inner class */
}

