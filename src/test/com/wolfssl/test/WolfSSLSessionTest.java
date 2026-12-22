/* WolfSSLSessionTest.java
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

package com.wolfssl.test;

import org.junit.Assume;
import org.junit.Test;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.rules.TestRule;
import static org.junit.Assert.*;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.channels.ClosedSelectorException;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.net.Socket;
import java.net.ServerSocket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.net.ConnectException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.logging.Handler;
import java.util.logging.Logger;
import java.util.logging.StreamHandler;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Callable;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.locks.LockSupport;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.Security;

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLALPNSelectCallback;
import com.wolfssl.WolfSSLDebug;
import com.wolfssl.WolfSSLCertificate;
import com.wolfssl.WolfSSLContext;
import com.wolfssl.WolfSSLException;
import com.wolfssl.WolfSSLJNIException;
import com.wolfssl.WolfSSLPskClientCallback;
import com.wolfssl.WolfSSLPskServerCallback;
import com.wolfssl.WolfSSLTls13SecretCallback;
import com.wolfssl.WolfSSLSession;
import com.wolfssl.WolfSSLVerifyCallback;
import com.wolfssl.WolfSSLByteBufferIORecvCallback;
import com.wolfssl.WolfSSLByteBufferIOSendCallback;

public class WolfSSLSessionTest {

    private static String cliCert = "./examples/certs/client-cert.pem";
    private static String cliKey  = "./examples/certs/client-key.pem";
    private static String srvCert = "./examples/certs/server-cert.pem";
    private static String srvKey  = "./examples/certs/server-key.pem";
    private static String caCert  = "./examples/certs/ca-cert.pem";
    private static String bogusFile = "/dev/null";

    private final static String exampleHost = "www.example.com";
    private final static int examplePort = 443;

    /* Maximum network buffer size, for test I/O callbacks */
    private final static int MAX_NET_BUF_SZ = 17 * 1024;

    private static WolfSSLContext ctx = null;

    /* Lock around WolfSSLSession static per-thread ByteBuffer pool
     * Security property use in this test class */
    private static final Object byteBufferPoolPropertyLock = new Object();

    @Rule
    public TestRule testWatcher = TimedTestWatcher.create();

    @BeforeClass
    public static void loadLibrary()
        throws WolfSSLException{

        System.out.println("WolfSSLSession Class");

        try {
            WolfSSL.loadLibrary();
        } catch (UnsatisfiedLinkError ule) {
            fail("failed to load native JNI library");
        }

        /* Create one WolfSSLContext */
        ctx = new WolfSSLContext(WolfSSL.SSLv23_ClientMethod());

        /* Set cert/key paths */
        cliCert = WolfSSLTestCommon.getPath(cliCert);
        cliKey  = WolfSSLTestCommon.getPath(cliKey);
        srvCert = WolfSSLTestCommon.getPath(srvCert);
        srvKey  = WolfSSLTestCommon.getPath(srvKey);
        caCert  = WolfSSLTestCommon.getPath(caCert);
    }

    @Test
    public void test_WolfSSLSession_new()
        throws WolfSSLJNIException {

        WolfSSLSession sess = null;

        try {
            sess = new WolfSSLSession(ctx);

        } catch (WolfSSLException we) {
            fail("failed to create WolfSSLSession object");

        } finally {
            if (sess != null) {
                sess.freeSSL();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_useCertificateFile()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = new WolfSSLSession(ctx);

        test_ucf("useCertificateFile", null, null, 9999, WolfSSL.SSL_FAILURE,
                 "useCertificateFile(null, null, 9999)");

        test_ucf("useCertificateFile", ssl, bogusFile,
                 WolfSSL.SSL_FILETYPE_PEM, WolfSSL.SSL_FAILURE,
                 "useCertificateFile(ssl, bogusFile, SSL_FILETYPE_PEM)");

        test_ucf("useCertificateFile", ssl, cliCert, 9999,
                 WolfSSL.SSL_FAILURE, "useCertificateFile(ssl, cliCert, 9999)");

        test_ucf("useCertificateFile", ssl, cliCert,
                 WolfSSL.SSL_FILETYPE_PEM, WolfSSL.SSL_SUCCESS,
                 "useCertificateFile(ssl, cliCert, SSL_FILETYPE_PEM)");

        if (ssl != null) {
            ssl.freeSSL();
        }
    }

    @Test
    public void test_WolfSSLSession_useCertificateChainFile()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = new WolfSSLSession(ctx);

        test_ucf("useCertificateChainFile", null, null, 0,
                 WolfSSL.SSL_FAILURE,
                 "useCertificateChainFile(null, null)");

        test_ucf("useCertificateChainFile", ssl, bogusFile, 0,
                 WolfSSL.SSL_FAILURE,
                 "useCertificateChainFile(ssl, bogusFile)");

        test_ucf("useCertificateChainFile", ssl, cliCert, 0,
                 WolfSSL.SSL_SUCCESS,
                 "useCertificateChainFile(ssl, cliCert)");

        if (ssl != null) {
            ssl.freeSSL();
        }
    }

    /* helper for testing WolfSSLSession.useCertificateFile() */
    private void test_ucf(String func, WolfSSLSession ssl, String filePath,
        int type, int cond, String name) {

        int result = WolfSSL.SSL_FAILURE;

        try {

            if (func.equals("useCertificateFile")) {
                result = ssl.useCertificateFile(filePath, type);
            } else if (func.equals("useCertificateChainFile")) {
                result = ssl.useCertificateChainFile(filePath);
            } else {
                fail(name + " failed");
            }

            if ((result != cond) && (result != WolfSSL.NOT_COMPILED_IN)) {
                fail(name + " failed");
            }

        } catch (NullPointerException e) {

            /* correctly handle NULL pointer */
            if (ssl == null) {
                return;
            }
        }

        return;
    }

    @Test
    public void test_WolfSSLSession_usePrivateKeyFile()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = new WolfSSLSession(ctx);

        test_upkf(null, null, 9999, WolfSSL.SSL_FAILURE,
                 "usePrivateKeyFile(null, null, 9999)");

        test_upkf(ssl, bogusFile, WolfSSL.SSL_FILETYPE_PEM,
                  WolfSSL.SSL_FAILURE,
                 "usePrivateKeyFile(ssl, bogusFile, SSL_FILETYPE_PEM)");

        test_upkf(ssl, cliKey, 9999, WolfSSL.SSL_FAILURE,
                 "usePrivateKeyFile(ssl, cliKey, 9999)");

        test_upkf(ssl, cliKey, WolfSSL.SSL_FILETYPE_PEM, WolfSSL.SSL_SUCCESS,
                 "usePrivateKeyFile(ssl, cliKey, SSL_FILETYPE_PEM)");

        if (ssl != null) {
            ssl.freeSSL();
        }
    }

    /* helper for testing WolfSSLSession.usePrivateKeyFile() */
    private void test_upkf(WolfSSLSession ssl, String filePath, int type,
        int cond, String name) {

        int result;

        try {

            result = ssl.usePrivateKeyFile(filePath, type);
            if ((result != cond) && (result != WolfSSL.NOT_COMPILED_IN)) {
                fail(name + " failed");
            }

        } catch (NullPointerException e) {

            /* correctly handle NULL pointer */
            if (ssl == null) {
                return;
            }
        }

        return;
    }

    private void assertUseBufferOk(String name, int ret) {
        if (ret != WolfSSL.SSL_SUCCESS && ret != WolfSSL.NOT_COMPILED_IN) {
            fail(name + " failed, ret = " + ret);
        }
    }

    /* The use*Buffer methods must reject a sz that is non-positive or larger
     * than the array, while still honoring a sz smaller than the array. */
    @Test
    public void test_WolfSSLSession_useBufferRejectsBadSz()
        throws WolfSSLJNIException, WolfSSLException, IOException {

        byte[] certPem = Files.readAllBytes(Paths.get(cliCert));
        byte[] keyPem  = Files.readAllBytes(Paths.get(cliKey));

        /* sz with non-zero upper 32 bits, lower 32 bits == array length */
        final long certBadSz = 0x100000000L | certPem.length;
        final long keyBadSz  = 0x100000000L | keyPem.length;

        /* null buffer returns BAD_FUNC_ARG on all three */
        WolfSSLSession ssl = new WolfSSLSession(ctx);
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.useCertificateBuffer(null, 0, WolfSSL.SSL_FILETYPE_PEM));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.usePrivateKeyBuffer(null, 0, WolfSSL.SSL_FILETYPE_PEM));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.useCertificateChainBuffer(null, 0));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.useCertificateChainBufferFormat(null, 0,
                WolfSSL.SSL_FILETYPE_PEM));
        ssl.freeSSL();

        /* correct sz loads, zero/oversized rejected, sub-array (sz < len)
         * still loads the first sz bytes */
        ssl = new WolfSSLSession(ctx);
        assertUseBufferOk("useCertificateBuffer",
            ssl.useCertificateBuffer(certPem, certPem.length,
                WolfSSL.SSL_FILETYPE_PEM));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.useCertificateBuffer(certPem, 0, WolfSSL.SSL_FILETYPE_PEM));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.useCertificateBuffer(certPem, certBadSz,
                WolfSSL.SSL_FILETYPE_PEM));
        byte[] certPadded = Arrays.copyOf(certPem, certPem.length + 32);
        assertUseBufferOk("useCertificateBuffer subArray",
            ssl.useCertificateBuffer(certPadded, certPem.length,
                WolfSSL.SSL_FILETYPE_PEM));
        ssl.freeSSL();

        /* usePrivateKeyBuffer: correct sz loads, zero and oversized rejected */
        ssl = new WolfSSLSession(ctx);
        assertUseBufferOk("usePrivateKeyBuffer",
            ssl.usePrivateKeyBuffer(keyPem, keyPem.length,
                WolfSSL.SSL_FILETYPE_PEM));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.usePrivateKeyBuffer(keyPem, 0, WolfSSL.SSL_FILETYPE_PEM));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.usePrivateKeyBuffer(keyPem, keyBadSz,
                WolfSSL.SSL_FILETYPE_PEM));
        ssl.freeSSL();

        /* useCertificateChainBuffer: correct sz loads, others rejected */
        ssl = new WolfSSLSession(ctx);
        assertUseBufferOk("useCertificateChainBuffer",
            ssl.useCertificateChainBuffer(certPem, certPem.length));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.useCertificateChainBuffer(certPem, 0));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.useCertificateChainBuffer(certPem, certBadSz));
        ssl.freeSSL();

        /* useCertificateChainBufferFormat: correct sz loads, others rejected */
        ssl = new WolfSSLSession(ctx);
        assertUseBufferOk("useCertificateChainBufferFormat",
            ssl.useCertificateChainBufferFormat(certPem, certPem.length,
                WolfSSL.SSL_FILETYPE_PEM));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.useCertificateChainBufferFormat(certPem, 0,
                WolfSSL.SSL_FILETYPE_PEM));
        assertEquals(WolfSSL.BAD_FUNC_ARG,
            ssl.useCertificateChainBufferFormat(certPem, certBadSz,
                WolfSSL.SSL_FILETYPE_PEM));
        ssl.freeSSL();
    }

    @Test
    public void test_WolfSSLSession_setTmpDHRejectsBadSz()
        throws Exception {

        byte[][] dh = WolfSSLTestCommon.getFfdhe2048Params();
        byte[] p = dh[0];
        byte[] g = dh[1];

        /* Server side, clients get SIDE_ERROR for valid sizes. Load a cert
         * and key, wolfSSL_new() rejects a server CTX without them. */
        WolfSSLContext srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
            WolfSSL.SSL_FILETYPE_PEM, cliCert, WolfSSL.SSLv23_ServerMethod());
        WolfSSLSession ssl = new WolfSSLSession(srvCtx);

        try {
            int ret = ssl.setTmpDH(p, -1, g, g.length);
            Assume.assumeTrue("DH not compiled in",
                ret != WolfSSL.NOT_COMPILED_IN);

            /* Non-positive and oversized lengths are rejected */
            assertEquals(WolfSSL.BAD_FUNC_ARG, ret);
            assertEquals(WolfSSL.BAD_FUNC_ARG,
                ssl.setTmpDH(p, 0, g, g.length));
            assertEquals(WolfSSL.BAD_FUNC_ARG,
                ssl.setTmpDH(p, p.length + 1, g, g.length));
            assertEquals(WolfSSL.BAD_FUNC_ARG,
                ssl.setTmpDH(p, p.length, g, 0));
            assertEquals(WolfSSL.BAD_FUNC_ARG,
                ssl.setTmpDH(p, p.length, g, g.length + 1));

            /* Exact lengths, and lens shorter than the array, are accepted */
            assertEquals(WolfSSL.SSL_SUCCESS,
                ssl.setTmpDH(p, p.length, g, g.length));
            assertEquals(WolfSSL.SSL_SUCCESS,
                ssl.setTmpDH(Arrays.copyOf(p, p.length + 1), p.length,
                    Arrays.copyOf(g, g.length + 1), g.length));
        } finally {
            ssl.freeSSL();
            srvCtx.free();
        }
    }

    class TestPskClientCb implements WolfSSLPskClientCallback
    {
        public long pskClientCallback(WolfSSLSession ssl, String hint,
                StringBuffer identity, long idMaxLen, byte[] key,
                long keyMaxLen) {

            /* set the client identity */
            if (identity.length() != 0) {
                return 0;
            }
            identity.append("Client_identity");

            /* set the client key, max key size is key.length */
            key[0] = 26;
            key[1] = 43;
            key[2] = 60;
            key[3] = 77;

            /* return size of key */
            return 4;
        }
    }

    @Test
    public void test_WolfSSLSession_setPskClientCb()
        throws WolfSSLJNIException {

        WolfSSLSession ssl = null;

        try {
            TestPskClientCb pskClientCb = new TestPskClientCb();
            ssl = new WolfSSLSession(ctx);
            ssl.setPskClientCb(pskClientCb);

        } catch (Exception e) {
            String msg = e.getMessage();
            if (msg != null &&
                msg.equals("wolfSSL not compiled with PSK support")) {
                Assume.assumeNoException("PSK not compiled in", e);
            }
            e.printStackTrace();
            fail("Failed setPskClientCb test: " + msg);

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
        }
    }

    class TestPskServerCb implements WolfSSLPskServerCallback
    {
        public long pskServerCallback(WolfSSLSession ssl, String identity,
                byte[] key, long keyMaxLen) {

            /* check the client identity */
            if (!identity.equals("Client_identity")) {
                return 0;
            }

            /* set the server key, max key size is key.length */
            key[0] = 26;
            key[1] = 43;
            key[2] = 60;
            key[3] = 77;

            /* return size of key */
            return 4;
        }
    }

    @Test
    public void test_WolfSSLSession_setPskServerCb()
        throws WolfSSLJNIException {

        WolfSSLSession ssl = null;

        try {
            TestPskServerCb pskServerCb = new TestPskServerCb();
            ssl = new WolfSSLSession(ctx);
            ssl.setPskServerCb(pskServerCb);

        } catch (Exception e) {
            String msg = e.getMessage();
            if (msg != null &&
                msg.equals("wolfSSL not compiled with PSK support")) {
                Assume.assumeNoException("PSK not compiled in", e);
            }
            e.printStackTrace();
            fail("Failed setPskServerCb test: " + msg);

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_useGetPskIdentityHint()
        throws WolfSSLJNIException, WolfSSLException {

        int ret = 0;
        String hint = null;
        WolfSSLSession ssl = null;

        ssl = new WolfSSLSession(ctx);

        try {
            /* Set PSK identity hint */
            ret = ssl.usePskIdentityHint("wolfssl hint");
            if (ret != WolfSSL.SSL_SUCCESS &&
                ret != WolfSSL.NOT_COMPILED_IN) {
                fail("usePskIdentityHint failed");
            }

            /* Get PSK identity hint */
            hint = ssl.getPskIdentityHint();
            if (hint != null && !hint.equals("wolfssl hint")) {
                fail("getPskIdentityHint failed");
            }

        } catch (IllegalStateException e) {
            e.printStackTrace();
            fail("Failed use/getPskIdentityHint test");

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_useSessionTicket()
        throws WolfSSLJNIException, WolfSSLException {

        int ret = 0;
        WolfSSLSession ssl = null;

        try {
            ssl = new WolfSSLSession(ctx);

            ret = ssl.useSessionTicket();
            if (ret != WolfSSL.SSL_SUCCESS &&
                ret != WolfSSL.NOT_COMPILED_IN) {
                fail("useSessionTicket failed");
            }

        } catch (IllegalStateException e) {
            e.printStackTrace();
            fail("Failed useSessionTicket test: " + e.getMessage());

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_getSetSessionTickets()
        throws WolfSSLException, WolfSSLJNIException {
        int ret = 0;
        WolfSSLSession ssl = null;
        String ticketStr = "This is a session ticket";
        byte[] ticket = null;
        byte[] retrievedTicket = null;

        try {
            ssl = new WolfSSLSession(ctx);

            ret = ssl.useSessionTicket();
            if (ret != WolfSSL.SSL_SUCCESS &&
                ret != WolfSSL.NOT_COMPILED_IN) {
                fail("useSessionTicket failed");
            }

            /* set session ticket */
            ticket = ticketStr.getBytes();

            ret = ssl.setSessionTicket(ticket);
            if (ret != WolfSSL.SSL_SUCCESS &&
                ret != WolfSSL.NOT_COMPILED_IN) {
                fail("setSessionTicket failed");
            }

            retrievedTicket = ssl.getSessionTicket();

            if (retrievedTicket == null) {
                fail("getSessionTicket failed");
            }

            for (int i = 0; i < ticket.length; i++) {
                if (ticket[i] != retrievedTicket[i]) {
                    fail("getSessionTicket failed");
                }
            }

        } catch (IllegalStateException e) {
            e.printStackTrace();
            fail("Failed getSetSessionTickets test: " + e.getMessage());

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
        }
    }

    public void test_WolfSSLSession_resumeWithSessionTickets()
        throws WolfSSLException, WolfSSLJNIException, Exception {
        int ret = 0;
        int err = 0;
        Socket cliSock = null;
        byte[] sessionTicket = "This is a session ticket".getBytes();
        WolfSSLSession ssl = null;

        /* Create client/server WolfSSLContext objects, Server context
         * must be final since used inside inner class. */
        final WolfSSLContext srvCtx;
        WolfSSLContext cliCtx;

        /* Create ServerSocket first to get ephemeral port */
        final ServerSocket srvSocket = WolfSSLTestCommon.createServerSocket(0);
        final int port = srvSocket.getLocalPort();

        srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
            WolfSSL.SSL_FILETYPE_PEM, cliCert,
            WolfSSL.TLSv1_3_ServerMethod());
        cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
            WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.TLSv1_3_ClientMethod());

        try {
            /* Start server, handles 1 resumption */
            ExecutorService es = Executors.newSingleThreadExecutor();
            es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;

                    try {
                        /* Loop twice to allow handle one resumption */
                        for (int i = 0; i < 2; i++) {
                            server = srvSocket.accept();
                            srvSes = new WolfSSLSession(srvCtx);

                            ret = srvSes.setFd(server);
                            if (ret != WolfSSL.SSL_SUCCESS) {
                                throw new Exception(
                                    "WolfSSLSession.setFd() failed: " + ret);
                            }

                            do {
                                ret = srvSes.accept();
                                err = srvSes.getError(ret);
                            } while (ret != WolfSSL.SSL_SUCCESS &&
                                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

                            if (ret != WolfSSL.SSL_SUCCESS) {
                                throw new Exception(
                                    "WolfSSLSession.accept() failed: " + ret);
                            }

                            srvSes.shutdownSSL();
                            srvSes.freeSSL();
                            srvSes = null;
                        }

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                    }

                    return null;
                }
            });

        } catch (Exception e) {
            e.printStackTrace();
            fail();
        }

        try {
            /* ------------------------------------------------------------- */
            /* Client connection #1 */
            /* ------------------------------------------------------------- */
            cliSock = new Socket("localhost", port);
            ssl = new WolfSSLSession(cliCtx);

            ret = ssl.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("setFd() failed");
            }

            do {
                ret = ssl.connect();
                err = ssl.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                    (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS)
                throw new Exception("Initial connect failed");

            /* Get session ticket after handshake */
            sessionTicket = ssl.getSessionTicket();

            assertNotNull("Session ticket was null", sessionTicket);
            assertTrue("Session ticket empty", sessionTicket.length > 0);

            ssl.shutdownSSL();
            ssl.freeSSL();
            cliSock.close();

            /* ------------------------------------------------------------- */
            /* Client connection #2, set session and try resumption */
            /* ------------------------------------------------------------- */
            cliSock = new Socket("localhost", port);
            ssl = new WolfSSLSession(cliCtx);

            ret = ssl.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("setFd() failed");
            }

            ret = ssl.setSessionTicket(sessionTicket);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("setSessionTicket() failed");
            }

            do {
                ret = ssl.connect();
                err = ssl.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                    (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("Resumption connect failed");
            }

            /* Check if session was resumed */
            assertEquals("Session was not resumed", 1, ssl.sessionReused());

            ssl.shutdownSSL();
            ssl.freeSSL();
            cliSock.close();

        } finally {
            /* Free resources */
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            if (srvSocket != null) {
                srvSocket.close();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
        }
    }

    /* Accept one TLS connection on a background thread. A server-side
     * handshake failure is expected in the tests using this. Returns
     * {ret, getError(ret)} from the last accept(), or null if an exception
     * was thrown first. */
    private Future<int[]> runOneShotTlsServer(final ServerSocket srvSocket,
        final WolfSSLContext srvCtx, ExecutorService es) {
        return es.submit(new Callable<int[]>() {
            @Override
            public int[] call() {
                Socket server = null;
                WolfSSLSession srvSes = null;
                int[] result = null;
                try {
                    server = srvSocket.accept();
                    server.setSoTimeout(10000);
                    srvSes = new WolfSSLSession(srvCtx);
                    srvSes.setFd(server);
                    int ret, err;
                    do {
                        ret = srvSes.accept();
                        err = srvSes.getError(ret);
                    } while (ret != WolfSSL.SSL_SUCCESS &&
                             (err == WolfSSL.SSL_ERROR_WANT_READ ||
                              err == WolfSSL.SSL_ERROR_WANT_WRITE));
                    result = new int[] { ret, err };
                } catch (Exception e) {
                    /* expected once the client rejects the handshake */
                } finally {
                    if (srvSes != null) {
                        try {
                            srvSes.freeSSL();
                        } catch (Exception e) { }
                    }
                    if (server != null) {
                        try {
                            server.close();
                        } catch (Exception e) { }
                    }
                }
                return result;
            }
        });
    }

    /* Client handshake against a one-shot server, trusting no CA so the
     * server cert cannot verify, with the verify callback on the context
     * or session. Assert the handshake fails closed. */
    private void assertHandshakeFailsWithVerifyCallback(
        WolfSSLVerifyCallback cb, boolean registerOnCtx) throws Exception {

        ServerSocket srvSocket = null;
        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;
        ExecutorService es = null;
        Future<int[]> srvFuture = null;
        Socket cliSock = null;
        WolfSSLSession ssl = null;

        /* Initialize wolfSSL so the verify callback ex_data slot is
         * allocated before setVerify() is called. */
        new WolfSSL();

        try {
            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            srvSocket.setSoTimeout(10000);
            int port = srvSocket.getLocalPort();

            srvCtx = createAndSetupWolfSSLContext(
                srvCert, srvKey, WolfSSL.SSL_FILETYPE_PEM, cliCert,
                WolfSSL.SSLv23_ServerMethod());

            cliCtx = new WolfSSLContext(WolfSSL.SSLv23_ClientMethod());
            if (registerOnCtx) {
                cliCtx.setVerify(WolfSSL.SSL_VERIFY_PEER, cb);
            }

            es = Executors.newSingleThreadExecutor();
            srvFuture = runOneShotTlsServer(srvSocket, srvCtx, es);

            cliSock = new Socket("localhost", port);
            cliSock.setSoTimeout(10000);
            ssl = new WolfSSLSession(cliCtx);
            if (!registerOnCtx) {
                ssl.setVerify(WolfSSL.SSL_VERIFY_PEER, cb);
            }

            int ret = ssl.setFd(cliSock);
            assertEquals(WolfSSL.SSL_SUCCESS, ret);

            int err;
            /* Hide the expected callback-exception trace from the test log */
            PrintStream originalSysErr = System.err;
            System.setErr(new PrintStream(new ByteArrayOutputStream()));
            try {
                do {
                    ret = ssl.connect();
                    err = ssl.getError(ret);
                } while (ret != WolfSSL.SSL_SUCCESS &&
                         (err == WolfSSL.SSL_ERROR_WANT_READ ||
                          err == WolfSSL.SSL_ERROR_WANT_WRITE));
            } finally {
                System.setErr(originalSysErr);
            }

            assertTrue("handshake must fail closed when the verify callback " +
                "throws or returns non-success on an untrusted certificate",
                ret != WolfSSL.SSL_SUCCESS);
        } finally {
            if (ssl != null) {
                try {
                    ssl.freeSSL();
                } catch (Exception e) {
                    /* ignore on purpose */
                }
            }
            if (cliSock != null) {
                try {
                    cliSock.close();
                } catch (Exception e) {
                    /* ignore on purpose */
                }
            }
            if (srvFuture != null) {
                try {
                    srvFuture.get(10, TimeUnit.SECONDS);
                } catch (Exception e) {
                    /* ignore on purpose */
                }
            }
            if (es != null) {
                es.shutdown();
            }
            if (srvSocket != null) {
                try {
                    srvSocket.close();
                } catch (Exception e) {
                    /* ignore on purpose */
                }
            }
            if (srvCtx != null) {
                try {
                    srvCtx.free();
                } catch (Exception e) {
                    /* ignore on purpose */
                }
            }
            if (cliCtx != null) {
                try {
                    cliCtx.free();
                } catch (Exception e) {
                    /* ignore on purpose */
                }
            }
        }
    }

    @Test
    public void test_WolfSSLSession_verifyCallbackExceptionFailsClosed()
        throws Exception {
        /* Throwing callback on the context must fail the handshake closed. */
        assertHandshakeFailsWithVerifyCallback(new WolfSSLVerifyCallback() {
            @Override
            public int verifyCallback(int preverify_ok, long storePtr) {
                throw new RuntimeException("verify callback failure");
            }
        }, true);
    }

    @Test
    public void test_WolfSSLSession_sslVerifyCallbackExceptionFailsClosed()
        throws Exception {
        /* Throwing callback on the session (the wolfJSSE path) must fail
         * closed. */
        assertHandshakeFailsWithVerifyCallback(new WolfSSLVerifyCallback() {
            @Override
            public int verifyCallback(int preverify_ok, long storePtr) {
                throw new RuntimeException("verify callback failure");
            }
        }, false);
    }

    @Test
    public void test_WolfSSLSession_verifyCallbackNegativeReturnFailsClosed()
        throws Exception {
        /* Negative return on the context must fail closed, exercising the
         * return normalization rather than the exception path. */
        assertHandshakeFailsWithVerifyCallback(new WolfSSLVerifyCallback() {
            @Override
            public int verifyCallback(int preverify_ok, long storePtr) {
                return -1;
            }
        }, true);
    }

    @Test
    public void test_WolfSSLSession_sslVerifyCallbackNegativeReturnFailsClosed()
        throws Exception {
        /* Negative return on the session must fail closed, exercising the
         * return normalization rather than the exception path. */
        assertHandshakeFailsWithVerifyCallback(new WolfSSLVerifyCallback() {
            @Override
            public int verifyCallback(int preverify_ok, long storePtr) {
                return -1;
            }
        }, false);
    }

    @Test
    public void test_WolfSSLSession_getDhKeySizeBeforeHandshakeAndAfterFree()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = new WolfSSLSession(ctx);

        /* Before any handshake, no DH group is negotiated */
        int dhSz = ssl.getDhKeySize();
        assertTrue("getDhKeySize() before handshake should be <= 0, got " +
            dhSz, dhSz <= 0);

        ssl.freeSSL();

        try {
            ssl.getDhKeySize();
            fail("getDhKeySize() after freeSSL() should throw " +
                "IllegalStateException");
        } catch (IllegalStateException e) {
            /* expected */
        }
    }

    @Test
    public void test_WolfSSLSession_getDhKeySizeAfterDheHandshake()
        throws Exception {

        Assume.assumeTrue("TLS 1.2 not compiled into native wolfSSL",
            WolfSSL.TLSv12Enabled());
        Assume.assumeTrue("DHE-RSA-AES128-GCM-SHA256 not available",
            suiteAvailable("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"));
        Assume.assumeTrue("ffdhe2048 named group not supported",
            ffdhe2048Supported());

        final String dheSuite = "DHE-RSA-AES128-GCM-SHA256";
        final int[] ffdhe = new int[] { WolfSSL.WOLFSSL_FFDHE_2048 };

        final WolfSSLContext srvCtx = createAndSetupWolfSSLContext(
            srvCert, srvKey, WolfSSL.SSL_FILETYPE_PEM, cliCert,
            WolfSSL.TLSv1_2_ServerMethod());
        WolfSSLContext cliCtx = createAndSetupWolfSSLContext(
            cliCert, cliKey, WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.TLSv1_2_ClientMethod());

        final ServerSocket srvSocket = WolfSSLTestCommon.createServerSocket(0);
        final int port = srvSocket.getLocalPort();
        Socket cliSock = null;
        WolfSSLSession ssl = null;
        ExecutorService es = Executors.newSingleThreadExecutor();

        try {
            final Future<Void> srvFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    Socket server = null;
                    WolfSSLSession srvSes = null;
                    try {
                        server = srvSocket.accept();
                        srvSes = new WolfSSLSession(srvCtx);
                        assertEquals("server setCipherList",
                            WolfSSL.SSL_SUCCESS,
                            srvSes.setCipherList(dheSuite));
                        assertEquals("server useSupportedCurves",
                            WolfSSL.SSL_SUCCESS,
                            srvSes.useSupportedCurves(ffdhe));
                        assertEquals("server setFd", WolfSSL.SSL_SUCCESS,
                            srvSes.setFd(server));

                        int ret, err;
                        do {
                            ret = srvSes.accept();
                            err = srvSes.getError(ret);
                        } while (ret != WolfSSL.SSL_SUCCESS &&
                                 (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                  err == WolfSSL.SSL_ERROR_WANT_WRITE));
                    } finally {
                        if (srvSes != null) {
                            srvSes.shutdownSSL();
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                    }
                    return null;
                }
            });

            cliSock = new Socket("localhost", port);
            ssl = new WolfSSLSession(cliCtx);
            assertEquals("client setCipherList", WolfSSL.SSL_SUCCESS,
                ssl.setCipherList(dheSuite));
            assertEquals("client useSupportedCurves", WolfSSL.SSL_SUCCESS,
                ssl.useSupportedCurves(ffdhe));
            assertEquals("client setFd", WolfSSL.SSL_SUCCESS,
                ssl.setFd(cliSock));

            int ret, err;
            do {
                ret = ssl.connect();
                err = ssl.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

            /* Allow for server-side exception to come through */
            srvFuture.get(10, TimeUnit.SECONDS);

            /* Skip if build cannot complete the ffdhe2048 DHE handshake */
            Assume.assumeTrue("build cannot complete ffdhe2048 DHE handshake",
                ret == WolfSSL.SSL_SUCCESS);

            int dhSz = ssl.getDhKeySize();
            assertTrue("getDhKeySize() after DHE handshake should be > 0, " +
                "got " + dhSz, dhSz > 0);
            assertEquals("ffdhe2048 handshake should report 2048 bits",
                2048, dhSz);

            ssl.shutdownSSL();
        } finally {
            es.shutdownNow();
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            srvSocket.close();
            cliCtx.free();
            srvCtx.free();
        }
    }

    @Test
    public void test_WolfSSLSession_getErrorAfterCipherSuiteMismatch()
        throws Exception {

        Assume.assumeTrue("TLS 1.2 not compiled into native wolfSSL",
            WolfSSL.TLSv12Enabled());
        Assume.assumeTrue("ECDHE-RSA AES-GCM cipher suites not available",
            suiteAvailable("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") &&
            suiteAvailable("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"));

        ServerSocket srvSocket = null;
        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;
        ExecutorService es = null;
        Future<int[]> srvFuture = null;
        Socket cliSock = null;
        WolfSSLSession ssl = null;

        try {
            srvCtx = createAndSetupWolfSSLContext(
                srvCert, srvKey, WolfSSL.SSL_FILETYPE_PEM, cliCert,
                WolfSSL.TLSv1_2_ServerMethod());
            cliCtx = createAndSetupWolfSSLContext(
                cliCert, cliKey, WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.TLSv1_2_ClientMethod());
            assertEquals("server setCipherList", WolfSSL.SSL_SUCCESS,
                srvCtx.setCipherList("ECDHE-RSA-AES128-GCM-SHA256"));
            assertEquals("client setCipherList", WolfSSL.SSL_SUCCESS,
                cliCtx.setCipherList("ECDHE-RSA-AES256-GCM-SHA384"));

            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            srvSocket.setSoTimeout(10000);
            es = Executors.newSingleThreadExecutor();
            srvFuture = runOneShotTlsServer(srvSocket, srvCtx, es);

            cliSock = new Socket("localhost", srvSocket.getLocalPort());
            cliSock.setSoTimeout(10000);
            ssl = new WolfSSLSession(cliCtx);
            assertEquals("client setFd", WolfSSL.SSL_SUCCESS,
                ssl.setFd(cliSock));

            int ret, err;
            do {
                ret = ssl.connect();
                err = ssl.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                      err == WolfSSL.SSL_ERROR_WANT_WRITE));
            assertNotEquals("client handshake should fail with no " +
                "common cipher suite", WolfSSL.SSL_SUCCESS, ret);

            int[] srv = srvFuture.get(10, TimeUnit.SECONDS);
            assertNotNull("server accept() should return a result", srv);
            assertNotEquals("server handshake should fail with no " +
                "common cipher suite", WolfSSL.SSL_SUCCESS, srv[0]);

            /* Not converted to SSL_ERROR_SYSCALL even when native wolfSSL
             * is compiled with OPENSSL_EXTRA */
            assertEquals("server getError() should be MATCH_SUITE_ERROR",
                WolfSSL.MATCH_SUITE_ERROR, srv[1]);

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            /* Wait for server thread before freeing its context */
            if (srvFuture != null) {
                try {
                    srvFuture.get(10, TimeUnit.SECONDS);
                } catch (Exception e) {
                    /* ignore on purpose */
                }
            }
            if (es != null) {
                es.shutdownNow();
            }
            if (srvSocket != null) {
                srvSocket.close();
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
        }
    }

    /* True if the given IANA cipher suite is compiled into native wolfSSL. */
    private static boolean suiteAvailable(String ianaName) {
        for (String suite : WolfSSL.getCiphersIana()) {
            if (suite.equals(ianaName)) {
                return true;
            }
        }
        return false;
    }

    /* True if native wolfSSL supports the ffdhe2048 named group. */
    private static boolean ffdhe2048Supported() {
        WolfSSLContext c = null;
        WolfSSLSession s = null;
        try {
            c = new WolfSSLContext(WolfSSL.SSLv23_ClientMethod());
            s = new WolfSSLSession(c);
            int[] ffdhe2048 = new int[] { WolfSSL.WOLFSSL_FFDHE_2048 };
            return s.useSupportedCurves(ffdhe2048) == WolfSSL.SSL_SUCCESS;
        } catch (Exception e) {
            return false;
        } finally {
            if (s != null) {
                try {
                    s.freeSSL();
                } catch (Exception e) {
                    /* ignore */
                }
            }
            if (c != null) {
                try {
                    c.free();
                } catch (Exception e) {
                    /* ignore */
                }
            }
        }
    }

    @Test
    public void test_WolfSSLSession_getPskIdentity()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = null;

        try {
            ssl = new WolfSSLSession(ctx);
            /* Not checking return, just that we don't throw an exception */
            ssl.getPskIdentity();

        } catch (IllegalStateException e) {
            fail("Failed getPskIdentity test");
            e.printStackTrace();

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_timeout()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = null;

        ssl = new WolfSSLSession(ctx);

        try {
            ssl.setTimeout(5);
            if (ssl.getTimeout() != 5) {
                fail("Failed timeout test");
            }

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_setTimeoutInvalid()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = new WolfSSLSession(ctx);

        try {
            /* Values outside the unsigned int range are rejected rather
             * than wrapping or truncating */
            if (ssl.setTimeout(-1) >= 0) {
                fail("setTimeout accepted a negative value");
            }
            if (ssl.setTimeout(0x100000000L) >= 0) {
                fail("setTimeout accepted a value above UINT32_MAX");
            }

            /* UINT32_MAX is the inclusive upper bound and is accepted */
            if (ssl.setTimeout(0xFFFFFFFFL) != WolfSSL.SSL_SUCCESS) {
                fail("setTimeout rejected UINT32_MAX");
            }

            if (ssl.setTimeout(60) != WolfSSL.SSL_SUCCESS) {
                fail("setTimeout rejected a valid value");
            }

            /* A rejected value leaves the previously set timeout intact */
            if (ssl.setTimeout(-1) >= 0) {
                fail("setTimeout accepted a negative value");
            }
            if (ssl.getTimeout() != 60) {
                fail("rejected setTimeout changed the session timeout");
            }

        } finally {
            ssl.freeSSL();
        }
    }

    @Test
    public void test_WolfSSLSession_status()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = null;

        ssl = new WolfSSLSession(ctx);

        try {
            if (ssl.handshakeDone() == true) {
                fail("Failed status test");
            }

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_useSNI()
        throws WolfSSLJNIException, WolfSSLException {

        int ret;
        String sniHostName = "www.example.com";
        WolfSSLSession ssl = null;

        ssl = new WolfSSLSession(ctx);

        try {
            ret = ssl.useSNI((byte)0, sniHostName.getBytes());
            Assume.assumeTrue(ret != WolfSSL.NOT_COMPILED_IN);
            if (ret != WolfSSL.SSL_SUCCESS) {
                fail("Failed useSNI test");
            }

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_useALPN()
        throws WolfSSLException, WolfSSLJNIException {

        int ret;
        String[] alpnProtos = new String[] {
            "h2", "http/1.1"
        };
        String http11Alpn = "http/1.1";
        byte[] alpnProtoBytes = http11Alpn.getBytes();
        byte[] alpnProtoBytesPacked = new byte[1 + alpnProtoBytes.length];
        WolfSSLSession ssl = null;

        ssl = new WolfSSLSession(ctx);

        try {
            /* Testing useALPN(String[], int) */
            ret = ssl.useALPN(alpnProtos,
                WolfSSL.WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);

            if (ret == WolfSSL.SSL_SUCCESS) {
                ret = ssl.useALPN(alpnProtos,
                    WolfSSL.WOLFSSL_ALPN_FAILED_ON_MISMATCH);
            }

            if (ret == WolfSSL.SSL_SUCCESS) {
                ret = ssl.useALPN(null,
                    WolfSSL.WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
                if (ret < 0) {
                    /* error expected, null input */
                    ret = WolfSSL.SSL_SUCCESS;
                }
            }

            if (ret == WolfSSL.SSL_SUCCESS) {
                ret = ssl.useALPN(alpnProtos, 0);
                if (ret < 0) {
                    /* error expected, no options */
                    ret = WolfSSL.SSL_SUCCESS;
                }
            }

            if (ret == WolfSSL.SSL_SUCCESS) {
                ret = ssl.useALPN(alpnProtos, -123);
                if (ret < 0) {
                    /* error expected, invalid options */
                    ret = WolfSSL.SSL_SUCCESS;
                }
            }

            /* Testing useALPN(byte[]) */
            if (ret == WolfSSL.SSL_SUCCESS) {

                alpnProtoBytesPacked[0] = (byte)http11Alpn.length();
                System.arraycopy(alpnProtoBytes, 0, alpnProtoBytesPacked, 1,
                    alpnProtoBytes.length);

                ret = ssl.useALPN(alpnProtoBytesPacked);
            }

            if (ret == WolfSSL.SSL_SUCCESS) {
                ret = ssl.useALPN(null);
                if (ret < 0) {
                    /* error expected, null input */
                    ret = WolfSSL.SSL_SUCCESS;
                }
            }

            Assume.assumeTrue(ret != WolfSSL.NOT_COMPILED_IN);
            if (ret != WolfSSL.SSL_SUCCESS) {
                fail("Failed useALPN test");
            }

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
        }
    }

    /**
     * Test useALPN() with non-ASCII GREASE byte values.
     *
     * GREASE (Generate Random Extensions And Sustain Extensibility) values
     * include high bytes (greater than 127) which would be corrupted by UTF-8
     * encoding. This test verifies that ALPN protocol names are encoded using
     * ISO-8859-1 to preserve raw byte values through the JNI layer.
     */
    @Test
    public void test_WolfSSLSession_useALPN_GREASE()
        throws WolfSSLException, WolfSSLJNIException {

        int ret;
        WolfSSLSession ssl = null;
        String greaseString;
        String[] alpnProtos;

        /* GREASE bytes per RFC 8701. Values > 127 would be corrupted by UTF-8
         * encoding, so ISO-8859-1 must be used to preserve raw byte values. */
        byte[] greaseBytes = new byte[] {
            (byte)0x0A, (byte)0x1A, (byte)0x2A, (byte)0x3A,
            (byte)0x4A, (byte)0x5A, (byte)0x6A, (byte)0x7A,
            (byte)0x8A, (byte)0x9A, (byte)0xAA, (byte)0xBA,
            (byte)0xCA, (byte)0xDA, (byte)0xEA, (byte)0xFA
        };

        /* Create String from bytes using ISO-8859-1 to preserve byte values */
        greaseString = new String(greaseBytes, StandardCharsets.ISO_8859_1);
        alpnProtos = new String[] { greaseString };

        ssl = new WolfSSLSession(ctx);

        try {
            ret = ssl.useALPN(alpnProtos,
                WolfSSL.WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);

            Assume.assumeTrue(ret != WolfSSL.NOT_COMPILED_IN);
            if (ret != WolfSSL.SSL_SUCCESS) {
                fail("Failed useALPN GREASE test, ret = " + ret);
            }

        } finally {
            ssl.freeSSL();
        }
    }

    @Test
    public void test_WolfSSLSession_freeSSL()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = null;

        ssl = new WolfSSLSession(ctx);

        try {
            ssl.freeSSL();

        } catch (WolfSSLJNIException e) {
            fail("Failed freeSSL test");
            e.printStackTrace();

        }
    }

    @Test(timeout = 10000)
    public void test_WolfSSLSession_polling() throws Exception {

        Assume.assumeTrue(WolfSSLSession.supportsJavaPolling());
        checkPolling(false);
        checkPolling(true);
    }

    /* Wait until the reader parks so cancellation must wake it. */
    private static Future<?> startPollingRead(WolfSSLSession ssl)
        throws Exception {

        FutureTask<SocketException> wait = new FutureTask<>(() ->
            assertThrows(SocketException.class,
                () -> ssl.waitForIO(WolfSSL.SSL_ERROR_WANT_READ, 0)));
        Thread reader = new Thread(wait);
        reader.setDaemon(true);
        reader.start();

        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (LockSupport.getBlocker(reader) == null) {
            assertTrue("waitForIO() did not park", System.nanoTime() < end);
            Thread.sleep(1);
        }
        return wait;
    }

    private void checkPolling(boolean interrupt) throws Exception {

        InetAddress host = InetAddress.getLoopbackAddress();
        int read = WolfSSL.SSL_ERROR_WANT_READ;

        try (ServerSocket ss = WolfSSLTestCommon.createServerSocket(0);
             Socket peer = new Socket(host, ss.getLocalPort()) { };
             Socket socket = ss.accept();
             DatagramSocket udp = new DatagramSocket(null)) {

            WolfSSLSession ssl = new WolfSSLSession(ctx, false);
            try {
                /* A retained Socket subclass must use its own streams. */
                assertFalse(ssl.setFdForPolling(peer, () -> { }, null));
                SocketException e = assertThrows(SocketException.class,
                    () -> ssl.waitForIO(read, 1000));
                assertEquals("Socket not registered for polling",
                    e.getMessage());

                assertTrue(ssl.setFdForPolling(socket, null, null));
                assertThrows(IllegalStateException.class,
                    () -> ssl.setFdForPolling(socket, null, null));
                assertThrows(IllegalStateException.class,
                    () -> ssl.setFd(peer));
                assertThrows(IllegalStateException.class,
                    () -> ssl.setFd(udp));

                assertThrows(IllegalArgumentException.class,
                    () -> ssl.waitForIO(WolfSSL.SSL_ERROR_NONE, 1000));
                assertThrows(IllegalArgumentException.class,
                    () -> ssl.waitForIO(read, -1));
                assertThrows(SocketTimeoutException.class,
                    () -> ssl.waitForIO(read, 50));
                ssl.waitForIO(WolfSSL.SSL_ERROR_WANT_WRITE, 2000);

                /* Stop polling while a read is waiting for the idle peer. */
                Future<?> wait = startPollingRead(ssl);
                if (interrupt) {
                    assertEquals(WolfSSL.SSL_SUCCESS, ssl.interruptBlockedIO());
                } else {
                    ssl.stopPolling();
                }
                wait.get(2, TimeUnit.SECONDS);

                /* Both forms of cancellation are permanent. */
                assertThrows(SocketException.class,
                    () -> ssl.waitForIO(read, 1000));
                assertThrows(IllegalStateException.class,
                    () -> ssl.setFdForPolling(socket, null, null));
                assertThrows(IllegalStateException.class,
                    () -> ssl.setFd(peer));
            } finally {
                ssl.freeSSL();
            }
            SocketException e = assertThrows(SocketException.class,
                () -> ssl.waitForIO(read, 1000));
            assertEquals("Socket is closed", e.getMessage());
            assertThrows(IllegalStateException.class,
                () -> ssl.setFdForPolling(socket, null, null));
            assertThrows(IllegalStateException.class, () -> ssl.setFd(peer));
        }
    }

    @Test(timeout = 10000)
    public void test_WolfSSLSession_pollingSelectorFailure() throws Exception {

        Assume.assumeTrue(WolfSSLSession.supportsJavaPolling());
        Field poller = WolfSSLSession.class.getDeclaredField("poller");
        Field key = poller.getType().getDeclaredField("key");
        poller.setAccessible(true);
        key.setAccessible(true);

        try (ServerSocket ss = WolfSSLTestCommon.createServerSocket(0);
             SocketChannel peer = SocketChannel.open(new InetSocketAddress(
                 InetAddress.getLoopbackAddress(), ss.getLocalPort()));
             Socket socket = ss.accept()) {

            WolfSSLSession ssl = new WolfSSLSession(ctx, false);
            try {
                assertTrue(ssl.setFdForPolling(socket, null, null));
                Future<?> wait = startPollingRead(ssl);
                Object current = poller.get(ssl);
                SelectionKey registered = (SelectionKey)key.get(current);
                Selector selector = registered.selector();

                /* A writable key with no poller makes onReady() throw. */
                peer.configureBlocking(false);
                peer.register(selector, SelectionKey.OP_WRITE);
                selector.wakeup();
                wait.get(2, TimeUnit.SECONDS);
                ssl.stopPolling();
                assertFalse(selector.isOpen());
            } finally {
                ssl.freeSSL();
            }

            /* The next registration must get a working selector. */
            WolfSSLSession retry = new WolfSSLSession(ctx, false);
            try {
                assertTrue(retry.setFdForPolling(socket, null, null));
                retry.waitForIO(WolfSSL.SSL_ERROR_WANT_WRITE, 2000);
            } finally {
                retry.freeSSL();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_pollingRollback() throws Exception {

        Assume.assumeTrue(WolfSSLSession.supportsJavaPolling());
        checkPollingRollback(null);
        checkPollingRollback(() -> { });
    }

    /* Fail registration after the channel is made non-blocking. */
    private static boolean registerWithClosedSelector(WolfSSLSession ssl,
        Socket socket, Runnable onClose) throws Exception {

        Class<?> poller = Class.forName("com.wolfssl.WolfSSLSocketPoller");
        Field groups = poller.getDeclaredField("groups");
        Field next = poller.getDeclaredField("next");
        groups.setAccessible(true);
        next.setAccessible(true);

        Class<?> group = groups.getType().getComponentType();
        Constructor<?> ctor = group.getDeclaredConstructor();
        Field selector = group.getDeclaredField("selector");
        ctor.setAccessible(true);
        selector.setAccessible(true);
        Object closed = ctor.newInstance();
        ((Selector)selector.get(closed)).close();

        /* Restore the slot before other connections can use it. */
        synchronized (poller) {
            Object[] slots = (Object[])groups.get(null);
            int slot = next.getInt(null);
            Object saved = slots[slot];
            try {
                slots[slot] = closed;
                return ssl.setFdForPolling(socket, onClose, null);
            } finally {
                slots[slot] = saved;
            }
        }
    }

    @SuppressWarnings("try") /* Close before checking for EOF on the peer. */
    private void checkPollingRollback(Runnable onClose) throws Exception {

        try (ServerSocket ss = WolfSSLTestCommon.createServerSocket(0);
             Socket socket = new Socket(InetAddress.getLoopbackAddress(),
                 ss.getLocalPort());
             Socket peer = ss.accept()) {

            WolfSSLSession ssl = new WolfSSLSession(ctx, false);
            try {
                try {
                    boolean registered = registerWithClosedSelector(ssl,
                        socket, onClose);
                    if (!registered && onClose != null) {
                        /* Socket duplication unavailable. */
                        return;
                    }
                    fail("Expected ClosedSelectorException");
                } catch (ClosedSelectorException expected) {
                    /* finishPolling() must undo the native setup. */
                }

                assertEquals(-1, ssl.getFd());
                assertFalse(socket.isClosed());
                peer.getOutputStream().write(1);
                assertEquals(1, socket.getInputStream().read());
                assertTrue(ssl.setFdForPolling(socket, onClose, null));
            } finally {
                ssl.freeSSL();
            }

            /* A leaked duplicate would keep the peer connected. */
            socket.close();
            peer.setSoTimeout(2000);
            assertEquals(-1, peer.getInputStream().read());
        }
    }

    @Test
    public void test_WolfSSLSession_pollingPreRead() throws Exception {

        Assume.assumeTrue(WolfSSLSession.supportsJavaPolling());
        int[] calls = { 0 };

        try (ServerSocket ss = WolfSSLTestCommon.createServerSocket(0);
             Socket socket = new Socket(InetAddress.getLoopbackAddress(),
                 ss.getLocalPort())) {

            WolfSSLSession ssl = new WolfSSLSession(ctx, false);
            try {
                boolean registered = ssl.setFdForPolling(socket, null,
                    (session, buf, sz, context) -> {
                        calls[0]++;
                        if (calls[0] == 1) {
                            /* First byte of a TLS handshake record. */
                            buf[0] = 0x16;
                            return 1;
                        }
                        return WolfSSL.WOLFSSL_CBIO_ERR_WANT_READ;
                    });
                Assume.assumeTrue("Pre-read callback unavailable", registered);

                /* Once preRead is exhausted, retries use the idle Socket. */
                for (int i = 0; i < 2; i++) {
                    assertEquals(WolfSSL.SSL_ERROR_WANT_READ,
                        ssl.getError(ssl.connect(2000)));
                }
                assertEquals(2, calls[0]);
            } finally {
                ssl.freeSSL();
            }
        }
    }

    @Test
    @SuppressWarnings("try") /* Closing the socket triggers onClose. */
    public void test_WolfSSLSession_pollingOwnerClose() throws Exception {

        Assume.assumeTrue(WolfSSLSession.supportsJavaPolling());
        CountDownLatch closed = new CountDownLatch(1);

        try (ServerSocket ss = WolfSSLTestCommon.createServerSocket(0);
             Socket socket = new Socket(InetAddress.getLoopbackAddress(),
                 ss.getLocalPort())) {

            WolfSSLSession ssl = new WolfSSLSession(ctx, false);
            try {
                boolean registered = ssl.setFdForPolling(socket,
                    closed::countDown, null);
                Assume.assumeTrue("Socket duplication unavailable", registered);
                assertEquals(1, closed.getCount());
                socket.close();
                assertTrue("Missing onClose callback",
                    closed.await(2, TimeUnit.SECONDS));
            } finally {
                ssl.freeSSL();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_restoreFdBlocking() throws Exception {

        WolfSSLSession ssl = null;
        ServerSocket srvSock = null;
        Socket cliSock = null;

        try {
            ssl = new WolfSSLSession(ctx);

            /* No socket set yet, nothing to restore */
            assertEquals(WolfSSL.SSL_SUCCESS, ssl.restoreFdBlocking());

            srvSock = new ServerSocket(0, 0, InetAddress.getLoopbackAddress());
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSock.getLocalPort());
            assertEquals(WolfSSL.SSL_SUCCESS, ssl.setFd(cliSock));
            assertEquals(WolfSSL.SSL_SUCCESS, ssl.restoreFdBlocking());

            ssl.freeSSL();
            try {
                ssl.restoreFdBlocking();
                fail("restoreFdBlocking() after freeSSL() should throw");
            } catch (IllegalStateException e) {
                /* expected */
            }
            ssl = null;

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            if (srvSock != null) {
                srvSock.close();
            }
        }
    }

    /* Run one client/server TLS handshake over localhost, with the server
     * using the provided ALPN select callback and the client offering
     * cliProtos via useALPN(). Returns int[2] containing the server
     * accept() and client connect() return values. If the handshake
     * succeeds, the ALPN protocol selected is placed into selectedOut[0]
     * (server side) and selectedOut[1] (client side). Returns null if
     * setAlpnSelectCb() is not compiled into native wolfSSL. */
    private int[] runAlpnSelectHandshake(final WolfSSLALPNSelectCallback cb,
        final String[] cliProtos, final String[] selectedOut)
        throws Exception {

        int ret, err;
        final int[] results = new int[2];
        Socket cliSock = null;
        WolfSSLSession cliSes = null;
        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;
        ServerSocket srvSocket = null;
        ExecutorService es = null;
        final int[] srvAcceptRet = new int[1];
        final String[] srvSelected = new String[1];

        try {
            /* Create ServerSocket first to get ephemeral port, set
             * 10 sec timeout on accept() to prevent test hangs. */
            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            srvSocket.setSoTimeout(10000);

            final int port = srvSocket.getLocalPort();
            final ServerSocket finalSrvSocket = srvSocket;

            /* Setup server and client contexts */
            srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.TLSv1_2_ServerMethod());
            cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.TLSv1_2_ClientMethod());
            final WolfSSLContext finalSrvCtx = srvCtx;

            /* Check native ALPN select callback support before starting
             * handshake threads. setAlpnSelectCb() returns NOT_COMPILED_IN
             * if support not available in native wolfSSL. */
            WolfSSLSession tmpSes = new WolfSSLSession(srvCtx);
            ret = tmpSes.setAlpnSelectCb(cb, null);
            tmpSes.freeSSL();
            if (ret == WolfSSL.NOT_COMPILED_IN) {
                return null;
            }
            else if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("setAlpnSelectCb() failed: " + ret);
            }

            /* Latch to signal when server is ready to accept */
            final CountDownLatch serverReady = new CountDownLatch(1);

            /* Start server thread */
            es = Executors.newSingleThreadExecutor();
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;

                    try {
                        /* Signal that we're ready to accept */
                        serverReady.countDown();
                        server = finalSrvSocket.accept();
                        srvSes = new WolfSSLSession(finalSrvCtx);

                        ret = srvSes.setAlpnSelectCb(cb, null);
                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "setAlpnSelectCb() failed: " + ret);
                        }

                        ret = srvSes.setFd(server);
                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.setFd() failed: " + ret);
                        }

                        try {
                            do {
                                ret = srvSes.accept();
                                err = srvSes.getError(ret);
                            } while (ret != WolfSSL.SSL_SUCCESS &&
                                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                      err == WolfSSL.SSL_ERROR_WANT_WRITE));
                        } catch (Exception e) {
                            /* Exception from inside ALPN select callback
                             * may propagate out of accept(), treat as
                             * handshake failure */
                            ret = WolfSSL.SSL_FAILURE;
                        }

                        /* Store result instead of throwing, accept()
                         * failure is expected in some test scenarios */
                        srvAcceptRet[0] = ret;

                        if (ret == WolfSSL.SSL_SUCCESS) {
                            srvSelected[0] = srvSes.getAlpnSelectedString();
                            srvSes.shutdownSSL();
                        }

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                        finalSrvSocket.close();
                    }

                    return null;
                }
            });

            /* Wait for server thread to be ready before connecting */
            serverReady.await(2, TimeUnit.SECONDS);

            /* Client connects to local server */
            cliSock = new Socket("localhost", port);
            cliSes = new WolfSSLSession(cliCtx);

            ret = cliSes.useALPN(cliProtos,
                WolfSSL.WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("useALPN() failed: " + ret);
            }

            ret = cliSes.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("setFd() failed: " + ret);
            }

            do {
                ret = cliSes.connect();
                err = cliSes.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

            /* Store result, connect() failure is expected in some
             * test scenarios */
            results[1] = ret;

            if (ret == WolfSSL.SSL_SUCCESS) {
                selectedOut[1] = cliSes.getAlpnSelectedString();
                cliSes.shutdownSSL();
            }

            /* Wait for server thread to finish */
            serverFuture.get(10, TimeUnit.SECONDS);

            results[0] = srvAcceptRet[0];
            selectedOut[0] = srvSelected[0];

        } finally {
            if (cliSes != null) {
                cliSes.freeSSL();
            }
            if (cliSock != null) {
                try { cliSock.close(); } catch (Exception e) { }
            }
            if (srvSocket != null) {
                try { srvSocket.close(); } catch (Exception e) { }
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
            if (es != null) {
                es.shutdown();
                try {
                    es.awaitTermination(5, TimeUnit.SECONDS);
                } catch (Exception e) { }
            }
        }

        return results;
    }

    @Test
    public void test_WolfSSLSession_alpnSelectCallback() throws Exception {

        int[] ret = null;
        String[] selected = null;
        final boolean[] cbFired = new boolean[1];
        final boolean[] peerListOk = new boolean[1];

        /* Scenario 1: callback selects "h2" from peer list. Handshake should
         * succeed with "h2" negotiated on both peers, and the callback should
         * receive the full client protocol list. */
        selected = new String[2];
        ret = runAlpnSelectHandshake(new WolfSSLALPNSelectCallback() {
            @Override
            public int alpnSelectCallback(WolfSSLSession ssl,
                String[] out, String[] in, Object arg) {
                int found = 0;
                cbFired[0] = true;
                for (String proto : in) {
                    if (proto.equals("http/1.1") ||
                        proto.equals("h2")) {
                        found++;
                    }
                }
                peerListOk[0] = (in.length == 2 && found == 2);
                out[0] = "h2";
                return WolfSSL.SSL_TLSEXT_ERR_OK;
            }
        }, new String[] { "http/1.1", "h2" }, selected);

        /* Skip test if setAlpnSelectCb() not compiled into native wolfSSL
         * (helper returns null on NOT_COMPILED_IN) */
        Assume.assumeTrue(ret != null);

        /* Skip test if native wolfSSL registered the callback but does not
         * invoke it. Invocation requires native wolfSSL to be compiled with
         * OPENSSL_ALL, WOLFSSL_NGINX, or WOLFSSL_HAPROXY */
        Assume.assumeTrue(cbFired[0]);

        assertEquals("server accept() failed in ALPN select test",
            WolfSSL.SSL_SUCCESS, ret[0]);
        assertEquals("client connect() failed in ALPN select test",
            WolfSSL.SSL_SUCCESS, ret[1]);
        assertTrue("ALPN callback did not receive expected peer " +
            "protocol list", peerListOk[0]);
        assertEquals("server did not negotiate expected ALPN protocol",
            "h2", selected[0]);
        assertEquals("client did not negotiate expected ALPN protocol",
            "h2", selected[1]);

        /* Scenario 2: callback returns NOACK. Handshake should succeed with no
         * ALPN protocol negotiated on either peer. */
        selected = new String[2];
        ret = runAlpnSelectHandshake(new WolfSSLALPNSelectCallback() {
            @Override
            public int alpnSelectCallback(WolfSSLSession ssl,
                String[] out, String[] in, Object arg) {
                return WolfSSL.SSL_TLSEXT_ERR_NOACK;
            }
        }, new String[] { "http/1.1", "h2" }, selected);

        assertNotNull(ret);
        assertEquals("server accept() failed in ALPN NOACK test",
            WolfSSL.SSL_SUCCESS, ret[0]);
        assertEquals("client connect() failed in ALPN NOACK test",
            WolfSSL.SSL_SUCCESS, ret[1]);
        assertNull("no ALPN protocol should be selected on server",
            selected[0]);
        assertNull("no ALPN protocol should be selected on client",
            selected[1]);

        /* Scenario 3: callback selects protocol not offered by the peer.
         * Native callback wrapper should reject the selection and the
         * handshake should fail on both peers. */
        selected = new String[2];
        ret = runAlpnSelectHandshake(new WolfSSLALPNSelectCallback() {
            @Override
            public int alpnSelectCallback(WolfSSLSession ssl,
                String[] out, String[] in, Object arg) {
                out[0] = "badproto";
                return WolfSSL.SSL_TLSEXT_ERR_OK;
            }
        }, new String[] { "http/1.1", "h2" }, selected);

        assertNotNull(ret);
        assertTrue("server accept() should fail when ALPN callback " +
            "selects protocol not in peer list",
            ret[0] != WolfSSL.SSL_SUCCESS);
        assertTrue("client connect() should fail when ALPN callback " +
            "selects protocol not in peer list",
            ret[1] != WolfSSL.SSL_SUCCESS);

        /* Scenario 4: callback returns ALERT_FATAL directly. Handshake should
         * fail on both peers. */
        selected = new String[2];
        ret = runAlpnSelectHandshake(new WolfSSLALPNSelectCallback() {
            @Override
            public int alpnSelectCallback(WolfSSLSession ssl,
                String[] out, String[] in, Object arg) {
                return WolfSSL.SSL_TLSEXT_ERR_ALERT_FATAL;
            }
        }, new String[] { "http/1.1", "h2" }, selected);

        assertNotNull(ret);
        assertTrue("server accept() should fail when ALPN callback " +
            "returns SSL_TLSEXT_ERR_ALERT_FATAL",
            ret[0] != WolfSSL.SSL_SUCCESS);
        assertTrue("client connect() should fail when ALPN callback " +
            "returns SSL_TLSEXT_ERR_ALERT_FATAL",
            ret[1] != WolfSSL.SSL_SUCCESS);

        /* Scenario 5: callback throws RuntimeException. Native wrapper detects
         * the pending exception after calling into Java, cleans up local refs
         * with the exception pending, and fails the handshake on both peers
         * without crashing the JVM. */
        selected = new String[2];

        /* Hide the expected callback-exception trace from the test log */
        PrintStream originalSysErr = System.err;
        System.setErr(new PrintStream(new ByteArrayOutputStream()));
        try {
            ret = runAlpnSelectHandshake(new WolfSSLALPNSelectCallback() {
                @Override
                public int alpnSelectCallback(WolfSSLSession ssl,
                    String[] out, String[] in, Object arg) {
                    throw new RuntimeException(
                        "test exception from ALPN select callback");
                }
            }, new String[] { "http/1.1", "h2" }, selected);
        } finally {
            System.setErr(originalSysErr);
        }

        assertNotNull(ret);
        assertTrue("server accept() should fail when ALPN callback " +
            "throws exception", ret[0] != WolfSSL.SSL_SUCCESS);
        assertTrue("client connect() should fail when ALPN callback " +
            "throws exception", ret[1] != WolfSSL.SSL_SUCCESS);

        /* Scenario 6: callback returns OK without setting out[0], fails */
        selected = new String[2];
        ret = runAlpnSelectHandshake(new WolfSSLALPNSelectCallback() {
            @Override
            public int alpnSelectCallback(WolfSSLSession ssl,
                String[] out, String[] in, Object arg) {
                return WolfSSL.SSL_TLSEXT_ERR_OK;
            }
        }, new String[] { "http/1.1", "h2" }, selected);

        assertNotNull(ret);
        assertTrue("server accept() should fail when ALPN callback " +
            "returns OK with no selection", ret[0] != WolfSSL.SSL_SUCCESS);
        assertTrue("client connect() should fail when ALPN callback " +
            "returns OK with no selection", ret[1] != WolfSSL.SSL_SUCCESS);

        /* Scenario 7: callback selects empty String, fails */
        selected = new String[2];
        ret = runAlpnSelectHandshake(new WolfSSLALPNSelectCallback() {
            @Override
            public int alpnSelectCallback(WolfSSLSession ssl,
                String[] out, String[] in, Object arg) {
                out[0] = "";
                return WolfSSL.SSL_TLSEXT_ERR_OK;
            }
        }, new String[] { "http/1.1", "h2" }, selected);

        assertNotNull(ret);
        assertTrue("server accept() should fail when ALPN callback " +
            "selects empty String", ret[0] != WolfSSL.SSL_SUCCESS);
        assertTrue("client connect() should fail when ALPN callback " +
            "selects empty String", ret[1] != WolfSSL.SSL_SUCCESS);

        /* Scenario 8: callback selects String over 255 chars, fails */
        final char[] longChars = new char[256];
        Arrays.fill(longChars, 'a');
        selected = new String[2];
        ret = runAlpnSelectHandshake(new WolfSSLALPNSelectCallback() {
            @Override
            public int alpnSelectCallback(WolfSSLSession ssl,
                String[] out, String[] in, Object arg) {
                out[0] = new String(longChars);
                return WolfSSL.SSL_TLSEXT_ERR_OK;
            }
        }, new String[] { "http/1.1", "h2" }, selected);

        assertNotNull(ret);
        assertTrue("server accept() should fail when ALPN callback " +
            "selects too long String", ret[0] != WolfSSL.SSL_SUCCESS);
        assertTrue("client connect() should fail when ALPN callback " +
            "selects too long String", ret[1] != WolfSSL.SSL_SUCCESS);

        /* Scenario 9: non-ASCII GREASE name round-trips byte for byte */
        final String grease = new String(
            new byte[] { (byte)0x8A, (byte)0x8A },
            StandardCharsets.ISO_8859_1);
        final String[][] peerList = new String[1][];
        selected = new String[2];
        ret = runAlpnSelectHandshake(new WolfSSLALPNSelectCallback() {
            @Override
            public int alpnSelectCallback(WolfSSLSession ssl,
                String[] out, String[] in, Object arg) {
                peerList[0] = in.clone();
                out[0] = grease;
                return WolfSSL.SSL_TLSEXT_ERR_OK;
            }
        }, new String[] { grease, "h2" }, selected);

        assertNotNull(ret);
        assertEquals("server accept() failed selecting GREASE ALPN",
            WolfSSL.SSL_SUCCESS, ret[0]);
        assertEquals("client connect() failed selecting GREASE ALPN",
            WolfSSL.SSL_SUCCESS, ret[1]);
        assertArrayEquals(new String[] { grease, "h2" }, peerList[0]);
        assertEquals(grease, selected[0]);
        assertEquals(grease, selected[1]);
    }

    @Test
    public void test_WolfSSLSession_UseAfterFree()
        throws WolfSSLJNIException {

        int ret, err;
        WolfSSLSession ssl = null;
        Socket cliSock = null;
        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;
        ServerSocket srvSocket = null;
        ExecutorService es = null;

        try {
            /* Create ServerSocket first to get ephemeral port,
             * set 10 sec timeout on accept() to prevent test hangs. */
            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            srvSocket.setSoTimeout(10000);

            final int port = srvSocket.getLocalPort();
            final ServerSocket finalSrvSocket = srvSocket;

            /* Setup server and client contexts */
            srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.TLSv1_2_ServerMethod());
            cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.TLSv1_2_ClientMethod());
            final WolfSSLContext finalSrvCtx = srvCtx;

            /* Flush session cache to avoid interference from other tests.
             * Native wolfSSL session cache is static and shared.
            srvCtx.flushSessions(-1);
            cliCtx.flushSessions(-1); */

            /* Latch to signal when server is ready to accept */
            final CountDownLatch serverReady = new CountDownLatch(1);

            /* Start server thread */
            es = Executors.newSingleThreadExecutor();
            es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;

                    try {
                        /* Signal that we're ready to accept */
                        serverReady.countDown();
                        server = finalSrvSocket.accept();
                        srvSes = new WolfSSLSession(finalSrvCtx);

                        ret = srvSes.setFd(server);
                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.setFd() failed: " + ret);
                        }

                        do {
                            ret = srvSes.accept();
                            err = srvSes.getError(ret);

                        } while (ret != WolfSSL.SSL_SUCCESS &&
                                 (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                  err == WolfSSL.SSL_ERROR_WANT_WRITE));

                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.accept() failed: " + ret);
                        }

                        srvSes.shutdownSSL();

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                        finalSrvSocket.close();
                    }

                    return null;
                }
            });

            /* Wait for server thread to be ready before connecting */
            serverReady.await(2, TimeUnit.SECONDS);

            /* Client connects to local server */
            cliSock = new Socket("localhost", port);
            ssl = new WolfSSLSession(cliCtx);

            ret = ssl.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                fail("Failed to set file descriptor");
            }

            /* successful connection test */
            do {
                ret = ssl.connect();
                err = ssl.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                fail("Failed WolfSSL.connect() to localhost");
            }

            ssl.shutdownSSL();
            ssl.freeSSL();
            /* Don't set ssl to null - we need to test use-after-free below */

        } catch (Exception e) {
            fail("Failed UseAfterFree test: " + e.getMessage());
            e.printStackTrace();
            return;

        } finally {
            /* Clean up resources */
            if (cliSock != null) {
                try { cliSock.close(); } catch (Exception e) { }
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
            if (es != null) {
                es.shutdown();
                try {
                    es.awaitTermination(5, TimeUnit.SECONDS);
                } catch (Exception e) { }
            }
        }

        try {
            /* this should fail, use after free - ssl has been freed above */
            ret = ssl.connect();

        } catch (IllegalStateException ise) {
            return;

        } catch (SocketTimeoutException | SocketException e) {
            fail("Failed UseAfterFree test");
            e.printStackTrace();
            return;
        }

        /* fail here means WolfSSLSession was used after free without
         * exception thrown */
        fail("WolfSSLSession was able to be used after freed");
    }

    @Test
    public void test_WolfSSLSession_getSessionID()
        throws WolfSSLJNIException {

        int ret, err;
        WolfSSLSession ssl = null;
        Socket cliSock = null;
        byte[] sessionID = null;
        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;
        ServerSocket srvSocket = null;
        ExecutorService es = null;

        try {
            /* Create ServerSocket first to get ephemeral port, set
             * 10 sec timeout on accept() to prevent test hangs. */
            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            srvSocket.setSoTimeout(10000);

            final int port = srvSocket.getLocalPort();
            final ServerSocket finalSrvSocket = srvSocket;

            /* Setup server and client contexts */
            srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.TLSv1_2_ServerMethod());
            cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.TLSv1_2_ClientMethod());
            final WolfSSLContext finalSrvCtx = srvCtx;

            /* Flush session cache to avoid interference from other tests.
             * Native wolfSSL session cache is static and shared.
            srvCtx.flushSessions(-1);
            cliCtx.flushSessions(-1); */

            ssl = new WolfSSLSession(cliCtx);

            sessionID = ssl.getSessionID();
            if (sessionID == null || sessionID.length != 0) {
                /* sessionID array should not be null, but should be empty */
                fail("Session ID should be empty array before connection");
            }

            /* Latch to signal when server is ready to accept */
            final CountDownLatch serverReady = new CountDownLatch(1);

            /* Start server thread */
            es = Executors.newSingleThreadExecutor();
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;

                    try {
                        /* Signal that we're ready to accept */
                        serverReady.countDown();
                        server = finalSrvSocket.accept();
                        srvSes = new WolfSSLSession(finalSrvCtx);

                        ret = srvSes.setFd(server);
                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.setFd() failed: " + ret);
                        }

                        do {
                            ret = srvSes.accept();
                            err = srvSes.getError(ret);
                        } while (ret != WolfSSL.SSL_SUCCESS &&
                                 (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                  err == WolfSSL.SSL_ERROR_WANT_WRITE));

                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.accept() failed: " + ret);
                        }

                        srvSes.shutdownSSL();

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                        finalSrvSocket.close();
                    }

                    return null;
                }
            });

            /* Wait for server thread to be ready before connecting */
            serverReady.await(5, TimeUnit.SECONDS);

            /* Client connects to local server */
            cliSock = new Socket("localhost", port);

            ret = ssl.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                fail("Failed to set file descriptor");
            }

            /* successful connection test */
            do {
                ret = ssl.connect();
                err = ssl.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                fail("Failed WolfSSL.connect() to localhost");
            }

            /* Wait for server thread to complete and check for errors */
            serverFuture.get(5, TimeUnit.SECONDS);

            /* Test getSessionID() - for TLS 1.2 connections, a session ID
             * should always be present after successful handshake */
            sessionID = ssl.getSessionID();

            if (sessionID == null || sessionID.length == 0) {
                fail("Session ID should not be null or 0 length " +
                     "after connection");
            }

            ssl.shutdownSSL();

        } catch (Exception e) {
            fail("Failed getSessionID test: " + e.getMessage());
            e.printStackTrace();
            return;

        } finally {
            /* Clean up resources */
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (cliSock != null) {
                try { cliSock.close(); } catch (Exception e) { }
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
            if (es != null) {
                es.shutdown();
                try {
                    es.awaitTermination(5, TimeUnit.SECONDS);
                } catch (Exception e) { }
            }
        }
    }

    @Test
    public void test_WolfSSLSession_getPeerCertificateChainDER()
        throws WolfSSLJNIException {

        int ret, err;
        WolfSSLSession ssl = null;
        Socket cliSock = null;
        byte[][] chain = null;
        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;
        ServerSocket srvSocket = null;
        ExecutorService es = null;

        try {
            /* Create ServerSocket first to get ephemeral port, set
             * 10 sec timeout on accept() to prevent test hangs. */
            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            srvSocket.setSoTimeout(10000);

            final int port = srvSocket.getLocalPort();
            final ServerSocket finalSrvSocket = srvSocket;

            /* Server loads server-cert.pem, which holds the server cert
             * followed by the CA that signed it. The client should get both
             * back from the peer chain. */
            srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.TLSv1_2_ServerMethod());
            cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.TLSv1_2_ClientMethod());
            final WolfSSLContext finalSrvCtx = srvCtx;

            ssl = new WolfSSLSession(cliCtx);

            /* Peer chain should not be available before the handshake */
            chain = ssl.getPeerCertificateChainDER();
            if (chain != null) {
                fail("Peer chain should be null before connection");
            }

            /* Latch to signal when server is ready to accept */
            final CountDownLatch serverReady = new CountDownLatch(1);

            /* Start server thread */
            es = Executors.newSingleThreadExecutor();
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;

                    try {
                        /* Signal that we're ready to accept */
                        serverReady.countDown();
                        server = finalSrvSocket.accept();
                        srvSes = new WolfSSLSession(finalSrvCtx);

                        ret = srvSes.setFd(server);
                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.setFd() failed: " + ret);
                        }

                        do {
                            ret = srvSes.accept();
                            err = srvSes.getError(ret);
                        } while (ret != WolfSSL.SSL_SUCCESS &&
                                 (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                  err == WolfSSL.SSL_ERROR_WANT_WRITE));

                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.accept() failed: " + ret);
                        }

                        srvSes.shutdownSSL();

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                        finalSrvSocket.close();
                    }

                    return null;
                }
            });

            /* Wait for server thread to be ready before connecting */
            if (!serverReady.await(5, TimeUnit.SECONDS)) {
                fail("Server thread did not become ready in time");
            }

            /* Client connects to local server */
            cliSock = new Socket("localhost", port);

            ret = ssl.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                fail("Failed to set file descriptor");
            }

            do {
                ret = ssl.connect();
                err = ssl.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                fail("Failed WolfSSL.connect() to localhost");
            }

            /* Wait for server thread to complete and check for errors */
            serverFuture.get(5, TimeUnit.SECONDS);

            chain = ssl.getPeerCertificateChainDER();

            int expectedSz = 1;

            if (chain == null) {
                fail("Peer certificate chain should not be null");
            }

            /* server-cert.pem holds the server cert plus the CA that signed
             * it. Without SESSION_CERTS native wolfSSL stores no chain and
             * only the peer cert is returned. */
            if (WolfSSL.sessionCertsEnabled()) {
                expectedSz = 2;
            }
            if (chain.length != expectedSz) {
                fail("Expected " + expectedSz + " certs in peer chain, got " +
                     chain.length);
            }

            for (int i = 0; i < chain.length; i++) {
                if (chain[i] == null || chain[i].length == 0) {
                    fail("Peer chain entry " + i + " was empty");
                }
            }

            byte[] peerDer = ssl.getPeerCertificateDER();
            if (peerDer == null) {
                fail("Unable to get peer certificate DER");
            }
            if (!Arrays.equals(peerDer, chain[0])) {
                fail("First cert in chain did not match peer cert");
            }

            if (WolfSSL.sessionCertsEnabled()) {
                /* Second cert is the CA that signed the server cert, which
                 * the test setup also loads as the client trusted CA */
                byte[] caDer = getDerFromCertFile(caCert);
                if (caDer == null) {
                    fail("Unable to read CA certificate DER");
                }
                if (!Arrays.equals(caDer, chain[1])) {
                    fail("Second cert in chain was not the issuing CA");
                }
            }

            ssl.shutdownSSL();

        } catch (Exception e) {
            e.printStackTrace();
            fail("Failed getPeerCertificateChainDER test: " + e.getMessage());

        } finally {
            /* Clean up resources */
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (cliSock != null) {
                try { cliSock.close(); } catch (Exception e) { }
            }
            if (srvSocket != null) {
                try { srvSocket.close(); } catch (Exception e) { }
            }
            if (es != null) {
                es.shutdown();
                try {
                    es.awaitTermination(5, TimeUnit.SECONDS);
                } catch (Exception e) { }
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
        }

    }

    /**
     * Read a PEM certificate file and return its DER encoding.
     */
    private byte[] getDerFromCertFile(String path)
        throws WolfSSLException, WolfSSLJNIException {

        byte[] der = null;
        WolfSSLCertificate cert = null;

        cert = new WolfSSLCertificate(path, WolfSSL.SSL_FILETYPE_PEM);
        try {
            der = cert.getDer();
        } finally {
            cert.free();
        }

        return der;
    }

    @Test
    public void test_WolfSSLSession_useSecureRenegotiation()
        throws WolfSSLJNIException {

        int ret;
        WolfSSL sslLib = null;
        WolfSSLContext sslCtx = null;
        WolfSSLSession ssl = null;

        try {

            /* setup library, context, session, socket */
            sslLib = new WolfSSL();
            assertNotNull(sslLib);
            sslCtx = new WolfSSLContext(WolfSSL.TLSv1_2_ClientMethod());
            sslCtx.setVerify(WolfSSL.SSL_VERIFY_NONE, null);
            ssl = new WolfSSLSession(sslCtx);

            /* test if enable call succeeds */
            ret = ssl.useSecureRenegotiation();
            if (ret != WolfSSL.SSL_SUCCESS && ret != WolfSSL.NOT_COMPILED_IN) {
                fail("Failed useSecureRenegotiation test");
                return;
            }

        } catch (Exception e) {
            fail("Failed useSecureRenegotiation test");
            e.printStackTrace();
            return;

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (sslCtx != null) {
                sslCtx.free();
            }
        }
    }

    class TestTls13SecretCb implements WolfSSLTls13SecretCallback
    {
        public int tls13SecretCallback(WolfSSLSession ssl, int id,
            byte[] secret, Object ctx)
        {
            return 0;
        }
    }

    @Test
    public void test_WolfSSLSession_setTls13SecretCb()
        throws WolfSSLJNIException {

        WolfSSL sslLib = null;
        WolfSSLContext sslCtx = null;
        WolfSSLSession ssl = null;
        TestTls13SecretCb cb = null;

        Assume.assumeTrue(WolfSSL.secretCallbackEnabled());

        try {

            /* setup library, context, session, socket */
            sslLib = new WolfSSL();
            assertNotNull(sslLib);
            sslCtx = new WolfSSLContext(WolfSSL.TLSv1_3_ClientMethod());
            sslCtx.setVerify(WolfSSL.SSL_VERIFY_NONE, null);
            ssl = new WolfSSLSession(sslCtx);

            /* setting with null should pass */
            ssl.setTls13SecretCb(null, null);

            /* set with test callback */
            cb = new TestTls13SecretCb();
            ssl.setTls13SecretCb(cb, null);

        } catch (Exception e) {
            e.printStackTrace();
            fail("failed setTls13SecretCb() test");
            return;

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (sslCtx != null) {
                sslCtx.free();
            }
        }
    }

    /**
     * Creates a WolfSSLContext using the certs and keys provided.
     *
     * @param certPath file path to local peer certificate chain, PEM format
     * @param keyPath file path to local peer private key file
     * @param keyFormat format of private key file, ie
     *        WolfSSL.SSL_FILETYPE_PEM
     * @param caCertPath file path to CA cert file used to verify peer, PEM
     *        formatted file
     * @param method protocol method to use for this context, ie
     *        WolfSSL.SSLv23_ClientMethod, WolfSSL.SSLv23_ServerMethod, etc
     */
    private WolfSSLContext createAndSetupWolfSSLContext(
        String certPath, String keyPath, int keyFormat,
        String caCertPath, long method) throws Exception {

        int ret;
        WolfSSLContext ctx = null;

        ctx = new WolfSSLContext(method);

        ret = ctx.useCertificateChainFile(certPath);
        if (ret != WolfSSL.SSL_SUCCESS) {
            ctx.free();
            throw new Exception("Failed to load certificate: " + certPath);
        }

        ret = ctx.usePrivateKeyFile(keyPath, keyFormat);
        if (ret != WolfSSL.SSL_SUCCESS) {
            ctx.free();
            throw new Exception("Failed to load private key: " + keyPath);
        }

        ret = ctx.loadVerifyLocations(caCertPath, null);
        if (ret != WolfSSL.SSL_SUCCESS) {
            ctx.free();
            throw new Exception("Failed to load CA certs: " + caCertPath);
        }

        return ctx;
    }

    @Test
    public void test_WolfSSLSession_connectionWithDebug() throws Exception {

        int ret = 0;
        int err = 0;
        Socket cliSock = null;
        WolfSSLSession cliSes = null;

        ByteArrayOutputStream outStream = null;
        PrintStream originalSysErr = System.err;

        /* Create client/server WolfSSLContext objects, Server context
         * must be final since used inside inner class. */
        final WolfSSLContext srvCtx;
        WolfSSLContext cliCtx;

        /* Latch used to wait for server to finish handshake before
         * test shuts down. Otherwise, we will sometimes miss debug
         * messages from the server side. */
        final CountDownLatch latch = new CountDownLatch(1);

        /* Save original property value, then enable debug. Make sure
         * connection still works with debug enabled. */
        String originalProp = System.getProperty("wolfssljni.debug");
        System.setProperty("wolfssljni.debug", "true");

        /* Set up output stream and redirect System.err */
        outStream = new ByteArrayOutputStream();
        System.setErr(new PrintStream(outStream));

        /* Refresh debug flags, since WolfSSLDebug static class has already
         * been intiailzed before and static class variables have been set. */
        WolfSSLDebug.refreshDebugFlags();

        try {
            /* Create ServerSocket first to get ephemeral port */
            final ServerSocket srvSocket =
                WolfSSLTestCommon.createServerSocket(0);

            srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
                WolfSSL.SSL_FILETYPE_PEM, cliCert,
                WolfSSL.SSLv23_ServerMethod());
            cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.SSLv23_ClientMethod());

            /* Start server */
            try {
                ExecutorService es = Executors.newSingleThreadExecutor();
                es.submit(new Callable<Void>() {
                    @Override
                    public Void call() throws Exception {
                        int ret;
                        int err;
                        Socket server = null;
                        WolfSSLSession srvSes = null;

                        try {
                            server = srvSocket.accept();
                            srvSes = new WolfSSLSession(srvCtx);

                            ret = srvSes.setFd(server);
                            if (ret != WolfSSL.SSL_SUCCESS) {
                                throw new Exception(
                                    "WolfSSLSession.setFd() failed: " + ret);
                            }

                            do {
                                ret = srvSes.accept();
                                err = srvSes.getError(ret);
                            } while (ret != WolfSSL.SSL_SUCCESS &&
                                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

                            if (ret != WolfSSL.SSL_SUCCESS) {
                                throw new Exception(
                                    "WolfSSLSession.accept() failed: " + ret);
                            }

                            srvSes.shutdownSSL();
                            srvSes.freeSSL();
                            srvSes = null;

                        } finally {
                            if (srvSes != null) {
                                srvSes.freeSSL();
                            }
                            if (server != null) {
                                server.close();
                            }

                            latch.countDown();
                        }

                        return null;
                    }
                });

            } catch (Exception e) {
                e.printStackTrace();
                fail();
            }

            /* Client connection */
            try {
                cliSock = new Socket(InetAddress.getLoopbackAddress(),
                    srvSocket.getLocalPort());

                cliSes = new WolfSSLSession(cliCtx);

                ret = cliSes.setFd(cliSock);
                if (ret != WolfSSL.SSL_SUCCESS) {
                    throw new Exception(
                        "WolfSSLSession.setFd() failed, ret = " + ret);
                }

                do {
                    ret = cliSes.connect();
                    err = cliSes.getError(ret);
                } while (ret != WolfSSL.SSL_SUCCESS &&
                       (err == WolfSSL.SSL_ERROR_WANT_READ ||
                        err == WolfSSL.SSL_ERROR_WANT_WRITE));

                if (ret != WolfSSL.SSL_SUCCESS) {
                    throw new Exception(
                        "WolfSSLSession.connect() failed: " + err);
                }

                cliSes.shutdownSSL();
                cliSes.freeSSL();
                cliSes = null;
                cliSock.close();
                cliSock = null;

            } catch (Exception e) {
                e.printStackTrace();
                fail();

            } finally {
                /* Free resources */
                if (cliSes != null) {
                    cliSes.freeSSL();
                }
                if (cliSock != null) {
                    cliSock.close();
                }
                if (srvSocket != null) {
                    srvSocket.close();
                }
                if (srvCtx != null) {
                    srvCtx.free();
                }
            }

        } finally {

            /* Wait for server to finish processing */
            latch.await(10, TimeUnit.SECONDS);

            /* Restore original property value */
            if (originalProp == null || originalProp.isEmpty()) {
                System.setProperty("wolfssljni.debug", "false");
            }
            else {
                System.setProperty("wolfssljni.debug", originalProp);
            }

            /* Refresh debug flags */
            WolfSSLDebug.refreshDebugFlags();

            /* Restore System.err direction */
            System.setErr(originalSysErr);

            /* Verify we have debug output and some expected strings */
            if (outStream == null) {
                fail("outStream is null but should not be");
            }

            String debugOutput = outStream.toString();
            if (debugOutput == null || debugOutput.isEmpty()) {
                fail("Debug output was null or empty, but expected");
            }
            if (!debugOutput.contains("connect() ret: 1")) {
                fail("Debug output did not contain connect() success:\n" +
                     debugOutput);
            }
            if (!debugOutput.contains("accept() ret: 1")) {
                fail("Debug output did not contain accept() success:\n" +
                     debugOutput);
            }
        }
    }

    /* A wolfjsse.debugFormat-only change applied via refreshDebugFlags()
     * must switch the installed log formatter. The formatter is installed
     * when handlers are configured, not chosen per record. */
    @Test
    public void test_WolfSSLSession_debugFormatChangeApplied() {

        String probe = "wolfsslDebugFormatProbe";
        String origDebug = System.getProperty("wolfjsse.debug");
        String origFormat = System.getProperty("wolfjsse.debugFormat");
        PrintStream origErr = System.err;
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        try {
            /* Handlers bind to System.err when configureLoggers() runs,
             * redirect before refreshing. */
            System.setErr(new PrintStream(out));

            /* Enable JSSE debug with the default format. */
            System.setProperty("wolfjsse.debug", "false");
            System.clearProperty("wolfjsse.debugFormat");
            WolfSSLDebug.refreshDebugFlags();
            System.setProperty("wolfjsse.debug", "true");
            WolfSSLDebug.refreshDebugFlags();

            /* Switch only the format to JSON, leaving debug enabled. */
            System.setProperty("wolfjsse.debugFormat", "JSON");
            WolfSSLDebug.refreshDebugFlags();

            WolfSSLDebug.log(WolfSSLSessionTest.class, WolfSSLDebug.INFO,
                () -> probe);

            String output = out.toString();
            assertTrue("expected debug output for probe message",
                output.contains(probe));
            /* "@timestamp" appears only in the JSON formatter output */
            assertTrue("format change to JSON was not applied",
                output.contains("\"@timestamp\""));
        }
        finally {
            /* Restore System.err, then toggle debug off and reconfigure so no
             * handler keeps writing to the local buffer. Debug is on here, so
             * the toggle always runs configureLoggers(). */
            System.setErr(origErr);
            System.setProperty("wolfjsse.debug", "false");
            WolfSSLDebug.refreshDebugFlags();

            restoreProperty("wolfjsse.debug", origDebug);
            restoreProperty("wolfjsse.debugFormat", origFormat);
            WolfSSLDebug.refreshDebugFlags();
        }
    }

    /* A format change with debug off must keep app-added logger handlers */
    @Test
    public void test_WolfSSLSession_debugFormatChangeWhileDisabled() {

        String origDebug = System.getProperty("wolfjsse.debug");
        String origJniDebug = System.getProperty("wolfssljni.debug");
        String origFormat = System.getProperty("wolfjsse.debugFormat");
        Logger jsseLogger = Logger.getLogger("com.wolfssl.jsse");
        Handler appHandler = new StreamHandler();

        try {
            System.setProperty("wolfjsse.debug", "false");
            System.setProperty("wolfssljni.debug", "false");
            System.clearProperty("wolfjsse.debugFormat");
            WolfSSLDebug.refreshDebugFlags();
            jsseLogger.addHandler(appHandler);

            System.setProperty("wolfjsse.debugFormat", "JSON");
            WolfSSLDebug.refreshDebugFlags();

            assertTrue("format change with debug off reconfigured loggers",
                Arrays.asList(jsseLogger.getHandlers()).contains(appHandler));
        }
        finally {
            jsseLogger.removeHandler(appHandler);
            restoreProperty("wolfjsse.debug", origDebug);
            restoreProperty("wolfssljni.debug", origJniDebug);
            restoreProperty("wolfjsse.debugFormat", origFormat);
            WolfSSLDebug.refreshDebugFlags();
        }
    }

    private static void restoreProperty(String key, String value) {
        if (value == null) {
            System.clearProperty(key);
        }
        else {
            System.setProperty(key, value);
        }
    }

    @Test
    public void test_WolfSSLSession_getSetSession() throws Exception {

        int ret = 0;
        int err = 0;
        long sessionPtr = 0;
        long sesDup = 0;
        Socket cliSock = null;
        WolfSSLSession cliSes = null;
        ExecutorService es = null;
        ServerSocket srvSocket = null;

        /* Create client/server WolfSSLContext objects, Server context
         * must be final since used inside inner class. */
        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;

        try {
            /* Create ServerSocket first to get ephemeral port, set 10 sec
             * timeout on accept() to prevent test hangs. */
            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            srvSocket.setSoTimeout(10000);
            final ServerSocket finalSrvSocket = srvSocket;

            srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
                WolfSSL.SSL_FILETYPE_PEM, cliCert,
                WolfSSL.SSLv23_ServerMethod());
            cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.SSLv23_ClientMethod());
            final WolfSSLContext finalSrvCtx = srvCtx;

            /* Flush session cache to avoid interference from other tests
            srvCtx.flushSessions(-1);
            cliCtx.flushSessions(-1); */

            /* Latch to signal when server is ready to accept */
            final CountDownLatch serverReady = new CountDownLatch(1);

            /* Start server, handles 1 resumption */
            es = Executors.newSingleThreadExecutor();
            es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;

                    try {
                        /* Loop twice to handle one resumption */
                        for (int i = 0; i < 2; i++) {
                            /* Signal ready before first accept */
                            if (i == 0) {
                                serverReady.countDown();
                            }
                            server = finalSrvSocket.accept();
                            srvSes = new WolfSSLSession(finalSrvCtx);

                            ret = srvSes.setFd(server);
                            if (ret != WolfSSL.SSL_SUCCESS) {
                                throw new Exception(
                                    "WolfSSLSession.setFd() failed: " + ret);
                            }

                            do {
                                ret = srvSes.accept();
                                err = srvSes.getError(ret);
                            } while (ret != WolfSSL.SSL_SUCCESS &&
                                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

                            if (ret != WolfSSL.SSL_SUCCESS) {
                                throw new Exception(
                                    "WolfSSLSession.accept() failed: " + ret);
                            }

                            srvSes.shutdownSSL();
                            srvSes.freeSSL();
                            srvSes = null;
                            server.close();
                            server = null;
                        }

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                    }

                    return null;
                }
            });

            /* Wait for server thread to be ready before connecting */
            serverReady.await(2, TimeUnit.SECONDS);

            /* -------------------------------------------------------------- */
            /* Client connection #1 */
            /* -------------------------------------------------------------- */
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());

            cliSes = new WolfSSLSession(cliCtx);

            ret = cliSes.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.setFd() failed, ret = " + ret);
            }

            do {
                ret = cliSes.connect();
                err = cliSes.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.connect() failed: " + err);
            }

            /* Get WOLFSSL_SESSION pointer */
            sessionPtr = cliSes.getSession();
            if (sessionPtr == 0) {
                throw new Exception(
                    "WolfSSLSession.getSession() failed, ptr == 0");
            }

            /* wolfSSL_SessionIsSetup() may not be available, don't treat
             * NOT_COMPILED_IN as an error */
            ret = WolfSSLSession.sessionIsSetup(sessionPtr);
            if ((ret != 1) && (ret != WolfSSL.NOT_COMPILED_IN)) {
                throw new Exception(
                    "WolfSSLSession.sessionIsSetup() did not return 1: " + ret);
            }

            /* Test duplicateSession(), wraps wolfSSL_SESSION_dup() */
            sesDup = WolfSSLSession.duplicateSession(sessionPtr);
            if (sesDup == 0) {
                throw new Exception(
                    "WolfSSLSession.duplicateSession() returned 0");
            }
            if (sesDup == sessionPtr) {
                throw new Exception(
                    "WolfSSLSession.duplicateSession() returned same pointer");
            }
            WolfSSLSession.freeSession(sesDup);
            sesDup = 0;

            /* Test sessionSetTimeout() */
            ret = WolfSSLSession.sessionSetTimeout(0, 10);
            if (ret != WolfSSL.JNI_SESSION_UNAVAILABLE) {
                throw new Exception(
                    "sessionSetTimeout() with null session: " + ret);
            }
            ret = WolfSSLSession.sessionSetTimeout(sessionPtr, -1);
            if (ret != WolfSSL.BAD_FUNC_ARG) {
                throw new Exception(
                    "sessionSetTimeout() with negative timeout: " + ret);
            }
            ret = WolfSSLSession.sessionSetTimeout(sessionPtr,
                Integer.MAX_VALUE + 1L);
            if (ret != WolfSSL.BAD_FUNC_ARG) {
                throw new Exception(
                    "sessionSetTimeout() over Integer.MAX_VALUE: " + ret);
            }
            ret = WolfSSLSession.sessionSetTimeout(sessionPtr, 1234);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("sessionSetTimeout() failed: " + ret);
            }
            if (WolfSSLSession.sessionGetTimeout(0) !=
                    WolfSSL.JNI_SESSION_UNAVAILABLE) {
                throw new Exception("sessionGetTimeout() with null session");
            }
            if (WolfSSLSession.sessionGetTimeout(sessionPtr) != 1234) {
                throw new Exception(
                    "sessionSetTimeout() not applied to session: " +
                    WolfSSLSession.sessionGetTimeout(sessionPtr));
            }

            /* Test sessionSetMaxTimeout() */
            ret = WolfSSLSession.sessionSetMaxTimeout(0);
            if (ret != WolfSSL.JNI_SESSION_UNAVAILABLE) {
                throw new Exception(
                    "sessionSetMaxTimeout() with null session: " + ret);
            }
            ret = WolfSSLSession.sessionSetMaxTimeout(sessionPtr);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("sessionSetMaxTimeout() failed: " + ret);
            }
            if (WolfSSLSession.sessionGetTimeout(sessionPtr) <= 1234 ||
                WolfSSLSession.sessionGetTimeout(sessionPtr) >
                    Integer.MAX_VALUE) {
                throw new Exception(
                    "sessionSetMaxTimeout() set unexpected timeout: " +
                    WolfSSLSession.sessionGetTimeout(sessionPtr));
            }

            cliSes.shutdownSSL();
            cliSes.freeSSL();
            cliSes = null;

            /* Usable after freeSSL(), session must still resume below */
            ret = WolfSSLSession.sessionSetTimeout(sessionPtr, 600);
            if (ret != WolfSSL.SSL_SUCCESS ||
                WolfSSLSession.sessionGetTimeout(sessionPtr) != 600) {
                throw new Exception(
                    "sessionSetTimeout() after freeSSL() failed: " + ret);
            }
            ret = WolfSSLSession.sessionSetMaxTimeout(sessionPtr);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "sessionSetMaxTimeout() after freeSSL() failed: " + ret);
            }
            cliSock.close();
            cliSock = null;

            /* -------------------------------------------------------------- */
            /* Client connection #2, set session and try resumption */
            /* -------------------------------------------------------------- */
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());
            cliSes = new WolfSSLSession(cliCtx);

            ret = cliSes.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.setFd() failed, ret = " + ret);
            }

            /* Set session pointer from original connection */
            ret = cliSes.setSession(sessionPtr);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.setSession() failed: " + ret);
            }

            do {
                ret = cliSes.connect();
                err = cliSes.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("WolfSSLSession.connect() failed: " + err);
            }

            /* Get WOLFSSL_SESSION pointer, free original one first */
            WolfSSLSession.freeSession(sessionPtr);
            sessionPtr = cliSes.getSession();
            if (sessionPtr == 0) {
                throw new Exception(
                    "WolfSSLSession.getSession() failed, ptr == 0");
            }

            /* Free WOLFSSL_SESSION pointer */
            WolfSSLSession.freeSession(sessionPtr);
            sessionPtr = 0;

            /* Session should be marked as resumed */
            if (cliSes.sessionReused() == 0) {
                throw new Exception("Second connection not resumed");
            }

            cliSes.shutdownSSL();
            cliSes.freeSSL();
            cliSes = null;
            cliSock.close();
            cliSock = null;

        } catch (Exception e) {
            e.printStackTrace();
            fail();

        } finally {
            /* Free resources */
            if (sessionPtr != 0) {
                WolfSSLSession.freeSession(sessionPtr);
            }
            if (sesDup != 0) {
                WolfSSLSession.freeSession(sesDup);
            }
            if (cliSes != null) {
                cliSes.freeSSL();
            }
            if (cliSock != null) {
                try { cliSock.close(); } catch (Exception e) { }
            }
            if (srvSocket != null) {
                try { srvSocket.close(); } catch (Exception e) { }
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
            if (es != null) {
                es.shutdown();
                try {
                    es.awaitTermination(2, TimeUnit.SECONDS);
                } catch (Exception e) { }
            }
        }
    }

    /**
     * Internal method that connects a client to a server and does
     * one resumption.
     *
     * @throws Exception on error
     */
    private void runClientServerOneResumption() throws Exception {

        int ret = 0;
        int err = 0;
        long sessionPtr = 0;
        long sesDup = 0;
        Socket cliSock = null;
        WolfSSLSession cliSes = null;

        /* Create client/server WolfSSLContext objects, Server context
         * must be final since used inside inner class. */
        final WolfSSLContext srvCtx;
        WolfSSLContext cliCtx;

        /* Create ServerSocket first to get ephemeral port */
        final ServerSocket srvSocket = WolfSSLTestCommon.createServerSocket(0);

        srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
            WolfSSL.SSL_FILETYPE_PEM, cliCert,
            WolfSSL.SSLv23_ServerMethod());
        cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
            WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.SSLv23_ClientMethod());

        /* Start server, handles 1 resumption */
        try {
            ExecutorService es = Executors.newSingleThreadExecutor();
            es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;

                    try {
                        /* Loop twice to allow handle one resumption */
                        for (int i = 0; i < 2; i++) {
                            server = srvSocket.accept();
                            srvSes = new WolfSSLSession(srvCtx);

                            ret = srvSes.setFd(server);
                            if (ret != WolfSSL.SSL_SUCCESS) {
                                throw new Exception(
                                    "WolfSSLSession.setFd() failed: " + ret);
                            }

                            do {
                                ret = srvSes.accept();
                                err = srvSes.getError(ret);
                            } while (ret != WolfSSL.SSL_SUCCESS &&
                                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

                            if (ret != WolfSSL.SSL_SUCCESS) {
                                throw new Exception(
                                    "WolfSSLSession.accept() failed: " + ret);
                            }

                            srvSes.shutdownSSL();
                            srvSes.freeSSL();
                            srvSes = null;
                        }

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                    }

                    return null;
                }
            });

        } catch (Exception e) {
            e.printStackTrace();
            fail();
        }

        try {
            /* ------------------------------------------------------ */
            /* Client connection #1 */
            /* ------------------------------------------------------ */
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());

            cliSes = new WolfSSLSession(cliCtx);

            ret = cliSes.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.setFd() failed, ret = " + ret);
            }

            do {
                ret = cliSes.connect();
                err = cliSes.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("WolfSSLSession.connect() failed: " + err);
            }

            /* Get WOLFSSL_SESSION pointer */
            sessionPtr = cliSes.getSession();
            if (sessionPtr == 0) {
                throw new Exception(
                    "WolfSSLSession.getSession() failed, ptr == 0");
            }

            /* wolfSSL_SessionIsSetup() may not be available, don't
             * treat NOT_COMPILED_IN as an error */
            ret = WolfSSLSession.sessionIsSetup(sessionPtr);
            if ((ret != 1) && (ret != WolfSSL.NOT_COMPILED_IN)) {
                throw new Exception(
                    "WolfSSLSession.sessionIsSetup() did not return 1: " + ret);
            }

            /* Test duplicateSession(), wraps wolfSSL_SESSION_dup() */
            sesDup = WolfSSLSession.duplicateSession(sessionPtr);
            if (sesDup == 0) {
                throw new Exception(
                    "WolfSSLSession.duplicateSession() returned 0");
            }
            if (sesDup == sessionPtr) {
                throw new Exception(
                    "WolfSSLSession.duplicateSession() returned same pointer");
            }
            WolfSSLSession.freeSession(sesDup);
            sesDup = 0;

            cliSes.shutdownSSL();
            cliSes.freeSSL();
            cliSes = null;
            cliSock.close();
            cliSock = null;

            /* ------------------------------------------------------ */
            /* Client connection #2, set session and try resumption */
            /* ------------------------------------------------------ */
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());
            cliSes = new WolfSSLSession(cliCtx);

            ret = cliSes.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.setFd() failed, ret = " + ret);
            }

            /* Set session pointer from original connection */
            ret = cliSes.setSession(sessionPtr);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.setSession() failed: " + ret);
            }

            do {
                ret = cliSes.connect();
                err = cliSes.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("WolfSSLSession.connect() failed: " + err);
            }

            /* Get WOLFSSL_SESSION pointer, free original one first */
            WolfSSLSession.freeSession(sessionPtr);
            sessionPtr = cliSes.getSession();
            if (sessionPtr == 0) {
                throw new Exception(
                    "WolfSSLSession.getSession() failed, ptr == 0");
            }

            /* Free WOLFSSL_SESSION pointer */
            WolfSSLSession.freeSession(sessionPtr);
            sessionPtr = 0;

            /* Session should be marked as resumed */
            if (cliSes.sessionReused() == 0) {
                throw new Exception("Second connection not resumed");
            }

            cliSes.shutdownSSL();
            cliSes.freeSSL();
            cliSes = null;
            cliSock.close();
            cliSock = null;

        } catch (Exception e) {
            e.printStackTrace();
            fail();

        } finally {
            /* Free resources */
            if (sessionPtr != 0) {
                WolfSSLSession.freeSession(sessionPtr);
            }
            if (sesDup != 0) {
                WolfSSLSession.freeSession(sesDup);
            }
            if (cliSes != null) {
                cliSes.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            if (srvSocket != null) {
                srvSocket.close();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_disableByteBufferPool() throws Exception {

        synchronized (byteBufferPoolPropertyLock) {

            String originalProp = Security.getProperty(
                "wolfssl.readWriteByteBufferPool.disabled");

            try {
                /* Disable WolfSSLSession internal direct ByteBuffer pool
                 * for use with read/write() calls */
                Security.setProperty("wolfssl.readWriteByteBufferPool.disabled",
                    "true");

                runClientServerOneResumption();

            } finally {
                if (originalProp == null) {
                    originalProp = "";
                }
                /* restore system property */
                Security.setProperty("wolfssl.readWriteByteBufferPool.disabled",
                    originalProp);
            }
        }
    }

    @Test
    public void test_WolfSSLSession_byteBufferPoolSize() throws Exception {

        synchronized (byteBufferPoolPropertyLock) {

            String originalProp =
                Security.getProperty("wolfssl.readWriteByteBufferPool.size");

            try {

                /* Pool size of 0 */
                Security.setProperty("wolfssl.readWriteByteBufferPool.size",
                    "0");
                runClientServerOneResumption();

                /* Pool size of 1 */
                Security.setProperty("wolfssl.readWriteByteBufferPool.size",
                    "1");
                runClientServerOneResumption();

                /* Pool size of 100 */
                Security.setProperty("wolfssl.readWriteByteBufferPool.size",
                    "100");
                runClientServerOneResumption();

            } finally {
                if (originalProp == null) {
                    originalProp = "";
                }
                /* restore system property */
                Security.setProperty("wolfssl.readWriteByteBufferPool.size",
                    originalProp);
            }
        }
    }

    @Test
    public void test_WolfSSLSession_byteBufferPoolBufferSize() throws Exception {

        synchronized (byteBufferPoolPropertyLock) {

            String originalProp =
                Security.getProperty(
                    "wolfssl.readWriteByteBufferPool.bufferSize");

            try {

                /* Tiny buffer size of 128 bytes, lots of looping  */
                Security.setProperty(
                    "wolfssl.readWriteByteBufferPool.bufferSize", "128");
                runClientServerOneResumption();

                /* Bigger buffer size than default (17k), try 32k */
                Security.setProperty(
                    "wolfssl.readWriteByteBufferPool.bufferSize", "32768");
                runClientServerOneResumption();

                /* Bigger buffer size than default (17k), try 64k */
                Security.setProperty(
                    "wolfssl.readWriteByteBufferPool.bufferSize", "65536");
                runClientServerOneResumption();

            } finally {
                if (originalProp == null) {
                    originalProp = "";
                }
                /* restore system property */
                Security.setProperty(
                    "wolfssl.readWriteByteBufferPool.bufferSize", originalProp);
            }
        }
    }

    @Test
    public void test_WolfSSLSession_byteBufferPoolDefaults() throws Exception {

        synchronized (byteBufferPoolPropertyLock) {
            String size = "wolfssl.readWriteByteBufferPool.size";
            String bytes = "wolfssl.readWriteByteBufferPool.bufferSize";
            String oldSize = Security.getProperty(size);
            String oldBytes = Security.getProperty(bytes);
            Field max = WolfSSLSession.class.getDeclaredField("MAX_POOL_SIZE");
            Method acquire = WolfSSLSession.class.getDeclaredMethod(
                "acquireDirectBuffer", ArrayDeque.class);
            ArrayDeque<ByteBuffer> pool = new ArrayDeque<>();

            max.setAccessible(true);
            acquire.setAccessible(true);
            try {
                for (String value : new String[] { "", "invalid", "0" }) {
                    Security.setProperty(size, "1");
                    Security.setProperty(bytes, "65536");
                    new WolfSSLSession(ctx, false).freeSSL();
                    assertEquals(1, max.getInt(null));
                    ByteBuffer buf = (ByteBuffer)acquire.invoke(null, pool);
                    assertEquals(65536, buf.capacity());
                    pool.offer(buf);

                    /* New sessions must use the defaults even on a thread
                     * that has already pooled a larger buffer. */
                    Security.setProperty(size, value);
                    Security.setProperty(bytes, value);
                    new WolfSSLSession(ctx, false).freeSSL();
                    assertEquals(16, max.getInt(null));
                    buf = (ByteBuffer)acquire.invoke(null, pool);
                    assertEquals(17 * 1024, buf.capacity());
                }
            } finally {
                Security.setProperty(size, oldSize == null ? "" : oldSize);
                Security.setProperty(bytes, oldBytes == null ? "" : oldBytes);
                new WolfSSLSession(ctx, false).freeSSL();
            }
        }
    }

    /* With the ByteBuffer pool (enabled by default), read() with bad
     * arguments must be rejected before consuming application data. */
    @Test
    public void test_WolfSSLSession_readBadArgsConsumesNothing()
        throws Exception {

        final ServerSocket srvSocket = WolfSSLTestCommon.createServerSocket(0);
        final WolfSSLContext srvCtx = createAndSetupWolfSSLContext(
            srvCert, srvKey, WolfSSL.SSL_FILETYPE_PEM, cliCert,
            WolfSSL.SSLv23_ServerMethod());
        WolfSSLContext cliCtx = createAndSetupWolfSSLContext(
            cliCert, cliKey, WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.SSLv23_ClientMethod());
        final byte[] marker = "marker".getBytes();

        /* Server sends marker, then waits for the client to close */
        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> srv = es.submit(() -> {
            WolfSSLSession ss = null;
            try (Socket s = srvSocket.accept()) {
                ss = new WolfSSLSession(srvCtx);
                if (ss.setFd(s) != WolfSSL.SSL_SUCCESS) {
                    throw new Exception("server setFd() failed");
                }
                int r;
                int e;
                do {
                    r = ss.accept();
                    e = ss.getError(r);
                } while (r != WolfSSL.SSL_SUCCESS &&
                        (e == WolfSSL.SSL_ERROR_WANT_READ ||
                         e == WolfSSL.SSL_ERROR_WANT_WRITE));
                if (r != WolfSSL.SSL_SUCCESS) {
                    throw new Exception("server accept() failed: " + e);
                }
                if (ss.write(marker, marker.length, 0) != marker.length) {
                    throw new Exception("server write() failed");
                }
                ss.read(new byte[16], 16, 5000);
                return null;
            } finally {
                if (ss != null) {
                    ss.freeSSL();
                }
            }
        });

        Socket cliSock = null;
        WolfSSLSession cliSes = null;
        try {
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());
            cliSes = new WolfSSLSession(cliCtx);
            assertEquals(WolfSSL.SSL_SUCCESS, cliSes.setFd(cliSock));
            int r;
            int e;
            do {
                r = cliSes.connect();
                e = cliSes.getError(r);
            } while (r != WolfSSL.SSL_SUCCESS &&
                    (e == WolfSSL.SSL_ERROR_WANT_READ ||
                     e == WolfSSL.SSL_ERROR_WANT_WRITE));
            assertEquals("connect() failed: " + e, WolfSSL.SSL_SUCCESS, r);

            byte[] buf = new byte[64];
            assertEquals(WolfSSL.BAD_FUNC_ARG,
                cliSes.read(null, 0, buf.length, 5000));
            assertEquals(WolfSSL.BAD_FUNC_ARG,
                cliSes.read(buf, buf.length, 1, 5000));

            int n = cliSes.read(buf, buf.length, 5000);
            assertArrayEquals(marker, Arrays.copyOf(buf, Math.max(n, 0)));

            cliSes.shutdownSSL();
        } finally {
            if (cliSes != null) {
                cliSes.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            /* Let the server task finish before freeing its context */
            try {
                srv.get(10, TimeUnit.SECONDS);
            } catch (Exception ignored) {
                /* Client assertions above report any failure */
            }
            es.shutdownNow();
            srvSocket.close();
            cliCtx.free();
            srvCtx.free();
        }
    }

    /**
     * wolfSSL I/O context, is passed to I/O callbacks when called
     * by native wolfSSL.
     */
    private class MyIOCtx {
        private byte[] cliToSrv = new byte[MAX_NET_BUF_SZ];
        private byte[] srvToCli = new byte[MAX_NET_BUF_SZ];

        private int cliToSrvUsed = 0;
        private int srvToCliUsed = 0;

        private final Object cliLock = new Object();
        private final Object srvLock = new Object();

        private int insertData(byte[] dest, int destUsed,
            ByteBuffer src, int len) {

            int freeBufSpace = dest.length - destUsed;

            /* Check if buffer is full */
            if ((len > 0) && (freeBufSpace == 0)) {
                return -1;
            }

            int bytesToCopy = Math.min(len, freeBufSpace);
            if (bytesToCopy > 0) {
                src.get(dest, destUsed, bytesToCopy);
            }
            return bytesToCopy;
        }

        private int getData(byte[] src, int srcUsed,
            ByteBuffer dest, int len) {

            /* src buffer is empty */
            if ((len > 0) && (srcUsed == 0)) {
                return -1;
            }

            int bytesToCopy = Math.min(len, srcUsed);
            if (bytesToCopy > 0) {
                dest.put(src, 0, bytesToCopy);
                srcUsed -= bytesToCopy;
                /* Shift remaining data to front of buffer */
                if (srcUsed > 0) {
                    System.arraycopy(src, bytesToCopy, src, 0, srcUsed);
                }
            }
            return bytesToCopy;
        }

        public int insertCliToSrvData(ByteBuffer buf, int len) {
            synchronized (cliLock) {
                int ret = insertData(cliToSrv, cliToSrvUsed, buf, len);
                if (ret > 0) {
                    cliToSrvUsed += ret;
                }
                return ret;
            }
        }

        public int insertSrvToCliData(ByteBuffer buf, int len) {
            synchronized (srvLock) {
                int ret = insertData(srvToCli, srvToCliUsed, buf, len);
                if (ret > 0) {
                    srvToCliUsed += ret;
                }
                return ret;
            }
        }

        public int getCliToSrvData(ByteBuffer buf, int len) {
            synchronized (cliLock) {
                int ret = getData(cliToSrv, cliToSrvUsed, buf, len);
                if (ret > 0) {
                    cliToSrvUsed -= ret;
                }
                return ret;
            }
        }

        public int getSrvToCliData(ByteBuffer buf, int len) {
            synchronized (srvLock) {
                int ret = getData(srvToCli, srvToCliUsed, buf, len);
                if (ret > 0) {
                    srvToCliUsed -= ret;
                }
                return ret;
            }
        }
    }

    /* Client I/O callback using ByteBuffers */
    private class ClientByteBufferIOCallback
        implements WolfSSLByteBufferIORecvCallback,
                   WolfSSLByteBufferIOSendCallback {
        /**
         * Receive data is called when wolfSSL needs to read data from the
         * transport layer. In this case, we read data from the beginning
         * of the internal byte[] (buffer) and place it into the ByteBuffer buf.
         *
         * Return the number of bytes copied to the ByteBuffer buf, or negative
         * on error.
         */
        @Override
        public synchronized int receiveCallback(WolfSSLSession ssl,
            ByteBuffer buf, int len, Object ctx) {

            int ret;
            MyIOCtx ioCtx = (MyIOCtx) ctx;

            ret = ioCtx.getSrvToCliData(buf, len);
            if (ret == -1) {
                /* No data available, return WOLFSSL_CBIO_ERR_WANT_READ */
                ret = WolfSSL.WOLFSSL_CBIO_ERR_WANT_READ;
            }

            return ret;
        }

        /**
         * Send data is called when wolfSSL needs to write data to the
         * transport layer. In this case, we read data from the ByteBuffer
         * buf and place it into our internal byte[] (buffer).
         *
         * Return the number of bytes copied from the ByteBuffer buf, or
         * negative on error.
         */
        @Override
        public synchronized int sendCallback(
            WolfSSLSession ssl, ByteBuffer buf, int len, Object ctx) {

            int ret;
            MyIOCtx ioCtx = (MyIOCtx) ctx;

            ret = ioCtx.insertCliToSrvData(buf, len);
            if (ret == -1) {
                /* No space available, return WOLFSSL_CBIO_ERR_WANT_WRITE */
                ret = WolfSSL.WOLFSSL_CBIO_ERR_WANT_WRITE;
            }

            return ret;
        }
    }

    /* Server I/O callback using ByteBuffers */
    private class ServerByteBufferIOCallback
        implements WolfSSLByteBufferIORecvCallback,
                   WolfSSLByteBufferIOSendCallback {
        /**
         * Receive data is called when wolfSSL needs to read data from the
         * transport layer. In this case, we read data from the beginning
         * of the internal byte[] (buffer) and place it into the ByteBuffer buf.
         *
         * Return the number of bytes copied to the ByteBuffer buf, or negative
         * on error.
         */
        @Override
        public synchronized int receiveCallback(WolfSSLSession ssl,
            ByteBuffer buf, int len, Object ctx) {

            int ret;
            MyIOCtx ioCtx = (MyIOCtx) ctx;

            ret = ioCtx.getCliToSrvData(buf, len);
            if (ret == -1) {
                /* No data available, return WOLFSSL_CBIO_ERR_WANT_READ */
                ret = WolfSSL.WOLFSSL_CBIO_ERR_WANT_READ;
            }

            return ret;
        }

        /**
         * Send data is called when wolfSSL needs to write data to the
         * transport layer. In this case, we read data from the ByteBuffer
         * buf and place it into our internal byte[] (buffer).
         *
         * Return the number of bytes copied from the ByteBuffer buf, or
         * negative on error.
         */
        @Override
        public synchronized int sendCallback(
            WolfSSLSession ssl, ByteBuffer buf, int len, Object ctx) {

            int ret;
            MyIOCtx ioCtx = (MyIOCtx) ctx;

            ret = ioCtx.insertSrvToCliData(buf, len);
            if (ret == -1) {
                /* No space available, return WOLFSSL_CBIO_ERR_WANT_WRITE */
                ret = WolfSSL.WOLFSSL_CBIO_ERR_WANT_WRITE;
            }

            return ret;
        }
    }

    @Test
    public void test_WolfSSLSession_ioBuffers() throws Exception {
        int ret = 0;
        int err = 0;
        Socket cliSock = null;
        WolfSSLSession cliSes = null;
        byte[] testData = "Hello from client".getBytes();
        byte[] servAppBuffer = new byte[MAX_NET_BUF_SZ];
        byte[] cliAppBuffer = new byte[MAX_NET_BUF_SZ];
        int bytesRead = 0;

        /* Create client/server WolfSSLContext objects */
        final WolfSSLContext srvCtx;
        WolfSSLContext cliCtx;

        /* Initialize library */
        WolfSSL lib = new WolfSSL();
        assertNotNull(lib);
        /* Create ServerSocket first to get ephemeral port */
        final ServerSocket srvSocket = WolfSSLTestCommon.createServerSocket(0);

        srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
            WolfSSL.SSL_FILETYPE_PEM, cliCert,
            WolfSSL.SSLv23_ServerMethod());
        cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
            WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.SSLv23_ClientMethod());

        MyIOCtx myIOCb = new MyIOCtx();
        ClientByteBufferIOCallback cliIOCb = new ClientByteBufferIOCallback();
        ServerByteBufferIOCallback srvIOCb = new ServerByteBufferIOCallback();

        ExecutorService es = Executors.newSingleThreadExecutor();

        /* Start server */
        try {
            es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;
                    int bytesRead = 0;

                    try {
                        server = srvSocket.accept();
                        srvSes = new WolfSSLSession(srvCtx);

                        /* Set I/O callback and ctx */
                        srvSes.setIOSendByteBuffer(srvIOCb);
                        srvSes.setIORecvByteBuffer(srvIOCb);
                        srvSes.setIOWriteCtx(myIOCb);
                        srvSes.setIOReadCtx(myIOCb);

                        /* Do handshake */
                        do {
                            ret = srvSes.accept();
                            err = srvSes.getError(ret);
                        } while (ret != WolfSSL.SSL_SUCCESS &&
                               (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                err == WolfSSL.SSL_ERROR_WANT_WRITE));

                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception("Server accept failed: " + err);
                        }

                        /* Read data from client */
                        do {
                            bytesRead = srvSes.read(servAppBuffer,
                                servAppBuffer.length, 0);
                            err = srvSes.getError(bytesRead);
                        } while ((bytesRead < 0) &&
                                 (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                  err == WolfSSL.SSL_ERROR_WANT_WRITE));

                        if (bytesRead <= 0) {
                            throw new Exception(
                                "Server read failed: " + bytesRead);
                        }

                        /* Send same data back to client */
                        do {
                            ret = srvSes.write(servAppBuffer, bytesRead, 0);
                            err = srvSes.getError(ret);
                        } while ((ret < 0) &&
                                 (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                  err == WolfSSL.SSL_ERROR_WANT_WRITE));

                        if (ret != bytesRead) {
                            throw new Exception("Server write failed: " + ret);
                        }

                        srvSes.shutdownSSL();
                        srvSes.freeSSL();
                        srvSes = null;
                        server.close();
                        server = null;

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                    }

                    return null;
                }
            });

        } catch (Exception e) {
            e.printStackTrace();
            fail();
        }

        try {
            /* Client connection */
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());

            cliSes = new WolfSSLSession(cliCtx);

            /* Set I/O callback and ctx */
            cliSes.setIOSendByteBuffer(cliIOCb);
            cliSes.setIORecvByteBuffer(cliIOCb);
            cliSes.setIOWriteCtx(myIOCb);
            cliSes.setIOReadCtx(myIOCb);

            /* Do handshake */
            do {
                ret = cliSes.connect();
                err = cliSes.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("Client connect failed: " + err);
            }

            /* Send test data */
            do {
                ret = cliSes.write(testData, testData.length, 0);
                err = cliSes.getError(ret);
            } while ((ret < 0) &&
                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != testData.length) {
                throw new Exception("Client write failed: " + ret);
            }

            /* Read response */
            do {
                bytesRead = cliSes.read(cliAppBuffer, cliAppBuffer.length, 0);
                err = cliSes.getError(bytesRead);
            } while ((bytesRead < 0) &&
                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (bytesRead != testData.length) {
                throw new Exception("Client read failed: " + bytesRead);
            }

            /* Verify received data matches sent data using Java 8 compatible
             * array comparison */
            boolean arraysMatch = true;
            if (testData.length != bytesRead) {
                arraysMatch = false;
            } else {
                for (int i = 0; i < testData.length; i++) {
                    if (testData[i] != cliAppBuffer[i]) {
                        arraysMatch = false;
                        break;
                    }
                }
            }
            if (!arraysMatch) {
                throw new Exception("Received data does not match sent data");
            }

            cliSes.shutdownSSL();
            cliSes.freeSSL();
            cliSes = null;
            cliSock.close();
            cliSock = null;

        } catch (Exception e) {
            e.printStackTrace();
            fail();

        } finally {
            /* Free resources */
            if (cliSes != null) {
                cliSes.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            if (srvSocket != null) {
                srvSocket.close();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
            es.shutdown();
        }
    }

    @Test
    public void test_WolfSSLSession_readByteBuffer() throws Exception {
        int ret = 0;
        int err = 0;
        int bytesRead = 0;
        Socket cliSock = null;
        WolfSSLSession cliSes = null;
        ByteBuffer readBuffer = ByteBuffer.allocate(128);
        byte[] testData = "Hello ByteBuffer read test".getBytes();

        /* Create client/server WolfSSLContext objects */
        final WolfSSLContext srvCtx;
        WolfSSLContext cliCtx;

        /* Create ServerSocket first to get ephemeral port */
        final ServerSocket srvSocket = WolfSSLTestCommon.createServerSocket(0);

        srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
            WolfSSL.SSL_FILETYPE_PEM, cliCert,
            WolfSSL.SSLv23_ServerMethod());
        cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
            WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.SSLv23_ClientMethod());

        ExecutorService es = Executors.newSingleThreadExecutor();

        /* Start server */
        try {
            es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;

                    try {
                        server = srvSocket.accept();
                        srvSes = new WolfSSLSession(srvCtx);

                        ret = srvSes.setFd(server);
                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.setFd() failed: " + ret);
                        }

                        do {
                            ret = srvSes.accept();
                            err = srvSes.getError(ret);
                        } while (ret != WolfSSL.SSL_SUCCESS &&
                               (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                err == WolfSSL.SSL_ERROR_WANT_WRITE));

                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.accept() failed: " + ret);
                        }

                        /* Send test data to client */
                        do {
                            ret = srvSes.write(testData, testData.length, 0);
                            err = srvSes.getError(ret);
                        } while ((ret < 0) &&
                                 (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                  err == WolfSSL.SSL_ERROR_WANT_WRITE));

                        if (ret != testData.length) {
                            throw new Exception("Server write failed: " + ret);
                        }

                        srvSes.shutdownSSL();
                        srvSes.freeSSL();
                        srvSes = null;
                        server.close();
                        server = null;

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                    }

                    return null;
                }
            });

        } catch (Exception e) {
            e.printStackTrace();
            fail();
        }

        try {
            /* Client connection */
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());

            cliSes = new WolfSSLSession(cliCtx);

            ret = cliSes.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.setFd() failed, ret = " + ret);
            }

            /* Do handshake */
            do {
                ret = cliSes.connect();
                err = cliSes.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.connect() failed: " + err);
            }

            /* Test ByteBuffer read */
            int initialPosition = readBuffer.position();

            do {
                bytesRead = cliSes.read(readBuffer, testData.length, 5000);
                err = cliSes.getError(bytesRead);
            } while ((bytesRead < 0) &&
                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (bytesRead != testData.length) {
                throw new Exception(
                    "Client ByteBuffer read failed: " + bytesRead);
            }

            /* Verify ByteBuffer position was updated correctly */
            int expectedPosition = initialPosition + bytesRead;
            if (readBuffer.position() != expectedPosition) {
                throw new Exception(
                    "ByteBuffer position not updated correctly. Expected: " +
                    expectedPosition + ", Got: " + readBuffer.position());
            }

            /* Verify received data matches sent data */
            readBuffer.flip();
            byte[] receivedData = new byte[bytesRead];
            readBuffer.get(receivedData);

            if (!Arrays.equals(testData, receivedData)) {
                throw new Exception("Received data does not match sent data");
            }

            cliSes.shutdownSSL();
            cliSes.freeSSL();
            cliSes = null;
            cliSock.close();
            cliSock = null;

        } catch (Exception e) {
            e.printStackTrace();
            fail();

        } finally {
            /* Free resources */
            if (cliSes != null) {
                cliSes.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            if (srvSocket != null) {
                srvSocket.close();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
            es.shutdown();
        }
    }

    @Test
    public void test_WolfSSLSession_readWriteBoundsCheck() throws Exception {
        int ret = 0;
        int err = 0;
        Socket cliSock = null;
        WolfSSLSession cliSes = null;
        byte[] testData = "Hello from client".getBytes();

        /* Create client/server WolfSSLContext objects */
        final WolfSSLContext srvCtx;
        WolfSSLContext cliCtx;

        /* Create ServerSocket first to get ephemeral port */
        final ServerSocket srvSocket = WolfSSLTestCommon.createServerSocket(0);

        srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
            WolfSSL.SSL_FILETYPE_PEM, cliCert, WolfSSL.SSLv23_ServerMethod());
        cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
            WolfSSL.SSL_FILETYPE_PEM, caCert, WolfSSL.SSLv23_ClientMethod());

        ExecutorService es = Executors.newSingleThreadExecutor();

        /* Start server */
        try {
            es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;

                    try {
                        server = srvSocket.accept();
                        srvSes = new WolfSSLSession(srvCtx);

                        ret = srvSes.setFd(server);
                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.setFd() failed: " + ret);
                        }

                        do {
                            ret = srvSes.accept();
                            err = srvSes.getError(ret);
                        } while (ret != WolfSSL.SSL_SUCCESS &&
                               (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                err == WolfSSL.SSL_ERROR_WANT_WRITE));

                        if (ret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "WolfSSLSession.accept() failed: " + err);
                        }

                        srvSes.shutdownSSL();
                        srvSes.freeSSL();
                        srvSes = null;
                        server.close();
                        server = null;

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                    }

                    return null;
                }
            });

        } catch (Exception e) {
            e.printStackTrace();
            fail();
        }

        synchronized (byteBufferPoolPropertyLock) {

            /* Disable ByteBuffer pool so native byte[] path is used */
            String originalProp = Security.getProperty(
                "wolfssl.readWriteByteBufferPool.disabled");
            Security.setProperty(
                "wolfssl.readWriteByteBufferPool.disabled", "true");

            try {
                /* Client connection */
                cliSock = new Socket(InetAddress.getLoopbackAddress(),
                    srvSocket.getLocalPort());

                cliSes = new WolfSSLSession(cliCtx);

                ret = cliSes.setFd(cliSock);
                if (ret != WolfSSL.SSL_SUCCESS) {
                    throw new Exception(
                        "WolfSSLSession.setFd() failed, ret = " + ret);
                }

                /* Do handshake */
                do {
                    ret = cliSes.connect();
                    err = cliSes.getError(ret);
                } while (ret != WolfSSL.SSL_SUCCESS &&
                       (err == WolfSSL.SSL_ERROR_WANT_READ ||
                        err == WolfSSL.SSL_ERROR_WANT_WRITE));

                if (ret != WolfSSL.SSL_SUCCESS) {
                    throw new Exception(
                        "WolfSSLSession.connect() failed: " + err);
                }

                /* Test write with offset + length > array length.
                 * Array is 17 bytes, offset=5 length=100 should be rejected */
                ret = cliSes.write(testData, 5, 100, 0);
                if (ret >= 0) {
                    throw new Exception("write() with out-of-bounds offset/" +
                        "length should have failed but got: " + ret);
                }

                /* Test read with offset + length > array length */
                byte[] readBuf = new byte[10];
                ret = cliSes.read(readBuf, 5, 100, 0);
                if (ret >= 0) {
                    throw new Exception("read() with out-of-bounds offset/" +
                        "length should have failed but got: " + ret);
                }

                cliSes.shutdownSSL();
                cliSes.freeSSL();
                cliSes = null;
                cliSock.close();
                cliSock = null;

            } catch (Exception e) {
                e.printStackTrace();
                fail();

            } finally {
                /* Restore original property */
                if (originalProp == null) {
                    originalProp = "";
                }
                Security.setProperty(
                    "wolfssl.readWriteByteBufferPool.disabled", originalProp);

                /* Free resources */
                if (cliSes != null) {
                    cliSes.freeSSL();
                }
                if (cliSock != null) {
                    cliSock.close();
                }
                if (srvSocket != null) {
                    srvSocket.close();
                }
                if (srvCtx != null) {
                    srvCtx.free();
                }
                es.shutdown();
            }
        }
    }

    /* With ByteBuffer pool, a write() whose first chunk is in range but length
     * runs past the array must be rejected before sending. */
    @Test
    public void test_WolfSSLSession_writeOutOfBoundsSendsNothing()
        throws Exception {

        final ServerSocket srvSocket = WolfSSLTestCommon.createServerSocket(0);
        final WolfSSLContext srvCtx = createAndSetupWolfSSLContext(
            srvCert, srvKey, WolfSSL.SSL_FILETYPE_PEM, cliCert,
            WolfSSL.SSLv23_ServerMethod());
        WolfSSLContext cliCtx = createAndSetupWolfSSLContext(
            cliCert, cliKey, WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.SSLv23_ClientMethod());
        final byte[] marker = "marker".getBytes();

        /* Server returns the first application data it receives */
        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<byte[]> srv = es.submit(() -> {
            WolfSSLSession ss = null;
            try (Socket s = srvSocket.accept()) {
                ss = new WolfSSLSession(srvCtx);
                if (ss.setFd(s) != WolfSSL.SSL_SUCCESS) {
                    throw new Exception("server setFd() failed");
                }
                int r;
                int e;
                do {
                    r = ss.accept();
                    e = ss.getError(r);
                } while (r != WolfSSL.SSL_SUCCESS &&
                        (e == WolfSSL.SSL_ERROR_WANT_READ ||
                         e == WolfSSL.SSL_ERROR_WANT_WRITE));
                if (r != WolfSSL.SSL_SUCCESS) {
                    throw new Exception("server accept() failed: " + e);
                }
                byte[] buf = new byte[64];
                int n = ss.read(buf, buf.length, 5000);
                ss.shutdownSSL();
                return Arrays.copyOf(buf, Math.max(n, 0));
            } finally {
                if (ss != null) {
                    ss.freeSSL();
                }
            }
        });

        Socket cliSock = null;
        WolfSSLSession cliSes = null;
        try {
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());
            cliSes = newSessionWithPool(cliCtx, true);
            assertEquals(WolfSSL.SSL_SUCCESS, cliSes.setFd(cliSock));
            int r;
            int e;
            do {
                r = cliSes.connect();
                e = cliSes.getError(r);
            } while (r != WolfSSL.SSL_SUCCESS &&
                    (e == WolfSSL.SSL_ERROR_WANT_READ ||
                     e == WolfSSL.SSL_ERROR_WANT_WRITE));
            assertEquals("connect() failed: " + e, WolfSSL.SSL_SUCCESS, r);

            /* First 16k chunk is within the array, the rest is not */
            byte[] big = new byte[20000];
            assertEquals(WolfSSL.BAD_FUNC_ARG, cliSes.write(big, 0, 40000, 0));

            assertEquals(marker.length, cliSes.write(marker, marker.length, 0));
            assertArrayEquals(marker, srv.get(10, TimeUnit.SECONDS));

            cliSes.shutdownSSL();
        } finally {
            if (cliSes != null) {
                cliSes.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            /* Let the server task finish before freeing its context */
            try {
                srv.get(10, TimeUnit.SECONDS);
            } catch (Exception ignored) {
                /* Result checked above, do not mask an earlier failure */
            }
            es.shutdownNow();
            srvSocket.close();
            cliCtx.free();
            srvCtx.free();
        }
    }

    /* write() returns BAD_FUNC_ARG for bad arguments before any I/O, with
     * the ByteBuffer pool enabled or disabled. */
    @Test
    public void test_WolfSSLSession_writeBadArgs() throws Exception {

        WolfSSLContext ctx = createAndSetupWolfSSLContext(
            cliCert, cliKey, WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.SSLv23_ClientMethod());
        byte[] buf = new byte[16];

        try {
            for (boolean pool : new boolean[] { true, false }) {
                WolfSSLSession ses = newSessionWithPool(ctx, pool);
                try {
                    assertEquals(WolfSSL.BAD_FUNC_ARG,
                        ses.write(null, 0, 1, 0));
                    assertEquals(WolfSSL.BAD_FUNC_ARG,
                        ses.write(buf, -1, 1, 0));
                    assertEquals(WolfSSL.BAD_FUNC_ARG,
                        ses.write(buf, 0, -1, 0));
                    assertEquals(WolfSSL.BAD_FUNC_ARG,
                        ses.write(buf, buf.length + 1, 0, 0));
                    assertEquals(WolfSSL.BAD_FUNC_ARG,
                        ses.write(buf, 1, buf.length, 0));
                    /* Zero-length write at the end of the array is valid */
                    assertEquals(0, ses.write(buf, buf.length, 0, 0));
                } finally {
                    ses.freeSSL();
                }
            }
        } finally {
            ctx.free();
        }
    }

    /* Create a WolfSSLSession with the read/write ByteBuffer pool enabled or
     * disabled, restoring the Security property afterward. */
    private WolfSSLSession newSessionWithPool(WolfSSLContext ctx,
        boolean enabled) throws WolfSSLException {

        synchronized (byteBufferPoolPropertyLock) {
            String origProp = Security.getProperty(
                "wolfssl.readWriteByteBufferPool.disabled");
            Security.setProperty("wolfssl.readWriteByteBufferPool.disabled",
                enabled ? "false" : "true");
            try {
                return new WolfSSLSession(ctx);
            } finally {
                Security.setProperty(
                    "wolfssl.readWriteByteBufferPool.disabled",
                    (origProp == null) ? "" : origProp);
            }
        }
    }

    @Test
    public void test_WolfSSLSession_sessionToDerFromDer() throws Exception {

        int ret = 0;
        int err = 0;
        long deserializedSessionPtr = 0;
        Socket cliSock = null;
        WolfSSLSession cliSes = null;
        byte[] serializedSession = null;

        /* Create client/server WolfSSLContext objects, Server context
         * must be final since used inside inner class. */
        final WolfSSLContext srvCtx;
        WolfSSLContext cliCtx;

        /* Create ServerSocket first to get ephemeral port */
        final ServerSocket srvSocket = WolfSSLTestCommon.createServerSocket(0);

        srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
            WolfSSL.SSL_FILETYPE_PEM, cliCert,
            WolfSSL.SSLv23_ServerMethod());
        cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
            WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.SSLv23_ClientMethod());

        /* Start server, handles 2 connections */
        try {
            ExecutorService es = Executors.newSingleThreadExecutor();
            es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int ret;
                    int err;
                    Socket server = null;
                    WolfSSLSession srvSes = null;

                    try {
                        /* Loop twice to handle one resumption */
                        for (int i = 0; i < 2; i++) {
                            server = srvSocket.accept();
                            srvSes = new WolfSSLSession(srvCtx);

                            ret = srvSes.setFd(server);
                            if (ret != WolfSSL.SSL_SUCCESS) {
                                throw new Exception(
                                    "WolfSSLSession.setFd() failed: " + ret);
                            }

                            do {
                                ret = srvSes.accept();
                                err = srvSes.getError(ret);
                            } while (ret != WolfSSL.SSL_SUCCESS &&
                                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

                            if (ret != WolfSSL.SSL_SUCCESS) {
                                throw new Exception(
                                    "WolfSSLSession.accept() failed: " + ret);
                            }

                            srvSes.shutdownSSL();
                            srvSes.freeSSL();
                            srvSes = null;
                        }

                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                    }

                    return null;
                }
            });

        } catch (Exception e) {
            e.printStackTrace();
            fail();
        }

        try {
            /* -------------------------------------------------------------- */
            /* Client connection #1 - get session and serialize it */
            /* -------------------------------------------------------------- */
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());

            cliSes = new WolfSSLSession(cliCtx);

            ret = cliSes.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.setFd() failed, ret = " + ret);
            }

            do {
                ret = cliSes.connect();
                err = cliSes.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("WolfSSLSession.connect() failed: " + err);
            }

            /* Convert session to DER format */
            serializedSession = cliSes.sessionToDer();
            /* null return indicates feature not compiled in, skip test */
            Assume.assumeNotNull(serializedSession);

            if (serializedSession.length == 0) {
                throw new Exception("DER session has zero length");
            }

            cliSes.shutdownSSL();
            cliSes.freeSSL();
            cliSes = null;
            cliSock.close();
            cliSock = null;

            /* -------------------------------------------------------------- */
            /* Client connection #2 - deserialize session and resume */
            /* -------------------------------------------------------------- */
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());
            cliSes = new WolfSSLSession(cliCtx);

            ret = cliSes.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.setFd() failed, ret = " + ret);
            }

            /* Create session from DER format */
            deserializedSessionPtr = cliSes.sessionFromDer(serializedSession);
            if (deserializedSessionPtr == 0) {
                throw new Exception(
                    "WolfSSLSession.sessionFromDer() returned null pointer");
            }

            /* Set the DER-created session for resumption */
            ret = cliSes.setSession(deserializedSessionPtr);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception(
                    "WolfSSLSession.setSession() failed: " + ret);
            }

            /* Now connect - this should result in session resumption */
            do {
                ret = cliSes.connect();
                err = cliSes.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                   (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("WolfSSLSession.connect() failed: " + err);
            }

            /* Check if session was resumed */
            if (cliSes.sessionReused() == 0) {
                throw new Exception("Session was not resumed");
            }

            cliSes.shutdownSSL();
            cliSes.freeSSL();
            cliSes = null;
            cliSock.close();
            cliSock = null;

        } catch (Exception e) {
            e.printStackTrace();
            fail();

        } finally {
            if (deserializedSessionPtr != 0) {
                WolfSSLSession.freeSession(deserializedSessionPtr);
            }
            if (cliSes != null) {
                cliSes.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            if (srvSocket != null) {
                srvSocket.close();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_dtlsCidMaxSize()
        throws WolfSSLJNIException {

        /* This is a static method, should work even without wolfSSL compiled
         * with DTLS CID support - may return NOT_COMPILED_IN */
        int maxSize = WolfSSLSession.dtlsCidMaxSize();

        /* Expected to be positive value if DTLS CID is compiled in,
         * or NOT_COMPILED_IN (-173) if not compiled in */
        assertTrue("dtlsCidMaxSize() should return positive value or " +
                   "NOT_COMPILED_IN",
                   maxSize > 0 || maxSize == WolfSSL.NOT_COMPILED_IN);
    }

    @Test
    public void test_WolfSSLSession_dtlsCidParse()
        throws WolfSSLJNIException {

        /* Test with null message - should return null */
        byte[] result = WolfSSLSession.dtlsCidParse(null, 0);
        assertNull("dtlsCidParse() with null msg should return null", result);

        /* Test with invalid cidSize - should return null */
        byte[] testMsg = new byte[10];
        result = WolfSSLSession.dtlsCidParse(testMsg, -1);
        assertNull("dtlsCidParse() with negative cidSize should return null",
                   result);

        /* Test with valid parameters (may return null if DTLS CID not
         * compiled in or message doesn't contain valid CID) */
        result = WolfSSLSession.dtlsCidParse(testMsg, 5);
        /* Result can be null if not compiled in or no valid CID found */
    }

    /* dtlsSetPeer() with an unresolved InetSocketAddress must fail cleanly.
     * getAddress() returns null there, so the native code must not invoke
     * InetAddress methods on a null object reference. */
    @Test
    public void test_WolfSSLSession_dtlsSetPeerUnresolved()
        throws WolfSSLJNIException, WolfSSLException {

        long method = dtlsClientMethodOrZero();
        Assume.assumeTrue(method != 0);

        WolfSSLContext dtlsCtx = null;
        WolfSSLSession sess = null;
        try {
            dtlsCtx = new WolfSSLContext(method);
            sess = new WolfSSLSession(dtlsCtx);

            InetSocketAddress unresolved =
                InetSocketAddress.createUnresolved("host.invalid", 11111);
            assertEquals("unresolved peer address must fail",
                WolfSSL.SSL_FAILURE, sess.dtlsSetPeer(unresolved));
        } finally {
            if (sess != null) {
                sess.freeSSL();
            }
            if (dtlsCtx != null) {
                dtlsCtx.free();
            }
        }
    }

    /* Returns a DTLS client method pointer, or 0 if DTLS is unavailable. */
    private long dtlsClientMethodOrZero() {

        String[] protocols = WolfSSL.getProtocols();
        String dtlsProto = null;

        for (String p : protocols) {
            if (p.startsWith("DTLS")) {
                dtlsProto = p;
                break;
            }
        }

        if (dtlsProto == null) {
            return 0;
        }

        if (dtlsProto.equals("DTLSv1.3")) {
            return WolfSSL.DTLSv1_3_ClientMethod();
        }

        if (dtlsProto.equals("DTLSv1.2")) {
            return WolfSSL.DTLSv1_2_ClientMethod();
        }

        return WolfSSL.DTLSv1_ClientMethod();
    }

    /* IPv4 DTLS peer round-trips through dtlsSetPeer()/dtlsGetPeer(). */
    @Test
    public void test_WolfSSLSession_dtlsSetGetPeerIPv4()
        throws WolfSSLJNIException, WolfSSLException, UnknownHostException {

        long method = dtlsClientMethodOrZero();
        Assume.assumeTrue(method != 0);

        WolfSSLContext dtlsCtx = null;
        WolfSSLSession sess = null;
        try {
            dtlsCtx = new WolfSSLContext(method);
            sess = new WolfSSLSession(dtlsCtx);

            assertEquals(WolfSSL.SSL_SUCCESS,
                sess.dtlsSetPeer(new InetSocketAddress("127.0.0.1", 11111)));
            InetSocketAddress peer = sess.dtlsGetPeer();
            assertNotNull(peer);
            assertEquals("127.0.0.1", peer.getAddress().getHostAddress());
            assertEquals(11111, peer.getPort());

            /* Set the IPv4 wildcard from an explicit Inet4Address. The
             * returned wildcard follows the platform default (:: on Android),
             * so only check that it is any-local with the port kept. */
            InetAddress any4 = InetAddress.getByAddress(
                new byte[] {0, 0, 0, 0});
            assertEquals(WolfSSL.SSL_SUCCESS, sess.dtlsSetPeer(
                new InetSocketAddress(any4, 22222)));
            InetSocketAddress wild = sess.dtlsGetPeer();
            assertNotNull(wild);
            assertTrue(wild.getAddress().isAnyLocalAddress());
            assertEquals(22222, wild.getPort());
        } finally {
            if (sess != null) {
                sess.freeSSL();
            }
            if (dtlsCtx != null) {
                dtlsCtx.free();
            }
        }
    }

    /* IPv6 wildcard (::) is accepted on every build, mapped to the IPv4
     * wildcard when native wolfSSL lacks IPv6. Other IPv6 peers return
     * NOT_COMPILED_IN on those builds. */
    @Test
    public void test_WolfSSLSession_dtlsSetPeerIPv6AnyBuild()
        throws WolfSSLJNIException, WolfSSLException, UnknownHostException {

        long method = dtlsClientMethodOrZero();
        Assume.assumeTrue(method != 0);

        WolfSSLContext dtlsCtx = null;
        WolfSSLSession sess = null;
        try {
            dtlsCtx = new WolfSSLContext(method);
            sess = new WolfSSLSession(dtlsCtx);

            assertEquals(WolfSSL.SSL_SUCCESS, sess.dtlsSetPeer(
                new InetSocketAddress(InetAddress.getByName("::"), 33333)));
            InetSocketAddress wild = sess.dtlsGetPeer();
            assertNotNull(wild);
            assertTrue(wild.getAddress().isAnyLocalAddress());
            assertEquals(33333, wild.getPort());

            int ret = sess.dtlsSetPeer(new InetSocketAddress("::1", 22222));
            assertTrue("dtlsSetPeer(::1) returned " + ret,
                ret == WolfSSL.SSL_SUCCESS || ret == WolfSSL.NOT_COMPILED_IN);
        } finally {
            if (sess != null) {
                sess.freeSSL();
            }
            if (dtlsCtx != null) {
                dtlsCtx.free();
            }
        }
    }

    /* IPv6 DTLS peer round-trips when native wolfSSL supports IPv6.
     * dtlsSetPeer() returns NOT_COMPILED_IN on builds without it, so skip
     * there. */
    @Test
    public void test_WolfSSLSession_dtlsSetGetPeerIPv6()
        throws WolfSSLJNIException, WolfSSLException {

        long method = dtlsClientMethodOrZero();
        Assume.assumeTrue(method != 0);

        WolfSSLContext dtlsCtx = null;
        WolfSSLSession sess = null;
        try {
            dtlsCtx = new WolfSSLContext(method);
            sess = new WolfSSLSession(dtlsCtx);

            int ret = sess.dtlsSetPeer(new InetSocketAddress("::1", 22222));
            Assume.assumeTrue("wolfSSL built without IPv6",
                ret != WolfSSL.NOT_COMPILED_IN);
            assertEquals(WolfSSL.SSL_SUCCESS, ret);

            InetSocketAddress peer = sess.dtlsGetPeer();
            assertNotNull(peer);
            assertTrue(peer.getAddress() instanceof java.net.Inet6Address);
            assertEquals(22222, peer.getPort());

            /* IPv6 wildcard (::) must be detected as IPv6, not IPv4 0.0.0.0,
             * even though it is an "any local" address. */
            assertEquals(WolfSSL.SSL_SUCCESS,
                sess.dtlsSetPeer(new InetSocketAddress("::", 33333)));
            InetSocketAddress wild = sess.dtlsGetPeer();
            assertNotNull(wild);
            assertTrue(wild.getAddress() instanceof java.net.Inet6Address);
            assertEquals(33333, wild.getPort());

            /* Scoped (link-local) address round-trips: "%zone" is stripped on
             * the way in and the scope ID is restored on the way out. */
            assertEquals(WolfSSL.SSL_SUCCESS,
                sess.dtlsSetPeer(new InetSocketAddress("fe80::1%1", 44444)));
            InetSocketAddress scoped = sess.dtlsGetPeer();
            assertNotNull(scoped);
            assertTrue(scoped.getAddress() instanceof java.net.Inet6Address);
            assertEquals(1,
                ((java.net.Inet6Address)scoped.getAddress()).getScopeId());
            assertEquals(44444, scoped.getPort());

        } finally {
            if (sess != null) {
                sess.freeSSL();
            }
            if (dtlsCtx != null) {
                dtlsCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_dtlsCidFunctions()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLContext dtlsCtx = null;
        WolfSSLSession sess = null;
        int ret;

        /* Skip if DTLS not supported */
        String[] protocols = WolfSSL.getProtocols();
        boolean dtlsSupported = false;
        for (String protocol : protocols) {
            if (protocol.equals("DTLSv1.3")) {
                dtlsSupported = true;
                break;
            }
        }
        Assume.assumeTrue(dtlsSupported);

        try {
            /* Create DTLS context for CID testing */
            dtlsCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ClientMethod());
            sess = new WolfSSLSession(dtlsCtx);

            /* Test dtlsCidUse() - may return NOT_COMPILED_IN if DTLS CID
             * not compiled into native wolfSSL */
            ret = sess.dtlsCidUse();
            assertTrue("dtlsCidUse() should return success or NOT_COMPILED_IN",
                       ret == WolfSSL.SSL_SUCCESS ||
                       ret == WolfSSL.NOT_COMPILED_IN);

            /* Test dtlsCidIsEnabled() */
            ret = sess.dtlsCidIsEnabled();
            assertTrue("dtlsCidIsEnabled() should return 0, 1, or " +
                       "NOT_COMPILED_IN",
                       ret == 0 || ret == 1 || ret == WolfSSL.NOT_COMPILED_IN);

            /* Test dtlsCidSet() with null array - should return BAD_FUNC_ARG */
            ret = sess.dtlsCidSet(null);
            assertEquals("dtlsCidSet() with null should return BAD_FUNC_ARG",
                         WolfSSL.BAD_FUNC_ARG, ret);

            /* Test dtlsCidSet() with valid CID */
            byte[] testCid = new byte[]{0x01, 0x02, 0x03, 0x04};
            ret = sess.dtlsCidSet(testCid);
            assertTrue("dtlsCidSet() should return success or error code",
                       ret == WolfSSL.SSL_SUCCESS || ret < 0);

            /* Test size getter functions */
            int rxSize = sess.dtlsCidGetRxSize();
            assertTrue("dtlsCidGetRxSize() should return size or " +
                       "NOT_COMPILED_IN",
                       rxSize >= 0 || rxSize == WolfSSL.NOT_COMPILED_IN);

            int txSize = sess.dtlsCidGetTxSize();
            assertTrue("dtlsCidGetTxSize() should return size or " +
                       "NOT_COMPILED_IN",
                       txSize >= 0 || txSize == WolfSSL.NOT_COMPILED_IN);

            /* Test CID getter functions - may return null if not set
             * or not compiled in */
            byte[] rxCid = sess.dtlsCidGetRx();
            /* rxCid can be null if not set or not compiled in */

            byte[] rxCid0 = sess.dtlsCidGet0Rx();
            /* rxCid0 can be null if not set or not compiled in */

            byte[] txCid = sess.dtlsCidGetTx();
            /* txCid can be null if not set or not compiled in */

            byte[] txCid0 = sess.dtlsCidGet0Tx();
            /* txCid0 can be null if not set or not compiled in */

            /* If we got valid CIDs, they should have expected lengths */
            if (rxCid != null && rxSize > 0) {
                assertEquals("RX CID length should match reported size",
                             rxSize, rxCid.length);
            }

            if (txCid != null && txSize > 0) {
                assertEquals("TX CID length should match reported size",
                             txSize, txCid.length);
            }

        } catch (WolfSSLException we) {
            /* Some methods may throw exceptions if DTLS CID not supported
             * or session not properly configured */

        } finally {
            if (sess != null) {
                sess.freeSSL();
            }
            if (dtlsCtx != null) {
                dtlsCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_dtlsCidClientServer()
        throws WolfSSLJNIException, WolfSSLException {

        /* Skip if DTLSv1.3 not supported - CID requires DTLSv1.3 */
        String[] protocols = WolfSSL.getProtocols();
        boolean dtls13Supported = false;
        for (String protocol : protocols) {
            if (protocol.equals("DTLSv1.3")) {
                dtls13Supported = true;
                break;
            }
        }
        Assume.assumeTrue(dtls13Supported);

        WolfSSLContext serverCtx = null;
        WolfSSLContext clientCtx = null;
        WolfSSLSession server = null;
        WolfSSLSession client = null;

        try {
            /* Create DTLSv1.3 contexts (CID requires DTLSv1.3) */
            serverCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ServerMethod());
            clientCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ClientMethod());

            /* Load server certificate and key */
            serverCtx.useCertificateFile(cliCert, WolfSSL.SSL_FILETYPE_PEM);
            serverCtx.usePrivateKeyFile(cliKey, WolfSSL.SSL_FILETYPE_PEM);

            /* Load client certificate verification */
            clientCtx.loadVerifyLocations(caCert, null);

            /* Create SSL sessions */
            server = new WolfSSLSession(serverCtx);
            client = new WolfSSLSession(clientCtx);

            /* Test basic CID functionality without connection first */

            /* Test dtlsCidUse() - may return NOT_COMPILED_IN */
            int ret = server.dtlsCidUse();
            Assume.assumeTrue(ret != WolfSSL.NOT_COMPILED_IN);
            assertTrue("Server dtlsCidUse() should succeed",
                       ret == WolfSSL.SSL_SUCCESS);

            ret = client.dtlsCidUse();
            assertTrue("Client dtlsCidUse() should succeed",
                       ret == WolfSSL.SSL_SUCCESS);

            /* Test dtlsCidIsEnabled() */
            ret = server.dtlsCidIsEnabled();
            assertTrue("Server CID should be enabled", ret == 1);

            ret = client.dtlsCidIsEnabled();
            assertTrue("Client CID should be enabled", ret == 1);

            /* Set Connection IDs */
            byte[] serverCid = {0x01, 0x02, 0x03, 0x04, 0x05};
            byte[] clientCid = {0x06, 0x07, 0x08, 0x09, 0x0A};

            ret = server.dtlsCidSet(serverCid);
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            ret = client.dtlsCidSet(clientCid);
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            /* Verify RX CID sizes (what we set) */
            int serverRxSize = server.dtlsCidGetRxSize();
            int clientRxSize = client.dtlsCidGetRxSize();

            assertTrue("Server RX CID size should match set CID length",
                       serverRxSize == serverCid.length);
            assertTrue("Client RX CID size should match set CID length",
                       clientRxSize == clientCid.length);

            /* Get and verify RX CIDs (what we set) */
            byte[] serverRxCid = server.dtlsCidGetRx();
            byte[] clientRxCid = client.dtlsCidGetRx();

            assertNotNull("Server RX CID should not be null", serverRxCid);
            assertNotNull("Client RX CID should not be null", clientRxCid);

            assertArrayEquals("Server RX CID should match set CID",
                              serverCid, serverRxCid);
            assertArrayEquals("Client RX CID should match set CID",
                              clientCid, clientRxCid);

            /* Test get0 versions (direct reference) for RX CIDs */
            byte[] serverRxCid0 = server.dtlsCidGet0Rx();
            byte[] clientRxCid0 = client.dtlsCidGet0Rx();

            assertNotNull("Server RX CID0 should not be null", serverRxCid0);
            assertNotNull("Client RX CID0 should not be null", clientRxCid0);

            assertArrayEquals("Server RX CID0 should match set CID",
                              serverCid, serverRxCid0);
            assertArrayEquals("Client RX CID0 should match set CID",
                              clientCid, clientRxCid0);

            /* TX CIDs should be 0/null since no handshake occurred */
            int serverTxSize = server.dtlsCidGetTxSize();
            int clientTxSize = client.dtlsCidGetTxSize();
            assertTrue("Server TX CID size should be 0 (no handshake)",
                       serverTxSize == 0);
            assertTrue("Client TX CID size should be 0 (no handshake)",
                       clientTxSize == 0);

        } catch (Exception e) {
            throw e;

        } finally {
            if (server != null) {
                server.freeSSL();
            }
            if (client != null) {
                client.freeSSL();
            }
            if (serverCtx != null) {
                serverCtx.free();
            }
            if (clientCtx != null) {
                clientCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_dtlsCidDataExchange()
        throws WolfSSLJNIException, WolfSSLException {

        /* Skip if DTLSv1.3 not supported - CID requires DTLSv1.3 */
        String[] protocols = WolfSSL.getProtocols();
        boolean dtls13Supported = false;
        for (String protocol : protocols) {
            if (protocol.equals("DTLSv1.3")) {
                dtls13Supported = true;
                break;
            }
        }
        Assume.assumeTrue(dtls13Supported);

        WolfSSLContext serverCtx = null;
        WolfSSLContext clientCtx = null;
        WolfSSLSession server = null;
        WolfSSLSession client = null;

        try {
            /* Create DTLSv1.3 contexts (CID requires DTLSv1.3) */
            serverCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ServerMethod());
            clientCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ClientMethod());

            /* Load certificates */
            serverCtx.useCertificateFile(cliCert, WolfSSL.SSL_FILETYPE_PEM);
            serverCtx.usePrivateKeyFile(cliKey, WolfSSL.SSL_FILETYPE_PEM);
            clientCtx.loadVerifyLocations(caCert, null);

            /* Create sessions */
            server = new WolfSSLSession(serverCtx);
            client = new WolfSSLSession(clientCtx);

            /* Enable CID on both sides */
            int ret = server.dtlsCidUse();
            Assume.assumeTrue(ret != WolfSSL.NOT_COMPILED_IN);

            ret = client.dtlsCidUse();
            assertTrue("Client CID enable should succeed",
                       ret == WolfSSL.SSL_SUCCESS);

            /* Set different CIDs for each direction */
            byte[] serverToClientCid = {0x11, 0x22, 0x33, 0x44};
            byte[] clientToServerCid = {0x55, 0x66, 0x77, (byte)0x88};

            ret = server.dtlsCidSet(serverToClientCid);
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            ret = client.dtlsCidSet(clientToServerCid);
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            /* Verify bidirectional CID setup (RX side) */
            byte[] serverRx = server.dtlsCidGetRx();
            byte[] clientRx = client.dtlsCidGetRx();

            if (serverRx == null || clientRx == null) {
                return;
            }

            assertArrayEquals("Server should expect server-to-client CID",
                              serverToClientCid, serverRx);
            assertArrayEquals("Client should expect client-to-server CID",
                              clientToServerCid, clientRx);

            /* Test CID size limits */
            int maxCidSize = WolfSSLSession.dtlsCidMaxSize();
            if (maxCidSize > 0) {
                assertTrue("Server RX CID should be within max size",
                           serverRx.length <= maxCidSize);
                assertTrue("Client RX CID should be within max size",
                           clientRx.length <= maxCidSize);
            }

            /* Test parsing functionality with mock DTLS message */
            byte[] mockDtlsMsg = new byte[]{
                /* DTLS header simulation - not a real DTLS message */
                0x16, (byte)0xfe, (byte)0xfd, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x10, 0x11, 0x22, 0x33,
                0x44 /* Mock CID data at end */
            };

            byte[] parsedCid = WolfSSLSession.dtlsCidParse(mockDtlsMsg, 4);
            /* parsedCid may be null - depends on DTLS message format */
            /* This tests the API works, actual parsing depends on wolfSSL */

        } catch (Exception e) {
            throw e;

        } finally {
            if (server != null) {
                server.freeSSL();
            }
            if (client != null) {
                client.freeSSL();
            }
            if (serverCtx != null) {
                serverCtx.free();
            }
            if (clientCtx != null) {
                clientCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_dtlsCidConnectionMigration()
        throws WolfSSLJNIException, WolfSSLException {

        /* Skip if DTLSv1.3 not supported - CID requires DTLSv1.3 */
        String[] protocols = WolfSSL.getProtocols();
        boolean dtls13Supported = false;
        for (String protocol : protocols) {
            if (protocol.equals("DTLSv1.3")) {
                dtls13Supported = true;
                break;
            }
        }
        Assume.assumeTrue(dtls13Supported);

        WolfSSLContext serverCtx = null;
        WolfSSLSession server1 = null;
        WolfSSLSession server2 = null;

        try {
            /* Create DTLSv1.3 server context (CID requires DTLSv1.3) */
            serverCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ServerMethod());

            serverCtx.useCertificateFile(cliCert, WolfSSL.SSL_FILETYPE_PEM);
            serverCtx.usePrivateKeyFile(cliKey, WolfSSL.SSL_FILETYPE_PEM);

            /* Create two server sessions to simulate connection migration */
            server1 = new WolfSSLSession(serverCtx);
            server2 = new WolfSSLSession(serverCtx);

            /* Enable CID on both sessions */
            int ret1 = server1.dtlsCidUse();
            Assume.assumeTrue(ret1 != WolfSSL.NOT_COMPILED_IN);

            int ret2 = server2.dtlsCidUse();
            assertTrue("Both servers should enable CID successfully",
                       ret1 == WolfSSL.SSL_SUCCESS &&
                       ret2 == WolfSSL.SSL_SUCCESS);

            /* Set same CID on both sessions (simulating connection
             * migration) */
            byte[] migrationCid = {(byte)0xAA, (byte)0xBB, (byte)0xCC,
                                   (byte)0xDD, (byte)0xEE, (byte)0xFF};

            ret1 = server1.dtlsCidSet(migrationCid);
            ret2 = server2.dtlsCidSet(migrationCid);

            if (ret1 != WolfSSL.SSL_SUCCESS || ret2 != WolfSSL.SSL_SUCCESS) {
                return;
            }

            /* Verify both sessions have the same RX CID */
            byte[] server1Rx = server1.dtlsCidGetRx();
            byte[] server2Rx = server2.dtlsCidGetRx();

            if (server1Rx == null || server2Rx == null) {
                return;
            }

            assertArrayEquals("Both servers should have same RX CID",
                              server1Rx, server2Rx);
            assertArrayEquals("RX CID should match original migration CID",
                              migrationCid, server1Rx);

            /* Test RX CID size consistency across sessions */
            int size1 = server1.dtlsCidGetRxSize();
            int size2 = server2.dtlsCidGetRxSize();

            assertEquals("Both sessions should report same RX CID size",
                         size1, size2);
            assertEquals("RX CID size should match set CID length",
                         migrationCid.length, size1);

            /* Test direct reference consistency for RX CIDs */
            byte[] server1Rx0 = server1.dtlsCidGet0Rx();
            byte[] server2Rx0 = server2.dtlsCidGet0Rx();

            assertArrayEquals("Direct reference RX CIDs should match",
                              server1Rx0, server2Rx0);

            /* TX CID sizes should be 0 (no handshake occurred) */
            int txSize1 = server1.dtlsCidGetTxSize();
            int txSize2 = server2.dtlsCidGetTxSize();

            /* TX size should be 0 (no peer CID negotiated yet) */
            assertTrue("TX CID size should be 0 without handshake",
                       txSize1 == 0 && txSize2 == 0);

        } catch (Exception e) {
            throw e;

        } finally {
            if (server1 != null) {
                server1.freeSSL();
            }
            if (server2 != null) {
                server2.freeSSL();
            }
            if (serverCtx != null) {
                serverCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_dtlsCidBoundarySizes()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLContext dtlsCtx = null;
        WolfSSLSession sess = null;

        /* Skip if DTLSv1.3 not supported */
        String[] protocols = WolfSSL.getProtocols();
        boolean dtls13Supported = false;
        for (String protocol : protocols) {
            if (protocol.equals("DTLSv1.3")) {
                dtls13Supported = true;
                break;
            }
        }

        Assume.assumeTrue(dtls13Supported);

        try {
            /* Create DTLS context for CID testing */
            dtlsCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ClientMethod());
            sess = new WolfSSLSession(dtlsCtx);

            /* Enable CID */
            int ret = sess.dtlsCidUse();
            Assume.assumeTrue(ret != WolfSSL.NOT_COMPILED_IN);

            /* Test empty CID (0 bytes) */
            byte[] emptyCid = new byte[0];
            ret = sess.dtlsCidSet(emptyCid);
            assertTrue("Empty CID should return valid result",
                       ret == WolfSSL.SSL_SUCCESS ||
                       ret == WolfSSL.BAD_FUNC_ARG || ret < 0);

            /* Get max CID size */
            int maxSize = WolfSSLSession.dtlsCidMaxSize();
            if (maxSize > 0) {
                /* Test CID at max size - should succeed */
                byte[] maxCid = new byte[maxSize];
                for (int i = 0; i < maxSize; i++) {
                    maxCid[i] = (byte)(i & 0xFF);
                }

                ret = sess.dtlsCidSet(maxCid);
                assertTrue("Max size CID should succeed or return " +
                           "valid error",
                           ret == WolfSSL.SSL_SUCCESS || ret < 0);

                /* If max size succeeded, verify it was set correctly */
                if (ret == WolfSSL.SSL_SUCCESS) {
                    int rxSize = sess.dtlsCidGetRxSize();
                    assertEquals("RX CID size should match max size",
                                 maxSize, rxSize);

                    byte[] retrievedCid = sess.dtlsCidGetRx();
                    assertNotNull("Retrieved max size CID should not " +
                                  "be null", retrievedCid);
                    assertEquals("Retrieved CID length should match " +
                                 "max size",
                                 maxSize, retrievedCid.length);
                }

                /* Test oversized CID (max + 1) - should fail */
                byte[] oversizedCid = new byte[maxSize + 1];
                for (int i = 0; i <= maxSize; i++) {
                    oversizedCid[i] = (byte)0xFF;
                }

                ret = sess.dtlsCidSet(oversizedCid);
                assertTrue("Oversized CID should return error code",
                           ret != WolfSSL.SSL_SUCCESS);
            }

            /* Test single byte CID - minimum valid size */
            byte[] minCid = new byte[]{(byte)0xAA};
            ret = sess.dtlsCidSet(minCid);
            if (ret == WolfSSL.SSL_SUCCESS) {
                int rxSize = sess.dtlsCidGetRxSize();
                assertEquals("Single byte CID size should be 1", 1,
                             rxSize);

                byte[] retrieved = sess.dtlsCidGetRx();
                assertNotNull("Single byte CID should be retrievable",
                              retrieved);
                assertEquals("Retrieved single byte CID length", 1,
                             retrieved.length);
                assertEquals("Retrieved CID value should match",
                             (byte)0xAA, retrieved[0]);
            }

        } finally {
            if (sess != null) {
                sess.freeSSL();
            }
            if (dtlsCtx != null) {
                dtlsCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_dtlsCidErrorConditions()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLContext dtlsCtx = null;
        WolfSSLSession sess = null;

        /* Skip if DTLSv1.3 not supported */
        String[] protocols = WolfSSL.getProtocols();
        boolean dtls13Supported = false;
        for (String protocol : protocols) {
            if (protocol.equals("DTLSv1.3")) {
                dtls13Supported = true;
                break;
            }
        }

        Assume.assumeTrue(dtls13Supported);

        try {
            /* Create DTLS context for CID testing */
            dtlsCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ClientMethod());
            sess = new WolfSSLSession(dtlsCtx);

            /* Enable CID */
            int ret = sess.dtlsCidUse();
            Assume.assumeTrue(ret != WolfSSL.NOT_COMPILED_IN);

            /* Test null CID - should return BAD_FUNC_ARG */
            ret = sess.dtlsCidSet(null);
            assertEquals("Null CID should return BAD_FUNC_ARG",
                         WolfSSL.BAD_FUNC_ARG, ret);

            /* Test multiple calls to dtlsCidSet (overwrite scenario) */
            byte[] firstCid = new byte[]{0x01, 0x02, 0x03};
            byte[] secondCid = new byte[]{0x04, 0x05, 0x06, 0x07};

            ret = sess.dtlsCidSet(firstCid);
            if (ret == WolfSSL.SSL_SUCCESS) {
                /* Verify first CID was set */
                byte[] retrieved = sess.dtlsCidGetRx();
                assertNotNull("First CID should be retrievable",
                              retrieved);
                assertArrayEquals("First CID should match", firstCid,
                                  retrieved);

                /* Overwrite with second CID */
                ret = sess.dtlsCidSet(secondCid);
                assertNotNull("Second dtlsCidSet should return a value",
                              Integer.valueOf(ret));

                if (ret == WolfSSL.SSL_SUCCESS) {
                    /* Verify second CID overwrote first */
                    retrieved = sess.dtlsCidGetRx();
                    assertNotNull("Second CID should be retrievable",
                                  retrieved);
                    assertArrayEquals("Second CID should have " +
                                      "replaced first",
                                      secondCid, retrieved);
                    assertEquals("RX size should match second CID",
                                 secondCid.length,
                                 sess.dtlsCidGetRxSize());
                }
            }

            /* Test calling CID methods without dtlsCidUse() */
            WolfSSLSession sess2 = new WolfSSLSession(dtlsCtx);
            try {
                /* Don't call dtlsCidUse(), try to set CID anyway */
                byte[] testCid = new byte[]{0x11, 0x22};
                ret = sess2.dtlsCidSet(testCid);
                /* Should fail or return error since CID not enabled */
                assertNotEquals("Setting CID without dtlsCidUse should fail",
                                WolfSSL.SSL_SUCCESS, ret);

                /* Check that CID is not enabled */
                int enabled = sess2.dtlsCidIsEnabled();
                assertTrue("CID should not be enabled", enabled == 0 ||
                           enabled == WolfSSL.NOT_COMPILED_IN);

            } finally {
                sess2.freeSSL();
            }

        } finally {
            if (sess != null) {
                sess.freeSSL();
            }
            if (dtlsCtx != null) {
                dtlsCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_dtlsCidGet0VsRegularGet()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLContext dtlsCtx = null;
        WolfSSLSession sess = null;

        /* Skip if DTLSv1.3 not supported */
        String[] protocols = WolfSSL.getProtocols();
        boolean dtls13Supported = false;
        for (String protocol : protocols) {
            if (protocol.equals("DTLSv1.3")) {
                dtls13Supported = true;
                break;
            }
        }

        Assume.assumeTrue(dtls13Supported);

        try {
            /* Create DTLS context for CID testing */
            dtlsCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ClientMethod());
            sess = new WolfSSLSession(dtlsCtx);

            /* Enable CID */
            int ret = sess.dtlsCidUse();
            Assume.assumeTrue(ret != WolfSSL.NOT_COMPILED_IN);

            /* Set a test CID */
            byte[] testCid = new byte[]{0x01, 0x02, 0x03, 0x04, 0x05};
            ret = sess.dtlsCidSet(testCid);
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            /* Get CID using both methods */
            byte[] rxCid = sess.dtlsCidGetRx();
            byte[] rxCid0 = sess.dtlsCidGet0Rx();

            /* Both should return non-null */
            assertNotNull("dtlsCidGetRx should return non-null", rxCid);
            assertNotNull("dtlsCidGet0Rx should return non-null",
                          rxCid0);

            /* Both should have same content */
            assertArrayEquals("Both methods should return same CID data",
                              rxCid, rxCid0);

            /* Both should match original CID */
            assertArrayEquals("Regular get should match set CID",
                              testCid, rxCid);
            assertArrayEquals("Get0 should match set CID", testCid,
                              rxCid0);

            /* Test that modifying returned arrays doesn't affect
             * internal state. Note: get0 typically means "direct
             * reference" in OpenSSL/wolfSSL, but our JNI wrapper
             * creates new Java byte arrays for both, so both should
             * be safe to modify */
            byte originalFirstByte = rxCid[0];
            rxCid[0] = (byte)0xFF;
            rxCid0[0] = (byte)0xEE;

            /* Re-fetch CIDs */
            byte[] rxCidAgain = sess.dtlsCidGetRx();
            byte[] rxCid0Again = sess.dtlsCidGet0Rx();

            /* Should still have original value */
            assertNotNull("Re-fetched CID should not be null", rxCidAgain);
            assertNotNull("Re-fetched CID0 should not be null", rxCid0Again);
            assertEquals("Internal CID should not be modified by " +
                         "external changes", originalFirstByte, rxCidAgain[0]);
            assertEquals("Internal CID should not be modified by " +
                         "external changes", originalFirstByte, rxCid0Again[0]);

            /* Test TX side (before handshake, should return null or
             * empty) */
            byte[] txCid = sess.dtlsCidGetTx();
            byte[] txCid0 = sess.dtlsCidGet0Tx();

            /* TX CIDs should be null or have zero length since no
             * handshake occurred */
            assertTrue("TX CID should be null or empty before handshake",
                       txCid == null || txCid.length == 0);
            assertTrue("TX CID0 should be null or empty before " +
                       "handshake",
                       txCid0 == null || txCid0.length == 0);

        } finally {
            if (sess != null) {
                sess.freeSSL();
            }
            if (dtlsCtx != null) {
                dtlsCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_dtlsCidHandshakeComplete()
        throws Exception {

        /* Skip if DTLSv1.3 not supported - CID requires DTLSv1.3 */
        String[] protocols = WolfSSL.getProtocols();
        boolean dtls13Supported = false;
        for (String protocol : protocols) {
            if (protocol.equals("DTLSv1.3")) {
                dtls13Supported = true;
                break;
            }
        }

        Assume.assumeTrue(dtls13Supported);

        WolfSSLContext serverCtx = null;
        WolfSSLContext clientCtx = null;
        WolfSSLSession server = null;
        WolfSSLSession client = null;

        try {
            /* Create server and client contexts */
            serverCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ServerMethod());
            clientCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ClientMethod());

            /* Load certificates */
            serverCtx.useCertificateFile(srvCert, WolfSSL.SSL_FILETYPE_PEM);
            serverCtx.usePrivateKeyFile(srvKey, WolfSSL.SSL_FILETYPE_PEM);
            clientCtx.loadVerifyLocations(caCert, null);

            /* Create sessions */
            server = new WolfSSLSession(serverCtx);
            client = new WolfSSLSession(clientCtx);

            /* Enable CID on both sides */
            int ret = server.dtlsCidUse();
            Assume.assumeTrue(ret != WolfSSL.NOT_COMPILED_IN);

            ret = client.dtlsCidUse();
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            /* Set Connection IDs before handshake */
            byte[] serverCid = {0x01, 0x02, 0x03, 0x04, 0x05};
            byte[] clientCid = {0x06, 0x07, 0x08, 0x09, 0x0A};

            ret = server.dtlsCidSet(serverCid);
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            ret = client.dtlsCidSet(clientCid);
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            /* Verify RX CIDs are set (what we'll receive with) */
            byte[] serverRx = server.dtlsCidGetRx();
            byte[] clientRx = client.dtlsCidGetRx();

            assertNotNull("Server RX CID should be set", serverRx);
            assertNotNull("Client RX CID should be set", clientRx);
            assertArrayEquals("Server RX CID should match set value",
                              serverCid, serverRx);
            assertArrayEquals("Client RX CID should match set value",
                              clientCid, clientRx);

            /* Before handshake, TX CIDs should be 0/null */
            int serverTxSizeBefore = server.dtlsCidGetTxSize();
            int clientTxSizeBefore = client.dtlsCidGetTxSize();

            assertEquals("Server TX CID size should be 0 before " +
                         "handshake", 0, serverTxSizeBefore);
            assertEquals("Client TX CID size should be 0 before " +
                         "handshake", 0, clientTxSizeBefore);

            /* Set up I/O callbacks for DTLS communication */
            MyIOCtx ioCtx = new MyIOCtx();
            ClientByteBufferIOCallback clientCb =
                new ClientByteBufferIOCallback();
            ServerByteBufferIOCallback serverCb =
                new ServerByteBufferIOCallback();

            server.setIORecvByteBuffer(serverCb);
            server.setIOSendByteBuffer(serverCb);
            client.setIORecvByteBuffer(clientCb);
            client.setIOSendByteBuffer(clientCb);

            server.setIOReadCtx(ioCtx);
            server.setIOWriteCtx(ioCtx);
            client.setIOReadCtx(ioCtx);
            client.setIOWriteCtx(ioCtx);

            /* Perform DTLS handshake in single thread to avoid race
             * conditions. With pure in-memory I/O (no real socket), we
             * need to alternate between client and server operations
             * to properly exchange handshake messages. */
            int srvRet = WolfSSL.SSL_FAILURE;
            int cliRet = WolfSSL.SSL_FAILURE;
            int srvErr = 0;
            int cliErr = 0;
            int iterations = 0;
            final int maxIterations = 100;

            /* Alternate between client connect and server accept until
             * both complete or we hit max iterations */
            while (iterations < maxIterations) {
                iterations++;

                /* Client step */
                if (cliRet != WolfSSL.SSL_SUCCESS) {
                    cliRet = client.connect();
                    cliErr = client.getError(cliRet);
                    if (cliRet != WolfSSL.SSL_SUCCESS &&
                        cliErr != WolfSSL.SSL_ERROR_WANT_READ &&
                        cliErr != WolfSSL.SSL_ERROR_WANT_WRITE) {
                        System.out.println("\nClient connect failed: " +
                            cliRet + ", error: " + cliErr + " - " +
                            WolfSSL.getErrorString(cliErr));
                        break;
                    }
                }

                /* Server step */
                if (srvRet != WolfSSL.SSL_SUCCESS) {
                    srvRet = server.accept();
                    srvErr = server.getError(srvRet);
                    if (srvRet != WolfSSL.SSL_SUCCESS &&
                        srvErr != WolfSSL.SSL_ERROR_WANT_READ &&
                        srvErr != WolfSSL.SSL_ERROR_WANT_WRITE) {
                        System.out.println("\nServer accept failed: " +
                            srvRet + ", error: " + srvErr + " - " +
                            WolfSSL.getErrorString(srvErr));
                        break;
                    }
                }

                /* Check if both completed */
                if (cliRet == WolfSSL.SSL_SUCCESS &&
                    srvRet == WolfSSL.SSL_SUCCESS) {
                    break;
                }
            }

            ret = cliRet;
            Integer serverRet = srvRet;

            if (ret == WolfSSL.SSL_SUCCESS &&
                serverRet == WolfSSL.SSL_SUCCESS) {

                /* Handshake succeeded! Now verify TX CIDs are
                 * negotiated. TX CID = what we send to peer, which
                 * should be peer's RX CID */
                int serverTxSize = server.dtlsCidGetTxSize();
                int clientTxSize = client.dtlsCidGetTxSize();

                /* TX sizes should now be non-zero */
                assertTrue("Server TX CID size should be > 0 after " +
                           "handshake", serverTxSize > 0);
                assertTrue("Client TX CID size should be > 0 after " +
                           "handshake", clientTxSize > 0);

                /* Get TX CIDs */
                byte[] serverTx = server.dtlsCidGetTx();
                byte[] clientTx = client.dtlsCidGetTx();

                assertNotNull("Server TX CID should not be null", serverTx);
                assertNotNull("Client TX CID should not be null", clientTx);

                /* Server's TX CID should match client's RX CID */
                assertArrayEquals("Server TX should match client RX",
                                  clientCid, serverTx);

                /* Client's TX CID should match server's RX CID */
                assertArrayEquals("Client TX should match server RX",
                                  serverCid, clientTx);

                /* Test get0 versions for TX */
                byte[] serverTx0 = server.dtlsCidGet0Tx();
                byte[] clientTx0 = client.dtlsCidGet0Tx();

                assertNotNull("Server TX CID0 should not be null", serverTx0);
                assertNotNull("Client TX CID0 should not be null", clientTx0);

                assertArrayEquals("Server TX0 should match TX",
                                  serverTx, serverTx0);
                assertArrayEquals("Client TX0 should match TX",
                                  clientTx, clientTx0);

            }

        } finally {
            if (server != null) {
                server.freeSSL();
            }
            if (client != null) {
                client.freeSSL();
            }
            if (serverCtx != null) {
                serverCtx.free();
            }
            if (clientCtx != null) {
                clientCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_dtlsCidDataExchangeAfterHandshake()
        throws Exception {

        /* Skip if DTLSv1.3 not supported - CID requires DTLSv1.3 */
        String[] protocols = WolfSSL.getProtocols();
        boolean dtls13Supported = false;
        for (String protocol : protocols) {
            if (protocol.equals("DTLSv1.3")) {
                dtls13Supported = true;
                break;
            }
        }

        Assume.assumeTrue(dtls13Supported);

        WolfSSLContext serverCtx = null;
        WolfSSLContext clientCtx = null;
        WolfSSLSession server = null;
        WolfSSLSession client = null;

        try {
            /* Create server and client contexts */
            serverCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ServerMethod());
            clientCtx = new WolfSSLContext(WolfSSL.DTLSv1_3_ClientMethod());

            /* Load certificates */
            serverCtx.useCertificateFile(srvCert, WolfSSL.SSL_FILETYPE_PEM);
            serverCtx.usePrivateKeyFile(srvKey, WolfSSL.SSL_FILETYPE_PEM);
            clientCtx.loadVerifyLocations(caCert, null);

            /* Create sessions */
            server = new WolfSSLSession(serverCtx);
            client = new WolfSSLSession(clientCtx);

            /* Enable CID on both sides */
            int ret = server.dtlsCidUse();
            Assume.assumeTrue(ret != WolfSSL.NOT_COMPILED_IN);

            ret = client.dtlsCidUse();
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            /* Set Connection IDs */
            byte[] serverCid = {0x11, 0x22, 0x33, 0x44};
            byte[] clientCid = {0x55, 0x66, 0x77, (byte)0x88};

            ret = server.dtlsCidSet(serverCid);
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            ret = client.dtlsCidSet(clientCid);
            if (ret != WolfSSL.SSL_SUCCESS) {
                return;
            }

            /* Set up I/O callbacks for DTLS communication */
            MyIOCtx ioCtx = new MyIOCtx();
            ClientByteBufferIOCallback clientCb =
                new ClientByteBufferIOCallback();
            ServerByteBufferIOCallback serverCb =
                new ServerByteBufferIOCallback();

            server.setIORecvByteBuffer(serverCb);
            server.setIOSendByteBuffer(serverCb);
            client.setIORecvByteBuffer(clientCb);
            client.setIOSendByteBuffer(clientCb);

            server.setIOReadCtx(ioCtx);
            server.setIOWriteCtx(ioCtx);
            client.setIOReadCtx(ioCtx);
            client.setIOWriteCtx(ioCtx);

            /* Perform DTLS handshake in single thread to avoid race
             * conditions. With pure in-memory I/O (no real socket), we
             * need to alternate between client and server operations
             * to properly exchange handshake messages. */
            int srvRet = WolfSSL.SSL_FAILURE;
            int cliRet = WolfSSL.SSL_FAILURE;
            int srvErr = 0;
            int cliErr = 0;
            int iterations = 0;
            final int maxIterations = 100;

            /* Alternate between client connect and server accept until
             * both complete or we hit max iterations */
            while (iterations < maxIterations) {
                iterations++;

                /* Client step */
                if (cliRet != WolfSSL.SSL_SUCCESS) {
                    cliRet = client.connect();
                    cliErr = client.getError(cliRet);
                    if (cliRet != WolfSSL.SSL_SUCCESS &&
                        cliErr != WolfSSL.SSL_ERROR_WANT_READ &&
                        cliErr != WolfSSL.SSL_ERROR_WANT_WRITE) {
                        System.out.println("\nClient connect failed: " +
                            cliRet + ", error: " + cliErr + " - " +
                            WolfSSL.getErrorString(cliErr));
                        break;
                    }
                }

                /* Server step */
                if (srvRet != WolfSSL.SSL_SUCCESS) {
                    srvRet = server.accept();
                    srvErr = server.getError(srvRet);
                    if (srvRet != WolfSSL.SSL_SUCCESS &&
                        srvErr != WolfSSL.SSL_ERROR_WANT_READ &&
                        srvErr != WolfSSL.SSL_ERROR_WANT_WRITE) {
                        System.out.println("\nServer accept failed: " +
                            srvRet + ", error: " + srvErr + " - " +
                            WolfSSL.getErrorString(srvErr));
                        break;
                    }
                }

                /* Check if both completed */
                if (cliRet == WolfSSL.SSL_SUCCESS &&
                    srvRet == WolfSSL.SSL_SUCCESS) {
                    break;
                }
            }

            ret = cliRet;
            Integer serverRet = srvRet;

            if (ret == WolfSSL.SSL_SUCCESS &&
                serverRet == WolfSSL.SSL_SUCCESS) {

                /* Handshake succeeded, now test data exchange */
                final String testMessage = "Hello DTLS CID!";
                final byte[] sendBuf = testMessage.getBytes();
                final byte[] recvBuf = new byte[256];

                /* Client sends data to server */
                int sent = client.write(sendBuf, sendBuf.length);
                assertTrue("Client should send data successfully",
                           sent == sendBuf.length);

                /* Server receives data */
                int received = server.read(recvBuf, recvBuf.length);
                assertTrue("Server should receive data",
                           received == sendBuf.length);

                String receivedMsg = new String(recvBuf, 0, received);
                assertEquals("Received message should match sent",
                             testMessage, receivedMsg);

                /* Server sends response */
                final String responseMsg = "DTLS CID works!";
                final byte[] responseBuf = responseMsg.getBytes();

                sent = server.write(responseBuf, responseBuf.length);
                assertTrue("Server should send response successfully",
                           sent == responseBuf.length);

                /* Client receives response */
                received = client.read(recvBuf, recvBuf.length);
                assertTrue("Client should receive response",
                           received == responseBuf.length);

                receivedMsg = new String(recvBuf, 0, received);
                assertEquals("Received response should match sent",
                             responseMsg, receivedMsg);

                /* Verify CIDs are still correctly configured after
                 * data exchange */
                byte[] serverTx = server.dtlsCidGetTx();
                byte[] clientTx = client.dtlsCidGetTx();

                assertNotNull("Server TX CID should still be set", serverTx);
                assertNotNull("Client TX CID should still be set", clientTx);

                assertArrayEquals("Server TX should still match client RX",
                                  clientCid, serverTx);
                assertArrayEquals("Client TX should still match server RX",
                                  serverCid, clientTx);
            }

        } finally {
            if (server != null) {
                server.freeSSL();
            }
            if (client != null) {
                client.freeSSL();
            }
            if (serverCtx != null) {
                serverCtx.free();
            }
            if (clientCtx != null) {
                clientCtx.free();
            }
        }
    }

    /* Regression: read(ByteBuffer) must honor arrayOffset() so a
     * sliced array-backed buffer reads into backing[arrayOffset+pos),
     * not backing[pos). */
    @Test
    public void test_WolfSSLSession_readSlicedByteBuffer() throws Exception {
        final ServerSocket srvSocket = WolfSSLTestCommon.createServerSocket(0);
        final WolfSSLContext srvCtx = createAndSetupWolfSSLContext(
            srvCert, srvKey, WolfSSL.SSL_FILETYPE_PEM, cliCert,
            WolfSSL.SSLv23_ServerMethod());
        WolfSSLContext cliCtx = createAndSetupWolfSSLContext(
            cliCert, cliKey, WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.SSLv23_ClientMethod());
        final byte[] payload = "sliced-buf-payload".getBytes();

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> srv = es.submit(() -> {
            try (Socket s = srvSocket.accept()) {
                WolfSSLSession ss = new WolfSSLSession(srvCtx);
                ss.setFd(s);
                int r;
                int e;
                do {
                    r = ss.accept();
                    e = ss.getError(r);
                } while (r != WolfSSL.SSL_SUCCESS &&
                        (e == WolfSSL.SSL_ERROR_WANT_READ ||
                         e == WolfSSL.SSL_ERROR_WANT_WRITE));
                ss.write(payload, payload.length, 0);
                ss.shutdownSSL();
                ss.freeSSL();
            }
            return null;
        });

        Socket cliSock = null;
        WolfSSLSession cliSes = null;
        try {
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());
            cliSes = new WolfSSLSession(cliCtx);
            cliSes.setFd(cliSock);
            int r;
            int e;
            do {
                r = cliSes.connect();
                e = cliSes.getError(r);
            } while (r != WolfSSL.SSL_SUCCESS &&
                    (e == WolfSSL.SSL_ERROR_WANT_READ ||
                     e == WolfSSL.SSL_ERROR_WANT_WRITE));

            int prefix = 64;
            ByteBuffer parent = ByteBuffer.allocate(256);
            byte[] backing = parent.array();
            byte sentinel = (byte) 0xA5;
            Arrays.fill(backing, sentinel);
            parent.position(prefix);
            ByteBuffer slice = parent.slice();
            assertEquals(prefix, slice.arrayOffset());

            int total = 0;
            while (total < payload.length) {
                int n = cliSes.read(slice, payload.length - total, 5000);
                if (n > 0) {
                    total += n;
                    continue;
                }
                int err = cliSes.getError(n);
                if (err == WolfSSL.SSL_ERROR_WANT_READ ||
                    err == WolfSSL.SSL_ERROR_WANT_WRITE) {
                    continue;
                }
                fail("cliSes.read() failed: ret=" + n + " err=" + err +
                    " total=" + total + "/" + payload.length);
            }

            for (int i = 0; i < prefix; i++) {
                assertEquals("backing[" + i + "] corrupted",
                    sentinel, backing[i]);
            }
            assertArrayEquals(payload, Arrays.copyOfRange(backing,
                prefix, prefix + payload.length));
            assertEquals(payload.length, slice.position());

            cliSes.shutdownSSL();
        } finally {
            try {
                srv.get(10, TimeUnit.SECONDS);
            } finally {
                es.shutdownNow();
                if (cliSes != null) {
                    cliSes.freeSSL();
                }
                if (cliSock != null) {
                    cliSock.close();
                }
                srvSocket.close();
                cliCtx.free();
                srvCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_useKeyShare_PQC()
        throws WolfSSLJNIException, WolfSSLException {

        /* useKeyShare requires TLS 1.3. PQC named groups require native ML-KEM.
         * Skip if either is missing in this build. */
        Assume.assumeTrue(WolfSSL.TLSv13Enabled() && WolfSSL.MLKEMEnabled());

        WolfSSLContext tls13Ctx = null;
        WolfSSLSession ssl = null;

        try {
            tls13Ctx = new WolfSSLContext(WolfSSL.TLSv1_3_ClientMethod());
            ssl = new WolfSSLSession(tls13Ctx);

            /* Standalone ML-KEM-768. Builds without
             * --enable-tls-mlkem-standalone reject the group at runtime with
             * BAD_FUNC_ARG. Old builds without ML-KEM at all return
             * NOT_COMPILED_IN. Either is a valid skip reason. */
            int ret = ssl.useKeyShare(WolfSSL.WOLFSSL_ML_KEM_768);
            assertTrue("useKeyShare(WOLFSSL_ML_KEM_768) on TLS 1.3 should " +
                "return SSL_SUCCESS, NOT_COMPILED_IN, or BAD_FUNC_ARG, got " +
                ret, ret == WolfSSL.SSL_SUCCESS ||
                ret == WolfSSL.NOT_COMPILED_IN || ret == WolfSSL.BAD_FUNC_ARG);

            /* Hybrid SECP256R1MLKEM768 needs only standard ECC on the
             * classical side. BAD_FUNC_ARG can still come back on builds where
             * the hybrid is gated out (e.g. --disable-pqc-hybrids). */
            ret = ssl.useKeyShare(WolfSSL.WOLFSSL_SECP256R1MLKEM768);
            assertTrue("useKeyShare(WOLFSSL_SECP256R1MLKEM768) on TLS 1.3 " +
                "should return SSL_SUCCESS, NOT_COMPILED_IN, or BAD_FUNC_ARG, "
                + "got " + ret, ret == WolfSSL.SSL_SUCCESS ||
                ret == WolfSSL.NOT_COMPILED_IN || ret == WolfSSL.BAD_FUNC_ARG);

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (tls13Ctx != null) {
                tls13Ctx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_useKeyShare_AfterFree_Throws()
        throws WolfSSLJNIException, WolfSSLException {

        Assume.assumeTrue(WolfSSL.TLSv13Enabled());

        WolfSSLContext tls13Ctx =
            new WolfSSLContext(WolfSSL.TLSv1_3_ClientMethod());
        WolfSSLSession ssl = new WolfSSLSession(tls13Ctx);
        ssl.freeSSL();

        try {
            ssl.useKeyShare(WolfSSL.WOLFSSL_ML_KEM_768);
            tls13Ctx.free();
            fail("useKeyShare() after freeSSL() should throw " +
                 "IllegalStateException");
        } catch (IllegalStateException e) {
            /* expected */
        }

        tls13Ctx.free();
    }

    @Test
    public void test_WolfSSLSession_requireExtendedMasterSecret()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = new WolfSSLSession(ctx);

        try {
            int ret = ssl.requireExtendedMasterSecret();
            boolean nativeApi = WolfSSL.TLSv12Enabled() &&
                WolfSSL.getLibVersionHex() >= 0x05009004L;
            if (!nativeApi) {
                assertEquals("requireExtendedMasterSecret() without native " +
                    "support", WolfSSL.NOT_COMPILED_IN, ret);
            }
            else if (WolfSSL.isEnabledTLSExtendedMasterSecret() == 1) {
                assertEquals("requireExtendedMasterSecret()",
                    WolfSSL.SSL_SUCCESS, ret);
            }
            else {
                /* EMS not compiled in, or NO_WOLFSSL_CLIENT, which
                 * isEnabledTLSExtendedMasterSecret() also checks */
                assertTrue("requireExtendedMasterSecret() ret = " + ret,
                    ret == WolfSSL.SSL_SUCCESS ||
                    ret == WolfSSL.NOT_COMPILED_IN);
            }
        } finally {
            ssl.freeSSL();
        }

        try {
            ssl.requireExtendedMasterSecret();
            fail("requireExtendedMasterSecret() after freeSSL() should " +
                 "throw IllegalStateException");
        } catch (IllegalStateException e) {
            /* expected */
        }
    }

    /**
     * useSupportedCurves(String[]) must report a non-success return when any
     * per-curve native call fails, even when later entries in the list succeed.
     *
     * Verified by passing a mixed list [bogus, secp256r1]: the bogus entry's
     * failure code must propagate as the function return value even though
     * secp256r1 added cleanly.
     */
    @Test
    public void test_WolfSSLSession_useSupportedCurves_AggregateFailure()
        throws WolfSSLJNIException, WolfSSLException {

        Assume.assumeTrue(WolfSSL.TLSv12Enabled() ||
            WolfSSL.TLSv13Enabled());

        WolfSSLContext ctx = null;
        WolfSSLSession ssl = null;

        try {
            if (WolfSSL.TLSv13Enabled()) {
                ctx = new WolfSSLContext(WolfSSL.TLSv1_3_ClientMethod());
            }
            else {
                ctx = new WolfSSLContext(WolfSSL.TLSv1_2_ClientMethod());
            }
            ssl = new WolfSSLSession(ctx);

            /* Success baseline. All valid entries should return SSL_SUCCESS. */
            int ret = ssl.useSupportedCurves(new String[] { "secp256r1" });
            Assume.assumeTrue("native does not support secp256r1 in this " +
                "build, cannot run aggregate-failure test",
                ret == WolfSSL.SSL_SUCCESS);

            /* Mixed list: [bogus_curve_name_xyz, secp256r1].
             * Invalid name resolves to WOLFSSL_NAMED_GROUP_INVALID, which
             * native rejects with BAD_FUNC_ARG. secp256r1 is valid. */
            int mixedRet = ssl.useSupportedCurves(
                new String[] { "bogus_curve_name_xyz", "secp256r1" });
            assertTrue("Mixed list with one invalid entry must NOT report " +
                "success (was: ret=" + mixedRet + ")",
                mixedRet != WolfSSL.SSL_SUCCESS);

            /* Reverse order, should fail */
            int reverseRet = ssl.useSupportedCurves(
                new String[] { "secp256r1", "bogus_curve_name_xyz" });
            assertTrue("Mixed list (reverse order) with one invalid entry " +
                "must NOT report success (was: ret=" + reverseRet + ")",
                reverseRet != WolfSSL.SSL_SUCCESS);
        }
        finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (ctx != null) {
                ctx.free();
            }
        }
    }

    /* Verify callback, one Java object (and JNI global ref) per instance, used
     * to exercise the session-level setVerify() ref lifecycle. */
    private static class CountingVerifyCb implements WolfSSLVerifyCallback {
        public volatile int calls = 0;
        public int verifyCallback(int preverify_ok, long x509StorePtr) {
            calls++;
            return preverify_ok;
        }
    }

    /* Walks setVerify() install/replace/null/re-install on one session, then
     * frees and forces GC to surface dangling-ref issues under checked JNI.
     * No handshake, validates only the setVerify() ref bookkeeping. */
    @Test
    public void test_WolfSSLSession_setVerifyRefLifecycle()
        throws WolfSSLException, WolfSSLJNIException, Exception {

        WolfSSLContext localCtx = null;
        WolfSSLSession ssl = null;
        CountingVerifyCb cb1 = new CountingVerifyCb();
        CountingVerifyCb cb2 = new CountingVerifyCb();
        CountingVerifyCb cb3 = new CountingVerifyCb();

        localCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
            WolfSSL.SSL_FILETYPE_PEM, caCert,
            WolfSSL.SSLv23_ClientMethod());

        try {
            ssl = new WolfSSLSession(localCtx);

            /* Install initial callback. */
            ssl.setVerify(WolfSSL.SSL_VERIFY_PEER, cb1);

            /* Replace, exercises the prior-ref release path. */
            ssl.setVerify(WolfSSL.SSL_VERIFY_PEER, cb2);

            /* Unregister the callback (null path). */
            ssl.setVerify(WolfSSL.SSL_VERIFY_PEER, null);

            /* Re-install after the null pass. */
            ssl.setVerify(WolfSSL.SSL_VERIFY_PEER, cb3);

            /* Encourage GC of the replaced callback objects. */
            System.gc();

            /* Keep callbacks strongly reachable to end of test. */
            assertNotNull(cb1);
            assertNotNull(cb2);
            assertNotNull(cb3);

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (localCtx != null) {
                localCtx.free();
            }
        }
    }

    /* Concurrency smoke test: many threads run setVerify()/freeSSL() cycles on
     * their own sessions, contending on the global verify callback mutex.
     * Checks locked paths are deadlock-free and ref-safe under sanitizers. */
    @Test
    public void test_WolfSSLSession_setVerifyConcurrentLifecycle()
        throws WolfSSLException, WolfSSLJNIException, Exception {

        final int numThreads = 8;
        final int iterations = 200;

        ExecutorService es = Executors.newFixedThreadPool(numThreads);
        final CountDownLatch startLatch = new CountDownLatch(1);
        Future<?>[] futures = new Future<?>[numThreads];

        try {
            for (int t = 0; t < numThreads; t++) {
                futures[t] = es.submit(new Callable<Void>() {
                    @Override
                    public Void call() throws Exception {
                        WolfSSLContext threadCtx =
                            createAndSetupWolfSSLContext(cliCert, cliKey,
                                WolfSSL.SSL_FILETYPE_PEM, caCert,
                                WolfSSL.SSLv23_ClientMethod());
                        try {
                            /* Release all threads together for contention. */
                            startLatch.await();
                            for (int i = 0; i < iterations; i++) {
                                WolfSSLSession ssl =
                                    new WolfSSLSession(threadCtx);
                                try {
                                    ssl.setVerify(WolfSSL.SSL_VERIFY_PEER,
                                        new CountingVerifyCb());
                                    ssl.setVerify(WolfSSL.SSL_VERIFY_PEER,
                                        new CountingVerifyCb());
                                    ssl.setVerify(WolfSSL.SSL_VERIFY_PEER,
                                        null);
                                    ssl.setVerify(WolfSSL.SSL_VERIFY_PEER,
                                        new CountingVerifyCb());
                                } finally {
                                    ssl.freeSSL();
                                }
                            }
                        } finally {
                            threadCtx.free();
                        }
                        return null;
                    }
                });
            }

            startLatch.countDown();

            for (Future<?> f : futures) {
                f.get(60, TimeUnit.SECONDS);
            }

        } finally {
            es.shutdownNow();
            try {
                es.awaitTermination(5, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /* Test TLS 1.2 handshake with a session-level verify callback confirms the
     * callback fires (via the NewLocalRef promotion) and verify succeeds. */
    @Test
    public void test_WolfSSLSession_setVerifyHandshakeCallback()
        throws WolfSSLException, WolfSSLJNIException, Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled() && WolfSSL.FileSystemEnabled());
        Assume.assumeTrue(WolfSSL.TLSv12Enabled());

        int ret;
        int err;
        Socket cliSock = null;
        WolfSSLSession ssl = null;
        final CountingVerifyCb cliVerifyCb = new CountingVerifyCb();

        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;
        ServerSocket srvSocket = null;
        ExecutorService es = null;
        Future<Void> srvFuture = null;

        try {
            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            final int port = srvSocket.getLocalPort();

            srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
                WolfSSL.SSL_FILETYPE_PEM, cliCert,
                WolfSSL.TLSv1_2_ServerMethod());
            cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.TLSv1_2_ClientMethod());

            es = Executors.newSingleThreadExecutor();

            final ServerSocket fSrvSock = srvSocket;
            final WolfSSLContext fSrvCtx = srvCtx;
            srvFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    int sret;
                    int serr;
                    Socket server = null;
                    WolfSSLSession srvSes = null;
                    try {
                        server = fSrvSock.accept();
                        srvSes = new WolfSSLSession(fSrvCtx);

                        sret = srvSes.setFd(server);
                        if (sret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "server setFd() failed: " + sret);
                        }

                        do {
                            sret = srvSes.accept();
                            serr = srvSes.getError(sret);
                        } while (sret != WolfSSL.SSL_SUCCESS &&
                                 (serr == WolfSSL.SSL_ERROR_WANT_READ ||
                                  serr == WolfSSL.SSL_ERROR_WANT_WRITE));

                        if (sret != WolfSSL.SSL_SUCCESS) {
                            throw new Exception(
                                "server accept() failed: " + sret);
                        }

                        srvSes.shutdownSSL();
                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                        if (server != null) {
                            server.close();
                        }
                    }
                    return null;
                }
            });

            cliSock = new Socket("localhost", port);
            ssl = new WolfSSLSession(cliCtx);

            ret = ssl.setFd(cliSock);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("client setFd() failed: " + ret);
            }

            /* Register verify callback at the session level. */
            ssl.setVerify(WolfSSL.SSL_VERIFY_PEER, cliVerifyCb);

            do {
                ret = ssl.connect();
                err = ssl.getError(ret);
            } while (ret != WolfSSL.SSL_SUCCESS &&
                     (err == WolfSSL.SSL_ERROR_WANT_READ ||
                      err == WolfSSL.SSL_ERROR_WANT_WRITE));

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new Exception("client connect() failed: " + ret);
            }

            /* Callback must have fired during the handshake. */
            assertTrue("session verify callback did not fire",
                cliVerifyCb.calls > 0);

            ssl.shutdownSSL();

            srvFuture.get(10, TimeUnit.SECONDS);

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            if (srvSocket != null && !srvSocket.isClosed()) {
                srvSocket.close();
            }
            if (srvFuture != null) {
                srvFuture.cancel(true);
            }
            if (es != null) {
                es.shutdownNow();
                try {
                    es.awaitTermination(5, TimeUnit.SECONDS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_setTlsHmacInnerErrorNoBufferCopy()
        throws WolfSSLJNIException, WolfSSLException {

        /* WOLFSSL_TLS_HMAC_INNER_SZ from native wolfSSL */
        final int hmacInnerSz = 13;

        /* dtls12_cid content type forces wolfSSL_SetTlsHmacInner() to return
         * an error before it writes the inner buffer */
        final int dtls12Cid = 25;

        WolfSSLSession ssl = new WolfSSLSession(ctx);

        try {
            /* Prefill inner with a sentinel so we can detect any overwrite */
            byte[] inner = new byte[hmacInnerSz];
            byte[] expected = new byte[hmacInnerSz];
            for (int i = 0; i < hmacInnerSz; i++) {
                inner[i] = (byte)0xAA;
                expected[i] = (byte)0xAA;
            }

            int ret = ssl.setTlsHmacInner(inner, 0, dtls12Cid, 0);

            /* Error return expected, buffer must be left untouched so no
             * uninitialized native data is handed back to the caller */
            assertNotEquals(0, ret);
            assertArrayEquals(expected, inner);
        } finally {
            ssl.freeSSL();
        }
    }

    /**
     * Calling shutdownSSL() after connect() timed out mid-handshake must
     * return instead of waiting forever on the socket.
     *
     * Native wolfSSL after 5.9.2 does not send close_notify before the
     * handshake has finished, and leaves the WANT_READ from the handshake as
     * the current error. shutdownSSL() used to poll the socket for that
     * WANT_READ with an infinite timeout, blocking forever against a silent
     * peer, or spinning once the socket became readable.
     */
    @Test
    public void test_WolfSSLSession_shutdownBeforeHandshakeDone()
        throws Exception {

        ServerSocket srvSocket = null;
        Socket cliSock = null;
        WolfSSLContext cliCtx = null;
        WolfSSLSession ssl = null;
        ExecutorService srvEs = null;
        ExecutorService cliEs = null;
        boolean shutdownHung = false;
        final CountDownLatch clientDone = new CountDownLatch(1);

        try {
            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            srvSocket.setSoTimeout(10000);
            final ServerSocket srv = srvSocket;

            /* Plain TCP server that accepts, then never responds */
            srvEs = Executors.newSingleThreadExecutor();
            Future<Void> srvFuture = srvEs.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    Socket s = srv.accept();
                    try {
                        clientDone.await(30, TimeUnit.SECONDS);
                    } finally {
                        s.close();
                    }
                    return null;
                }
            });

            cliCtx = new WolfSSLContext(WolfSSL.SSLv23_ClientMethod());
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());
            ssl = new WolfSSLSession(cliCtx);
            assertEquals(WolfSSL.SSL_SUCCESS, ssl.setFd(cliSock));

            try {
                ssl.connect(500);
                fail("connect() should time out against a silent server");
            } catch (SocketTimeoutException e) {
                /* expected, server never sends a ServerHello */
            }

            /* Daemon thread so a regression does not keep the JVM alive */
            cliEs = Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r);
                t.setDaemon(true);
                return t;
            });
            final WolfSSLSession cliSsl = ssl;
            Future<Integer> shutdownFuture = cliEs.submit(
                () -> cliSsl.shutdownSSL());

            int ret = 0;
            try {
                ret = shutdownFuture.get(10, TimeUnit.SECONDS);
            } catch (java.util.concurrent.TimeoutException e) {
                shutdownHung = true;
                fail("shutdownSSL() did not return after connect() " +
                    "timed out mid-handshake");
            }

            /* Older native wolfSSL sends close_notify and returns
             * SSL_SHUTDOWN_NOT_DONE, newer returns SSL_FATAL_ERROR. Neither
             * completes the shutdown. */
            assertNotEquals(WolfSSL.SSL_SUCCESS, ret);

            clientDone.countDown();
            srvFuture.get(10, TimeUnit.SECONDS);

        } finally {
            clientDone.countDown();
            /* Hung shutdownSSL() still holds the session lock and native
             * pointer, leak both rather than block or free under it */
            if (ssl != null && !shutdownHung) {
                ssl.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            if (srvSocket != null) {
                srvSocket.close();
            }
            if (cliCtx != null && !shutdownHung) {
                cliCtx.free();
            }
            if (cliEs != null) {
                cliEs.shutdownNow();
            }
            if (srvEs != null) {
                srvEs.shutdownNow();
            }
        }
    }

    /**
     * read() with a timeout must throw SocketTimeoutException when the peer
     * sends nothing, and the session must still read data sent afterwards.
     *
     * On Windows this needs setFd() to put the socket in non-blocking mode,
     * otherwise wolfSSL_read() waits inside recv() and the timeout is never
     * applied. SOCKET values on Windows are normally larger than FD_SETSIZE,
     * so this also covers the socketSelect() descriptor check there.
     */
    @Test
    public void test_WolfSSLSession_readTimeout() throws Exception {

        final int timeoutMs = 1000;
        final byte[] msg = "ping".getBytes(StandardCharsets.US_ASCII);
        final CountDownLatch sendLatch = new CountDownLatch(1);
        final CountDownLatch clientDone = new CountDownLatch(1);
        ServerSocket srvSocket = null;
        Socket cliSock = null;
        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;
        WolfSSLSession ssl = null;
        ExecutorService es = null;
        byte[] buf = new byte[64];
        long start;
        long elapsedMs;
        int ret;

        try {
            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            srvSocket.setSoTimeout(10000);
            final ServerSocket srv = srvSocket;

            srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
                WolfSSL.SSL_FILETYPE_PEM, cliCert,
                WolfSSL.SSLv23_ServerMethod());
            cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.SSLv23_ClientMethod());
            final WolfSSLContext sCtx = srvCtx;

            /* Server finishes the handshake, stays silent until released,
             * then sends msg. Sends anyway after 20 sec, so a read() that
             * never times out fails the test instead of hanging it. */
            es = Executors.newSingleThreadExecutor();
            Future<Void> srvFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    WolfSSLSession srvSes = null;
                    try (Socket s = srv.accept()) {
                        srvSes = new WolfSSLSession(sCtx);
                        assertEquals(WolfSSL.SSL_SUCCESS, srvSes.setFd(s));
                        assertEquals(WolfSSL.SSL_SUCCESS,
                            srvSes.accept(10000));
                        sendLatch.await(20, TimeUnit.SECONDS);
                        assertEquals(msg.length,
                            srvSes.write(msg, msg.length, 10000));

                        /* Keep socket open until client has read msg */
                        clientDone.await(20, TimeUnit.SECONDS);
                        return null;
                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                    }
                }
            });

            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());
            ssl = new WolfSSLSession(cliCtx);
            assertEquals(WolfSSL.SSL_SUCCESS, ssl.setFd(cliSock));
            ret = ssl.connect(10000);
            assertEquals("connect() failed, err = " + ssl.getError(ret),
                WolfSSL.SSL_SUCCESS, ret);

            /* Peer is silent, read() must time out */
            start = System.nanoTime();
            try {
                ret = ssl.read(buf, 0, buf.length, timeoutMs);
                fail("read() with " + timeoutMs + " ms timeout and a " +
                    "silent peer returned " + ret + " after " +
                    ((System.nanoTime() - start) / 1000000) + " ms, " +
                    "expected SocketTimeoutException");
            } catch (SocketTimeoutException e) {
                elapsedMs = (System.nanoTime() - start) / 1000000;
                /* Allow for coarse select() timer resolution on Windows */
                assertTrue("read() timed out early, after " + elapsedMs +
                    " ms", elapsedMs >= timeoutMs - 100);
                assertTrue("read() timed out late, after " + elapsedMs +
                    " ms", elapsedMs < timeoutMs + 9000);
            }

            /* Session is still usable after the timeout */
            sendLatch.countDown();
            ret = ssl.read(buf, 0, buf.length, 10000);
            assertEquals(msg.length, ret);
            assertArrayEquals(msg, Arrays.copyOf(buf, ret));

            clientDone.countDown();
            srvFuture.get(10, TimeUnit.SECONDS);

        } finally {
            sendLatch.countDown();
            clientDone.countDown();
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            if (srvSocket != null) {
                srvSocket.close();
            }
            if (es != null) {
                es.shutdown();
                es.awaitTermination(10, TimeUnit.SECONDS);
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
        }
    }

    /**
     * A read() waiting for data when close() starts, which calls
     * interruptBlockedIO() then restoreFdBlocking(), must not use the socket
     * again once woken. Partial TLS record data from the peer would otherwise
     * leave wolfSSL_read() waiting in recv() on a socket that is blocking
     * again on Windows, with no timeout.
     */
    @Test
    public void test_WolfSSLSession_readAfterRestoreFdBlocking()
        throws Exception {

        final CountDownLatch sendLatch = new CountDownLatch(1);
        final CountDownLatch clientDone = new CountDownLatch(1);
        ServerSocket srvSocket = null;
        Socket cliSock = null;
        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;
        WolfSSLSession ssl = null;
        ExecutorService es = null;
        ExecutorService readEs = null;
        int ret;

        try {
            srvSocket = new ServerSocket(0, 0,
                InetAddress.getLoopbackAddress());
            srvSocket.setSoTimeout(10000);
            final ServerSocket srv = srvSocket;

            srvCtx = createAndSetupWolfSSLContext(srvCert, srvKey,
                WolfSSL.SSL_FILETYPE_PEM, cliCert,
                WolfSSL.SSLv23_ServerMethod());
            cliCtx = createAndSetupWolfSSLContext(cliCert, cliKey,
                WolfSSL.SSL_FILETYPE_PEM, caCert,
                WolfSSL.SSLv23_ClientMethod());
            final WolfSSLContext sCtx = srvCtx;

            /* Server finishes the handshake, then when released sends the
             * first byte of a TLS record header directly on the socket */
            es = Executors.newSingleThreadExecutor();
            Future<Void> srvFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    WolfSSLSession srvSes = null;
                    try (Socket s = srv.accept()) {
                        srvSes = new WolfSSLSession(sCtx);
                        assertEquals(WolfSSL.SSL_SUCCESS, srvSes.setFd(s));
                        assertEquals(WolfSSL.SSL_SUCCESS, srvSes.accept(10000));
                        sendLatch.await(20, TimeUnit.SECONDS);
                        s.getOutputStream().write(0x17);
                        s.getOutputStream().flush();

                        clientDone.await(20, TimeUnit.SECONDS);
                        return null;
                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                    }
                }
            });

            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());
            ssl = new WolfSSLSession(cliCtx);
            assertEquals(WolfSSL.SSL_SUCCESS, ssl.setFd(cliSock));
            ret = ssl.connect(10000);
            assertEquals("connect() failed, err = " + ssl.getError(ret),
                WolfSSL.SSL_SUCCESS, ret);

            final WolfSSLSession cliSes = ssl;
            readEs = Executors.newSingleThreadExecutor();
            Future<Exception> readFuture = readEs.submit(
                new Callable<Exception>() {
                    @Override
                    public Exception call() {
                        byte[] buf = new byte[64];
                        try {
                            cliSes.read(buf, 0, buf.length, 20000);
                            return null;
                        } catch (Exception e) {
                            return e;
                        }
                    }
                });

            /* Let read() reach select()/poll(), then start close */
            Thread.sleep(500);
            assertEquals(WolfSSL.SSL_SUCCESS, ssl.interruptBlockedIO());
            assertEquals(WolfSSL.SSL_SUCCESS, ssl.restoreFdBlocking());
            sendLatch.countDown();

            Exception readEx = null;
            try {
                readEx = readFuture.get(5, TimeUnit.SECONDS);
            } catch (TimeoutException e) {
                fail("read() did not return after interruptBlockedIO() " +
                    "and restoreFdBlocking()");
            }
            assertNotNull("read() should throw once close has started",
                readEx);
            assertTrue("Expected SocketException, got: " + readEx,
                (readEx instanceof SocketException) &&
                readEx.getMessage().contains("fd closed during"));

            clientDone.countDown();
            srvFuture.get(10, TimeUnit.SECONDS);

        } finally {
            sendLatch.countDown();
            clientDone.countDown();
            /* Close socket first to release a read() stuck in recv() */
            if (cliSock != null) {
                cliSock.close();
            }
            if (readEs != null) {
                readEs.shutdown();
                readEs.awaitTermination(10, TimeUnit.SECONDS);
            }
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (srvSocket != null) {
                srvSocket.close();
            }
            if (es != null) {
                es.shutdown();
                es.awaitTermination(10, TimeUnit.SECONDS);
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
        }
    }

    /* I/O callbacks that record sent bytes. Sends return WANT_WRITE once
     * the given number of sends have succeeded, until unblock() is called.
     * Receives always return WANT_READ. */
    private static class BlockingSendCb
        implements WolfSSLByteBufferIOSendCallback,
                   WolfSSLByteBufferIORecvCallback {

        private final int sendsBeforeBlock;
        private int sends = 0;
        private boolean blocked = true;
        private final ByteArrayOutputStream sent =
            new ByteArrayOutputStream();

        BlockingSendCb(int sendsBeforeBlock) {
            this.sendsBeforeBlock = sendsBeforeBlock;
        }

        synchronized void unblock() {
            this.blocked = false;
        }

        @Override
        public synchronized int sendCallback(WolfSSLSession ssl,
            ByteBuffer buf, int sz, Object ctx) {

            if (blocked && sends == sendsBeforeBlock) {
                return WolfSSL.WOLFSSL_CBIO_ERR_WANT_WRITE;
            }

            byte[] data = new byte[sz];
            buf.get(data);
            sent.write(data, 0, sz);
            sends++;
            return sz;
        }

        @Override
        public int receiveCallback(WolfSSLSession ssl, ByteBuffer buf,
            int sz, Object ctx) {

            return WolfSSL.WOLFSSL_CBIO_ERR_WANT_READ;
        }

        /* Alert descriptions of the plaintext TLS alert records sent */
        synchronized int[] alertDescriptions() {

            byte[] data = sent.toByteArray();
            assertEquals("expected only 7 byte alert records",
                0, data.length % 7);
            int[] descs = new int[data.length / 7];
            for (int i = 0; i < descs.length; i++) {
                assertEquals("expected alert record", 21, data[i * 7]);
                descs[i] = data[i * 7 + 6];
            }
            return descs;
        }
    }

    /**
     * sendUserCanceled() hitting WANT_WRITE can be finished once the I/O is
     * ready, as documented: call shutdownSSL(), then sendUserCanceled() again
     * if SSL_SENT_SHUTDOWN is still not set.
     */
    @Test
    public void test_WolfSSLSession_sendUserCanceledWantWrite()
        throws Exception {

        final int userCanceled = 90;
        final int closeNotify = 0;
        int ret;
        int[] descs;
        WolfSSLContext cliCtx = null;
        WolfSSLSession ssl = null;

        try {
            cliCtx = new WolfSSLContext(WolfSSL.SSLv23_ClientMethod());

            /* user_canceled blocked */
            ssl = new WolfSSLSession(cliCtx);
            BlockingSendCb cb = new BlockingSendCb(0);
            ssl.setIOSendByteBuffer(cb);
            ssl.setIORecvByteBuffer(cb);
            ret = ssl.sendUserCanceled();
            Assume.assumeTrue("wolfSSL_SendUserCanceled() not compiled in",
                ret != WolfSSL.NOT_COMPILED_IN);
            assertEquals(WolfSSL.SSL_ERROR_WANT_WRITE, ssl.getError(ret));
            assertEquals("close_notify should not be buffered", 0,
                ssl.getShutdown() & WolfSSL.SSL_SENT_SHUTDOWN);
            cb.unblock();
            ssl.shutdownSSL();
            if ((ssl.getShutdown() & WolfSSL.SSL_SENT_SHUTDOWN) == 0) {
                /* wolfSSL after 5.9.2 does not flush it from shutdownSSL() */
                ssl.sendUserCanceled();
            }
            descs = cb.alertDescriptions();
            assertEquals(userCanceled, descs[0]);
            assertEquals(closeNotify, descs[descs.length - 1]);
            ssl.freeSSL();
            ssl = null;

            /* close_notify blocked. wolfSSL before 5.8.4 can not flush a
             * buffered close_notify from shutdownSSL() */
            if (WolfSSL.getLibVersionHex() >= 0x05008004L) {
                ssl = new WolfSSLSession(cliCtx);
                cb = new BlockingSendCb(1);
                ssl.setIOSendByteBuffer(cb);
                ssl.setIORecvByteBuffer(cb);
                ret = ssl.sendUserCanceled();
                assertEquals(WolfSSL.SSL_ERROR_WANT_WRITE, ssl.getError(ret));
                assertTrue("close_notify should be buffered",
                    (ssl.getShutdown() & WolfSSL.SSL_SENT_SHUTDOWN) != 0);
                cb.unblock();
                ssl.shutdownSSL();
                assertArrayEquals(new int[] {userCanceled, closeNotify},
                    cb.alertDescriptions());
            }

        } finally {
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
        }
    }

    @Test
    public void test_WolfSSLSession_sendUserCanceled_AfterFree_Throws()
        throws WolfSSLJNIException, WolfSSLException {

        WolfSSLSession ssl = new WolfSSLSession(ctx);
        ssl.freeSSL();

        try {
            ssl.sendUserCanceled();
            fail("sendUserCanceled() after freeSSL() should throw " +
                 "IllegalStateException");
        } catch (IllegalStateException e) {
            /* expected */
        }
    }

    /**
     * sendUserCanceled() before the handshake must send the alerts, so a
     * client waiting on a ServerHello fails instead of waiting forever.
     *
     * Falls back to shutdownSSL() when native wolfSSL is older than 5.7.2,
     * which sends close_notify before the handshake has finished.
     */
    @Test
    public void test_WolfSSLSession_sendUserCanceledBeforeHandshake()
        throws Exception {

        ServerSocket srvSocket = null;
        Socket cliSock = null;
        WolfSSLContext srvCtx = null;
        WolfSSLContext cliCtx = null;
        WolfSSLSession ssl = null;
        ExecutorService es = null;
        final CountDownLatch clientDone = new CountDownLatch(1);

        try {
            srvSocket = WolfSSLTestCommon.createServerSocket(0);
            srvSocket.setSoTimeout(10000);
            final ServerSocket srv = srvSocket;

            srvCtx = createAndSetupWolfSSLContext(
                srvCert, srvKey, WolfSSL.SSL_FILETYPE_PEM, cliCert,
                WolfSSL.SSLv23_ServerMethod());
            final WolfSSLContext sCtx = srvCtx;

            /* Server cancels the handshake instead of calling accept() */
            es = Executors.newSingleThreadExecutor();
            Future<Integer> srvFuture = es.submit(new Callable<Integer>() {
                @Override
                public Integer call() throws Exception {
                    WolfSSLSession srvSes = null;
                    try (Socket s = srv.accept()) {
                        srvSes = new WolfSSLSession(sCtx);
                        assertEquals(WolfSSL.SSL_SUCCESS, srvSes.setFd(s));
                        if (srvSes.sendUserCanceled() ==
                                WolfSSL.NOT_COMPILED_IN) {
                            srvSes.shutdownSSL();
                        }
                        int shutdown = srvSes.getShutdown();

                        /* Keep socket open until client has read the
                         * alerts, closing with unread data sends a reset */
                        clientDone.await(30, TimeUnit.SECONDS);
                        return shutdown;
                    } finally {
                        if (srvSes != null) {
                            srvSes.freeSSL();
                        }
                    }
                }
            });

            cliCtx = new WolfSSLContext(WolfSSL.SSLv23_ClientMethod());
            cliSock = new Socket(InetAddress.getLoopbackAddress(),
                srvSocket.getLocalPort());
            ssl = new WolfSSLSession(cliCtx);
            assertEquals(WolfSSL.SSL_SUCCESS, ssl.setFd(cliSock));

            try {
                int ret = ssl.connect(10000);
                assertNotEquals("Handshake should fail after server " +
                    "cancels it", WolfSSL.SSL_SUCCESS, ret);
            } catch (SocketTimeoutException e) {
                fail("Client did not receive alerts from server " +
                    "cancelling the handshake");
            }
            clientDone.countDown();

            int shutdown = srvFuture.get(10, TimeUnit.SECONDS);
            assertTrue("close_notify should be sent before handshake",
                (shutdown & WolfSSL.SSL_SENT_SHUTDOWN) != 0);

        } finally {
            clientDone.countDown();
            if (ssl != null) {
                ssl.freeSSL();
            }
            if (cliSock != null) {
                cliSock.close();
            }
            if (srvSocket != null) {
                srvSocket.close();
            }
            if (es != null) {
                es.shutdown();
                es.awaitTermination(10, TimeUnit.SECONDS);
            }
            if (cliCtx != null) {
                cliCtx.free();
            }
            if (srvCtx != null) {
                srvCtx.free();
            }
        }
    }
}

