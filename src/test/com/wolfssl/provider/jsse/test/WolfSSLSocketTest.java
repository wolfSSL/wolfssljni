/* WolfSSLSocketTest.java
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

package com.wolfssl.provider.jsse.test;

import org.junit.Assume;
import org.junit.Rule;
import org.junit.Test;
import org.junit.BeforeClass;
import org.junit.AfterClass;
import org.junit.rules.TestRule;
import static org.junit.Assert.*;

import com.wolfssl.test.TimedTestWatcher;

import java.util.List;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.Collection;
import java.util.ArrayList;
import java.util.Random;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionHandler;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.atomic.AtomicIntegerArray;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;

import java.io.InputStream;
import java.io.OutputStream;
import java.io.FileInputStream;
import java.io.ByteArrayInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.StringWriter;
import java.io.PrintWriter;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.net.Socket;
import java.net.ServerSocket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.ConnectException;
import javax.net.SocketFactory;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import java.security.Security;
import java.security.Provider;
import java.security.KeyStore;
import java.net.InetSocketAddress;
import java.net.InetAddress;

import java.io.IOException;
import java.io.FileNotFoundException;
import java.security.KeyStoreException;
import java.security.KeyManagementException;
import java.security.NoSuchProviderException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.PrivateKey;
import java.security.KeyFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.lang.ref.WeakReference;
import java.lang.reflect.Field;
import java.io.BufferedInputStream;
import java.util.Base64;

import com.wolfssl.provider.jsse.WolfSSLProvider;
import com.wolfssl.provider.jsse.WolfSSLSocketFactory;
import com.wolfssl.provider.jsse.WolfSSLSocket;
import com.wolfssl.provider.jsse.WolfSSLImplementSSLSession;
import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLContext;
import com.wolfssl.WolfSSLException;
import com.wolfssl.WolfSSLJNIException;
import com.wolfssl.WolfSSLSession;

/* Tests run by this class:
    public void testGetSupportedCipherSuites();
    public void testGetSetEnabledCipherSuites();
    public void testGetSupportedProtocols();
    public void testGetSetEnabledProtocols();
    public void testClientServerThreaded();
    public void testExtendedThreadingUse();
    public void testPreConsumedSocket();
    public void testCreateSocketNullHost();
    public void testEnableSessionCreation();
    public void testSetUseClientMode();
    public void testSwitchClientModeBeforeHandshake();
    public void testGetSSLParameters();
    public void testAddHandshakeCompletedListener();
    public void testGetSession();
    public void testConnectSocketAddressPreservesHostname();
    public void testConnectSocketAddressHttpsEndpointIdentification();
    public void testSetNeedClientAuth();
    public void testProtocolTLSv10();
    public void testProtocolTLSv11();
    public void testProtocolTLSv12();
    public void testProtocolTLSv13();
    public void testSessionResumption();
    public void testSessionResumptionWithTicketEnabled();
    public void testDoubleSocketClose();
    public void testSocketConnectException();
    public void testSocketCloseInterruptsWrite();
    public void testSocketCloseInterruptsRead();
    public void testSocketCloseDuringConcurrentWrite();
    public void testSocketCloseDuringConcurrentRead();
    public void testSSLHandshakeExceptionCauseChain();
 */
public class WolfSSLSocketTest {

    @Rule
    public TestRule testWatcher = TimedTestWatcher.create();

    public final static char[] jksPass = "wolfSSL test".toCharArray();
    private final static String ctxProvider = "wolfJSSE";
    private static WolfSSLTestFactory tf;

    private SSLContext ctx = null;
    protected Object portLock = new Object();

    static boolean clientFlag = false;
    static boolean serverFlag = false;

    private static String allProtocols[] = {
        "TLSv1",
        "TLSv1.1",
        "TLSv1.2",
        "TLSv1.3",
        "TLS"
    };

    private static ArrayList<String> enabledProtocols =
        new ArrayList<String>();

    /* list of SSLSocketFactories for each protocol supported */
    private static ArrayList<SSLSocketFactory> sockFactories =
        new ArrayList<SSLSocketFactory>();

    /* list of SSLSocket for each SSLSocketFactory in sockFactories */
    private static ArrayList<SSLSocket> socks = new ArrayList<SSLSocket>();

    @BeforeClass
    public static void testSetupSocketFactory() throws NoSuchProviderException,
        NoSuchAlgorithmException, IllegalStateException,
        KeyManagementException, Exception {

        SSLContext ctx;
        KeyManagerFactory km;
        TrustManagerFactory tm;
        KeyStore pKey, cert;

        System.out.println("WolfSSLSocket Class");

        tf = new WolfSSLTestFactory();

        /* install wolfJSSE provider at runtime */
        Security.insertProviderAt(new WolfSSLProvider(), 1);

        Provider p = Security.getProvider("wolfJSSE");
        assertNotNull(p);

        /* Start static lists empty so running this again in the same JVM does
         * not add duplicate entries */
        enabledProtocols.clear();
        sockFactories.clear();
        socks.clear();

        /* populate enabledProtocols */
        for (int i = 0; i < allProtocols.length; i++) {
            try {
                ctx = SSLContext.getInstance(allProtocols[i], "wolfJSSE");
                enabledProtocols.add(allProtocols[i]);

            } catch (NoSuchAlgorithmException e) {
                /* protocol not enabled */
            }
        }

        try {
            tf = new WolfSSLTestFactory();
        } catch (WolfSSLException e) {
            e.printStackTrace();
        }

        try {
            /* set up KeyStore */
            InputStream stream = new FileInputStream(tf.clientJKS);
            pKey = KeyStore.getInstance(tf.keyStoreType);
            pKey.load(stream, jksPass);
            stream.close();

            stream = new FileInputStream(tf.clientJKS);
            cert = KeyStore.getInstance(tf.keyStoreType);
            cert.load(stream, jksPass);
            stream.close();

            /* trust manager (certificates) */
            tm = TrustManagerFactory.getInstance("SunX509");
            tm.init(cert);

            /* load private key */
            km = KeyManagerFactory.getInstance("SunX509");
            km.init(pKey, jksPass);

        } catch (KeyStoreException kse) {
            throw new Exception(kse);
        } catch (FileNotFoundException fnfe) {
            throw new Exception(fnfe);
        } catch (IOException ioe) {
            throw new Exception(ioe);
        }

        for (int i = 0; i < enabledProtocols.size(); i++) {
            ctx = SSLContext.getInstance(enabledProtocols.get(i), "wolfJSSE");

            ctx.init(km.getKeyManagers(), tm.getTrustManagers(), null);

            SSLSocketFactory sf = ctx.getSocketFactory();
            sockFactories.add(sf);

            SSLSocket s;
            try {
                s = (SSLSocket)sf.createSocket("www.example.com", 443);
            } catch (Exception e) {
                /* skip adding, no Internet connection */
                continue;
            }

            socks.add(s);
        }
    }

    @AfterClass
    public static void testCleanupSockets() {

        /* Close connections opened by testSetupSocketFactory() */
        for (SSLSocket s : socks) {
            closeQuietly(s);
        }
        socks.clear();
    }

    @Test
    public void testGetSupportedCipherSuites()
        throws NoSuchProviderException, NoSuchAlgorithmException {

        for (int i = 0; i < socks.size(); i++) {
            SSLSocket s = socks.get(i);
            String[] cipherSuites = s.getSupportedCipherSuites();

            if (cipherSuites == null) {
                fail("SSLSocket.getSupportedCipherSuites() failed");
            }

            /* verify we return a copy */
            assertNotSame(cipherSuites, s.getSupportedCipherSuites());
        }

    }

    @Test
    public void testGetSetEnabledCipherSuites()
        throws NoSuchProviderException, NoSuchAlgorithmException {

        for (int i = 0; i < socks.size(); i++) {
            SSLSocket s = socks.get(i);
            String[] cipherSuites = s.getEnabledCipherSuites();

            if (cipherSuites == null) {
                fail("SSLSocket.getEnabledCipherSuites() failed");
            }

            /* verify we return a copy */
            assertNotSame(cipherSuites, s.getEnabledCipherSuites());

            /* test failure, null input */
            try {
                s.setEnabledCipherSuites(null);
                fail("SSLSocket.setEnabledCipherSuites() failed");
            } catch (IllegalArgumentException e) {
                /* expected */
            }

            /* test failure, empty array */
            try {
                String[] empty = {};
                s.setEnabledCipherSuites(empty);
                fail("SSLSocket.setEnabledCipherSuites() failed");
            } catch (IllegalArgumentException e) {
                /* expected */
            }

            /* test failure, bad value */
            try {
                String[] badvalue = { "badvalue" };
                s.setEnabledCipherSuites(badvalue);
                fail("SSLSocket.setEnabledCipherSuites() failed");
            } catch (IllegalArgumentException e) {
                /* expected */
            }

            /* test set from supported suites */
            String[] suites = s.getSupportedCipherSuites();
            s.setEnabledCipherSuites(suites);

            /* test set from enabled suites */
            suites = s.getEnabledCipherSuites();
            s.setEnabledCipherSuites(suites);

            /* test that set works, using get to check */
            String[] oneSuite = {suites[1]};
            s.setEnabledCipherSuites(oneSuite);
            String[] after = s.getEnabledCipherSuites();
            if (after.length != 1 || !after[0].equals(oneSuite[0])) {
                fail("SSLSocket.setEnabledCipherSuites() failed");
            }
        }

    }

    @Test
    public void testServerUsesClientCipherSuitePreference() throws Exception {

        this.ctx = tf.createSSLContext("TLS", "wolfJSSE");

        String[] serverSuites = {
            "TLS_AES_256_GCM_SHA384",
            "TLS_AES_128_GCM_SHA256"
        };

        String[] clientSuites = {
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384"
        };

        /* --- Case 1: default (server order) --- */
        SSLServerSocket ss1 = WolfSSLTestFactory.createServerSocket(ctx, 0);
        ss1.setEnabledCipherSuites(serverSuites);

        SSLSocket cs1 = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs1.setEnabledCipherSuites(clientSuites);
        cs1.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss1.getLocalPort()));

        final SSLSocket server1 = (SSLSocket)ss1.accept();

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> f1 = es.submit(() -> {
            server1.startHandshake();
            return null;
        });

        cs1.startHandshake();
        f1.get();

        String chosen1 = cs1.getSession().getCipherSuite();
        /* Note: WolfSSL may report TLS 1.3 ciphers in IANA standard or wolfSSL
         * alias depending on wolfSSL configuration. */
        if (!"TLS_AES_256_GCM_SHA384".equals(chosen1) &&
            !"TLS13-AES256-GCM-SHA384".equals(chosen1)) {
            fail("Expected server preference cipher (AES_256), got " + chosen1);
        }

        /* Case 2 may bind this same port again, so invalidate the session
         * to keep case 2 from resuming it with the server-order cipher. */
        cs1.getSession().invalidate();
        cs1.close();
        server1.close();
        ss1.close();

        /* --- Case 2: server honors client order --- */
        SSLServerSocket ss2 = WolfSSLTestFactory.createServerSocket(ctx, 0);
        ss2.setEnabledCipherSuites(serverSuites);

        /* Do not honor local cipher suites preference */
        SSLParameters ss2Params = ss2.getSSLParameters();
        ss2Params.setUseCipherSuitesOrder(false);
        ss2.setSSLParameters(ss2Params);

        SSLSocket cs2 = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs2.setEnabledCipherSuites(clientSuites);
        cs2.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss2.getLocalPort()));

        final SSLSocket server2 = (SSLSocket)ss2.accept();

        Future<Void> f2 = es.submit(() -> {
            server2.startHandshake();
            return null;
        });

        cs2.startHandshake();
        f2.get();

        String chosen2 = cs2.getSession().getCipherSuite();
        /* Note: WolfSSL may report TLS 1.3 ciphers in IANA standard or wolfSSL
         * alias depending on wolfSSL configuration. */
        if (!"TLS_AES_128_GCM_SHA256".equals(chosen2) &&
            !"TLS13-AES128-GCM-SHA256".equals(chosen2)) {
            fail("Expected client preference cipher (AES_128), got " + chosen2);
        }

        cs2.close();
        server2.close();
        ss2.close();
        es.shutdown();

    }

    /**
     * A valid TLS 1.2 DHE_RSA handshake over a 2048 bit FFDHE group must
     * complete even with the legacy jdk.tls.ephemeralDHKeySize property set.
     * The group is above the DH minimum, so checkKeySize must not reject it.
     */
    @Test
    public void testLegacyEphemeralDHKeySizeAllowsValidDheHandshake()
        throws Exception {

        Assume.assumeTrue("TLS 1.2 and RSA required in native wolfSSL",
            WolfSSL.TLSv12Enabled() && WolfSSL.RsaEnabled());

        String[] dheSuites = dheRsaIanaSuites();
        Assume.assumeTrue("DHE_RSA cipher suites not available",
            dheSuites.length > 0);

        synchronized (WolfSSLPQCTestUtil.GROUP_PROP_LOCK) {
            String prevWolf = WolfSSLPQCTestUtil.setCurvesProperty(null);
            String prevJdk =
                WolfSSLPQCTestUtil.setJdkNamedGroupsProperty("ffdhe2048");
            String prevEphemeral =
                System.getProperty("jdk.tls.ephemeralDHKeySize");
            System.clearProperty("jdk.tls.ephemeralDHKeySize");

            try {
                /* Probe without legacy property first, skip if build cannot
                 * complete ffdhe2048 DHE handshake. */
                try {
                    tls12SocketHandshake(dheSuites, dheSuites);
                } catch (Exception e) {
                    Assume.assumeNoException(
                        "TLS 1.2 ffdhe2048 DHE handshake not supported by " +
                        "this build", e);
                }

                /* Legacy property must not cause checkKeySize to reject same
                 * valid handshake. */
                System.setProperty("jdk.tls.ephemeralDHKeySize", "legacy");
                String suite = tls12SocketHandshake(dheSuites, dheSuites);
                assertTrue("negotiated cipher suite must be DHE_RSA, got: " +
                    suite, suite.startsWith("TLS_DHE_RSA_") ||
                    suite.startsWith("DHE-RSA-"));
            }
            finally {
                if (prevEphemeral == null) {
                    System.clearProperty("jdk.tls.ephemeralDHKeySize");
                } else {
                    System.setProperty("jdk.tls.ephemeralDHKeySize",
                        prevEphemeral);
                }
                WolfSSLPQCTestUtil.restoreCurvesProperty(prevWolf);
                WolfSSLPQCTestUtil.restoreJdkNamedGroupsProperty(prevJdk);
            }
        }
    }

    /* Complete a TLS 1.2 SSLSocket handshake with the given server and
     * client cipher suites and return the negotiated cipher suite. On
     * failure throws the server exception if the server handshake failed,
     * otherwise the client exception. */
    private String tls12SocketHandshake(String[] srvSuites,
        String[] cliSuites) throws Exception {

        SSLContext ctx = tf.createSSLContext("TLSv1.2", "wolfJSSE");
        SSLServerSocket ss = null;
        SSLSocket cs = null;
        SSLSocket server = null;
        ExecutorService es = Executors.newSingleThreadExecutor();

        try {
            ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
            ss.setEnabledCipherSuites(srvSuites);
            ss.setEnabledProtocols(new String[] { "TLSv1.2" });

            cs = (SSLSocket)ctx.getSocketFactory().createSocket();
            cs.setEnabledCipherSuites(cliSuites);
            cs.setEnabledProtocols(new String[] { "TLSv1.2" });
            cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                ss.getLocalPort()));

            final SSLSocket server0 = (SSLSocket)ss.accept();
            server = server0;

            Future<Void> f = es.submit(() -> {
                server0.startHandshake();
                return null;
            });

            Exception cliEx = null;
            try {
                cs.startHandshake();
            } catch (Exception e) {
                cliEx = e;
                /* Close client so a still waiting server fails fast */
                cs.close();
            }

            try {
                f.get(10, TimeUnit.SECONDS);
            } catch (ExecutionException e) {
                Throwable cause = e.getCause();
                throw (cause instanceof Exception) ? (Exception)cause : e;
            } catch (TimeoutException e) {
                throw (cliEx != null) ? cliEx : e;
            }
            if (cliEx != null) {
                throw cliEx;
            }

            return cs.getSession().getCipherSuite();
        }
        finally {
            es.shutdownNow();
            if (cs != null) {
                cs.close();
            }
            if (server != null) {
                server.close();
            }
            if (ss != null) {
                ss.close();
            }
        }
    }

    /* IANA-named DHE_RSA cipher suites compiled into native wolfSSL. */
    private static String[] dheRsaIanaSuites() {
        ArrayList<String> matched = new ArrayList<>();
        for (String suite : WolfSSL.getCiphersIana()) {
            if (suite.startsWith("TLS_DHE_RSA_")) {
                matched.add(suite);
            }
        }
        return matched.toArray(new String[matched.size()]);
    }

    /**
     * A handshake with no cipher suite in common must report the native
     * MATCH_SUITE_ERROR from the server. Native wolfSSL compiled with
     * OPENSSL_EXTRA converts that error to SSL_ERROR_SYSCALL in
     * wolfSSL_get_error(), which reads as an I/O error instead.
     */
    @Test
    public void testCipherSuiteMismatchReportsMatchSuiteError()
        throws Exception {

        final String srvSuite = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        final String cliSuite = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";

        Assume.assumeTrue("TLS 1.2 and RSA required in native wolfSSL",
            WolfSSL.TLSv12Enabled() && WolfSSL.RsaEnabled());
        List<String> available = Arrays.asList(WolfSSL.getCiphersIana());
        Assume.assumeTrue("ECDHE_RSA AES-GCM cipher suites not available",
            available.contains(srvSuite) && available.contains(cliSuite));

        try {
            tls12SocketHandshake(new String[] { srvSuite },
                new String[] { cliSuite });
            fail("Handshake should fail with no common cipher suite");
        } catch (SSLHandshakeException e) {
            String msg = e.getMessage();
            assertTrue("Server error should report MATCH_SUITE_ERROR, " +
                "got: " + msg, msg.contains("error code: " +
                WolfSSL.MATCH_SUITE_ERROR + ","));
        }
    }

    /**
     * When the peer closes the TCP connection without sending close_notify,
     * InputStream.read() must return the data already received and then
     * end of stream. Native wolfSSL returns 0 with SOCKET_PEER_CLOSED_E,
     * which wolfSSL_get_error() converts to SSL_ERROR_SYSCALL when compiled
     * with OPENSSL_EXTRA, and read() used to return 0 in that case.
     */
    @Test
    public void testReadReturnsEndOfStreamAfterPeerClose() throws Exception {

        Assume.assumeTrue("TLS 1.2 required in native wolfSSL",
            WolfSSL.TLSv12Enabled());

        final SSLContext ctx = tf.createSSLContext("TLSv1.2", "wolfJSSE");
        final byte[] msg = "hello".getBytes(StandardCharsets.UTF_8);
        final ServerSocket ss = WolfSSLTestFactory.createServerSocket(0);
        SSLSocket cs = null;
        ExecutorService es = Executors.newSingleThreadExecutor();

        try {
            /* Layer TLS over a plain socket so the server can close TCP
             * without sending close_notify */
            Future<Void> f = es.submit(() -> {
                Socket s = ss.accept();
                SSLSocket server = null;
                try {
                    server = (SSLSocket)ctx.getSocketFactory()
                        .createSocket(s, "localhost", s.getPort(), false);
                    server.setUseClientMode(false);
                    server.startHandshake();
                    server.getOutputStream().write(msg);
                }
                finally {
                    /* Close TCP first so server.close() skips close_notify */
                    s.close();
                    if (server != null) {
                        server.close();
                    }
                }
                return null;
            });

            cs = (SSLSocket)ctx.getSocketFactory().createSocket(
                "localhost", ss.getLocalPort());
            cs.setSoTimeout(10000);
            cs.startHandshake();
            f.get(10, TimeUnit.SECONDS);

            InputStream in = cs.getInputStream();
            byte[] buf = new byte[msg.length];
            assertEquals("read() should return data sent before close",
                msg.length, in.read(buf, 0, buf.length));
            assertEquals("read() should return end of stream after peer " +
                "closed connection", -1, in.read(buf, 0, buf.length));
        }
        finally {
            es.shutdownNow();
            if (cs != null) {
                cs.close();
            }
            ss.close();
        }
    }

    @Test
    public void testGetSupportedProtocols()
        throws NoSuchProviderException, NoSuchAlgorithmException {

        for (int i = 0; i < socks.size(); i++) {
            SSLSocket s = socks.get(i);
            String[] protocols = s.getSupportedProtocols();

            if (protocols == null) {
                fail("SSLSocket.getSupportedProtocols() failed");
            }

            /* verify we return a copy */
            assertNotSame(protocols, s.getSupportedProtocols());
        }

    }

    @Test
    public void testGetSetEnabledProtocols()
        throws NoSuchProviderException, NoSuchAlgorithmException {

        for (int i = 0; i < socks.size(); i++) {
            SSLSocket s = socks.get(i);
            String[] protocols = s.getEnabledProtocols();

            if (protocols == null) {
                fail("SSLSocket.getEnabledProtocols() failed");
            }

            /* verify we return a copy */
            assertNotSame(protocols, s.getEnabledProtocols());

            /* test failure, null input */
            try {
                s.setEnabledProtocols(null);
                fail("SSLSocket.setEnabledProtocols() failed");
            } catch (IllegalArgumentException e) {
                /* expected */
            }

            String[] savedProtos = s.getEnabledProtocols();

            /* test empty array accepted */
            try {
                String[] empty = {};
                s.setEnabledProtocols(empty);
            } catch (IllegalArgumentException e) {
                fail("SSLSocket.setEnabledProtocols() should accept empty");
            }

            s.setEnabledProtocols(savedProtos);

            /* test failure, bad value */
            try {
                String[] badvalue = { "badvalue" };
                s.setEnabledProtocols(badvalue);
                fail("SSLSocket.setEnabledProtocols() failed");
            } catch (IllegalArgumentException e) {
                /* expected */
            }

            /* test set from supported protocols */
            String[] protos = s.getSupportedProtocols();
            s.setEnabledProtocols(protos);

            /* test set from enabled protos */
            protos = s.getEnabledProtocols();
            s.setEnabledProtocols(protos);

            /* test that set works, using get to check */
            String[] oneProto = {protos[0]};
            s.setEnabledProtocols(oneProto);
            String[] after = s.getEnabledProtocols();
            if (after.length != 1 || !after[0].equals(oneProto[0])) {
                fail("SSLSocket.setEnabledProtocols() failed");
            }

            /* test that removing protocols with jdk.tls.disabledAlgorithms
             * behaves as expected */
            synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
                String originalProperty =
                    Security.getProperty("jdk.tls.disabledAlgorithms");

                try {
                    Security.setProperty(
                        "jdk.tls.disabledAlgorithms", "TLSv1");
                    s.setEnabledProtocols(new String[] {"TLSv1"});
                    fail("SSLSocket.setEnabledProtocols() failed");
                } catch (IllegalArgumentException e) {
                    /* expected */
                }

                try {
                    Security.setProperty(
                        "jdk.tls.disabledAlgorithms", "TLSv1.1");
                    s.setEnabledProtocols(new String[] {"TLSv1.1"});
                    fail("SSLSocket.setEnabledProtocols() failed");
                } catch (IllegalArgumentException e) {
                    /* expected */
                }

                try {
                    Security.setProperty(
                        "jdk.tls.disabledAlgorithms", "TLSv1.2");
                    s.setEnabledProtocols(new String[] {"TLSv1.2"});
                    fail("SSLSocket.setEnabledProtocols() failed");
                } catch (IllegalArgumentException e) {
                    /* expected */
                }

                try {
                    Security.setProperty(
                        "jdk.tls.disabledAlgorithms", "TLSv1.3");
                    s.setEnabledProtocols(new String[] {"TLSv1.3"});
                    fail("SSLSocket.setEnabledProtocols() failed");
                } catch (IllegalArgumentException e) {
                    /* expected */
                }

                /* restore original property value */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    originalProperty);
            }
        }

    }

    @Test
    public void testEnabledSupportedCurvesProperty() throws Exception {

        SSLServerSocket ss = null;
        TestServer server = null;
        TestClient client = null;
        Exception srvException = null;
        Exception cliException = null;
        CountDownLatch sDoneLatch = null;
        CountDownLatch cDoneLatch = null;

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        /* Save existing Security property before setting */
        String originalProperty =
            Security.getProperty("wolfjsse.enabledSupportedCurves");

        /* Test with empty property */
        {
            Security.setProperty("wolfjsse.enabledSupportedCurves", "");

            /* create SSLServerSocket first to get ephemeral port */
            ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

            TestArgs sArgs = new TestArgs(null, null, true, true, true, null);
            TestArgs cArgs = new TestArgs(null, null, false, false, true, null);

            sDoneLatch = new CountDownLatch(1);
            cDoneLatch = new CountDownLatch(1);

            server = new TestServer(this.ctx, ss, sArgs, 1, sDoneLatch);
            server.start();
            client = new TestClient(this.ctx, ss.getLocalPort(), cArgs,
                cDoneLatch);
            client.start();

            cDoneLatch.await();
            sDoneLatch.await();

            srvException = server.getException();
            if (srvException != null) {
                Security.setProperty("wolfjsse.enabledSupportedCurves",
                    originalProperty);
                throw srvException;
            }

            cliException = client.getException();
            if (cliException != null) {
                Security.setProperty("wolfjsse.enabledSupportedCurves",
                    originalProperty);
                throw cliException;
            }

            try {
                client.join(1000);
                server.join(1000);

            } catch (InterruptedException e) {
                System.out.println("interrupt happened");
                Security.setProperty("wolfjsse.enabledSupportedCurves",
                    originalProperty);
                fail("Threaded client/server test failed");
            }
        }

        /* Test with single property entry */
        {
            Security.setProperty("wolfjsse.enabledSupportedCurves",
                "secp256r1");

            /* create SSLServerSocket first to get ephemeral port */
            ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

            TestArgs sArgs = new TestArgs(null, null, true, true, true, null);
            TestArgs cArgs = new TestArgs(null, null, false, false, true, null);

            sDoneLatch = new CountDownLatch(1);
            cDoneLatch = new CountDownLatch(1);

            server = new TestServer(this.ctx, ss, sArgs, 1, sDoneLatch);
            server.start();
            client = new TestClient(this.ctx, ss.getLocalPort(), cArgs,
                cDoneLatch);
            client.start();

            cDoneLatch.await();
            sDoneLatch.await();

            srvException = server.getException();
            if (srvException != null) {
                Security.setProperty("wolfjsse.enabledSupportedCurves",
                    originalProperty);
                throw srvException;
            }

            cliException = client.getException();
            if (cliException != null) {
                Security.setProperty("wolfjsse.enabledSupportedCurves",
                    originalProperty);
                throw cliException;
            }

            try {
                client.join(1000);
                server.join(1000);

            } catch (InterruptedException e) {
                System.out.println("interrupt happened");
                Security.setProperty("wolfjsse.enabledSupportedCurves",
                    originalProperty);
                fail("Threaded client/server test failed");
            }
        }

        /* Test with multiple property entries */
        {
            Security.setProperty("wolfjsse.enabledSupportedCurves",
                "secp256r1, secp521r1");

            /* create SSLServerSocket first to get ephemeral port */
            ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

            TestArgs sArgs = new TestArgs(null, null, true, true, true, null);
            TestArgs cArgs = new TestArgs(null, null, false, false, true, null);

            sDoneLatch = new CountDownLatch(1);
            cDoneLatch = new CountDownLatch(1);

            server = new TestServer(this.ctx, ss, sArgs, 1, sDoneLatch);
            server.start();
            client = new TestClient(this.ctx, ss.getLocalPort(), cArgs,
                cDoneLatch);
            client.start();

            cDoneLatch.await();
            sDoneLatch.await();

            srvException = server.getException();
            if (srvException != null) {
                Security.setProperty("wolfjsse.enabledSupportedCurves",
                    originalProperty);
                throw srvException;
            }

            cliException = client.getException();
            if (cliException != null) {
                Security.setProperty("wolfjsse.enabledSupportedCurves",
                    originalProperty);
                throw cliException;
            }

            try {
                client.join(1000);
                server.join(1000);

            } catch (InterruptedException e) {
                System.out.println("interrupt happened");
                Security.setProperty("wolfjsse.enabledSupportedCurves",
                    originalProperty);
                fail("Threaded client/server test failed");
            }
        }

        /* Test with invalid property entries.
         * Only need to start client thread, since it throws exception
         * before connecting to server. */
        {
            Security.setProperty("wolfjsse.enabledSupportedCurves",
                "badone, badtwo");

            /* create SSLServerSocket first to get ephemeral port */
            ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

            TestArgs cArgs = new TestArgs(null, null, false, false, true, null);

            cDoneLatch = new CountDownLatch(1);

            client = new TestClient(this.ctx, ss.getLocalPort(), cArgs,
                cDoneLatch);
            client.start();

            cDoneLatch.await();

            cliException = client.getException();
            if (cliException != null) {
                /* expected Exception here, bad Supported Curve values */
            }

            try {
                client.join(1000);
                /* server.join(1000); */

            } catch (InterruptedException e) {
                System.out.println("interrupt happened");
                Security.setProperty("wolfjsse.enabledSupportedCurves",
                    originalProperty);
                fail("Threaded client/server test failed");
            }
        }

        /* restore original property value */
        if (originalProperty == null) {
            /* set property to empty if original was not set */
            Security.setProperty("wolfjsse.enabledSupportedCurves", "");
        } else {
            Security.setProperty("wolfjsse.enabledSupportedCurves",
                originalProperty);
        }

    }

    @Test
    public void testClientServerThreaded() throws Exception {

        CountDownLatch sDoneLatch = null;
        CountDownLatch cDoneLatch = null;

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        TestArgs sArgs = new TestArgs(null, null, true, true, true, null);
        TestArgs cArgs = new TestArgs(null, null, false, false, true, null);

        sDoneLatch = new CountDownLatch(1);
        cDoneLatch = new CountDownLatch(1);

        TestServer server = new TestServer(this.ctx, ss, sArgs, 1, sDoneLatch);
        server.start();

        TestClient client = new TestClient(this.ctx, ss.getLocalPort(), cArgs,
            cDoneLatch);
        client.start();

        cDoneLatch.await();
        sDoneLatch.await();

        Exception srvException = server.getException();
        if (srvException != null) {
            throw srvException;
        }

        Exception cliException = client.getException();
        if (cliException != null) {
            throw cliException;
        }

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("Threaded client/server test failed");
        }

    }

    public void alpnClientServerRunner(TestArgs sArgs, TestArgs cArgs,
        boolean expectingException) throws Exception {

        CountDownLatch sDoneLatch = null;
        CountDownLatch cDoneLatch = null;

        if (sArgs == null || cArgs == null) {
            throw new Exception("client/server TestArgs can not be null");
        }

        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        sDoneLatch = new CountDownLatch(1);
        cDoneLatch = new CountDownLatch(1);

        TestServer server = new TestServer(this.ctx, ss, sArgs, 1, sDoneLatch);
        server.start();

        TestClient client = new TestClient(this.ctx, ss.getLocalPort(), cArgs,
            cDoneLatch);
        client.start();

        cDoneLatch.await();
        sDoneLatch.await();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("Threaded client/server test failed");
        }

        Exception srvException = server.getException();
        Exception cliException = client.getException();

        if (srvException != null || cliException != null) {
            if (!expectingException) {
                StringWriter sw = new StringWriter();
                PrintWriter pw = new PrintWriter(sw);
                if (srvException != null) {
                    srvException.printStackTrace(pw);
                }
                if (cliException != null) {
                    cliException.printStackTrace(pw);
                }
                String traceString = sw.toString();
                throw new Exception(traceString);
            }
        }
        else if (expectingException) {
            throw new Exception("Expecting exception but got none");
        }
    }

    @Test
    public void testClientServerThreadedAlpnSelectCallback() throws Exception {

        TestArgs sArgs = null;
        TestArgs cArgs = null;

        /* wolfSSL_set_alpn_select_cb() added in wolfSSL 5.6.6 */
        Assume.assumeTrue(WolfSSL.getLibVersionHex() >= 0x05006006);

        /* Successful test:
         * Sanity check, no ALPN */
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setExpectedAlpn("");
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setExpectedAlpn("");
        alpnClientServerRunner(sArgs, cArgs, false);

        /* Successful test:
         * ALPN callback, server selects matching protocol from client list */
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setAlpnForCallback("h2");
        sArgs.setExpectedAlpn("h2");
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setAlpnList(new String[] {"h2", "http/1.1"});
        cArgs.setExpectedAlpn("h2");
        alpnClientServerRunner(sArgs, cArgs, false);

        /* Successful test:
         * ALPN callback, server selects matching protocol from client list */
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setAlpnForCallback("http/1.1");
        sArgs.setExpectedAlpn("http/1.1");
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setAlpnList(new String[] {"h2", "http/1.1"});
        cArgs.setExpectedAlpn("http/1.1");
        alpnClientServerRunner(sArgs, cArgs, false);

        /* Successful test:
         * ALPN callback, client list is empty so callback not called */
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setAlpnForCallback("h2");
        sArgs.setExpectedAlpn("");
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setAlpnList(null);
        cArgs.setExpectedAlpn("");
        alpnClientServerRunner(sArgs, cArgs, false);

        /* Successful test:
         * ALPN set on client and server without callback */
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setAlpnList(new String[] {"h2"});
        sArgs.setExpectedAlpn("h2");
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setAlpnList(new String[] {"h2", "http/1.1"});
        cArgs.setExpectedAlpn("h2");
        alpnClientServerRunner(sArgs, cArgs, false);

        /* Failure test:
         * ALPN callback, server selects protocol not from client list */
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setAlpnForCallback("invalid");
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setAlpnList(new String[] {"h2", "http/1.1"});
        alpnClientServerRunner(sArgs, cArgs, true);

        /* Successful test:
         * ALPN with GREASE bytes (RFC 8701) containing non-ASCII values.
         * Tests that bytes > 127 are preserved correctly through useALPN()
         * and getAlpnSelectedString(). */
        byte[] greaseBytes = new byte[] {
            (byte)0x0A, (byte)0x1A, (byte)0x2A, (byte)0x3A,
            (byte)0x4A, (byte)0x5A, (byte)0x6A, (byte)0x7A,
            (byte)0x8A, (byte)0x9A, (byte)0xAA, (byte)0xBA,
            (byte)0xCA, (byte)0xDA, (byte)0xEA, (byte)0xFA
        };
        String greaseString = new String(greaseBytes,
            StandardCharsets.ISO_8859_1);
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setAlpnList(new String[] {greaseString});
        sArgs.setExpectedAlpn(greaseString);
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setAlpnList(new String[] {greaseString});
        cArgs.setExpectedAlpn(greaseString);
        alpnClientServerRunner(sArgs, cArgs, false);

        /* Successful test:
         * ALPN callback selects non-ASCII GREASE value */
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setAlpnForCallback(greaseString);
        sArgs.setExpectedAlpn(greaseString);
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setAlpnList(new String[] {greaseString, "h2"});
        cArgs.setExpectedAlpn(greaseString);
        alpnClientServerRunner(sArgs, cArgs, false);

        /* Successful test:
         * ALPN callback selects max length (255 byte) non-ASCII name */
        char[] maxChars = new char[255];
        Arrays.fill(maxChars, '\u00FA');
        String maxName = new String(maxChars);
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setAlpnForCallback(maxName);
        sArgs.setExpectedAlpn(maxName);
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setAlpnList(new String[] {"h2", maxName});
        cArgs.setExpectedAlpn(maxName);
        alpnClientServerRunner(sArgs, cArgs, false);

        /* Failure test:
         * ALPN callback selects char above U+00FF */
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setAlpnForCallback("\u0100");
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setAlpnList(new String[] {"h2", "http/1.1"});
        alpnClientServerRunner(sArgs, cArgs, true);

        /* Failure test:
         * ALPN callback selects a prefix of an offered name */
        sArgs = new TestArgs(null, null, true, true, true, null);
        sArgs.setAlpnForCallback("h");
        cArgs = new TestArgs(null, null, false, false, true, null);
        cArgs.setAlpnList(new String[] {"h2", "http/1.1"});
        alpnClientServerRunner(sArgs, cArgs, true);
    }

    @Test
    public void testAlpnSelectCallbackOpaqueNamesFromSunJSSE()
        throws Exception {

        /* Needs wolfSSL_set_alpn_select_cb() (5.6.6) and a SunJSSE client,
         * which unlike wolfSSL can send commas and NUL bytes */
        Assume.assumeTrue(WolfSSL.getLibVersionHex() >= 0x05006006);
        Assume.assumeTrue("SunJSSE not available",
            Security.getProvider("SunJSSE") != null);

        /* SunJSSE ALPN charset, ISO-8859-1 since JDK 17, 11.0.12, 8u301 */
        String alpnCharset = Security.getProperty("jdk.tls.alpnCharset");
        Assume.assumeTrue("SunJSSE not using ISO-8859-1 for ALPN",
            alpnCharset != null && Charset.forName(alpnCharset).equals(
                StandardCharsets.ISO_8859_1));

        final String grease = new String(
            new byte[] { (byte)0x8A, (byte)0x8A },
            StandardCharsets.ISO_8859_1);
        final String[] offered = { "a,b", "x\u0000y", grease, "h2", "h2" };

        /* Selecting the NUL name must fail, wolfSSL can't send it whole */
        for (final String choice : new String[] { "a,b", grease, "x\u0000y" }) {
            final boolean expectFail = choice.indexOf('\u0000') >= 0;
            SSLContext srvCtx = tf.createSSLContext("TLS", ctxProvider);
            SSLContext cliCtx = tf.createSSLContext("TLS", "SunJSSE");
            final SSLServerSocket ss =
                WolfSSLTestFactory.createServerSocket(srvCtx, 0);
            final AtomicReference<List<String>> seen =
                new AtomicReference<List<String>>();
            final AtomicReference<Exception> srvErr =
                new AtomicReference<Exception>();

            Thread server = new Thread(() -> {
                try (SSLSocket s = (SSLSocket)ss.accept()) {
                    s.setHandshakeApplicationProtocolSelector(
                        (sock, protos) -> {
                            seen.set(new ArrayList<String>(protos));
                            return choice;
                        });
                    s.startHandshake();
                    s.getOutputStream().write('A');
                } catch (Exception e) {
                    srvErr.set(e);
                }
            });
            server.start();

            try (SSLSocket c = (SSLSocket)cliCtx.getSocketFactory()
                    .createSocket("localhost", ss.getLocalPort())) {
                c.setSoTimeout(10000);
                SSLParameters params = c.getSSLParameters();
                params.setApplicationProtocols(offered);
                c.setSSLParameters(params);
                if (expectFail) {
                    try {
                        c.startHandshake();
                        fail("Selecting ALPN name with NUL should fail");
                    } catch (SSLException e) {
                        assertTrue(e.getMessage(), e.getMessage().contains(
                            "no_application_protocol"));
                    }
                }
                else {
                    c.startHandshake();
                    assertEquals('A', c.getInputStream().read());
                    assertEquals(choice, c.getApplicationProtocol());
                }
            } finally {
                server.join(10000);
                ss.close();
            }

            if (!expectFail) {
                assertNull("Server error: " + srvErr.get(), srvErr.get());
            }
            assertEquals(Arrays.asList(offered), seen.get());
        }
    }

    /**
     * Internal multi-threaded SSLSocket-based server.
     * Used when testing concurrent threaded SSLSocket client connections
     * in testExtendedThreadingUse().
     */
    protected class InternalMultiThreadedSSLSocketServer extends Thread
    {
        private int serverPort;
        private volatile int boundPort = -1;
        private CountDownLatch serverOpenLatch = null;
        private int clientConnections = 1;

        public InternalMultiThreadedSSLSocketServer(
            int port, CountDownLatch openLatch, int clientConnections) {
            this.serverPort = port;
            serverOpenLatch = openLatch;
            this.clientConnections = clientConnections;
        }

        public int getBoundPort() {
            return boundPort;
        }

        @Override
        public void run() {
            try {
                SSLContext ctx = tf.createSSLContext("TLS", ctxProvider);
                SSLServerSocket ss =
                    WolfSSLTestFactory.createServerSocket(ctx, serverPort);

                boundPort = ss.getLocalPort();

                while (clientConnections > 0) {
                    serverOpenLatch.countDown();
                    SSLSocket sock = (SSLSocket)ss.accept();
                    ClientHandler client = new ClientHandler(sock);
                    client.start();
                    clientConnections--;
                }

            } catch (Exception e) {
                e.printStackTrace();
                /* Ensure awaiting main thread doesn't hang on bind failure. */
                if (serverOpenLatch != null) {
                    serverOpenLatch.countDown();
                }
            }
        }

        class ClientHandler extends Thread
        {
            SSLSocket sock;

            public ClientHandler(SSLSocket s) {
                sock = s;
            }

            public void run() {
                byte[] response = new byte[80];
                String msg = "I hear you fa shizzle, from Java!";

                try {
                    sock.startHandshake();
                    sock.getInputStream().read(response);
                    sock.getOutputStream().write(msg.getBytes());
                    sock.close();
                } catch (Exception e) {
                    e.printStackTrace();
                }
            }
        }
    } /* InternalMultiThreadedSSLSocketServer */

    /**
     * Internal protected class used by testExtendedThreadingUse(),
     * encapsulates client-side functionality.
     */
    protected class SSLSocketClient
    {
        /* Server host and port to connect SSLSocket client to */
        private int serverPort;
        private String host;

        /* SSLContext, created beforehand and passed via constructor */
        private SSLContext ctx;

        public SSLSocketClient(SSLContext ctx, String host, int port) {
            this.ctx = ctx;
            this.host = host;
            this.serverPort = port;
        }

        /**
         * After creating SSLSocketClient class, call connect() to
         * connect client to server and send/receive simple test data.
         */
        public void connect() throws Exception {

            byte[] inData = new byte[80];

            SSLSocket sock = (SSLSocket)ctx.getSocketFactory().
                createSocket();
            sock.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                serverPort));

            /* Do TLS handshake */
            sock.startHandshake();

            /* Write app data */
            sock.getOutputStream().write("Hello from wolfJSSE".getBytes());

            /* Read response */
            InputStream in = sock.getInputStream();
            if (in == null) {
                throw new Exception("InputStream was null");
            }

            int ret = in.read(inData);
            if (ret <= 0) {
                throw new Exception("InputStream.read() was <= 0");
            }
            sock.close();

            try {
                /* Try to read from InputStream after socket is closed.
                 * We expect an exception to be thrown */
                ret = in.read(inData);
                throw new Exception("No exception thrown on read from " +
                        "InputStream after SSLSocket.close()");

            } catch (Exception e) {
                /* expected */
            }
        }
    }

    /**
     * Extended threading test of SSLSocket class.
     * Launches a simple multi-threaded SSLSocket-based server, which
     * creates a new thread for each incoming client thread. Then, launches
     * "numThreads" concurrent SSLSocket clients which connect to that server.
     *
     * CountDownLatch is used with a 20 second timeout on latch.await(), so
     * that this test will time out and return with error instead of
     * infinitely block if SSLSocket threads end up in a bad state or
     * deadlock and never return.
     */
    @Test
    public void testExtendedThreadingUse()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               InterruptedException, KeyManagementException, KeyStoreException,
               CertificateException, UnrecoverableKeyException, IOException {

        /* Number of SSLSocket client threads to start up */
        int numThreads = 50;

        /* Bind server on an ephemeral port (0) so multiple JVMs running
         * this test concurrently don't collide on a single hardcoded
         * port. The actual bound port is retrieved after the server
         * thread signals it's up. */
        final int svrPort = 0;

        /* Create ExecutorService to launch client SSLSocket threads */
        ExecutorService service = Executors.newFixedThreadPool(numThreads);
        final CountDownLatch latch = new CountDownLatch(numThreads);
        final SSLContext localCtx = tf.createSSLContext("TLS", ctxProvider);

        /* Used to detect timeout of CountDownLatch, don't run infinitely
         * if SSLSocket threads are stalled out or deadlocked */
        boolean returnWithoutTimeout = true;

        /* Keep track of failure and success count */
        final AtomicIntegerArray failures = new AtomicIntegerArray(1);
        final AtomicIntegerArray success = new AtomicIntegerArray(1);
        failures.set(0, 0);
        success.set(0, 0);

        /* This test hangs on Android, marking TODO for later investigation.
         * Seems to be something specific to the test code, not library
         * proper. */
        Assume.assumeFalse(WolfSSLTestFactory.isAndroid());

        /* Start up simple TLS test server */
        CountDownLatch serverOpenLatch = new CountDownLatch(1);
        InternalMultiThreadedSSLSocketServer server =
            new InternalMultiThreadedSSLSocketServer(svrPort, serverOpenLatch,
                numThreads);
        server.start();

        /* Wait for server thread to start up before connecting clients */
        serverOpenLatch.await();

        /* Retrieve the actual bound port. Non-positive means the server
         * failed to bind; fail fast instead of letting each client thread
         * throw IllegalArgumentException on an invalid port. */
        final int actualPort = server.getBoundPort();
        if (actualPort <= 0) {
            fail("Server failed to bind to a valid port, got: " +
                actualPort);
        }

        /* Start up client threads */
        for (int i = 0; i < numThreads; i++) {
            service.submit(new Runnable() {
                @Override public void run() {
                    SSLSocketClient client =
                        new SSLSocketClient(localCtx, "localhost", actualPort);
                    try {
                        client.connect();
                        success.incrementAndGet(0);
                    } catch (Exception e) {
                        e.printStackTrace();
                        failures.incrementAndGet(0);
                    }

                    latch.countDown();
                }
            });
        }

        /* Wait for all client threads to finish, else time out */
        returnWithoutTimeout = latch.await(20, TimeUnit.SECONDS);
        server.join(1000);

        /* check failure count and success count against thread count */
        if (failures.get(0) != 0 || success.get(0) != numThreads) {
            if (returnWithoutTimeout == true) {
                fail("SSLSocket threading error: " +
                     failures.get(0) + " failures, " +
                     success.get(0) + " success, " +
                     numThreads + " num threads total");
            } else {
                fail("SSLSocket threading error, threads timed out");
            }
        }
    }

    @Test
    public void testPreConsumedSocket() throws Exception {

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        /* create plain TCP server socket */
        ServerSocket serverSock = WolfSSLTestFactory.createServerSocket(0);

        /* connect TLS client to TCP server socket */
        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            serverSock.getLocalPort()));

        final Socket server = serverSock.accept();

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    /* read 5 bytes off the TCP socket */
                    byte[] tmp = new byte[5];
                    InputStream in = server.getInputStream();
                    in.read(tmp);

                    /* load them back into a new InputStream */
                    InputStream consumed = new ByteArrayInputStream(tmp);

                    /* create SSLSocket for server from Socket */
                    SSLSocket ss =
                        (SSLSocket)(
                            (WolfSSLSocketFactory)ctx.getSocketFactory())
                        .createSocket(server, consumed, true);

                    ss.startHandshake();

                    /* read 5 bytes from client */
                    OutputStream ssOut = ss.getOutputStream();
                    byte[] outBytes = new byte[] {0x01, 0x02};
                    ssOut.write(outBytes);
                    InputStream ssIn = ss.getInputStream();
                    byte[] inBytes = new byte[2];
                    ssIn.read(inBytes);

                    ss.close();
                    server.close();

                    if (!Arrays.equals(outBytes, inBytes)) {
                        fail();
                    }

                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();
            InputStream csIn = cs.getInputStream();
            byte[] inBytes2 = new byte[2];
            csIn.read(inBytes2);

            OutputStream csOut = cs.getOutputStream();
            byte[] outBytes2 = new byte[] {0x01, 0x02};
            csOut.write(outBytes2);

            cs.close();

            if (!Arrays.equals(outBytes2, inBytes2)) {
                fail();
            }

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        serverSock.close();

    }

    @Test
    public void testPreConsumedSocketPeerReset() throws Exception {
        runPreConsumedSocketPeerDisconnect(true);
    }

    @Test
    public void testPreConsumedSocketPeerClose() throws Exception {
        runPreConsumedSocketPeerDisconnect(false);
    }

    private void runPreConsumedSocketPeerDisconnect(boolean reset)
        throws Exception {

        this.ctx = tf.createSSLContext("TLS", ctxProvider);
        ServerSocket serverSock = WolfSSLTestFactory.createServerSocket(0);
        Socket cs = new Socket(InetAddress.getLoopbackAddress(),
            serverSock.getLocalPort());
        final Socket server = serverSock.accept();
        final CountDownLatch consumedLatch = new CountDownLatch(1);

        /* Handshake record header for a body that never arrives */
        cs.getOutputStream().write(new byte[] {0x16, 0x03, 0x03, 0x00, 0x64});
        cs.getOutputStream().flush();

        /* Daemon thread, so a spinning handshake can't block JVM exit */
        ExecutorService es = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            return t;
        });
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                byte[] tmp = new byte[5];
                int n = server.getInputStream().read(tmp);
                consumedLatch.countDown();

                SSLSocket ss = (SSLSocket)(
                    (WolfSSLSocketFactory)ctx.getSocketFactory())
                    .createSocket(server, new ByteArrayInputStream(tmp, 0, n),
                        true);
                try {
                    ss.startHandshake();
                } finally {
                    ss.close();
                }
                return null;
            }
        });

        try {
            assertTrue("server did not read record header",
                consumedLatch.await(10, TimeUnit.SECONDS));
            if (reset) {
                cs.setSoLinger(true, 0);
            }
            cs.close();

            serverFuture.get(10, TimeUnit.SECONDS);
            fail("server handshake succeeded after peer disconnect");

        } catch (ExecutionException e) {
            /* SOCKET_ERROR_E ties the failure to the peer disconnect */
            Throwable cause = e.getCause();
            String msg = String.valueOf(cause.getMessage());
            assertTrue("unexpected exception: " + cause,
                (cause instanceof SSLHandshakeException) &&
                msg.contains("error code: " + WolfSSL.SOCKET_ERROR_E + ","));

        } catch (TimeoutException e) {
            fail("server handshake did not return after peer " +
                (reset ? "reset" : "close"));

        } finally {
            es.shutdownNow();
            cs.close();
            server.close();
            serverSock.close();
        }
    }

    @Test
    public void testPreConsumedSocketReadPeerReset() throws Exception {
        runPreConsumedSocketReadPeerDisconnect(true);
    }

    @Test
    public void testPreConsumedSocketReadPeerClose() throws Exception {
        runPreConsumedSocketReadPeerDisconnect(false);
    }

    private void runPreConsumedSocketReadPeerDisconnect(boolean reset)
        throws Exception {

        SSLSocket cssl = null;
        this.ctx = tf.createSSLContext("TLS", ctxProvider);
        ServerSocket serverSock = WolfSSLTestFactory.createServerSocket(0);
        Socket cs = new Socket(InetAddress.getLoopbackAddress(),
            serverSock.getLocalPort());
        final Socket server = serverSock.accept();
        final CountDownLatch handshakeLatch = new CountDownLatch(1);

        /* Daemon thread, so a spinning read can't block JVM exit */
        ExecutorService es = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            return t;
        });
        Future<Integer> serverFuture = es.submit(new Callable<Integer>() {
            @Override
            public Integer call() throws Exception {
                byte[] tmp = new byte[5];
                int n = server.getInputStream().read(tmp);

                SSLSocket ss = (SSLSocket)(
                    (WolfSSLSocketFactory)ctx.getSocketFactory())
                    .createSocket(server, new ByteArrayInputStream(tmp, 0, n),
                        true);
                try {
                    ss.startHandshake();
                    handshakeLatch.countDown();
                    return ss.getInputStream().read();
                } finally {
                    ss.close();
                }
            }
        });

        try {
            /* Layer TLS over cs so cs can be closed without close_notify */
            cssl = (SSLSocket)ctx.getSocketFactory().createSocket(cs,
                "localhost", cs.getPort(), false);
            cssl.startHandshake();
            assertTrue("server handshake did not complete",
                handshakeLatch.await(10, TimeUnit.SECONDS));
            if (reset) {
                cs.setSoLinger(true, 0);
                cs.close();
            } else {
                cs.shutdownOutput();
            }

            assertEquals("server read did not return end of stream", -1,
                (int)serverFuture.get(10, TimeUnit.SECONDS));

        } catch (TimeoutException e) {
            fail("server read did not return after peer " +
                (reset ? "reset" : "close"));

        } finally {
            es.shutdownNow();
            cs.close();
            if (cssl != null) {
                cssl.close();
            }
            server.close();
            serverSock.close();
        }
    }

    @Test
    public void testCreateSocketNullHost() throws Exception {

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        /* create new ServerSocket first to get ephemeral port */
        ServerSocket ss = WolfSSLTestFactory.createServerSocket(0);

        /* create new Socket, connect() to server */
        Socket cs = new Socket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        /* accept client connection, normal java.net.Socket */
        final Socket socket = ss.accept();

        /* Try to convert client Socket to SSLSocket, with null hostname.
         * This should not throw any Exceptions, null host is ok. */
        SSLSocket ssc = (SSLSocket)ctx.getSocketFactory().createSocket(
            cs, null, cs.getPort(), false);

        ssc.close();
        cs.close();
        socket.close();
        ss.close();

    }

    @Test
    public void testEnableSessionCreation() throws Exception {

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        /* test getter/setter on client socket */
        assertEquals(cs.getEnableSessionCreation(), true);
        cs.setEnableSessionCreation(false);
        assertEquals(cs.getEnableSessionCreation(), false);
        cs.setEnableSessionCreation(true);

        final SSLSocket server = (SSLSocket)ss.accept();

        /* should default to true */
        assertEquals(server.getEnableSessionCreation(), true);

        /* disable session creation on server socket, should produce error */
        server.setEnableSessionCreation(false);

        /* verify getter works */
        assertEquals(server.getEnableSessionCreation(), false);

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();
                    fail();
                } catch (SSLException e) {
                    /* expected, SSLSocket not allowed to make new sessions */
                }
                return null;
            }
        });

        /* Fail instead of hanging if the server does not send an alert */
        cs.setSoTimeout(10000);

        try {
            cs.startHandshake();
            fail();

        } catch (SSLHandshakeException e) {
            /* expected, server should send alert back to client */
        }

        es.shutdown();
        serverFuture.get();
        cs.close();
        server.close();
        ss.close();

    }

    @Test
    public void testSetUseClientMode() throws Exception {

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", "wolfJSSE");

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        /* test getter/setter on client socket, then restore to true */
        assertEquals(cs.getUseClientMode(), true);
        cs.setUseClientMode(false);
        assertEquals(cs.getUseClientMode(), false);
        cs.setUseClientMode(true);

        final SSLSocket server = (SSLSocket)ss.accept();

        /* should default to false */
        assertEquals(server.getUseClientMode(), false);

        /* set client mode on server socket, should produce exception */
        server.setUseClientMode(true);

        /* verify getter works */
        assertEquals(server.getUseClientMode(), true);

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();
                    fail();
                } catch (SSLHandshakeException e) {
                    /* expected: Out of order message, fatal */
                }
                return null;
            }
        });

        try {
            cs.startHandshake();
            fail();

        } catch (SSLHandshakeException e) {
            /* expected, Out of order message, fatal */
        }

        es.shutdown();
        serverFuture.get();
        cs.close();
        server.close();
        ss.close();

        /* calling setUseClientMode() after handshake should throw exception */
        ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        final SSLSocket server2 = (SSLSocket)ss.accept();

        es = Executors.newSingleThreadExecutor();
        serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server2.startHandshake();
                    server2.setUseClientMode(true);
                    fail();
                } catch (IllegalArgumentException e) {
                    /* expected */
                }
                return null;
            }
        });

        try {
            cs.startHandshake();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        cs.close();
        server2.close();
        ss.close();

    }

    @Test
    public void testSwitchClientModeBeforeHandshake() throws Exception {

        for (String protocol : new String[] { "TLSv1.2", "TLSv1.3" }) {
            if (!enabledProtocols.contains(protocol)) {
                continue;
            }

            /* Switch both sockets, before and after key and cert loaded */
            switchClientModeAndConnect(protocol, false);
            switchClientModeAndConnect(protocol, true);
        }
    }

    /* Connecting socket switches to server, accepted socket to client */
    private void switchClientModeAndConnect(String protocol,
        boolean keysLoaded) throws Exception {

        SSLContext ctx = tf.createSSLContext(protocol, ctxProvider);
        ExecutorService es = Executors.newSingleThreadExecutor();

        try (SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
             SSLSocket server = (SSLSocket)ctx.getSocketFactory().createSocket(
                InetAddress.getLoopbackAddress(), ss.getLocalPort());
             SSLSocket client = (SSLSocket)ss.accept()) {

            server.setSoTimeout(10000);
            client.setSoTimeout(10000);

            if (keysLoaded) {
                /* Loads key and cert without starting handshake */
                server.getInputStream();
                client.getInputStream();
            }
            server.setUseClientMode(false);
            client.setUseClientMode(true);

            Future<Void> f = es.submit(() -> {
                server.startHandshake();
                server.getOutputStream().write('A');
                return null;
            });
            client.startHandshake();
            assertEquals('A', client.getInputStream().read());
            f.get(10, TimeUnit.SECONDS);
        } finally {
            es.shutdownNow();
        }
    }

    @Test
    public void testGetSSLParameters() throws Exception {

        /* create new CTX, SSLSocket */
        this.ctx = tf.createSSLContext("TLS", "wolfJSSE");
        SSLSocket s = (SSLSocket)ctx.getSocketFactory().createSocket();

        SSLParameters p = s.getSSLParameters();
        assertNotNull(p);

        /* test getting and setting cipher suites */
        String[] suites = p.getCipherSuites();
        assertNotNull(suites);
        assertNotSame(suites, p.getCipherSuites());  /* should return copy */

        String[] supportedSuites = s.getSupportedCipherSuites();
        assertNotNull(supportedSuites);
        p.setCipherSuites(supportedSuites);
        assertArrayEquals(supportedSuites, p.getCipherSuites());

        /* test getting and setting need client auth */
        assertFalse(p.getNeedClientAuth());          /* default: false */
        p.setNeedClientAuth(true);
        assertTrue(p.getNeedClientAuth());

        /* test getting and setting want client auth */
        assertFalse(p.getWantClientAuth());          /* default: false */
        p.setWantClientAuth(true);
        assertTrue(p.getWantClientAuth());

        /* test getting and setting protocols */
        String[] protos = p.getProtocols();
        assertNotNull(protos);
        assertNotSame(protos, p.getProtocols());

        String[] supportedProtos = s.getSupportedProtocols();
        assertNotNull(supportedProtos);
        p.setProtocols(supportedProtos);
        assertArrayEquals(supportedProtos, p.getProtocols());

        /* test setting SSLParameters on SSLSocket */
        p = s.getSSLParameters();
        String[] oneSuite = new String[] { supportedSuites[0] };
        p.setCipherSuites(oneSuite);
        s.setSSLParameters(p);
        p = s.getSSLParameters();
        assertArrayEquals(oneSuite, p.getCipherSuites());

        s.close();

    }

    @Test
    public void testAddHandshakeCompletedListener() throws Exception {

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);
        clientFlag = false;
        serverFlag = false;

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        HandshakeCompletedListener clientListener =
            new HandshakeCompletedListener() {
            @Override
            public void handshakeCompleted(HandshakeCompletedEvent event) {
                /* toggle client flag */
                clientFlag = true;
            }
        };

        /* test failure on null argument */
        try {
            cs.addHandshakeCompletedListener(null);
            fail();
        } catch (IllegalArgumentException e) {
            /* expected */
        }

        /* test successful registration for client listener */
        try {
            cs.addHandshakeCompletedListener(clientListener);
        } catch (IllegalArgumentException e) {
            fail();
        }

        final SSLSocket server = (SSLSocket)ss.accept();

        HandshakeCompletedListener serverListener =
            new HandshakeCompletedListener() {
            @Override
            public void handshakeCompleted(HandshakeCompletedEvent event) {
                /* toggle client flag */
                serverFlag = true;
            }
        };

        /* test failure on null argument */
        try {
            server.addHandshakeCompletedListener(null);
            fail();
        } catch (IllegalArgumentException e) {
            /* expected */
        }

        /* test successful registration for server listener */
        try {
            server.addHandshakeCompletedListener(serverListener);
        } catch (IllegalArgumentException e) {
            fail();
        }

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();
                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        cs.close();
        server.close();
        ss.close();

        /* verify that handshake listeners were called */
        if (clientFlag != true || serverFlag != true) {
            fail();
        }

        /* test removing handshake listners */
        try {
            server.removeHandshakeCompletedListener(serverListener);
        } catch (IllegalArgumentException e) {
            fail();
        }

        try {
            cs.removeHandshakeCompletedListener(clientListener);
        } catch (IllegalArgumentException e) {
            fail();
        }

        /* should throw exception if we remove one not registered */
        try {
            server.removeHandshakeCompletedListener(serverListener);
            fail();
        } catch (IllegalArgumentException e) {
            /* expected */
        }

        /* should throw exception if we use null argument */
        try {
            server.removeHandshakeCompletedListener(null);
            fail();
        } catch (IllegalArgumentException e) {
            /* expected */
        }

    }

    @Test
    public void testGetSession() throws Exception {

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        final SSLSocket server = (SSLSocket)ss.accept();

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();

                    /* get SSLSession */
                    SSLSession srvSess = server.getSession();
                    assertNotNull(srvSess);

                    server.close();

                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();

            /* get SSLSession */
            SSLSession cliSess = cs.getSession();
            assertNotNull(cliSess);

            cs.close();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        ss.close();

        /* ------------------------------------------------------------*/
        /* Test that getSession() can do handshake if not completed yet
        /* ------------------------------------------------------------*/

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        final SSLSocket server2 = (SSLSocket)ss.accept();

        es = Executors.newSingleThreadExecutor();
        serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server2.startHandshake();

                    /* get SSLSession */
                    SSLSession srvSess = server2.getSession();
                    assertNotNull(srvSess);

                    server2.close();

                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            /* get SSLSession, without calling startHandshake() first */
            SSLSession cliSess = cs.getSession();
            assertNotNull(cliSess);

            /* double check by seeing if we have peer certificates */
            Certificate[] certs = cliSess.getPeerCertificates();
            assertNotNull(certs);
            if (certs.length == 0) {
                fail();
            }

            cs.close();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        ss.close();

    }

    /**
     * Shared cleanup-path helper for createSocket()/connect() test helpers.
     * Closes the client and server sockets, shuts down executor, drains
     * server-handshake Future, closes the server socket.
     */
    private void closeHandshakeResources(SSLSocket cs, SSLSocket server,
        ExecutorService es, Future<?> serverFuture, SSLServerSocket ss) {

        if (cs != null) {
            try {
                cs.close();
            } catch (IOException e) {
                /* ignore on cleanup path */
            }
        }
        if (server != null) {
            try {
                server.close();
            } catch (IOException e) {
                /* ignore on cleanup path */
            }
        }
        if (es != null) {
            es.shutdown();
        }
        if (serverFuture != null) {
            try {
                serverFuture.get(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                /* restore interrupt status and stop waiting */
                Thread.currentThread().interrupt();
            } catch (TimeoutException e) {
                /* server task still running: force it down so a non-daemon
                 * thread cannot keep the test JVM alive */
                if (es != null) {
                    es.shutdownNow();
                }
            } catch (Exception e) {
                /* ignore on cleanup path */
            }
        }
        if (ss != null) {
            try {
                ss.close();
            } catch (IOException e) {
                /* ignore on cleanup path */
            }
        }
    }

    /**
     * Helper for testConnectSocketAddressPreservesHostname().
     *
     * Creates a client SSLSocket with no host/port (createSocket()), then
     * connect()s it to a local loopback server using an InetSocketAddress
     * built from the provided connectAddr. The server is bound explicitly to
     * the loopback interface and the client connects to that same loopback
     * address, so the connection never depends on hostname resolution or on
     * the IPv4/IPv6 preference of the host running the test. Completes the
     * handshake and asserts SSLSession.getPeerHost() returns the expected
     * peer host (which is derived from connectAddr's host label, not from
     * the address the socket actually connected to).
     */
    private void connectAndCheckPeerHost(InetAddress connectAddr,
        String expectedPeerHost) throws Exception {

        int port;
        InetSocketAddress addr;
        SSLServerSocket ss = null;
        SSLSocket cs = null;
        SSLSocket server = null;
        ExecutorService es = null;
        Future<Void> serverFuture = null;

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        try {
            /* Bind the server explicitly to the loopback interface so the
             * client connect() below targets exactly the address the server
             * is listening on, avoiding IPv4/IPv6 mismatches. */
            ss = (SSLServerSocket)ctx.getServerSocketFactory()
                .createServerSocket(0, 0, InetAddress.getLoopbackAddress());

            port = ss.getLocalPort();
            addr = new InetSocketAddress(connectAddr, port);

            /* Client uses createSocket() with no host/port, then connect()
             * with the SocketAddress under test */
            cs = (SSLSocket)ctx.getSocketFactory().createSocket();
            cs.connect(addr);

            server = (SSLSocket)ss.accept();
            final SSLSocket finalServer = server;

            es = Executors.newSingleThreadExecutor();
            serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    /* let a server-side handshake failure propagate into
                     * the Future so it can be surfaced below instead of
                     * being swallowed on the cleanup path */
                    finalServer.startHandshake();
                    finalServer.close();
                    return null;
                }
            });

            cs.startHandshake();

            SSLSession cliSess = cs.getSession();
            assertNotNull(cliSess);
            assertEquals(expectedPeerHost, cliSess.getPeerHost());

            /* surface any server-thread failure (wrapped in
             * ExecutionException) rather than ignoring it in finally */
            serverFuture.get(10, TimeUnit.SECONDS);

        } catch (SSLHandshakeException e) {
            fail("Unexpected handshake failure: " + e);

        } finally {
            closeHandshakeResources(cs, server, es, serverFuture, ss);
        }
    }

    /**
     * Test that SSLSocket.connect(SocketAddress) derives the peer host the
     * same way SunJSSE does.
     *
     * createSocket() + connect(InetSocketAddress) must preserve the original
     * hostname supplied by the application instead of replacing it with the
     * resolved IP address. This test asserts on SSLSession.getPeerHost(),
     * which is the value wolfJSSE feeds into SNI and HTTPS endpoint
     * identification, so it is the directly verifiable proxy for that
     * behavior. The end-to-end HTTPS endpoint-identification path itself is
     * exercised by testConnectSocketAddressHttpsEndpointIdentification().
     */
    @Test
    public void testConnectSocketAddressPreservesHostname() throws Exception {

        /* Connection always targets the loopback interface the server binds
         * to. Only the host label carried by the InetSocketAddress varies,
         * which is what determines SSLSession.getPeerHost(). Use the bytes of
         * the JVM's loopback address so the client and server agree on the
         * address family (IPv4 vs IPv6) regardless of the host environment. */
        byte[] loopback = InetAddress.getLoopbackAddress().getAddress();

        /* InetSocketAddress built from an InetAddress that carries a hostname
         * (as both new InetSocketAddress(String, int) and getByName() do):
         * the original hostname is preserved, not replaced with the resolved
         * IP address. getByAddress(host, addr) attaches the label without a
         * DNS lookup, matching SunJSSE which keeps the original hostname. */
        connectAndCheckPeerHost(
            InetAddress.getByAddress("localhost", loopback), "localhost");

        /* InetSocketAddress built from an InetAddress with no hostname (raw
         * bytes): no hostname available, so the IP address is used, matching
         * SunJSSE fallback to InetAddress.getHostAddress() */
        InetAddress rawLoopback = InetAddress.getByAddress(loopback);
        connectAndCheckPeerHost(rawLoopback, rawLoopback.getHostAddress());
    }

    /**
     * Helper for testConnectSocketAddressHttpsEndpointIdentification().
     *
     * Connects a client SSLSocket (created with no host/port) to a local
     * loopback server, attaching hostLabel as the InetSocketAddress host
     * label without a DNS lookup so it becomes the peer host used for HTTPS
     * endpoint identification. Enables "HTTPS" endpoint identification on the
     * client, then asserts the client handshake succeeds when expectVerifyOk
     * is true (hostLabel matches the server certificate) and fails with an
     * SSLException otherwise.
     */
    private void connectHttpsAndCheckVerification(String hostLabel,
        boolean expectVerifyOk) throws Exception {

        byte[] loopback = InetAddress.getLoopbackAddress().getAddress();
        InetAddress connectAddr =
            InetAddress.getByAddress(hostLabel, loopback);

        SSLServerSocket ss = null;
        SSLSocket cs = null;
        SSLSocket server = null;
        ExecutorService es = null;
        Future<Void> serverFuture = null;

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        try {
            /* Bind the server explicitly to the loopback interface so the
             * client connect() below targets exactly the address the server
             * is listening on, avoiding IPv4/IPv6 mismatches. */
            ss = (SSLServerSocket)ctx.getServerSocketFactory()
                .createServerSocket(0, 0, InetAddress.getLoopbackAddress());

            cs = (SSLSocket)ctx.getSocketFactory().createSocket();
            cs.connect(new InetSocketAddress(connectAddr, ss.getLocalPort()));

            /* enable HTTPS endpoint identification (hostname verification),
             * exactly as in the original bug report */
            SSLParameters p = cs.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");
            cs.setSSLParameters(p);

            server = (SSLSocket)ss.accept();
            final SSLSocket finalServer = server;

            es = Executors.newSingleThreadExecutor();
            serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    /* The client aborts the handshake when verification
                     * fails, so a server-side SSLException is expected in
                     * the mismatch case and is not itself a test failure. */
                    try {
                        finalServer.startHandshake();
                        finalServer.close();
                    } catch (SSLException e) {
                        /* expected when client rejects the server cert */
                    }
                    return null;
                }
            });

            try {
                cs.startHandshake();
                if (!expectVerifyOk) {
                    fail("Expected HTTPS endpoint identification to fail " +
                        "for host label: " + hostLabel);
                }

                /* Success path: surface any unexpected server-thread failure
                 * (wrapped in ExecutionException) rather than letting
                 * closeHandshakeResources() swallow it on the cleanup path. */
                serverFuture.get(10, TimeUnit.SECONDS);

            } catch (SSLException e) {
                if (expectVerifyOk) {
                    fail("Unexpected handshake failure for host label " +
                        hostLabel + ": " + e);
                }
            }

        } finally {
            closeHandshakeResources(cs, server, es, serverFuture, ss);
        }
    }

    /**
     * Test that SSLSocket.createSocket() + connect() preserves the original
     * hostname so HTTPS endpoint identification (hostname verification) runs
     * against that hostname rather than the resolved IP address.
     *
     * The example certificate (examples/provider/client.jks) carries
     * SubjectAltName DNS:example.com and IP:127.0.0.1. Connecting with the
     * "example.com" host label and "HTTPS" endpoint identification enabled
     * must verify successfully, while a host label not present in the
     * certificate must be rejected.
     */
    @Test
    public void testConnectSocketAddressHttpsEndpointIdentification()
        throws Exception {

        /* Positive sanity check: host label matches the certificate SAN
         * (DNS:example.com), so HTTPS endpoint identification succeeds. */
        connectHttpsAndCheckVerification("example.com", true);

        /* host label not present in the server certificate: HTTPS endpoint
         * identification must fail. The loopback IP (127.0.0.1) would have
         * matched the certificate IP SAN, so this subcase confirms the
         * hostname, not the resolved IP, is what verification runs against. */
        connectHttpsAndCheckVerification("wolfssl.invalid", false);

        /* IP literal matching the certificate iPAddress SAN (IP:127.0.0.1)
         * must verify. Confirms IP reference identities are still matched
         * against iPAddress SANs after routing them away from checkHost. */
        connectHttpsAndCheckVerification("127.0.0.1", true);

        /* IP literal not present in the certificate iPAddress SAN must fail.
         * It must not match the DNS SAN (example.com) or the Subject CN,
         * which is what an IP identity is forbidden from doing (RFC 6125). */
        connectHttpsAndCheckVerification("127.0.0.2", false);
    }

    @Test
    public void testSetNeedClientAuth() throws Exception {

        /* create ctx, uses client keystore (cert/key) and truststore (cert) */
        this.ctx = tf.createSSLContext("TLSv1.2", ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        final SSLSocket server = (SSLSocket)ss.accept();
        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);

        /* should pass with mutual auth enabled */
        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();
                    server.close();

                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();
            cs.close();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        ss.close();

        /* fail case, no root CA loaded to verify client cert */
        this.ctx = tf.createSSLContext("TLSv1.2", ctxProvider,
                /* using null here for JKS, use system certs only */
                tf.createTrustManager("SunX509", (String)null, ctxProvider),
                tf.createKeyManager("SunX509", tf.serverJKS, ctxProvider));

        ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        final SSLSocket server2 = (SSLSocket)ss.accept();
        server2.setWantClientAuth(true);
        server2.setNeedClientAuth(true);

        /* should pass with mutual auth enabled */
        es = Executors.newSingleThreadExecutor();
        serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server2.startHandshake();
                    fail();

                } catch (SSLException e) {
                    /* expected */
                    server2.close();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();
            fail();

        } catch (SSLHandshakeException e) {
            /* expected */
            cs.close();
        }

        es.shutdown();
        serverFuture.get();
        ss.close();

        /* same as fail case, but should pass with needClientAuth disabled */
        /* server doesn't have correct CA to authenticate client, but should
           pass with setNeedClientAuth(false) */
        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", ctxProvider,
                tf.createTrustManager("SunX509", tf.serverJKS, ctxProvider),
                tf.createKeyManager("SunX509", tf.serverJKS, ctxProvider));

        /* client has correct CA to authenticate server */
        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", ctxProvider,
                tf.createTrustManager("SunX509", tf.caServerJKS, ctxProvider),
                tf.createKeyManager("SunX509", tf.clientJKS, ctxProvider));

        ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        cs = (SSLSocket)cliCtx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        final SSLSocket server3 = (SSLSocket)ss.accept();
        server3.setWantClientAuth(false);
        server3.setNeedClientAuth(false);

        /* should pass with mutual auth enabled */
        es = Executors.newSingleThreadExecutor();
        serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server3.startHandshake();
                    server3.close();

                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();
            cs.close();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        ss.close();

    }

    /**
     * With wantClientAuth(true) and needClientAuth(false), a client that
     * presents a certificate the server cannot validate must abort the
     * handshake, matching SunJSSE. wantClientAuth only makes an absent
     * client cert non-fatal, not an invalid one.
     */
    @Test
    public void testWantClientAuthRejectsUntrustedClientCert()
        throws Exception {

        /* Negative case: server does not trust the presented client cert.
         * Server truststore (caServerJKS) does not contain the CA that signed
         * the client cert, so a presented client cert cannot be validated. */
        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", ctxProvider,
            tf.createTrustManager("SunX509", tf.caServerJKS, ctxProvider),
            tf.createKeyManager("SunX509", tf.serverJKS, ctxProvider));

        /* Client trusts the server and has a client cert (clientJKS) to
         * present when the server sends a CertificateRequest. */
        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", ctxProvider,
            tf.createTrustManager("SunX509", tf.caServerJKS, ctxProvider),
            tf.createKeyManager("SunX509", tf.clientJKS, ctxProvider));

        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);
        SSLSocket cs = (SSLSocket)cliCtx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        final SSLSocket server = (SSLSocket)ss.accept();
        server.setWantClientAuth(true);
        server.setNeedClientAuth(false);

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();
                    fail("Server accepted an untrusted client cert under " +
                        "wantClientAuth");

                } catch (SSLException e) {
                    /* expected: presented client cert failed validation */
                }
                server.close();
                return null;
            }
        });

        try {
            cs.startHandshake();
            fail("Client handshake succeeded despite server rejecting cert");

        } catch (SSLException e) {
            /* expected: server sent a fatal alert */
        }
        cs.close();

        es.shutdown();
        serverFuture.get();
        ss.close();

        /* Server truststore (caClientJKS) trusts the client cert, so a valid
         * presented client cert must let the handshake complete. */
        SSLContext srvCtx2 = tf.createSSLContext("TLSv1.2", ctxProvider,
            tf.createTrustManager("SunX509", tf.caClientJKS, ctxProvider),
            tf.createKeyManager("SunX509", tf.serverJKS, ctxProvider));

        SSLContext cliCtx2 = tf.createSSLContext("TLSv1.2", ctxProvider,
            tf.createTrustManager("SunX509", tf.caServerJKS, ctxProvider),
            tf.createKeyManager("SunX509", tf.clientJKS, ctxProvider));

        ss = WolfSSLTestFactory.createServerSocket(srvCtx2, 0);
        cs = (SSLSocket)cliCtx2.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        final SSLSocket server2 = (SSLSocket)ss.accept();
        server2.setWantClientAuth(true);
        server2.setNeedClientAuth(false);

        es = Executors.newSingleThreadExecutor();
        serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server2.startHandshake();

                } catch (SSLException e) {
                    fail("Server rejected a valid client cert under " +
                        "wantClientAuth");
                }
                server2.close();
                return null;
            }
        });

        try {
            cs.startHandshake();

        } catch (SSLException e) {
            fail("Client handshake failed with a valid client cert");
        }
        cs.close();

        es.shutdown();
        serverFuture.get();
        ss.close();
    }

    @Test
    public void testProtocolTLSv10() throws Exception {

        /* skip if TLS 1.0 is not compiled in at native level */
        Assume.assumeTrue(WolfSSL.TLSv1Enabled());

        /* reset disabledAlgorithms property to test TLS 1.0 which is
         * disabled by default */
        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            String originalProperty =
                Security.getProperty("jdk.tls.disabledAlgorithms");
            Security.setProperty("jdk.tls.disabledAlgorithms", "");

            protocolConnectionTest("TLSv1");

            protocolConnectionTestExtendedSocket("TLSv1");

            /* restore system property if it was originally set */
            if (originalProperty != null) {
                Security.setProperty(
                    "jdk.tls.disabledAlgorithms", originalProperty);
            }
        }
    }

    @Test
    public void testProtocolTLSv11() throws Exception {

        /* skip if TLS 1.1 is not compiled in at native level */
        Assume.assumeTrue(WolfSSL.TLSv11Enabled());

        /* reset disabledAlgorithms property to test TLS 1.1 which is
         * disabled by default */
        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            String originalProperty =
                Security.getProperty("jdk.tls.disabledAlgorithms");
            Security.setProperty("jdk.tls.disabledAlgorithms", "");

            protocolConnectionTest("TLSv1.1");

            protocolConnectionTestExtendedSocket("TLSv1.1");

            /* restore system property if it was originally set */
            if (originalProperty != null) {
                Security.setProperty(
                    "jdk.tls.disabledAlgorithms", originalProperty);
            }
        }
    }

    @Test
    public void testProtocolTLSv12() throws Exception {

        /* skip if TLS 1.2 is not compiled in at native level */
        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            Assume.assumeTrue(WolfSSL.TLSv12Enabled());
            Assume.assumeFalse(WolfSSLTestFactory.securityPropContains(
                "jdk.tls.disabledAlgorithms", "TLSv1.2"));

            protocolConnectionTest("TLSv1.2");

            protocolConnectionTestExtendedSocket("TLSv1.2");
        }
    }

    @Test
    public void testProtocolTLSv13() throws Exception {

        /* skip if TLS 1.3 is not compiled in at native level */
        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            Assume.assumeTrue(WolfSSL.TLSv13Enabled());
            Assume.assumeFalse(WolfSSLTestFactory.securityPropContains(
                "jdk.tls.disabledAlgorithms", "TLSv1.3"));

            protocolConnectionTest("TLSv1.3");

            protocolConnectionTestExtendedSocket("TLSv1.3");
        }
    }

    private void protocolConnectionTest(String protocol) throws Exception {

        /* create new CTX */
        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));
        final SSLSocket server = (SSLSocket)ss.accept();

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();
                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        cs.close();
        server.close();
        ss.close();

    }

    /**
     * Class that extends java.net.Socket, used for testing scenarios
     * where WolfSSLSession.setFd() is unable to find the internal
     * file descriptor or the internal descriptor is null. This can happen
     * in cases where applications use a subclass of java.net.Socket that
     * behaves differently and does not instantiate the internal file
     * descriptor.
     *
     * This class takes in a pre-connected Socket, and does not call the
     * super(), thus not setting up the file descriptor inside the
     * parent's SocketImpl class.
     */
    private static class ExtendedSocket extends Socket {

        private Socket internalSock = null;

        public ExtendedSocket(Socket s) {
            internalSock = s;
        }

        @Override
        public InputStream getInputStream() throws IOException {
            return internalSock.getInputStream();
        }

        @Override
        public OutputStream getOutputStream() throws IOException {
            return internalSock.getOutputStream();
        }

        @Override
        public InetAddress getLocalAddress() {
            return internalSock.getLocalAddress();
        }

        @Override
        public int getLocalPort() {
            return internalSock.getLocalPort();
        }

        @Override
        public SocketAddress getLocalSocketAddress() {
            return internalSock.getLocalSocketAddress();
        }

        @Override
        public int getPort() {
            return internalSock.getPort();
        }

        @Override
        public int getSoTimeout() throws SocketException {
            return internalSock.getSoTimeout();
        }

        @Override
        public boolean isClosed() {
            return internalSock.isClosed();
        }

        @Override
        public boolean isConnected() {
            return internalSock.isConnected();
        }

        @Override
        public String toString() {
            return internalSock.toString();
        }

        @Override
        public void close() throws IOException {
            internalSock.close();
        }
    }

    private void protocolConnectionTestExtendedSocket(String protocol)
        throws Exception {

        /* create new CTX */
        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        /* create Socket to wrap inside our ExtendedSocket */
        Socket sock1 = new Socket();
        sock1.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        /* create ExtendedSocket, tests non-Socket inside WolfSSLSocket */
        ExtendedSocket sock = new ExtendedSocket(sock1);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory()
            .createSocket(sock, ss.getInetAddress().getHostAddress(),
                ss.getLocalPort(), true);

        final SSLSocket server = (SSLSocket)ss.accept();

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();
                    server.close();

                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();
            cs.close();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        ss.close();

    }

    @Test
    public void testConnectionWithDisabledAlgorithms() throws Exception {

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        /* save current system property value */
        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            String originalProperty =
                Security.getProperty("jdk.tls.disabledAlgorithms");

            for (int i = 0; i < enabledProtocols.size(); i++) {

                /* skip generic "TLS" */
                if (enabledProtocols.get(i).equals("TLS")) {
                    continue;
                }

                /* create SSLServerSocket first to get ephemeral port */
                SSLServerSocket ss =
                    WolfSSLTestFactory.createServerSocket(ctx, 0);

                SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
                /* restrict to single protocol that is being disabled */
                cs.setEnabledProtocols(new String[] {enabledProtocols.get(i)});

                /* disable protocol after socket setup, should fail conn */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    enabledProtocols.get(i));

                /* don't need server since should throw exception before */
                cs.connect(new InetSocketAddress(
                    InetAddress.getLoopbackAddress(), ss.getLocalPort()));

                try {
                    cs.startHandshake();
                    fail();

                } catch (SSLException e) {
                    /* expected, should fail with
                     * "No protocols enabled or available" */
                }

                cs.close();
                ss.close();
            }

            /* restore system property */
            Security.setProperty(
                "jdk.tls.disabledAlgorithms", originalProperty);
        }

    }

    @Test
    public void testSessionResumption() throws Exception {

        byte[] sessionID1 = null;
        byte[] sessionID2 = null;
        String protocol = null;

        /* use TLS 1.2, else 1.1, else 1.0, else skip */
        /* TODO: TLS 1.3 handles session resumption differently */

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }
        Assume.assumeNotNull(protocol);

        /* wolfjsse.clientSessionCache.disabled could be set in users
         * java.security file which would cause this test to not work
         * properly. Save their setting here, and re-enable session
         * cache for this test */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        try {
            /* create new CTX */
            this.ctx = tf.createSSLContext(protocol, ctxProvider);

            /* create SSLServerSocket first to get ephemeral port */
            final SSLServerSocket ss =
                WolfSSLTestFactory.createServerSocket(ctx, 0);

            SSLSocketFactory cliFactory = ctx.getSocketFactory();

            SSLSocket cs = (SSLSocket)cliFactory.createSocket();
            cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                                             ss.getLocalPort()));

            /* start server */
            ExecutorService es = Executors.newSingleThreadExecutor();
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    try {
                        for (int i = 0; i < 2; i++) {
                            SSLSocket server = (SSLSocket)ss.accept();
                            server.startHandshake();
                            server.close();
                        }

                    } catch (SSLException e) {
                        fail();
                    }
                    return null;
                }
            });

            try {
                /* connection #1 */
                cs.startHandshake();
                sessionID1 = cs.getSession().getId();
                cs.close();

                /* connection #2, should resume */
                cs = (SSLSocket)cliFactory.createSocket();
                cs.connect(new InetSocketAddress(
                    InetAddress.getLoopbackAddress(), ss.getLocalPort()));
                cs.startHandshake();
                sessionID2 = cs.getSession().getId();
                cs.close();

                if (!Arrays.equals(sessionID1, sessionID2)) {
                    /* session not resumed */
                    fail();
                }

            } catch (SSLHandshakeException e) {
                fail();
            }

            es.shutdown();
            serverFuture.get();
            ss.close();

        } finally {
            if (originalProp != null && !originalProp.isEmpty()) {
                Security.setProperty(
                    "wolfjsse.clientSessionCache.disabled", originalProp);
            }
        }
    }

    /* Two host labels whose "host"+"port" String.hashCode() collides must not
     * share a client session cache slot. Otherwise one host could resume or
     * evict another host's cached session. */
    @Test
    public void testSessionResumptionHostKeyedNoHashCollision()
        throws Exception {

        byte[] sessionIdAa = null;
        byte[] sessionIdColliding = null;
        boolean collidingResumed = false;
        SSLSession sesAa = null;
        SSLSession sesBb = null;
        String protocol = null;

        /* TLS 1.2/1.1/1.0 resume via session ID or ticket. TLS 1.3 is
         * excluded here for the same reason as testSessionResumption(). */
        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }
        Assume.assumeNotNull(protocol);

        /* "Aa" and "BB" both contribute 2112 to String.hashCode(), so
         * "Aa.corp.internal"+port and "BB.corp.internal"+port collide in
         * hashCode() while differing as Strings. Both resolve to loopback via
         * getByAddress() so the TCP connection reaches the local test server,
         * while the hostname label used for the cache key stays distinct. */
        byte[] loopback = InetAddress.getLoopbackAddress().getAddress();
        InetAddress hostAa =
            InetAddress.getByAddress("Aa.corp.internal", loopback);
        InetAddress hostBb =
            InetAddress.getByAddress("BB.corp.internal", loopback);

        /* Make sure client session cache is enabled for this test. */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        SSLServerSocket ss = null;
        ExecutorService es = null;
        Future<Void> serverFuture = null;

        try {
            this.ctx = tf.createSSLContext(protocol, ctxProvider);

            ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
            final int port = ss.getLocalPort();
            final SSLServerSocket fss = ss;

            SSLSocketFactory cliFactory = ctx.getSocketFactory();

            /* Server accepts two sequential handshakes. */
            es = Executors.newSingleThreadExecutor();
            serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    try {
                        for (int i = 0; i < 2; i++) {
                            SSLSocket server = (SSLSocket)fss.accept();
                            server.startHandshake();
                            server.close();
                        }
                    } catch (SSLException e) {
                        fail();
                    }
                    return null;
                }
            });

            try {
                /* #1: host label "Aa...", full handshake, gets cached. */
                SSLSocket cs = (SSLSocket)cliFactory.createSocket();
                cs.connect(new InetSocketAddress(hostAa, port));
                cs.startHandshake();
                sessionIdAa = cs.getSession().getId();
                cs.close();

                /* #2: colliding host label "BB...". Must not resume or evict
                 * Aa's cached session even though "BB..."+port and
                 * "Aa..."+port share a 32-bit hashCode. */
                cs = (SSLSocket)cliFactory.createSocket();
                cs.connect(new InetSocketAddress(hostBb, port));
                cs.startHandshake();
                sessionIdColliding = cs.getSession().getId();
                collidingResumed = ((WolfSSLSocket)cs).sessionResumed();
                cs.close();

            } catch (SSLHandshakeException e) {
                fail();
            }

            /* Surface any server-thread failure, bounded so a stuck server
             * cannot hang the suite. */
            serverFuture.get(10, TimeUnit.SECONDS);

            /* Colliding host must not resume Aa's session */
            if (collidingResumed ||
                Arrays.equals(sessionIdAa, sessionIdColliding)) {
                fail("colliding host resumed victim host's session");
            }

            /* BB must not evict Aa from the client cache. Checked directly,
             * since reconnecting also needs Aa's native server cache entry,
             * which in-process client sessions can evict. */
            SSLSessionContext cliSesCtx = ctx.getClientSessionContext();
            sesAa = cliSesCtx.getSession(sessionIdAa);
            sesBb = cliSesCtx.getSession(sessionIdColliding);
            if (sesAa == null ||
                !"Aa.corp.internal".equals(sesAa.getPeerHost())) {
                fail("colliding host connect evicted victim host's session");
            }
            if (sesBb == null ||
                !"BB.corp.internal".equals(sesBb.getPeerHost())) {
                fail("colliding host session not cached under its own host");
            }

        } finally {
            /* Close the server socket first so any pending accept() unblocks,
             * then tear down the executor. Runs on every path so a failure
             * cannot leave threads or sockets behind. */
            if (ss != null && !ss.isClosed()) {
                try {
                    ss.close();
                } catch (IOException e) {
                    /* ignore */
                }
            }
            if (serverFuture != null) {
                serverFuture.cancel(true);
            }
            if (es != null) {
                es.shutdownNow();
            }
            /* Restore the original property state. */
            Security.setProperty("wolfjsse.clientSessionCache.disabled",
                originalProp == null ? "" : originalProp);
        }
    }

    /* Run between the two connections of connectTwiceWithClosedSession() */
    private interface ClosedSessionCheck {
        void run(SSLSessionContext cliSesCtx, SSLSession closedSes,
            byte[] closedId) throws Exception;
    }

    /* Connect twice to a named loopback host, running check after the first
     * connection closes. Returns true if the second one resumed. TLS 1.3 is
     * excluded as in testSessionResumption(). */
    private boolean connectTwiceWithClosedSession(ClosedSessionCheck check)
        throws Exception {

        boolean resumed = false;
        byte[] id1 = null;
        SSLSession ses1 = null;
        SSLSessionContext cliSesCtx = null;
        String protocol = null;

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }
        Assume.assumeNotNull(protocol);

        /* Named host, so the session is cached by host:port */
        InetAddress host = InetAddress.getByAddress("closed.corp.internal",
            InetAddress.getLoopbackAddress().getAddress());

        /* Enable client session cache */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        SSLServerSocket ss = null;
        ExecutorService es = null;
        Future<Void> serverFuture = null;

        try {
            this.ctx = tf.createSSLContext(protocol, ctxProvider);
            cliSesCtx = ctx.getClientSessionContext();

            ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
            final int port = ss.getLocalPort();
            final SSLServerSocket fss = ss;

            SSLSocketFactory cliFactory = ctx.getSocketFactory();

            es = Executors.newSingleThreadExecutor();
            serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    try {
                        for (int i = 0; i < 2; i++) {
                            SSLSocket server = (SSLSocket)fss.accept();
                            server.startHandshake();
                            server.close();
                        }
                    } catch (SSLException e) {
                        fail();
                    }
                    return null;
                }
            });

            try {
                /* #1: full handshake, cached on close */
                SSLSocket cs = (SSLSocket)cliFactory.createSocket();
                cs.connect(new InetSocketAddress(host, port));
                cs.startHandshake();
                ses1 = cs.getSession();
                id1 = ses1.getId();
                cs.close();

                check.run(cliSesCtx, ses1, id1);

                /* #2: same host. Uses sessionResumed() since with tickets
                 * getId() is a pseudo ID, equal even after a full handshake */
                cs = (SSLSocket)cliFactory.createSocket();
                cs.connect(new InetSocketAddress(host, port));
                cs.startHandshake();
                resumed = ((WolfSSLSocket)cs).sessionResumed();
                cs.close();

            } catch (SSLHandshakeException e) {
                fail();
            }

            /* Surface server thread failures */
            serverFuture.get(10, TimeUnit.SECONDS);

        } finally {
            /* Close server socket first to unblock any pending accept() */
            if (ss != null && !ss.isClosed()) {
                try {
                    ss.close();
                } catch (IOException e) {
                    /* ignore */
                }
            }
            if (serverFuture != null) {
                serverFuture.cancel(true);
            }
            if (es != null) {
                es.shutdownNow();
            }
            Security.setProperty("wolfjsse.clientSessionCache.disabled",
                originalProp == null ? "" : originalProp);
        }

        return resumed;
    }

    /* getIds() and getSession(byte[]) must find a closed connection's
     * session and keep it resumable. These used to drop sessions whose
     * WOLFSSL was freed on close. */
    @Test
    public void testSessionContextLookupKeepsClosedClientSession()
        throws Exception {

        boolean resumed = connectTwiceWithClosedSession(
            (cliSesCtx, closedSes, closedId) -> {
                boolean idListed = false;
                Enumeration<byte[]> listed = null;
                WolfSSLImplementSSLSession copy = null;
                SSLSession found = null;
                List<SNIServerName> sni = null;

                /* ID survives close, also in a copy */
                if (!Arrays.equals(closedId, closedSes.getId())) {
                    fail("session ID not available after connection closed");
                }
                copy = new WolfSSLImplementSSLSession(
                    (WolfSSLImplementSSLSession)closedSes);
                if (!Arrays.equals(closedId, copy.getId())) {
                    fail("copied session lost ID after connection closed");
                }

                listed = cliSesCtx.getIds();
                while (listed.hasMoreElements()) {
                    if (Arrays.equals(closedId, listed.nextElement())) {
                        idListed = true;
                    }
                }
                if (!idListed) {
                    fail("closed connection session missing from getIds()");
                }
                found = cliSesCtx.getSession(closedId);
                if (found == null) {
                    fail("closed connection session not found by ID");
                }

                sni = ((WolfSSLImplementSSLSession)found)
                    .getRequestedServerNames();
                if (sni.isEmpty() || !"closed.corp.internal".equals(
                        ((SNIHostName)sni.get(0)).getAsciiName())) {
                    fail("closed connection session SNI names not kept");
                }
            });

        if (!resumed) {
            fail("session context lookup stopped session resumption");
        }
    }

    /* setSessionTimeout(0) means no limit, but native wolfSSL treats 0 as
     * expired. A closed connection's session must still resume, also once an
     * earlier, shorter timeout has passed. */
    @Test
    public void testSessionTimeoutZeroKeepsResumption() throws Exception {

        boolean resumed = connectTwiceWithClosedSession(
            (cliSesCtx, closedSes, closedId) -> {
                cliSesCtx.setSessionTimeout(2);
                Thread.sleep(3000);
                cliSesCtx.setSessionTimeout(0);
            });

        if (!resumed) {
            fail("setSessionTimeout(0) stopped session resumption");
        }
    }

    @Test
    public void testSessionResumptionSysPropDisabled() throws Exception {

        byte[] sessionID1 = null;
        byte[] sessionID2 = null;
        String protocol = null;

        /* Use TLS 1.2, else 1.1, else 1.0, else skip */
        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }
        Assume.assumeNotNull(protocol);

        /* Save original Security property value */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");

        /* Disable client session cache */
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "true");

        try {
            /* Create new CTX */
            this.ctx = tf.createSSLContext(protocol, ctxProvider);

            /* Create SSLServerSocket first to get ephemeral port */
            final SSLServerSocket ss =
                WolfSSLTestFactory.createServerSocket(ctx, 0);

            SSLSocketFactory cliFactory = ctx.getSocketFactory();

            SSLSocket cs = (SSLSocket)cliFactory.createSocket();
            cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                                             ss.getLocalPort()));

            /* Start server */
            ExecutorService es = Executors.newSingleThreadExecutor();
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    try {
                        for (int i = 0; i < 2; i++) {
                            SSLSocket server = (SSLSocket)ss.accept();
                            server.startHandshake();
                            server.close();
                        }

                    } catch (SSLException e) {
                        fail();
                    }
                    return null;
                }
            });

            try {
                /* connection #1 */
                cs.startHandshake();
                sessionID1 = cs.getSession().getId();
                cs.close();

                /* connection #2, should NOT resume */
                cs = (SSLSocket)cliFactory.createSocket();
                cs.connect(new InetSocketAddress(
                    InetAddress.getLoopbackAddress(), ss.getLocalPort()));
                cs.startHandshake();
                sessionID2 = cs.getSession().getId();
                cs.close();

                if (Arrays.equals(sessionID1, sessionID2)) {
                    /* session resumed, but should not */
                    fail();
                }

            } catch (SSLHandshakeException e) {
                fail();
            }

            es.shutdown();
            serverFuture.get();
            ss.close();

        } finally {
            if (originalProp != null && !originalProp.isEmpty()) {
                Security.setProperty(
                    "wolfjsse.clientSessionCache.disabled", originalProp);
            }
        }
    }

    @Test
    public void testSessionResumptionWithTicketEnabled() throws Exception {

        /* wolfJSSE currently only supports client-side session tickets
         * for now. This test verifies that resumption will still fall
         * back and work with session IDs, since we test against the wolfJSSE
         * server, which does not have session tickets enabled. The client
         * side will still send the Session Ticket extension in the
         * ClientHello */

        byte[] sessionID1 = null;
        byte[] sessionID2 = null;
        String protocol = null;

        /* use TLS 1.2, else 1.1, else 1.0, else skip */
        /* TODO: TLS 1.3 handles session resumption differently */

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }
        Assume.assumeNotNull(protocol);

        /* wolfjsse.clientSessionCache.disabled could be set in users
         * java.security file which would cause this test to not work
         * properly. Save their setting here, and re-enable session
         * cache for this test */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        try {
            /* create new CTX */
            this.ctx = tf.createSSLContext(protocol, ctxProvider);

            /* create SSLServerSocket first to get ephemeral port */
            final SSLServerSocket ss =
                WolfSSLTestFactory.createServerSocket(ctx, 0);

            SSLSocketFactory cliFactory = ctx.getSocketFactory();

            WolfSSLSocket cs = (WolfSSLSocket)cliFactory.createSocket();
            cs.setUseSessionTickets(true);
            cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                                             ss.getLocalPort()));

            /* start server */
            ExecutorService es = Executors.newSingleThreadExecutor();
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    try {
                        for (int i = 0; i < 2; i++) {
                            SSLSocket server = (SSLSocket)ss.accept();
                            server.startHandshake();
                            server.close();
                        }

                    } catch (SSLException e) {
                        fail();
                    }
                    return null;
                }
            });

            try {
                /* connection #1 */
                cs.startHandshake();
                sessionID1 = cs.getSession().getId();
                cs.close();

                /* connection #2, should resume */
                cs = (WolfSSLSocket)cliFactory.createSocket();
                cs.setUseSessionTickets(true);
                cs.connect(new InetSocketAddress(
                    InetAddress.getLoopbackAddress(), ss.getLocalPort()));
                cs.startHandshake();
                sessionID2 = cs.getSession().getId();
                cs.close();

                if (!Arrays.equals(sessionID1, sessionID2)) {
                    /* session not resumed */
                    fail();
                }

            } catch (SSLHandshakeException e) {
                fail();
            }

            es.shutdown();
            serverFuture.get();
            ss.close();

        } finally {
            if (originalProp != null && !originalProp.isEmpty()) {
                Security.setProperty(
                    "wolfjsse.clientSessionCache.disabled", originalProp);
            }
        }
    }

    @Test
    public void testDoubleSocketClose() throws Exception {

        String protocol = null;

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }
        Assume.assumeNotNull(protocol);

        /* create new CTX */
        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));
        final SSLSocket server = (SSLSocket)ss.accept();

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();

                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        cs.close();
        server.close();
        ss.close();
        cs.close();

    }

    @Test
    public void testClearHandshakeApplicationProtocolSelector()
        throws Exception {

        String protocol = null;
        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }
        Assume.assumeNotNull(protocol);

        SSLContext localCtx = tf.createSSLContext(protocol, ctxProvider);
        SSLSocket sock = (SSLSocket)localCtx.getSocketFactory().createSocket();

        try {
            /* Install a selector */
            sock.setHandshakeApplicationProtocolSelector(
                (s, protos) -> protos.isEmpty() ? "" : protos.get(0));

            /* Skip if the native ALPN select callback is not available */
            Assume.assumeNotNull(
                sock.getHandshakeApplicationProtocolSelector());

            /* Passing null must clear the installed selector */
            sock.setHandshakeApplicationProtocolSelector(null);
            assertNull(sock.getHandshakeApplicationProtocolSelector());
        } finally {
            sock.close();
        }
    }

    /* A failed bind must release the socket before TLS setup. */
    @Test
    public void testSocketCloseOnBindFailure() throws Exception {

        InetAddress addr = InetAddress.getLoopbackAddress();
        try (ServerSocket ss = WolfSSLTestFactory.createServerSocket(0)) {
            int port = ss.getLocalPort();
            assertThrows(SocketException.class, () ->
                new WolfSSLSocket(null, null, null, true, addr, port,
                    addr, port) {
                    @Override
                    public void close() throws IOException {
                        super.close();
                        assertTrue(isClosed());
                    }
                });
        }
    }

    @Test
    public void testSocketConnectAfterClose() throws Exception {

        SSLContext ctx = tf.createSSLContext("TLS", ctxProvider);
        Socket client = ctx.getSocketFactory().createSocket();
        client.close();

        try (ServerSocket ss = WolfSSLTestFactory.createServerSocket(0)) {
            SocketAddress endpoint = new InetSocketAddress(
                InetAddress.getLoopbackAddress(), ss.getLocalPort());
            assertThrows(SocketException.class, () -> client.connect(endpoint));
        }
    }

    @Test(timeout = 10000)
    @SuppressWarnings("try") /* Close while connect() is blocked. */
    public void testSocketCloseDuringConnect() throws Exception {

        Assume.assumeTrue(WolfSSLSession.supportsVirtualThreads());
        SSLContext ctx = tf.createSSLContext("TLS", ctxProvider);

        try (ServerSocket ss = WolfSSLTestFactory.createServerSocket(0);
             Socket client = ctx.getSocketFactory().createSocket()) {
            SocketAddress endpoint = new InetSocketAddress(
                InetAddress.getLoopbackAddress(), ss.getLocalPort());
            FutureTask<SocketException> connect = new FutureTask<>(() ->
                assertThrows(SocketException.class,
                    () -> client.connect(endpoint, 5000)));
            Thread connector = new Thread(connect);
            connector.setDaemon(true);

            /* Let TCP connect, then close before connectTransport() can
             * acquire stateLock to update the TLS session. */
            synchronized (field(client, "stateLock")) {
                connector.start();
                while (!client.isConnected() ||
                    connector.getState() != Thread.State.BLOCKED) {
                    assertFalse("connect() finished early", connect.isDone());
                    Thread.sleep(1);
                }
                client.close();
            }
            connect.get(2, TimeUnit.SECONDS);
        }
    }

    @Test
    public void testSocketConnectException() throws Exception {

        this.ctx = tf.createSSLContext("TLS", ctxProvider);
        SocketFactory sf = this.ctx.getSocketFactory();

        try {
            /* connect to invalid host/port, expect java.net.ConnectException.
             * we do not expect anything to be running at localhost:12345 */
            SSLSocket cs = (SSLSocket)sf.createSocket("localhost", 12345);
            assertNotNull(cs);
        } catch (ConnectException ce) {
            /* expected */
        } catch (Exception e) {
            /* other Exceptions (ie NullPointerException) are unexpected */
            e.printStackTrace();
            fail();
        }

    }

    @Test
    public void testClientServerUsingSystemProperties() throws Exception {

        System.setProperty("javax.net.ssl.trustStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.trustStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.trustStorePassword",
            WolfSSLTestFactory.jksPassStr);

        System.setProperty("javax.net.ssl.keyStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.keyStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.keyStorePassword",
            WolfSSLTestFactory.jksPassStr);

        SSLContext ctx = SSLContext.getInstance("TLS", ctxProvider);

        /* not specifying TrustStore and KeyStore, expect to load from
         * system properties set above */
        ctx.init(null, null, null);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));
        final SSLSocket server = (SSLSocket)ss.accept();

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();

                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        cs.close();
        server.close();
        ss.close();

        /* ------------------------------------------------ */
        /* Test with bad trustStorePassword, expect to fail */
        /* ------------------------------------------------ */
        System.setProperty("javax.net.ssl.trustStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.trustStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.trustStorePassword", "badpass");

        System.setProperty("javax.net.ssl.keyStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.keyStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.keyStorePassword",
            WolfSSLTestFactory.jksPassStr);

        ctx = SSLContext.getInstance("TLS", ctxProvider);

        try {
            /* not specifying TrustStore and KeyStore, expect to load from
             * system properties set above */
            ctx.init(null, null, null);
            fail();
        } catch (KeyManagementException e) {
            /* expected: java.io.IOException: keystore password was incorrect */
        }

        /* ------------------------------------------------ */
        /* Test with bad trustStore path, expect to fail */
        /* ------------------------------------------------ */
        System.setProperty("javax.net.ssl.trustStore", "badstorepath");
        System.setProperty("javax.net.ssl.trustStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.trustStorePassword",
            WolfSSLTestFactory.jksPassStr);

        System.setProperty("javax.net.ssl.keyStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.keyStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.keyStorePassword",
            WolfSSLTestFactory.jksPassStr);

        ctx = SSLContext.getInstance("TLS", ctxProvider);

        try {
            /* not specifying TrustStore and KeyStore, expect to load from
             * system properties set above */
            ctx.init(null, null, null);
            fail();
        } catch (KeyManagementException e) {
            /* expected: java.io.IOException: keystore password was incorrect */
        }

        /* ------------------------------------------------ */
        /* Test with bad trustStore type, expect to fail */
        /* ------------------------------------------------ */
        System.setProperty("javax.net.ssl.trustStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.trustStoreType", "badtype");
        System.setProperty("javax.net.ssl.trustStorePassword",
            WolfSSLTestFactory.jksPassStr);

        System.setProperty("javax.net.ssl.keyStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.keyStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.keyStorePassword",
            WolfSSLTestFactory.jksPassStr);

        ctx = SSLContext.getInstance("TLS", ctxProvider);

        try {
            /* not specifying TrustStore and KeyStore, expect to load from
             * system properties set above */
            ctx.init(null, null, null);
            fail();
        } catch (KeyManagementException e) {
            /* expected: java.io.IOException: keystore password was incorrect */
        }

        /* ------------------------------------------------ */
        /* Test with bad keyStorePassword, expect to fail */
        /* ------------------------------------------------ */
        System.setProperty("javax.net.ssl.trustStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.trustStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.trustStorePassword",
            WolfSSLTestFactory.jksPassStr);

        System.setProperty("javax.net.ssl.keyStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.keyStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.keyStorePassword", "badpass");

        ctx = SSLContext.getInstance("TLS", ctxProvider);

        try {
            /* not specifying TrustStore and KeyStore, expect to load from
             * system properties set above */
            ctx.init(null, null, null);
            fail();
        } catch (KeyManagementException e) {
            /* expected: java.io.IOException: keystore password was incorrect */
        }

        /* ------------------------------------------------ */
        /* Test with bad keyStore path, expect to fail */
        /* ------------------------------------------------ */
        System.setProperty("javax.net.ssl.trustStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.trustStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.trustStorePassword",
            WolfSSLTestFactory.jksPassStr);

        System.setProperty("javax.net.ssl.keyStore", "badpath");
        System.setProperty("javax.net.ssl.keyStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.keyStorePassword",
            WolfSSLTestFactory.jksPassStr);

        ctx = SSLContext.getInstance("TLS", ctxProvider);

        try {
            /* not specifying TrustStore and KeyStore, expect to load from
             * system properties set above */
            ctx.init(null, null, null);
            fail();
        } catch (KeyManagementException e) {
            /* expected: java.io.IOException: keystore password was incorrect */
        }

        /* ------------------------------------------------ */
        /* Test with bad keyStore type, expect to fail */
        /* ------------------------------------------------ */
        System.setProperty("javax.net.ssl.trustStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.trustStoreType", tf.keyStoreType);
        System.setProperty("javax.net.ssl.trustStorePassword",
            WolfSSLTestFactory.jksPassStr);

        System.setProperty("javax.net.ssl.keyStore", tf.clientJKS);
        System.setProperty("javax.net.ssl.keyStoreType", "badtype");
        System.setProperty("javax.net.ssl.keyStorePassword",
            WolfSSLTestFactory.jksPassStr);

        ctx = SSLContext.getInstance("TLS", ctxProvider);

        try {
            /* not specifying TrustStore and KeyStore, expect to load from
             * system properties set above */
            ctx.init(null, null, null);
            fail();
        } catch (KeyManagementException e) {
            /* expected: java.io.IOException: keystore password was incorrect */
        }

        /* reset properties back to empty */
        System.clearProperty("javax.net.ssl.trustStore");
        System.clearProperty("javax.net.ssl.trustStoreType");
        System.clearProperty("javax.net.ssl.trustStorePassword");
        System.clearProperty("javax.net.ssl.keyStore");
        System.clearProperty("javax.net.ssl.keyStoreType");
        System.clearProperty("javax.net.ssl.keyStorePassword");

    }

    /* Test timeout set to 10000 ms (10 sec) in case inerrupt code is not
     * working as expected, we will see the timeout as a hard error that
     * this test has failed */
    @Test(timeout = 10000)
    public void testSocketCloseInterruptsWrite() throws Exception {

        String protocol = null;
        SSLServerSocket ss = null;
        boolean passed = false;

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }
        Assume.assumeNotNull(protocol);

        /* create new CTX */
        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        final SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        final SSLSocket server = (SSLSocket)ss.accept();
        final CountDownLatch closeLatch = new CountDownLatch(1);

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();

                    boolean doClose = closeLatch.await(90L, TimeUnit.SECONDS);
                    if (!doClose) {
                        /* Return without closing, latch not hit within
                         * time limit */
                        return null;
                    }

                    /* Sleep so write thread has a chance to do some
                     * writing before interrupt */
                    Thread.sleep(1000);
                    /* close() waits up to SO_LINGER for close_notify, which
                     * cannot be sent while the send buffer is full */
                    cs.setSoLinger(true, 1);
                    cs.close();

                } catch (SSLException e) {
                    e.printStackTrace();
                    fail("Server thread got SSLException when not expected");
                }
                return null;
            }
        });

        byte[] tmpArr = new byte[1024];
        Arrays.fill(tmpArr, (byte)0xA2);
        OutputStream out = cs.getOutputStream();

        try {
            try {
                cs.startHandshake();
                out.write(tmpArr);
            }
            catch (Exception e) {
                e.printStackTrace();
                fail("Exception from first out.write() when not expected");
            }

            try {
                /* signal server thread to try and close socket */
                closeLatch.countDown();

                /* keep writing, we should get interrupted */
                while (true) {
                    out.write(tmpArr);
                }

            } catch (SocketException e) {
                /* We expect SocketException with one of these messages,
                 * error if different than expected. Where close() lingers
                 * on unsent data before the socket is released (Windows,
                 * JDK 12 and earlier), the write fails once the connection
                 * is reset and reports the socket as closed. */
                String msg = e.getMessage();
                if (msg == null ||
                    (!msg.contains("Socket fd closed during select/poll") &&
                     !msg.contains("Socket is closed"))) {
                    e.printStackTrace();
                    fail("Incorrect SocketException thrown by client");
                    throw e;
                }

                passed = true;
            }
        }
        finally {
            es.shutdown();
            serverFuture.get();
            if (!cs.isClosed()) {
                cs.close();
            }
            if (!server.isClosed()) {
                server.close();
            }
            if (!ss.isClosed()) {
                ss.close();
            }
        }
    }

    /* Test timeout set to 10000 ms (10 sec) in case inerrupt code is not
     * working as expected, we will see the timeout as a hard error that
     * this test has failed */
    @Test(timeout = 10000)
    public void testSocketCloseInterruptsRead() throws Exception {

        int ret = 0;
        String protocol = null;
        SSLServerSocket ss = null;
        boolean passed = false;

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }
        Assume.assumeNotNull(protocol);

        /* create new CTX */
        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        final SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));

        final SSLSocket server = (SSLSocket)ss.accept();
        final CountDownLatch closeLatch = new CountDownLatch(1);

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();

                    boolean doClose = closeLatch.await(90L, TimeUnit.SECONDS);
                    if (!doClose) {
                        /* Return without closing, latch not hit within
                         * time limit */
                        return null;
                    }

                    /* Sleep to let client thread hit read call */
                    Thread.sleep(1000);
                    cs.setSoLinger(true, 1);
                    cs.close();

                } catch (SSLException e) {
                    e.printStackTrace();
                    fail("Server thread got SSLException when not expected");
                }
                return null;
            }
        });

        byte[] tmpArr = new byte[1024];
        InputStream in = cs.getInputStream();

        try {
            try {
                cs.startHandshake();
            }
            catch (Exception e) {
                e.printStackTrace();
                fail("Exception from startHandshake() when not expected");
            }

            try {
                /* signal server thread to try and close socket */
                closeLatch.countDown();

                while (true) {
                    ret = in.read(tmpArr, 0, tmpArr.length);
                    if (ret == -1) {
                        /* end of stream */
                        break;
                    }
                }

            } catch (SocketException e) {
                /* We expect SocketException with this message, error if
                 * different than expected */
                String msg = e.getMessage();
                if (msg == null ||
                    (!msg.contains("Socket is closed") &&
                     !msg.contains("Connection already shutdown"))) {
                    e.printStackTrace();
                    fail("Incorrect SocketException thrown by client");
                    throw e;
                }
            }

            passed = true;
        }
        finally {
            es.shutdown();
            serverFuture.get();
            if (!cs.isClosed()) {
                cs.close();
            }
            if (!server.isClosed()) {
                server.close();
            }
            if (!ss.isClosed()) {
                ss.close();
            }
        }
    }

    /* Read on an SSLSocket with setSoTimeout() set and a silent peer must
     * throw SocketTimeoutException once the timeout has passed, and leave
     * the socket usable for later reads. If layered is true, the SSLSocket
     * is created over an already connected plain Socket, otherwise the
     * SSLSocket is connected directly. wolfJSSE passes a different Socket
     * to native setFd() in each case.
     *
     * On Windows this needs native setFd() to put the socket in non-blocking
     * mode, otherwise the read waits inside recv() and the timeout is never
     * applied. */
    private void socketReadTimeoutTest(boolean layered) throws Exception {

        final int timeoutMs = 1000;
        final byte[] msg = "ping".getBytes(StandardCharsets.US_ASCII);
        final CountDownLatch sendLatch = new CountDownLatch(1);
        final CountDownLatch clientDone = new CountDownLatch(1);
        byte[] buf = new byte[64];
        SSLServerSocket ss = null;
        SSLSocket cs = null;
        SSLSocket server = null;
        Socket plain = null;
        ExecutorService es = null;
        long start;
        long elapsedMs;
        int ret;

        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        try {
            ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
            InetSocketAddress addr = new InetSocketAddress(
                InetAddress.getLoopbackAddress(), ss.getLocalPort());

            if (layered) {
                plain = new Socket();
                plain.connect(addr);
                cs = (SSLSocket)ctx.getSocketFactory().createSocket(
                    plain, addr.getHostString(), addr.getPort(), true);
            }
            else {
                cs = (SSLSocket)ctx.getSocketFactory().createSocket();
                cs.connect(addr);
            }
            server = (SSLSocket)ss.accept();

            /* Server finishes the handshake, stays silent until released,
             * then sends msg. Sends anyway after 20 sec, so a read() that
             * never times out fails the test instead of hanging it. */
            final SSLSocket srv = server;
            es = Executors.newSingleThreadExecutor();
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    srv.startHandshake();
                    sendLatch.await(20, TimeUnit.SECONDS);
                    OutputStream out = srv.getOutputStream();
                    out.write(msg);
                    out.flush();

                    /* Keep socket open until client has read msg */
                    clientDone.await(20, TimeUnit.SECONDS);
                    return null;
                }
            });

            cs.startHandshake();
            InputStream in = cs.getInputStream();

            /* Peer is silent, read() must time out */
            cs.setSoTimeout(timeoutMs);
            start = System.nanoTime();
            try {
                ret = in.read(buf, 0, buf.length);
                fail("read() with setSoTimeout(" + timeoutMs + ") and a " +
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

            /* Socket is still usable after the timeout, and a timeout of 0
             * waits for data with no limit */
            cs.setSoTimeout(0);
            sendLatch.countDown();
            ret = in.read(buf, 0, buf.length);
            assertEquals(msg.length, ret);
            assertArrayEquals(msg, Arrays.copyOf(buf, ret));

            clientDone.countDown();
            serverFuture.get(10, TimeUnit.SECONDS);

        } finally {
            sendLatch.countDown();
            clientDone.countDown();
            closeQuietly(cs);
            closeQuietly(plain);
            closeQuietly(server);
            closeQuietly(ss);
            if (es != null) {
                es.shutdownNow();
            }
        }
    }

    /* SSLSocket created with createSocket() then connect() */
    @Test(timeout = 60000)
    public void testSocketReadTimeout() throws Exception {
        socketReadTimeoutTest(false);
    }

    /* SSLSocket layered over a connected plain Socket with
     * createSocket(Socket, String, int, boolean), as used by Apache
     * HttpClient */
    @Test(timeout = 60000)
    public void testLayeredSocketReadTimeout() throws Exception {
        socketReadTimeoutTest(true);
    }

    /* Socket.close() calls isClosed() on JDK 8. Check that close() still
     * closes the underlying TCP connection. */
    @Test
    @SuppressWarnings("try")
    public void testDirectCloseReleasesTransport() throws Exception {

        SSLContext ctx = tf.createSSLContext("TLS", ctxProvider);

        try (ServerSocket ss = WolfSSLTestFactory.createServerSocket(0);
             SSLSocket client = (SSLSocket)ctx.getSocketFactory().createSocket(
                 InetAddress.getLoopbackAddress(), ss.getLocalPort());
             Socket peer = ss.accept()) {
            peer.setSoTimeout(2000);
            client.close();

            assertEquals(-1, peer.getInputStream().read());
            assertNull(client.getEnabledProtocols());
        }
    }

    /* Leave the handshake waiting for a reply to the ClientHello.
     * A concurrent read() or write() can still time out or be interrupted. */
    @Test
    @SuppressWarnings("try") /* Close the peer to unblock the handshake. */
    public void testAcceptedHandshakeWait() throws Exception {

        SSLContext ctx = tf.createSSLContext("TLS", ctxProvider);
        ExecutorService threads = Executors.newFixedThreadPool(2);

        try (SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
             Socket peer = new Socket(InetAddress.getLoopbackAddress(),
                 ss.getLocalPort());
             SSLSocket tls = (SSLSocket)ss.accept()) {
            tls.setUseClientMode(true);
            InputStream in = tls.getInputStream();
            OutputStream out = tls.getOutputStream();
            peer.setSoTimeout(3000);

            Future<?> handshake = SingleCarrier.startHandshake(threads, tls);
            try {
                assertTrue(peer.getInputStream().read() >= 0);

                threads.submit(() -> {
                    Thread.currentThread().interrupt();
                    try {
                        out.write(1);
                        fail("Write ignored interrupt");
                    } catch (SocketException expected) {
                        assertTrue(Thread.interrupted());
                    }

                    tls.setSoTimeout(100);
                    try {
                        in.read();
                        fail("Read ignored timeout");
                    } catch (SocketTimeoutException expected) {
                        /* The original handshake is still waiting. */
                    }
                    return null;
                }).get(2, TimeUnit.SECONDS);

                assertFalse(handshake.isDone());
            } finally {
                peer.close();
            }
        } finally {
            threads.shutdownNow();
        }
    }

    @Test
    public void testAbandonedSocketCleanup() throws Exception {

        try {
            Class.forName("java.lang.ref.Cleaner");
        } catch (ClassNotFoundException e) {
            Assume.assumeNoException(e);
        }
        checkAbandonedSocket(true);
    }

    @Test
    public void testAbandonedPolledSocketCleanup() throws Exception {

        Assume.assumeTrue(WolfSSLSession.supportsJavaPolling());
        checkAbandonedSocket(false);
    }

    /* Keep the session and transport reachable, but abandon the wrapper. */
    @SuppressWarnings("try") /* Close before checking for a leaked duplicate. */
    private void checkAbandonedSocket(boolean autoClose) throws Exception {

        SSLContext ctx = tf.createSSLContext("TLS", ctxProvider);
        WolfSSLSocketFactory sf = (WolfSSLSocketFactory)ctx.getSocketFactory();
        ExecutorService threads = Executors.newSingleThreadExecutor();

        try (ServerSocket ss = WolfSSLTestFactory.createServerSocket(0);
             SSLSocket peer = (SSLSocket)sf.createSocket(
                 InetAddress.getLoopbackAddress(), ss.getLocalPort());
             Socket raw = ss.accept()) {

            SSLSocket socket = (SSLSocket)sf.createSocket(raw, null, autoClose);
            socket.setSoTimeout(5000);
            peer.setSoTimeout(5000);

            /* The native ALPN callback must not keep the wrapper alive. */
            socket.setHandshakeApplicationProtocolSelector(
                (s, names) -> names.get(0));
            if (socket.getHandshakeApplicationProtocolSelector() != null) {
                SSLParameters params = peer.getSSLParameters();
                params.setApplicationProtocols(new String[] { "h2" });
                peer.setSSLParameters(params);
            }

            Future<?> handshake = SingleCarrier.startHandshake(threads, peer);
            socket.startHandshake();
            handshake.get(5, TimeUnit.SECONDS);

            WolfSSLSession session = (WolfSSLSession)field(socket, "ssl");
            Object poller = field(session, "poller");
            assertNotNull(field(field(socket, "cleanup"), "entry"));
            if (autoClose && WolfSSLSession.supportsVirtualThreads()) {
                assertNotNull(field(socket, "bufferedIO"));
            }

            WeakReference<SSLSocket> ref = new WeakReference<>(socket);
            socket = null;
            awaitSocketCleanup(ref, session);

            if (!autoClose) {
                assertFalse(raw.isClosed());
                Assume.assumeTrue("Socket duplication unavailable",
                    poller != null);
                assertNull(field(session, "poller"));
                CompletableFuture<?> released =
                    (CompletableFuture<?>)field(poller, "released");
                assertTrue(released.isDone());

                /* A leaked duplicate would keep the peer connected. */
                raw.setSoLinger(true, 0);
                raw.close();
                SingleCarrier.expectPeerClose(peer);
            }
        } finally {
            threads.shutdownNow();
        }
    }

    private static void awaitSocketCleanup(WeakReference<SSLSocket> socket,
        WolfSSLSession session) throws Exception {

        /* Some VMs ignore System.gc(). Check that a collection ran. */
        WeakReference<Object> control = new WeakReference<>(new Object());
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        do {
            System.gc();
            Thread.sleep(20);
            try {
                /* Check session state without entering native code. */
                session.getIOReadCtx();
            } catch (IllegalStateException freed) {
                assertNull(socket.get());
                return;
            }
        } while (System.nanoTime() < end);

        Assume.assumeTrue("No garbage collection observed",
            control.get() == null);
        assertNull("SSLSocket still reachable", socket.get());
        fail("Abandoned SSLSocket did not free its session");
    }

    private static Object field(Object obj, String name) throws Exception {

        Field field = obj.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(obj);
    }

    @Test
    public void testHandshakeCallbackClose() throws Exception {

        SSLContext ctx = tf.createSSLContext("TLS", ctxProvider);
        ExecutorService threads = Executors.newSingleThreadExecutor();
        try (SSLServerSocket ss =
            WolfSSLTestFactory.createServerSocket(ctx, 0)) {
            boolean tested = SingleCarrier.checkCallbackClose(threads, ss,
                ctx.getSocketFactory());
            Assume.assumeTrue("ALPN selector unavailable", tested);
        } finally {
            threads.shutdownNow();
        }
    }

    /* Both peers must make progress on a single carrier. Isolate the
     * scheduler settings from other tests in this JVM. */
    @Test
    public void testVirtualThreadSocketIO() throws Exception {

        Assume.assumeTrue(WolfSSLSession.supportsVirtualThreads());

        runSingleCarrier(false);
        if (WolfSSLSession.supportsJavaPolling()) {
            runSingleCarrier(true);
        }
    }

    private static void runSingleCarrier(boolean limited) throws Exception {

        /* Exercise two selector groups or a single CPU. */
        int cpus = (!limited && WolfSSLSession.supportsJavaPolling()) ?
            SingleCarrier.SELECTOR_CPUS : 1;

        /* Surefire can put the provider on the module path. */
        String classPath = System.getProperty("java.class.path");
        String modulePath = System.getProperty("jdk.module.path");
        if (modulePath != null) {
            classPath += java.io.File.pathSeparator + modulePath;
        }

        ProcessBuilder builder = new ProcessBuilder(
            System.getProperty("java.home") + "/bin/java",
            "--enable-preview", "--enable-native-access=ALL-UNNAMED",
            "-XX:ActiveProcessorCount=" + cpus,
            "-Djdk.virtualThreadScheduler.parallelism=1",
            "-Djdk.virtualThreadScheduler.maxPoolSize=1",
            /* Closing a retained transport must not need a common worker. */
            "-Djava.util.concurrent.ForkJoinPool.common.parallelism=0",
            "-Djava.library.path=" + System.getProperty("java.library.path"),
            "-cp", classPath, SingleCarrier.class.getName());

        if (limited) {
            /* Keep SunEC for the SunJSSE ticket test on JDK 21. */
            builder.command().add(1, "--limit-modules=java.se,jdk.crypto.ec");
        }

        /* Show scenario progress only if the child fails or stalls. */
        Path progress = Files.createTempFile("wolfjsse-carrier-", ".log");
        try {
            builder.inheritIO().redirectOutput(progress.toFile());
            Process child = builder.start();
            try {
                /* Let individual scenarios report their own timeouts first. */
                assertTrue("SingleCarrier JVM exceeded the two-minute limit",
                    child.waitFor(2, TimeUnit.MINUTES));
                assertEquals(0, child.exitValue());
            } finally {
                if (child.isAlive()) {
                    child.destroyForcibly().waitFor(5, TimeUnit.SECONDS);
                }
            }
        } catch (AssertionError e) {
            Files.copy(progress, System.err);
            throw e;
        } finally {
            Files.deleteIfExists(progress);
        }
    }

    /* These tests close sockets early to check the peer and pending I/O. */
    @SuppressWarnings("try")
    public static class SingleCarrier {

        private static final String SELECTOR = "wolfJSSE socket selector";
        private static final int SELECTOR_CPUS = 8;
        private static final long START = System.nanoTime();

        /* The parent captures stdout and leaves stderr for JVM errors. */
        private static void scenario(String name) {
            long ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - START);
            System.out.println("SingleCarrier [" + ms + " ms] " + name);
        }

        public static void main(String[] args) throws Exception {

            scenario("setup, Java polling=" +
                WolfSSLSession.supportsJavaPolling());
            Security.insertProviderAt(new WolfSSLProvider(), 1);

            SSLContext ctx = new WolfSSLTestFactory().createSSLContext(
                "TLS", ctxProvider);
            ExecutorService threads = (ExecutorService)Executors.class
                .getMethod("newVirtualThreadPerTaskExecutor").invoke(null);
            InetAddress host = InetAddress.getLoopbackAddress();
            WolfSSLSocketFactory sf =
                (WolfSSLSocketFactory)ctx.getSocketFactory();
            byte[] payload = new byte[1024 * 1024];

            new Random(460).nextBytes(payload);

            try (SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(
                    ctx, 0)) {
                ss.setSoTimeout(10000);
                int port = ss.getLocalPort();

                scenario("checkTimerStartup");
                checkTimerStartup(threads, ss, sf);
                scenario("checkCancellation");
                checkCancellation(threads, sf);
                scenario("checkHandshakeFailure");
                checkHandshakeFailure(sf);
                scenario("checkReadInterrupt");
                checkReadInterrupt(threads, ss, sf);
                scenario("checkCallbackClose");
                checkCallbackClose(threads, ss, sf);
                scenario("checkWriteCallbackClose");
                checkWriteCallbackClose(threads, ss, sf);
                scenario("checkReset, autoClose=true");
                checkReset(threads, ss, sf, true, false);
                scenario("checkReset, autoClose=false");
                checkReset(threads, ss, sf, false, false);

                /* Exchange the same data on direct and layered sockets. */
                for (boolean layered : new boolean[] { false, true }) {
                    scenario("data exchange, layered=" + layered);
                    Future<Void> client = threads.submit(() -> {
                        boolean streams = layered ||
                            !WolfSSLSession.supportsJavaPolling();
                        String ioField = streams ?
                            "internRecvSSLCb_BB" : "poller";
                        Object session;

                        Socket raw = layered ? new Socket(host, port) :
                            sf.createSocket(host, port);
                        raw.setSendBufferSize(8192);

                        try (SSLSocket tls = (SSLSocket)(layered ?
                                sf.createSocket(raw, "localhost", port, true) :
                                raw)) {
                            tls.startHandshake();
                            session = field(tls, "ssl");
                            assertNotNull(field(session, ioField));
                            assertEquals(!streams,
                                field(session, "pollSocketImpl") != null);

                            byte[] received = new byte[payload.length];
                            new DataInputStream(tls.getInputStream())
                                .readFully(received);
                            tls.getOutputStream().write(received);
                            if (layered) {
                                checkWriteCache(field(tls, "bufferedIO"));
                            }
                        }

                        /* A cached session must release its I/O state. */
                        assertNull(field(session, ioField));
                        assertNull(field(session, "pollSocketImpl"));
                        assertNull(field(session, "internSendSSLCb_BB"));
                        return null;
                    });

                    try (SSLSocket peer = (SSLSocket)ss.accept()) {
                        /* With a layered client, hand the server socket
                         * to a virtual thread after startHandshake(). */
                        if (layered) {
                            peer.startHandshake();
                        }

                        threads.submit(() -> {
                            if (!layered) {
                                peer.startHandshake();
                            }
                            peer.getOutputStream().write(payload);
                            byte[] echo = new byte[payload.length];
                            new DataInputStream(peer.getInputStream())
                                .readFully(echo);
                            assertArrayEquals(payload, echo);
                            return null;
                        }).get(10, TimeUnit.SECONDS);
                        client.get(10, TimeUnit.SECONDS);
                    }
                }

                scenario("checkWriteFailure, unchecked=false");
                checkWriteFailure(threads, ss, sf, false);
                scenario("checkWriteFailure, unchecked=true");
                checkWriteFailure(threads, ss, sf, true);
                scenario("checkOwnedAlert, interrupt=false");
                checkOwnedAlert(threads, ss, sf, false, false);
                scenario("checkOwnedAlert, interrupt=true");
                checkOwnedAlert(threads, ss, sf, true, false);
                scenario("checkStalledPlainWrite");
                checkStalledPlainWrite(threads, ss, sf);
                scenario("checkAlertFailure");
                checkAlertFailure(threads, ss, sf);
                scenario("checkBlockedAlert, autoClose=false, data=false");
                checkBlockedAlert(threads, ss, sf, false, false);
                scenario("checkBlockedAlert, autoClose=true, data=false");
                checkBlockedAlert(threads, ss, sf, true, false);
                scenario("checkBlockedAlert, autoClose=false, data=true");
                checkBlockedAlert(threads, ss, sf, false, true);
                scenario("checkBlockedAlert, autoClose=true, data=true");
                checkBlockedAlert(threads, ss, sf, true, true);

                scenario("checkQueuedTicket, autoClose=true");
                checkQueuedTicket(threads, true);
                scenario("checkQueuedTicket, autoClose=false");
                checkQueuedTicket(threads, false);

                scenario("checkClose");
                boolean retainedFd = checkClose(threads, ss, sf);
                if (retainedFd) {
                    scenario("checkReset, pinned peer");
                    checkReset(threads, ss, sf, false, true);
                    scenario("checkPreRead, descriptor");
                    checkPreRead(threads, sf, true, false);
                }
                scenario("checkPreRead, streams");
                checkPreRead(threads, sf, false, false);
                scenario("checkPreRead, interrupted streams");
                checkPreRead(threads, sf, false, true);
                scenario("checkBufferedSocket");
                checkBufferedSocket(threads, sf);

                if (!WolfSSLSession.supportsJavaPolling()) {
                    return;
                }

                /* The next handshake must restart an idle selector. */
                scenario("wait for idle selectors");
                for (Thread thread : Thread.getAllStackTraces().keySet()) {
                    if (thread.getName().equals(SELECTOR)) {
                        thread.join(5000);
                        assertFalse("Idle selector still running",
                            thread.isAlive());
                    }
                }
                scenario("checkHandshake");
                checkHandshake(threads, ss, sf);
            } finally {
                threads.shutdownNow();
            }
        }

        private static void checkWriteCache(Object io) throws Exception {

            AtomicReferenceArray<?> cache =
                (AtomicReferenceArray<?>)field(io, "cache");
            boolean cached = false;

            for (int i = 0; i < cache.length(); i++) {
                ByteBuffer buf = (ByteBuffer)cache.get(i);
                if (buf != null) {
                    assertArrayEquals(new byte[buf.capacity()], buf.array());
                    cached = true;
                }
            }

            assertTrue("Expected a reusable write buffer", cached);
        }

        /* HTTP clients may cancel a handshake by closing the TCP socket. */
        private static void checkCancellation(ExecutorService threads,
            SSLSocketFactory sf) throws Exception {

            InetAddress host = InetAddress.getLoopbackAddress();

            try (ServerSocket ss = WolfSSLTestFactory.createServerSocket(0);
                 Socket raw = new Socket(host, ss.getLocalPort());
                 Socket peer = ss.accept();
                 SSLSocket tls = (SSLSocket)sf.createSocket(raw,
                     "localhost", ss.getLocalPort(), true)) {
                tls.getOutputStream().write(new byte[0]);
                assertEquals(0, tls.getInputStream().read(new byte[0]));
                try {
                    tls.getOutputStream().write(new byte[0], 1, 0);
                    fail("Invalid range accepted");
                } catch (IndexOutOfBoundsException expected) {
                    assertNull(tls.getHandshakeSession());
                }

                Future<?> handshake = startHandshake(threads, tls);
                peer.setSoTimeout(2000);
                assertTrue(peer.getInputStream().read() >= 0);
                assertPending(handshake);
                raw.close();

                try {
                    handshake.get(2, TimeUnit.SECONDS);
                    fail("Handshake succeeded on a closed transport");
                } catch (ExecutionException expected) {
                    assertTrue(expected.getCause() instanceof IOException);
                }
            }
        }

        private static void checkHandshakeFailure(SSLSocketFactory sf)
            throws Exception {

            try (ServerSocket ss = WolfSSLTestFactory.createServerSocket(0);
                 Socket raw = new ExtendedSocket(new Socket(
                     InetAddress.getLoopbackAddress(), ss.getLocalPort())) {
                     @Override
                     public OutputStream getOutputStream() {
                         throw new IllegalArgumentException("Failed output");
                     }
                 };
                 Socket peer = ss.accept();
                 SSLSocket tls = (SSLSocket)sf.createSocket(raw,
                     "localhost", ss.getLocalPort(), true)) {
                try {
                    tls.startHandshake();
                    fail("Expected transport failure");
                } catch (IllegalArgumentException expected) {
                    assertTrue(raw.isClosed());
                    assertNull(field(tls, "ssl"));
                }
            }
        }

        private static void awaitParked(Thread reader, Object poller)
            throws Exception {

            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (LockSupport.getBlocker(reader) != poller) {
                assertTrue("Read did not park", System.nanoTime() < end);
                Thread.sleep(1);
            }
        }

        /* An interrupt cancels a virtual read. A platform reader keeps
         * waiting for data and retains its interrupt status. */
        private static void checkReadInterrupt(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf) throws Exception {

            try (SSLSocket client = (SSLSocket)sf.createSocket(
                    InetAddress.getLoopbackAddress(), ss.getLocalPort());
                 SSLSocket server = (SSLSocket)ss.accept()) {
                Future<?> handshake = startHandshake(threads, server);
                InputStream in = client.getInputStream();

                FutureTask<Integer> read = new FutureTask<>(() -> {
                    Thread.currentThread().interrupt();
                    int ret = in.read();
                    assertTrue(Thread.currentThread().isInterrupted());
                    return ret;
                });

                Thread platform = new Thread(read);
                platform.start();
                handshake.get(5, TimeUnit.SECONDS);
                assertPending(read);

                /* A parked reader leaves WANT_READ on the TLS session. */
                client.setSoTimeout(250);
                client.getOutputStream().write(new byte[0]);
                client.setSoTimeout(0);
                platform.interrupt();
                assertPending(read);
                server.getOutputStream().write(42);
                assertEquals(42, (int)read.get(2, TimeUnit.SECONDS));

                CompletableFuture<Thread> reader = new CompletableFuture<>();
                Future<?> blocked = threads.submit(() -> {
                    reader.complete(Thread.currentThread());
                    try {
                        in.read();
                        fail("Interrupted read returned normally");
                    } catch (SocketException expected) {
                        assertTrue(Thread.currentThread().isInterrupted());
                    }
                    return null;
                });

                Thread virtual = reader.get(2, TimeUnit.SECONDS);
                Object poller = field(field(client, "ssl"), "poller");

                if (poller != null) {
                    /* Simulate a writer between the close check and JNI. */
                    awaitParked(virtual, poller);
                    long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
                    synchronized (field(client, "ioLock")) {
                        virtual.interrupt();
                        while (virtual.getState() != Thread.State.BLOCKED) {
                            assertTrue("Abort did not wait for I/O",
                                System.nanoTime() < end);
                            Thread.sleep(1);
                        }
                        assertFalse(client.isClosed());
                    }
                } else {
                    assertPending(blocked);
                    virtual.interrupt();
                }

                blocked.get(2, TimeUnit.SECONDS);
                assertTrue(client.isClosed());
            }
        }

        /* Calling close() from getOutputStream() must not wait for the
         * write() that called it. */
        private static void checkWriteCallbackClose(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf) throws Exception {

            int port = ss.getLocalPort();
            AtomicReference<SSLSocket> closeOnWrite = new AtomicReference<>();

            try (Socket raw = new Socket(
                     InetAddress.getLoopbackAddress(), port) {
                     @Override
                     public OutputStream getOutputStream() throws IOException {
                         SSLSocket tls = closeOnWrite.getAndSet(null);
                         if (tls != null) {
                             tls.close();
                         }
                         return super.getOutputStream();
                     }
                 };
                 SSLSocket client = (SSLSocket)sf.createSocket(raw,
                     "localhost", port, true);
                 SSLSocket server = (SSLSocket)ss.accept()) {
                Future<?> handshake = startHandshake(threads, server);
                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);

                client.setSoLinger(true, 4);
                OutputStream out = client.getOutputStream();
                closeOnWrite.set(client);
                threads.submit(() -> {
                    assertWriteRejected(out);
                    return null;
                }).get(2, TimeUnit.SECONDS);

                assertNull(closeOnWrite.get());
                assertTrue(client.isClosed());
                assertTrue(raw.isClosed());
            }
        }

        /* A callback can cancel its own handshake while JNI is active. */
        private static boolean checkCallbackClose(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf) throws Exception {

            try (SSLSocket client = (SSLSocket)sf.createSocket(
                     InetAddress.getLoopbackAddress(), ss.getLocalPort());
                 SSLSocket server = (SSLSocket)ss.accept()) {
                AtomicBoolean cancelled = new AtomicBoolean();
                server.setHandshakeApplicationProtocolSelector((s, names) -> {
                    try {
                        s.close();
                        cancelled.set(true);
                    } catch (IOException e) {
                        throw new AssertionError(e);
                    }
                    return names.get(0);
                });
                if (server.getHandshakeApplicationProtocolSelector() == null) {
                    return false;
                }

                client.setSoTimeout(5000);
                server.setSoTimeout(5000);
                SSLParameters params = client.getSSLParameters();
                params.setApplicationProtocols(new String[] { "h2" });
                client.setSSLParameters(params);

                Future<?> handshake = startHandshake(threads, server);
                try {
                    client.startHandshake();
                } catch (IOException expected) {
                    /* The peer may see the cancellation first. */
                    assertFalse(expected instanceof SocketTimeoutException);
                }

                try {
                    handshake.get(5, TimeUnit.SECONDS);
                    fail("Handshake completed after callback close");
                } catch (ExecutionException e) {
                    assertTrue(e.getCause() instanceof IOException);
                    assertFalse(e.getCause() instanceof SocketTimeoutException);
                }

                assertTrue(cancelled.get());
                assertTrue(server.isClosed());
                assertNull(field(server, "ssl"));
                return true;
            }
        }

        /* The peer must see the TCP reset even when it pins the carrier
         * needed by the local reader. */
        private static void checkReset(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf, boolean autoClose,
            boolean pinPeer) throws Exception {

            int port = ss.getLocalPort();
            InetAddress host = InetAddress.getLoopbackAddress();

            try (Socket raw = new Socket(host, port);
                 SSLSocket client = (SSLSocket)sf.createSocket(raw,
                     "localhost", port, autoClose);
                 SSLSocket peer = (SSLSocket)ss.accept()) {
                Future<?> handshake = startHandshake(threads, peer);
                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);
                peer.setSoTimeout(2000);

                Future<?> read = null;
                Future<?> local = pinPeer ? startRead(threads, client) : null;
                Object poller = field(field(pinPeer ? peer : client, "ssl"),
                    "poller");
                if (pinPeer) {
                    assertNotNull(poller);
                }

                if (poller != null) {
                    CompletableFuture<Thread> reader =
                        new CompletableFuture<>();
                    read = threads.submit(() -> {
                        synchronized (ss) {
                            reader.complete(Thread.currentThread());
                            if (pinPeer) {
                                expectPeerClose(peer);
                            } else {
                                try {
                                    client.getInputStream().read();
                                    fail("Expected socket closure");
                                } catch (SocketException expected) {
                                    /* The watcher cancelled the read. */
                                }
                            }
                        }
                        return null;
                    });
                    awaitParked(reader.get(2, TimeUnit.SECONDS), poller);
                }

                raw.setSoLinger(true, 0);
                raw.close();

                if (read != null) {
                    read.get(2, TimeUnit.SECONDS);
                }
                if (local != null) {
                    local.get(2, TimeUnit.SECONDS);
                } else {
                    expectPeerClose(peer);
                }
            }
        }

        private static void expectPeerClose(SSLSocket peer) {
            try {
                assertEquals(-1, peer.getInputStream().read());
            } catch (SocketTimeoutException e) {
                fail("TLS wrapper kept the TCP connection open");
            } catch (IOException expected) {
                /* A reset may surface as a socket or TLS error. */
            }
        }

        private static Future<?> startHandshake(ExecutorService threads,
            SSLSocket socket) {

            return threads.submit(() -> {
                socket.startHandshake();
                return null;
            });
        }

        private static void assertPending(Future<?> task) throws Exception {
            try {
                task.get(150, TimeUnit.MILLISECONDS);
                fail("Operation completed while peer was idle");
            } catch (TimeoutException expected) {
                /* The caller will check completion after unblocking it. */
            }
        }

        /* A queued writer must leave the stream free for the listener.
         * Configuration changes must wait for handshake completion. */
        private static void checkHandshake(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf) throws Exception {

            try (SSLSocket client = (SSLSocket)sf.createSocket(
                    InetAddress.getLoopbackAddress(), ss.getLocalPort());
                 SSLSocket server = (SSLSocket)ss.accept()) {
                OutputStream out = server.getOutputStream();
                CompletableFuture<String> cipher = new CompletableFuture<>();

                server.setHandshakeApplicationProtocolSelector((s, names) -> {
                    s.getSupportedProtocols();

                    /* Session inspection and the callback must agree on
                     * lock order while the handshake is in JNI. */
                    SSLSession live = s.getHandshakeSession();
                    Thread observer = new Thread(() ->
                        cipher.complete(live.getCipherSuite()));
                    observer.start();
                    try {
                        s.getReceiveBufferSize();
                        assertPending(cipher);
                    } catch (Exception e) {
                        throw new AssertionError(e);
                    }
                    live.getProtocol();
                    return "h2";
                });

                boolean hasSelector =
                    server.getHandshakeApplicationProtocolSelector() != null;
                if (hasSelector) {
                    SSLParameters params = client.getSSLParameters();
                    params.setApplicationProtocols(new String[] { "h2" });
                    client.setSSLParameters(params);
                }

                server.addHandshakeCompletedListener(event -> {
                    try {
                        out.write(1);
                    } catch (IOException e) {
                        throw new AssertionError(e);
                    }
                });

                Future<?> handshake = startHandshake(threads, server);
                while (server.getHandshakeSession() == null) {
                    if (handshake.isDone()) {
                        handshake.get();
                        fail("Handshake finished before client started");
                    }
                    Thread.sleep(1);
                }

                /* A stray interrupt must not leave select() spinning. */
                Thread selector = Thread.getAllStackTraces().keySet().stream()
                    .filter(t -> t.getName().equals(SELECTOR))
                    .findFirst().get();
                selector.interrupt();

                Future<?> writer = threads.submit(() -> {
                    out.write(2);
                    return null;
                });
                Future<?> update = threads.submit(() ->
                    server.setNeedClientAuth(true));
                Future<?> protocols = threads.submit(() ->
                    server.setEnabledProtocols(server.getEnabledProtocols()));
                Future<?> alpn = threads.submit(() -> ((WolfSSLSocket)server)
                    .setHandshakeApplicationProtocolSelector(null));

                /* The handshake must proceed even if another thread holds
                 * the socket monitor while waiting in getSession(). */
                FutureTask<Boolean> session = new FutureTask<>(() -> {
                    synchronized (server) {
                        return server.getSession().isValid();
                    }
                });
                new Thread(session).start();

                assertPending(session);
                assertPending(update);
                assertPending(protocols);
                assertPending(alpn);
                assertPending(writer);

                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);
                assertTrue(session.get(5, TimeUnit.SECONDS));
                if (hasSelector) {
                    assertNotNull(cipher.get(2, TimeUnit.SECONDS));
                }
                assertFalse(selector.isInterrupted());
                writer.get(5, TimeUnit.SECONDS);
                update.get(5, TimeUnit.SECONDS);
                protocols.get(5, TimeUnit.SECONDS);
                alpn.get(5, TimeUnit.SECONDS);
                assertTrue(server.getNeedClientAuth());

                int cpus = Runtime.getRuntime().availableProcessors();
                if (cpus == SELECTOR_CPUS) {
                    /* Server registered first. The third registration must
                     * reuse its group while both groups are active. */
                    Object first = selectorGroup(server);
                    assertNotSame(first, selectorGroup(client));
                    int port = ss.getLocalPort();
                    try (Socket raw = new Socket(
                             InetAddress.getLoopbackAddress(), port);
                         SSLSocket layered = (SSLSocket)sf.createSocket(
                             raw, "localhost", port, true);
                         SSLSocket third = (SSLSocket)ss.accept()) {
                        Future<?> next = startHandshake(threads, third);
                        layered.startHandshake();
                        next.get(5, TimeUnit.SECONDS);
                        assertSame(first, selectorGroup(third));
                    }
                }
            }
        }

        private static Object selectorGroup(SSLSocket socket) throws Exception {
            return field(field(field(socket, "ssl"), "poller"), "group");
        }

        private static Future<?> startRead(ExecutorService threads,
            SSLSocket socket) throws Exception {

            Future<?> read = threads.submit(() -> {
                try {
                    assertEquals(-1, socket.getInputStream().read());
                } catch (SocketException expected) {
                    /* Closing the TLS wrapper cancels the read. */
                }
                return null;
            });

            assertPending(read);
            return read;
        }

        private static void assertWriteRejected(OutputStream out)
            throws IOException {

            try {
                out.write(1);
                fail("Write succeeded after close or cancellation");
            } catch (SocketException expected) {
                /* Expected. */
            }
        }

        /* Interrupting a pending write must also wake the TLS reader.
         * Return whether layered sockets can use a private descriptor. */
        private static boolean checkClose(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf) throws Exception {

            int port = ss.getLocalPort();
            InetAddress host = InetAddress.getLoopbackAddress();

            try (Socket raw = new Socket(host, port);
                 SSLSocket client = (SSLSocket)sf.createSocket(raw,
                     "localhost", port, false);
                 SSLSocket server = (SSLSocket)ss.accept()) {
                client.setSendBufferSize(8192);
                server.setReceiveBufferSize(8192);

                Future<?> handshake = startHandshake(threads, server);
                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);

                Object poller = field(field(client, "ssl"), "poller");
                Future<?> reader = startRead(threads, client);
                Thread watcher = poller == null ? null :
                    (Thread)field(field(poller, "group"), "watcher");

                OutputStream out = client.getOutputStream();
                CompletableFuture<Thread> writer = new CompletableFuture<>();
                Future<?> write = threads.submit(() -> {
                    writer.complete(Thread.currentThread());
                    try {
                        out.write(new byte[4 * 1024 * 1024]);
                        fail("Write to silent peer succeeded");
                    } catch (SocketException expected) {
                        /* Interrupted while waiting for socket readiness. */
                    }
                    return null;
                });

                Thread thread = writer.get(2, TimeUnit.SECONDS);
                assertPending(write);
                thread.interrupt();
                write.get(5, TimeUnit.SECONDS);

                assertTrue(client.isClosed());
                assertWriteRejected(out);
                reader.get(2, TimeUnit.SECONDS);

                /* Interrupting a JDK stream can close the socket itself. */
                if (poller != null) {
                    assertFalse(raw.isClosed());
                    /* No watcher should outlive the last TLS wrapper. */
                    assertNotNull(watcher);
                    watcher.join(2000);
                    assertFalse("Watcher still running", watcher.isAlive());
                }

                return poller != null;
            }
        }

        private static Future<?> startIdleRead(ExecutorService threads,
            SSLSocket server, SSLSocket client, Socket raw) throws Exception {

            /* Expire partway through the fourth read slice, then retry. */
            final int timeoutMs = 750;
            server.setSoTimeout(timeoutMs);
            long start = System.nanoTime();
            try {
                server.getInputStream().read();
                fail("Retained read did not time out");
            } catch (SocketTimeoutException expected) {
                long elapsed = TimeUnit.NANOSECONDS.toMillis(
                    System.nanoTime() - start);
                assertTrue("Read took " + elapsed + " ms",
                    elapsed >= timeoutMs - 1 && elapsed < 2 * timeoutMs);
            }
            assertEquals(timeoutMs, raw.getSoTimeout());

            client.getOutputStream().write(73);
            assertEquals(73, server.getInputStream().read());
            server.setSoTimeout(0);

            /* Let the idle reader outlast the close wait. */
            Future<?> read = startRead(threads, server);
            int maxSlice = (int)field(server, "MAX_READ_SLICE_MS");
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (raw.getSoTimeout() != maxSlice) {
                assertTrue("Read did not back off", System.nanoTime() < end);
                assertFalse(read.isDone());
                Thread.sleep(10);
            }

            return read;
        }

        private static void assertCloseWait(SSLSocket socket, long start)
            throws Exception {

            int waitMs = (int)field(socket, "CLOSE_WAIT_MS");
            assertTrue(System.nanoTime() - start >=
                TimeUnit.MILLISECONDS.toNanos(waitMs));
        }

        /* After reading the supplied header, check that timeouts and close()
         * still work and leave the caller's plaintext on the Socket. */
        private static void checkPreRead(ExecutorService threads,
            WolfSSLSocketFactory sf, boolean descriptor, boolean interrupt)
            throws Exception {

            InetAddress host = InetAddress.getLoopbackAddress();

            try (ServerSocket ss = WolfSSLTestFactory.createServerSocket(0);
                 Socket peer = new Socket(host, ss.getLocalPort());
                 Socket raw = ss.accept();
                 SSLSocket client = (SSLSocket)sf.createSocket(peer,
                     "localhost", ss.getLocalPort(), false)) {
                raw.setSendBufferSize(8192);
                peer.setReceiveBufferSize(8192);

                Future<?> handshake = startHandshake(threads, client);
                byte[] header = new byte[WolfSSL.TLS_RECORD_HEADER_LEN];
                new DataInputStream(raw.getInputStream()).readFully(header);

                InputStream prefix = descriptor ?
                    new ByteArrayInputStream(header) :
                    new ByteArrayInputStream(header) {
                        @Override
                        public int available() {
                            return 0;
                        }
                    };

                try (SSLSocket server = (SSLSocket)sf.createSocket(raw,
                        prefix, false)) {
                    server.startHandshake();
                    handshake.get(5, TimeUnit.SECONDS);

                    Future<?> read = (!descriptor && !interrupt) ?
                        startIdleRead(threads, server, client, raw) :
                        startRead(threads, server);
                    final int timeoutMs = 250;
                    server.setSoTimeout(timeoutMs);

                    if (descriptor) {
                        OutputStream out = server.getOutputStream();
                        try {
                            out.write(new byte[4 * 1024 * 1024]);
                            fail("Write to silent peer did not time out");
                        } catch (SocketTimeoutException expected) {
                            assertTrue(server.isClosed());
                            assertWriteRejected(out);
                        }
                    } else {
                        /* Switch to plaintext on close_notify. */
                        Future<?> reply = threads.submit(() -> {
                            assertEquals(-1, client.getInputStream().read());
                            peer.getOutputStream().write(42);
                            return null;
                        });

                        threads.submit(() -> {
                            if (interrupt) {
                                Thread.currentThread().interrupt();
                                long start = System.nanoTime();
                                server.close();
                                assertTrue(Thread.interrupted());
                                /* An idle read can outlast the close wait. */
                                if (raw.getSoTimeout() != timeoutMs) {
                                    assertCloseWait(server, start);
                                }
                            } else {
                                synchronized (prefix) {
                                    server.close();
                                }
                            }
                            return null;
                        }).get(2, TimeUnit.SECONDS);
                        reply.get(2, TimeUnit.SECONDS);
                        assertEquals(timeoutMs, raw.getSoTimeout());
                    }
                    read.get(2, TimeUnit.SECONDS);
                }

                assertFalse(raw.isClosed());
                raw.setSoTimeout(2000);
                if (descriptor) {
                    peer.getOutputStream().write(42);
                }
                assertEquals(42, raw.getInputStream().read());
            }
        }

        /* Flush the raw stream during handshake, application I/O and close.
         * The retained reader must leave the peer's plaintext reply intact. */
        private static void checkBufferedSocket(ExecutorService threads,
            WolfSSLSocketFactory sf) throws Exception {

            try (ServerSocket ss = WolfSSLTestFactory.createServerSocket(0);
                 Socket raw = new Socket(InetAddress.getLoopbackAddress(),
                     ss.getLocalPort()) {
                     final OutputStream out = new BufferedOutputStream(
                         super.getOutputStream());

                     @Override
                     public OutputStream getOutputStream() {
                         return out;
                     }
                 };
                 Socket peer = ss.accept();
                 SSLSocket client = (SSLSocket)sf.createSocket(raw,
                     "localhost", ss.getLocalPort(), false);
                 SSLSocket server = (SSLSocket)sf.createSocket(peer,
                     (InputStream)null, false)) {
                raw.setSoTimeout(2000);
                peer.setSoTimeout(2000);

                Future<?> handshake = startHandshake(threads, server);
                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);

                client.getOutputStream().write(73);
                assertEquals(73, server.getInputStream().read());

                raw.setSoTimeout(500);
                Future<?> read = startRead(threads, client);
                client.close();
                assertAlert(server);

                peer.getOutputStream().write(42);
                read.get(2, TimeUnit.SECONDS);
                assertEquals(42, raw.getInputStream().read());
            }
        }

        /* Close plain sockets while the timer is starting, first with a
         * free worker and then with none. Keep the pool full to check how
         * custom streams wait for a worker. */
        private static void checkTimerStartup(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf) throws Exception {

            Class<?> flush = Class.forName(WolfSSLSocket.class.getName() +
                "$AlertFlushTask");
            Field timerField = flush.getDeclaredField("timer");
            Field poolField = flush.getDeclaredField("pool");
            timerField.setAccessible(true);
            poolField.setAccessible(true);

            ScheduledThreadPoolExecutor timer =
                (ScheduledThreadPoolExecutor)timerField.get(null);
            ThreadPoolExecutor pool = (ThreadPoolExecutor)poolField.get(null);
            ThreadFactory factory = timer.getThreadFactory();
            RejectedExecutionHandler reject =
                pool.getRejectedExecutionHandler();
            int workers = pool.getMaximumPoolSize();
            Semaphore release = new Semaphore(0);
            CountDownLatch reserved = new CountDownLatch(1);
            CompletableFuture<Void> startTimer = new CompletableFuture<>();

            timer.setThreadFactory(task -> {
                reserved.countDown();
                startTimer.join();
                return factory.newThread(task);
            });

            try {
                FutureTask<Boolean> startup =
                    new FutureTask<>(timer::prestartCoreThread);
                new Thread(startup).start();
                assertTrue(reserved.await(2, TimeUnit.SECONDS));

                /* Leave one worker free to send the first alert. */
                for (int i = 1; i < workers; i++) {
                    pool.execute(release::acquireUninterruptibly);
                }
                checkOwnedAlert(threads, ss, sf, false, false);

                /* Occupy the last worker. Let the timer start once the
                 * pool rejects the next plain Socket write. */
                scenario("checkTimerStartup, full pool");
                assertTrue(pool.getQueue().offer(
                    release::acquireUninterruptibly, 2, TimeUnit.SECONDS));
                pool.setRejectedExecutionHandler((task, executor) -> {
                    reject.rejectedExecution(task, executor);
                    startTimer.complete(null);
                });
                checkOwnedAlert(threads, ss, sf, false, false);
                assertTrue(startup.get(2, TimeUnit.SECONDS));

                scenario("custom alert, no free worker");
                checkAlertTimeout(threads, ss, sf);

                /* Free a worker only after the custom write needs one. */
                scenario("custom alert, worker becomes available");
                pool.setRejectedExecutionHandler((task, executor) -> {
                    reject.rejectedExecution(task, executor);
                    release.release();
                });
                checkOwnedAlert(threads, ss, sf, false, true);
            } finally {
                release.release(workers);
                startTimer.complete(null);
                pool.setRejectedExecutionHandler(reject);
                timer.setThreadFactory(factory);
            }
        }

        /* SO_LINGER limits how long a custom stream waits for a worker. */
        private static void checkAlertTimeout(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf) throws Exception {

            int port = ss.getLocalPort();
            int linger = 1;

            /* A Socket subclass takes the custom stream path. */
            try (Socket raw = new Socket(
                     InetAddress.getLoopbackAddress(), port) { };
                 SSLSocket client = (SSLSocket)sf.createSocket(
                     raw, "localhost", port, true);
                 SSLSocket server = (SSLSocket)ss.accept()) {
                Future<?> handshake = startHandshake(threads, server);
                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);

                client.setSoLinger(true, linger);
                threads.submit(() -> {
                    long start = System.nanoTime();
                    client.close();
                    assertTrue("close() skipped the wait for a worker",
                        System.nanoTime() - start >=
                        TimeUnit.SECONDS.toNanos(linger));
                    return null;
                }).get(linger + 1, TimeUnit.SECONDS);
                assertTrue(raw.isClosed());
            }
        }

        /* EOF alone cannot distinguish close_notify from a dropped alert. */
        private static void checkOwnedAlert(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf, boolean interrupt,
            boolean custom) throws Exception {

            int port = ss.getLocalPort();

            try (Socket raw = new Socket(
                     InetAddress.getLoopbackAddress(), port);
                 SSLSocket client = (SSLSocket)sf.createSocket(
                     custom ? new ExtendedSocket(raw) {
                         @Override
                         public OutputStream getOutputStream()
                             throws IOException {
                             assertFalse(WolfSSLSession.isVirtualThread());
                             return super.getOutputStream();
                         }
                     } : raw, "localhost", port, true);
                 SSLSocket server = (SSLSocket)ss.accept()) {
                Future<?> handshake = startHandshake(threads, server);
                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);

                /* Keep shutdown tests independent of session resumption. */
                client.getSession().invalidate();

                /* Drain post-handshake traffic before checking for EOF. */
                client.getOutputStream().write(7);
                assertEquals(7, server.getInputStream().read());
                server.getOutputStream().write(42);
                assertEquals(42, client.getInputStream().read());

                client.setSoLinger(true, 4);
                threads.submit(() -> {
                    if (interrupt) {
                        Thread.currentThread().interrupt();
                        client.close();
                        assertTrue(Thread.interrupted());
                    } else {
                        /* The caller can pin the only carrier on JDK 21-23. */
                        synchronized (ss) {
                            client.close();
                        }
                    }
                    return null;
                }).get(2, TimeUnit.SECONDS);

                assertTrue(raw.isClosed());
                assertAlert(server);
            }
        }

        private static void assertAlert(SSLSocket server) throws Exception {

            server.setSoTimeout(2000);
            assertEquals(-1, server.getInputStream().read());

            WolfSSLSession session = (WolfSSLSession)field(server, "ssl");
            assertTrue((session.getShutdown() &
                WolfSSL.SSL_RECEIVED_SHUTDOWN) != 0);
        }

        /* Queue enough records to fill the send buffer during close(). */
        private static void checkStalledPlainWrite(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf) throws Exception {

            int port = ss.getLocalPort();

            try (Socket raw = new Socket(
                     InetAddress.getLoopbackAddress(), port);
                 SSLSocket client = (SSLSocket)sf.createSocket(raw,
                     "localhost", port, true);
                 SSLSocket server = (SSLSocket)ss.accept()) {
                raw.setSendBufferSize(8192);
                server.setReceiveBufferSize(8192);

                Future<?> handshake = startHandshake(threads, server);
                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);
                client.getSession().invalidate();

                WolfSSLSession session = (WolfSSLSession)field(client, "ssl");
                byte[] record = new byte[WolfSSL.MAX_RECORD_SIZE];
                for (int i = 0; i < 128; i++) {
                    assertEquals(record.length,
                        session.write(record, 0, record.length, 0));
                }

                threads.submit(() -> {
                    synchronized (ss) {
                        client.close();
                    }
                    return null;
                }).get(2, TimeUnit.SECONDS);
                assertTrue(raw.isClosed());
            }
        }

        /* If sending close_notify fails, close() should still return
         * normally and leave the caller's Socket open. */
        private static void checkAlertFailure(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf) throws Exception {

            int port = ss.getLocalPort();

            try (Socket raw = new Socket(
                     InetAddress.getLoopbackAddress(), port);
                 SSLSocket client = (SSLSocket)sf.createSocket(
                     new ExtendedSocket(raw), "localhost", port, false);
                 SSLSocket server = (SSLSocket)ss.accept()) {
                Future<?> handshake = startHandshake(threads, server);
                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);

                raw.shutdownOutput();
                threads.submit(() -> {
                    /* A second virtual thread cannot run here on JDK 21. */
                    synchronized (raw) {
                        client.close();
                    }
                    return null;
                }).get(2, TimeUnit.SECONDS);

                client.close();
                assertTrue(client.isClosed());
                assertFalse(raw.isClosed());
            }
        }

        /* Check both a stalled alert and an alert queued behind a write. */
        private static void checkBlockedAlert(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf, boolean autoClose,
            boolean data) throws Exception {

            int port = ss.getLocalPort();
            AtomicBoolean block = new AtomicBoolean();
            CountDownLatch writing = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);

            try (Socket raw = new ExtendedSocket(new Socket(
                    InetAddress.getLoopbackAddress(), port)) {
                    @Override
                    public OutputStream getOutputStream() throws IOException {
                        if (block.get()) {
                            writing.countDown();
                            try {
                                release.await();
                            } catch (InterruptedException e) {
                                throw new SocketException("Write interrupted");
                            }
                        }
                        return super.getOutputStream();
                    }
                };
                SSLSocket client = (SSLSocket)sf.createSocket(raw,
                    "localhost", port, autoClose);
                SSLSocket server = (SSLSocket)ss.accept()) {
                Future<?> handshake = startHandshake(threads, server);
                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);

                OutputStream out = client.getOutputStream();
                if (autoClose) {
                    /* Allow the second closer to finish before the write. */
                    client.setSoLinger(true, data ? 4 : 1);
                }
                block.set(true);

                Future<?> write = null;
                if (data) {
                    write = threads.submit(() -> {
                        try {
                            out.write(73);
                        } catch (SocketException expected) {
                            /* Check below that the data reached the peer. */
                        }
                        return null;
                    });
                    assertTrue(writing.await(2, TimeUnit.SECONDS));
                }

                Future<?> close = threads.submit(() -> {
                    if (!autoClose && data) {
                        /* The writer needs this carrier to finish. */
                        synchronized (raw) {
                            client.close();
                        }
                    } else if (!autoClose) {
                        Thread.currentThread().interrupt();
                        client.close();
                        assertTrue(Thread.interrupted());
                    } else {
                        client.close();
                    }
                    return null;
                });

                try {
                    assertTrue(writing.await(2, TimeUnit.SECONDS));
                    if (!data && autoClose) {
                        /* A stalled worker must not delay a healthy peer. */
                        checkOwnedAlert(threads, ss, sf, false, false);
                        /* Custom writes must stay off the only carrier. */
                        checkOwnedAlert(threads, ss, sf, true, true);
                    } else {
                        if (!data) {
                            /* The first closer needs this monitor to finish. */
                            synchronized (client) {
                                out.close();
                            }
                        }

                        /* The writer can signal before the first close(). */
                        while (data && autoClose && !close.isDone() &&
                            !(boolean)field(client, "closeRequested")) {
                            Thread.sleep(1);
                        }

                        Future<?> second = threads.submit(() -> {
                            /* The first closer may need the only carrier. */
                            synchronized (ss) {
                                long start = System.nanoTime();
                                out.close();
                                if (!client.isClosed()) {
                                    assertCloseWait(client, start);
                                }
                            }
                            return null;
                        });

                        if (data && !autoClose) {
                            /* close() can return while write() is blocked. */
                            close.get(2, TimeUnit.SECONDS);
                            assertFalse(write.isDone());
                        }
                        second.get(2, TimeUnit.SECONDS);
                        release.countDown();
                        close.get(2, TimeUnit.SECONDS);
                        assertTrue(client.isClosed());

                        server.setSoTimeout(2000);
                        if (data) {
                            write.get(2, TimeUnit.SECONDS);
                            assertEquals(73, server.getInputStream().read());
                        }
                        assertAlert(server);
                    }

                    close.get(3, TimeUnit.SECONDS);
                    client.close();
                    assertEquals(autoClose, raw.isClosed());
                } finally {
                    release.countDown();
                    raw.close();
                }
            }
        }

        /* Verify that close() caches a queued TLS 1.3 ticket on selectors
         * and owned streams. Retained streams must leave the ticket unread. */
        private static void checkQueuedTicket(ExecutorService threads,
            boolean autoClose) throws Exception {

            if (!WolfSSL.TLSv13Enabled() || !WolfSSL.sessionTicketEnabled() ||
                Security.getProvider("SunJSSE") == null) {
                return;
            }

            WolfSSLTestFactory tf = new WolfSSLTestFactory();
            SSLContext server = tf.createSSLContext("TLSv1.3", "SunJSSE");
            SSLSocketFactory sf = tf.createSSLContext("TLSv1.3", ctxProvider)
                .getSocketFactory();

            try (SSLServerSocket ss =
                    WolfSSLTestFactory.createServerSocket(server, 0)) {
                int port = ss.getLocalPort();
                for (int i = 0; i < 2; i++) {
                    try (Socket raw = new Socket(
                             InetAddress.getLoopbackAddress(), port);
                         SSLSocket peer = (SSLSocket)ss.accept();
                         WolfSSLSocket client = (WolfSSLSocket)sf.createSocket(
                             raw, "localhost", port, autoClose)) {
                        peer.setEnabledProtocols(new String[] { "TLSv1.3" });
                        Future<?> handshake = startHandshake(threads, peer);
                        client.startHandshake();
                        handshake.get(5, TimeUnit.SECONDS);
                        assertEquals(i == 1, client.sessionResumed());
                        if (i == 1) {
                            break;
                        }

                        long end = System.nanoTime() +
                            TimeUnit.SECONDS.toNanos(2);
                        while (raw.getInputStream().available() == 0) {
                            assertTrue("No ticket", System.nanoTime() < end);
                            Thread.sleep(1);
                        }

                        Object poller = field(field(client, "ssl"), "poller");
                        if (!autoClose && poller == null) {
                            int queued = raw.getInputStream().available();
                            client.close();
                            assertTrue(raw.getInputStream().available() >=
                                queued);
                            break;
                        }
                    }
                }
            }
        }

        private static void checkWriteFailure(ExecutorService threads,
            SSLServerSocket ss, SSLSocketFactory sf, boolean unchecked)
            throws Exception {

            int port = ss.getLocalPort();
            AtomicBoolean failOnce = new AtomicBoolean();

            try (Socket raw = new ExtendedSocket(new Socket(
                    InetAddress.getLoopbackAddress(), port)) {
                    @Override
                    public OutputStream getOutputStream() throws IOException {
                        if (!failOnce.getAndSet(false)) {
                            return super.getOutputStream();
                        }

                        return new OutputStream() {
                            @Override
                            public void write(int b) {
                                fail("Expected a bulk write");
                            }

                            @Override
                            public void write(byte[] b) throws IOException {
                                if (unchecked) {
                                    throw new IllegalArgumentException(
                                        "Simulated failure");
                                }
                                throw new IOException("Simulated failure");
                            }
                        };
                    }

                    @Override
                    public void close() throws IOException {
                        if (!isClosed()) {
                            super.close();
                            throw new IOException("Simulated close failure");
                        }
                    }
                };
                SSLSocket client = (SSLSocket)sf.createSocket(raw,
                    "localhost", port, true);
                SSLSocket server = (SSLSocket)ss.accept()) {
                Future<?> handshake = startHandshake(threads, server);
                client.startHandshake();
                handshake.get(5, TimeUnit.SECONDS);

                OutputStream out = client.getOutputStream();
                Future<?> reader = startRead(threads, client);
                failOnce.set(true);

                try {
                    out.write(1);
                    fail("Write succeeded after ciphertext loss");
                } catch (IOException | IllegalArgumentException e) {
                    assertEquals(unchecked,
                        e instanceof IllegalArgumentException);
                    assertEquals("Simulated failure", e.getMessage());
                    assertEquals(1, e.getSuppressed().length);
                    assertEquals("Simulated close failure",
                        e.getSuppressed()[0].getMessage());
                }

                assertTrue(client.isClosed());
                assertTrue(raw.isClosed());
                reader.get(2, TimeUnit.SECONDS);
                assertWriteRejected(out);
            }
        }
    }

    /* startHandshake() with setSoTimeout() set must throw
     * SocketTimeoutException when the peer accepts the TCP connection but
     * never answers the ClientHello. */
    @Test(timeout = 60000)
    public void testSocketHandshakeTimeout() throws Exception {

        final int timeoutMs = 1000;
        final CountDownLatch clientDone = new CountDownLatch(1);
        ServerSocket ss = null;
        SSLSocket cs = null;
        ExecutorService es = null;
        long start;
        long elapsedMs;

        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        try {
            ss = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
            final ServerSocket srv = ss;

            /* Plain TCP server that accepts, then never responds. Closes
             * after 20 sec, so a handshake that never times out fails the
             * test instead of hanging it. */
            es = Executors.newSingleThreadExecutor();
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    Socket s = srv.accept();
                    try {
                        clientDone.await(20, TimeUnit.SECONDS);
                    } finally {
                        s.close();
                    }
                    return null;
                }
            });

            cs = (SSLSocket)ctx.getSocketFactory().createSocket();
            cs.connect(new InetSocketAddress(
                InetAddress.getLoopbackAddress(), ss.getLocalPort()));
            cs.setSoTimeout(timeoutMs);

            start = System.nanoTime();
            try {
                cs.startHandshake();
                fail("startHandshake() against a silent peer should time out");
            } catch (SocketTimeoutException e) {
                elapsedMs = (System.nanoTime() - start) / 1000000;
                assertTrue("startHandshake() timed out early, after " +
                    elapsedMs + " ms", elapsedMs >= timeoutMs - 100);
                assertTrue("startHandshake() timed out late, after " +
                    elapsedMs + " ms", elapsedMs < timeoutMs + 9000);
            }

            clientDone.countDown();
            serverFuture.get(10, TimeUnit.SECONDS);

        } finally {
            clientDone.countDown();
            closeQuietly(cs);
            closeQuietly(ss);
            if (es != null) {
                es.shutdownNow();
            }
        }
    }

    /* close() on a TLS 1.3 client checks for a session ticket the peer may
     * still send. It must not wait for one while closing, even if the peer
     * stays silent after the handshake. getSession() is not called before
     * close(), since that would run the same ticket check first. */
    @Test(timeout = 60000)
    public void testSocketCloseTls13ClientDoesNotWaitForTicket()
        throws Exception {

        SSLServerSocket ss = null;
        SSLSocket cs = null;
        SSLSocket server = null;
        final CountDownLatch clientDone = new CountDownLatch(1);
        ExecutorService es = Executors.newSingleThreadExecutor();
        long start;
        long closeMs;

        Assume.assumeTrue(WolfSSL.TLSv13Enabled());

        this.ctx = tf.createSSLContext("TLSv1.3", ctxProvider);

        try {
            ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
            cs = (SSLSocket)ctx.getSocketFactory().createSocket();
            cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                ss.getLocalPort()));
            server = (SSLSocket)ss.accept();

            /* Server completes the handshake, then stays silent */
            final SSLSocket srv = server;
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    srv.startHandshake();
                    clientDone.await(20, TimeUnit.SECONDS);
                    return null;
                }
            });
            cs.startHandshake();

            start = System.nanoTime();
            cs.close();
            closeMs = (System.nanoTime() - start) / 1000000;
            assertTrue("close() of TLS 1.3 client took " + closeMs + " ms",
                closeMs < 1000);

            clientDone.countDown();
            serverFuture.get(10, TimeUnit.SECONDS);

        } finally {
            clientDone.countDown();
            closeQuietly(cs);
            closeQuietly(server);
            closeQuietly(ss);
            es.shutdownNow();
        }
    }

    /* Close a client SSLSocket with SO_LINGER set to linger seconds while
     * another thread is blocked in write() because the peer does not read.
     * The blocked write() must fail once the socket is closed. Returns how
     * long close() took, in milliseconds. */
    private long closeWithLingerWhileWriteBlocked(int linger)
        throws Exception {

        SSLServerSocket ss = null;
        SSLSocket cs = null;
        SSLSocket server = null;
        ExecutorService es = Executors.newSingleThreadExecutor();
        final AtomicLong written = new AtomicLong(0);
        long last;
        long start;
        long closeMs;

        /* TLS 1.2 if available, since close() on a TLS 1.3 client can also
         * wait for a session ticket, which would add to the time measured */
        this.ctx = tf.createSSLContext(
            WolfSSL.TLSv12Enabled() ? "TLSv1.2" : "TLS", ctxProvider);

        try {
            ss = (SSLServerSocket)ctx.getServerSocketFactory()
                .createServerSocket(0, 0, InetAddress.getLoopbackAddress());
            cs = (SSLSocket)ctx.getSocketFactory().createSocket();
            cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                ss.getLocalPort()));
            server = (SSLSocket)ss.accept();

            final SSLSocket srv = server;
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    srv.startHandshake();
                    return null;
                }
            });
            cs.startHandshake();
            serverFuture.get(10, TimeUnit.SECONDS);

            /* Server never reads, so writes stop once buffers are full */
            final OutputStream out = cs.getOutputStream();
            Future<Throwable> writer = es.submit(new Callable<Throwable>() {
                @Override
                public Throwable call() {
                    byte[] buf = new byte[1024];
                    try {
                        while (true) {
                            out.write(buf);
                            written.addAndGet(buf.length);
                        }
                    } catch (Throwable t) {
                        return t;
                    }
                }
            });

            /* Wait until write() has made no progress for 500 ms */
            start = System.nanoTime();
            do {
                last = written.get();
                Thread.sleep(500);
                assertTrue("write() did not block within 20 sec",
                    (System.nanoTime() - start) < 20000000000L);
            } while (written.get() != last);

            cs.setSoLinger(true, linger);
            start = System.nanoTime();
            cs.close();
            closeMs = (System.nanoTime() - start) / 1000000;

            Throwable t = writer.get(10, TimeUnit.SECONDS);
            assertTrue("blocked write() should fail with IOException after " +
                "close(), got: " + t, t instanceof IOException);

            return closeMs;

        } finally {
            closeQuietly(cs);
            closeQuietly(server);
            closeQuietly(ss);
            es.shutdownNow();
        }
    }

    /* A wrapped Socket may not support SO_LINGER. Still cache the client
     * session and send close_notify. */
    @Test(timeout = 60000)
    @SuppressWarnings("try")
    public void testSocketCloseLingerUnavailable() throws Exception {

        Assume.assumeTrue(WolfSSL.TLSv12Enabled());
        Assume.assumeFalse("true".equalsIgnoreCase(
            Security.getProperty("wolfjsse.clientSessionCache.disabled")));

        SSLContext ctx = tf.createSSLContext("TLSv1.2", ctxProvider);
        ExecutorService threads = Executors.newSingleThreadExecutor();
        try (SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
             Socket raw = new Socket(InetAddress.getLoopbackAddress(),
                 ss.getLocalPort()) {
                 @Override
                 public int getSoLinger() throws SocketException {
                     throw new SocketException("SO_LINGER unavailable");
                 }
             };
             SSLSocket client = (SSLSocket)ctx.getSocketFactory().createSocket(
                 raw, "localhost", ss.getLocalPort(), true);
             SSLSocket server = (SSLSocket)ss.accept()) {

            Future<?> handshake = SingleCarrier.startHandshake(threads, server);
            client.startHandshake();
            handshake.get(5, TimeUnit.SECONDS);

            byte[] id = client.getSession().getId();
            client.close();
            assertNotNull("Client session missing after close()",
                ctx.getClientSessionContext().getSession(id));
            SingleCarrier.assertAlert(server);
        } finally {
            threads.shutdownNow();
        }
    }

    /* SO_LINGER 0 means close without waiting, so close() must not wait for
     * close_notify to be sent while the send buffer is full. */
    @Test(timeout = 60000)
    public void testSocketCloseLingerZeroDoesNotWait() throws Exception {

        long closeMs = closeWithLingerWhileWriteBlocked(0);
        assertTrue("close() with SO_LINGER 0 took " + closeMs + " ms",
            closeMs < 2000);
    }

    /* Close a resource, ignoring exceptions, for deterministic
     * per-iteration cleanup in the stress tests below. */
    private static void closeQuietly(java.io.Closeable c) {
        if (c != null) {
            try {
                c.close();
            } catch (Exception e) {
                /* ignore */
            }
        }
    }

    /* Count this process's open file descriptors via /proc/self/fd, or -1
     * where /proc is not available (non-Linux). */
    private static int countOpenFds() {
        String[] fds = new java.io.File("/proc/self/fd").list();
        return (fds == null) ? -1 : fds.length;
    }

    /* Bound the setup handshake. Tear down the server side on failure (plain
     * Socket first, so its blocked handshake read returns), then return a
     * starvation timeout for the caller to skip, or throw anything else since
     * only the timeout is expected here. Returns null with SO_TIMEOUT reset
     * when the handshake succeeded. */
    private static Throwable trySetupHandshake(SSLSocket cs, Socket plain,
        SSLServerSocket ss, SSLSocket server, Future<Void> serverFuture)
        throws Exception {

        cs.setSoTimeout(10000);
        try {
            cs.startHandshake();
        } catch (IOException e) {
            closeQuietly(plain);
            closeQuietly(ss);
            serverFuture.get(30, TimeUnit.SECONDS);
            closeQuietly(server);
            if (!(e instanceof SocketTimeoutException)) {
                throw e;
            }
            return e;
        }
        cs.setSoTimeout(0);
        return null;
    }

    /* Races close() against OutputStream.write() under CPU load, verifying
     * write() never uses a WolfSSLSession that close() has freed. Bounded by
     * iteration count and wall clock budget to keep runtime predictable on
     * slow CI runners, 120 sec timeout is a backstop. */
    @Test(timeout = 120000)
    public void testSocketCloseDuringConcurrentWrite() throws Exception {

        int i;
        int attempted = 0;
        int completed = 0;
        Throwable lastSetupExc = null;
        String protocol = null;
        final InetAddress loopback = InetAddress.getLoopbackAddress();
        final int maxIterations = 300;
        final long budgetMs = 5000;

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv13Enabled()) {
            protocol = "TLSv1.3";
        }
        Assume.assumeNotNull(protocol);

        /* create new CTX */
        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        ExecutorService es = Executors.newCachedThreadPool();

        /* Busy spinners force thread preemption inside write()/close().
         * Capped so load does not grow with machine size. */
        final AtomicBoolean spinStop = new AtomicBoolean(false);
        final long spinDeadline = System.nanoTime()
            + TimeUnit.MILLISECONDS.toNanos(budgetMs + 10000L);
        int numSpin = Math.min(Runtime.getRuntime().availableProcessors(), 4);
        for (i = 0; i < numSpin; i++) {
            Thread spin = new Thread(new Runnable() {
                @Override
                public void run() {
                    while (!spinStop.get() &&
                        (System.nanoTime() < spinDeadline)) {
                        /* busy loop to create CPU load */
                    }
                }
            });
            spin.setDaemon(true);
            spin.start();
        }

        try {
            long start = System.nanoTime();
            long budget = TimeUnit.MILLISECONDS.toNanos(budgetMs);

            for (i = 0; (i < maxIterations) &&
                 ((System.nanoTime() - start) < budget);
                 i++) {

                SSLServerSocket ss = null;
                Socket plain = null;
                SSLSocket cs = null;
                SSLSocket server = null;

                try {
                    ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
                    ss.setSoTimeout(10000);

                    /* autoClose false keeps underlying Socket open across
                     * SSLSocket.close() */
                    plain = new Socket();
                    plain.connect(new InetSocketAddress(loopback,
                        ss.getLocalPort()));
                    cs = (SSLSocket)ctx.getSocketFactory()
                        .createSocket(plain, loopback.getHostAddress(),
                            ss.getLocalPort(), false);
                    server = (SSLSocket)ss.accept();

                    /* Server thread reads until end of stream or Exception */
                    final SSLSocket serverConn = server;
                    Future<Void> serverFuture = es.submit(
                        new Callable<Void>() {
                            @Override
                            public Void call() throws Exception {
                                try {
                                    serverConn.startHandshake();
                                    byte[] tmp = new byte[8192];
                                    InputStream in =
                                        serverConn.getInputStream();
                                    while (in.read(tmp) >= 0) {
                                        /* discard data */
                                    }
                                } catch (Exception e) {
                                    /* expected when connection closed */
                                }
                                return null;
                            }
                        });

                    /* Busy spinners above can starve this setup handshake
                     * until it times out. Bound it and skip the iteration
                     * when that happens. */
                    attempted++;
                    Throwable setupExc =
                        trySetupHandshake(cs, plain, ss, server, serverFuture);
                    if (setupExc != null) {
                        lastSetupExc = setupExc;
                        continue;
                    }
                    completed++;

                    final OutputStream out = cs.getOutputStream();
                    final Throwable[] writeExc = new Throwable[1];

                    /* Writer thread loops until close() causes Exception */
                    Future<Void> writeFuture = es.submit(
                        new Callable<Void>() {
                            @Override
                            public Void call() throws Exception {
                                byte[] one = new byte[1];
                                try {
                                    while (true) {
                                        out.write(one);
                                    }
                                } catch (Throwable t) {
                                    writeExc[0] = t;
                                }
                                return null;
                            }
                        });

                    /* sweep delay 0 - ~490 us to vary close() alignment */
                    LockSupport.parkNanos((i % 50) * 10000L);

                    /* close socket while writer thread is running */
                    cs.close();

                    writeFuture.get(30, TimeUnit.SECONDS);

                    /* Unblock the server reader before joining it, so a
                     * lost close_notify cannot stall the iteration */
                    server.close();
                    ss.close();
                    plain.close();
                    serverFuture.get(30, TimeUnit.SECONDS);

                    /* fail if write() used a freed WolfSSLSession */
                    Throwable t = writeExc[0];
                    while (t != null) {
                        String msg = t.getMessage();
                        if (msg != null && msg.contains("has been freed")) {
                            fail("write() used freed WOLFSSL session, " +
                                "iteration " + i + ": " + t);
                        }
                        t = t.getCause();
                    }
                }
                finally {
                    closeQuietly(cs);
                    closeQuietly(server);
                    closeQuietly(ss);
                    closeQuietly(plain);
                }
            }
        }
        finally {
            spinStop.set(true);
            /* shutdownNow() interrupts tasks left running on a failure or
             * timeout, awaitTermination() bounds the wait */
            es.shutdownNow();
            es.awaitTermination(30, TimeUnit.SECONDS);
        }

        /* Guard against a silent pass: the race is only exercised by the
         * iterations that got past their setup handshake, so most of them
         * must have completed one */
        assertTrue("only " + completed + " of " + attempted + " iterations " +
            "completed their setup handshake, last: " + lastSetupExc,
            (completed > 0) && (completed >= ((attempted + 1) / 2)));
    }

    /* Races close() against InputStream.read() under CPU load, verifying
     * read() never uses a WolfSSLSession that close() has freed. Server sends
     * one byte at a time so read() returns and loops rapidly through its
     * internal state checks. Bounded by iteration count and wall clock budget
     * to keep runtime predictable, 120 sec timeout backstop. */
    @Test(timeout = 120000)
    public void testSocketCloseDuringConcurrentRead() throws Exception {

        int i;
        int attempted = 0;
        int completed = 0;
        Throwable lastSetupExc = null;
        String protocol = null;
        final InetAddress loopback = InetAddress.getLoopbackAddress();
        final int maxIterations = 500;
        final long budgetMs = 5000;

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv13Enabled()) {
            protocol = "TLSv1.3";
        }
        Assume.assumeNotNull(protocol);

        /* create new CTX */
        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        ExecutorService es = Executors.newCachedThreadPool();

        /* Busy spinners force thread preemption inside read()/close().
         * Capped so load does not grow with machine size. */
        final AtomicBoolean spinStop = new AtomicBoolean(false);
        final long spinDeadline = System.nanoTime()
            + TimeUnit.MILLISECONDS.toNanos(budgetMs + 10000L);
        int numSpin = Math.min(Runtime.getRuntime().availableProcessors(), 4);
        for (i = 0; i < numSpin; i++) {
            Thread spin = new Thread(new Runnable() {
                @Override
                public void run() {
                    while (!spinStop.get() &&
                        (System.nanoTime() < spinDeadline)) {
                        /* busy loop to create CPU load */
                    }
                }
            });
            spin.setDaemon(true);
            spin.start();
        }

        try {
            long start = System.nanoTime();
            long budget = TimeUnit.MILLISECONDS.toNanos(budgetMs);

            for (i = 0; (i < maxIterations) &&
                 ((System.nanoTime() - start) < budget);
                 i++) {

                SSLServerSocket ss = null;
                Socket plain = null;
                SSLSocket cs = null;
                SSLSocket server = null;

                /* Server thread floods data until stopped */
                final AtomicBoolean serverStop = new AtomicBoolean(false);

                try {
                    ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
                    ss.setSoTimeout(10000);

                    /* autoClose false keeps underlying Socket open across
                     * SSLSocket.close() */
                    plain = new Socket();
                    plain.connect(new InetSocketAddress(loopback,
                        ss.getLocalPort()));
                    cs = (SSLSocket)ctx.getSocketFactory()
                        .createSocket(plain, loopback.getHostAddress(),
                            ss.getLocalPort(), false);
                    server = (SSLSocket)ss.accept();

                    final SSLSocket serverConn = server;
                    Future<Void> serverFuture = es.submit(
                        new Callable<Void>() {
                            @Override
                            public Void call() throws Exception {
                                try {
                                    serverConn.startHandshake();
                                    byte[] tmp = new byte[1];
                                    OutputStream out =
                                        serverConn.getOutputStream();
                                    while (!serverStop.get()) {
                                        out.write(tmp);
                                    }
                                } catch (Exception e) {
                                    /* expected when connection closed */
                                }
                                return null;
                            }
                        });

                    /* Busy spinners above can starve this setup handshake
                     * until it times out. Bound it and skip the iteration
                     * when that happens. */
                    attempted++;
                    Throwable setupExc =
                        trySetupHandshake(cs, plain, ss, server, serverFuture);
                    if (setupExc != null) {
                        lastSetupExc = setupExc;
                        continue;
                    }
                    completed++;

                    final InputStream in = cs.getInputStream();
                    final Throwable[] readExc = new Throwable[1];

                    /* Reader thread loops until close() causes Exception */
                    Future<Void> readFuture = es.submit(
                        new Callable<Void>() {
                            @Override
                            public Void call() throws Exception {
                                byte[] buf = new byte[1];
                                try {
                                    while (in.read(buf) >= 0) {
                                        /* discard data */
                                    }
                                } catch (Throwable t) {
                                    readExc[0] = t;
                                }
                                return null;
                            }
                        });

                    /* sweep delay 0 - ~490 us to vary close() alignment */
                    LockSupport.parkNanos((i % 50) * 10000L);

                    /* close socket while reader thread is running */
                    cs.close();

                    readFuture.get(30, TimeUnit.SECONDS);

                    /* Stop the flooding server thread. Closing the Socket
                     * breaks TCP so a write() blocked on a full send buffer
                     * errors out */
                    serverStop.set(true);
                    server.close();
                    ss.close();
                    plain.close();
                    serverFuture.get(30, TimeUnit.SECONDS);

                    /* fail if read() used a freed WolfSSLSession */
                    Throwable t = readExc[0];
                    while (t != null) {
                        String msg = t.getMessage();
                        if (msg != null && msg.contains("has been freed")) {
                            fail("read() used freed WOLFSSL session, " +
                                "iteration " + i + ": " + t);
                        }
                        t = t.getCause();
                    }
                }
                finally {
                    serverStop.set(true);
                    closeQuietly(cs);
                    closeQuietly(server);
                    closeQuietly(ss);
                    closeQuietly(plain);
                }
            }
        }
        finally {
            spinStop.set(true);
            /* shutdownNow() interrupts tasks left running on a failure or
             * timeout, awaitTermination() bounds the wait */
            es.shutdownNow();
            es.awaitTermination(30, TimeUnit.SECONDS);
        }

        /* Guard against a silent pass: the race is only exercised by the
         * iterations that got past their setup handshake, so most of them
         * must have completed one */
        assertTrue("only " + completed + " of " + attempted + " iterations " +
            "completed their setup handshake, last: " + lastSetupExc,
            (completed > 0) && (completed >= ((attempted + 1) / 2)));
    }

    /* Closing an SSLSocket mid-write makes close() defer the native
     * freeSSL(). The write's exit must still free the session's interrupt
     * pipe() descriptors. Linux only, counts /proc/self/fd. */
    @Test(timeout = 120000)
    public void testSocketCloseDuringWriteDoesNotLeakFds() throws Exception {

        /* Descriptor counting needs /proc/self/fd (Linux). */
        Assume.assumeTrue(new java.io.File("/proc/self/fd").isDirectory());

        String protocol = null;
        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv13Enabled()) {
            protocol = "TLSv1.3";
        }
        Assume.assumeNotNull(protocol);

        this.ctx = tf.createSSLContext(protocol, ctxProvider);
        ExecutorService es = Executors.newCachedThreadPool();

        final int iterations = 200;
        final int warmupIterations = 10;
        final InetAddress loopback = InetAddress.getLoopbackAddress();
        long baseline = -1;
        /* Retain closed sockets so finalize() cannot free a leaked pipe and
         * mask a reverted build. */
        final java.util.List<SSLSocket> retained =
            new java.util.ArrayList<>();

        try {
            for (int i = 0; i < iterations; i++) {

                SSLServerSocket ss = null;
                Socket plain = null;
                SSLSocket cs = null;
                SSLSocket server = null;

                try {
                    ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
                    ss.setSoTimeout(10000);
                    plain = new Socket();
                    plain.connect(new InetSocketAddress(loopback,
                        ss.getLocalPort()));
                    cs = (SSLSocket)ctx.getSocketFactory()
                        .createSocket(plain, loopback.getHostAddress(),
                            ss.getLocalPort(), false);
                    server = (SSLSocket)ss.accept();

                    final SSLSocket serverConn = server;
                    Future<Void> serverFuture = es.submit(
                        new Callable<Void>() {
                            @Override
                            public Void call() throws Exception {
                                try {
                                    serverConn.startHandshake();
                                    byte[] tmp = new byte[8192];
                                    InputStream in =
                                        serverConn.getInputStream();
                                    while (in.read(tmp) >= 0) {
                                        /* discard data */
                                    }
                                } catch (Exception e) {
                                    /* expected once connection closed */
                                }
                                return null;
                            }
                        });

                    cs.startHandshake();

                    final OutputStream out = cs.getOutputStream();
                    final CountDownLatch writing = new CountDownLatch(1);
                    final Throwable[] writeExc = new Throwable[1];
                    Future<Void> writeFuture = es.submit(
                        new Callable<Void>() {
                            @Override
                            public Void call() throws Exception {
                                byte[] one = new byte[1];
                                try {
                                    while (true) {
                                        writing.countDown();
                                        out.write(one);
                                    }
                                } catch (Throwable t) {
                                    writeExc[0] = t;
                                }
                                return null;
                            }
                        });

                    /* Wait until writer thread is running before closing, so
                     * close() overlaps an active write and takes the
                     * deferred-free path for most iterations. */
                    assertTrue("writer thread never started",
                        writing.await(10, TimeUnit.SECONDS));
                    cs.close();

                    writeFuture.get(30, TimeUnit.SECONDS);

                    /* A freed-session use during the race must never show up
                     * as a "has been freed" error to the writer. */
                    Throwable t = writeExc[0];
                    while (t != null) {
                        String msg = t.getMessage();
                        if (msg != null && msg.contains("has been freed")) {
                            fail("write() used freed WOLFSSL session: " + t);
                        }
                        t = t.getCause();
                    }
                    server.close();
                    ss.close();
                    plain.close();
                    serverFuture.get(30, TimeUnit.SECONDS);
                }
                finally {
                    closeQuietly(cs);
                    closeQuietly(server);
                    closeQuietly(ss);
                    closeQuietly(plain);
                }

                retained.add(cs);

                /* Baseline once past a short warm-up so one-time descriptors
                 * are not counted as growth. */
                if (i == warmupIterations) {
                    baseline = countOpenFds();
                }
            }

            /* Without the fix each iteration leaks the 2-descriptor interrupt
             * pipe, so a revert grows this by several hundred. close() frees
             * it, so growth is near zero. Allow headroom for unrelated fds. */
            assertTrue("fd baseline was never recorded", baseline >= 0);
            long after = countOpenFds();
            assertTrue("could not count open fds", after >= 0);
            assertTrue("retained sockets were collected",
                retained.size() > 0);
            long growth = after - baseline;
            assertTrue("interrupt pipe descriptors leaked on close: " +
                growth, growth < 100);
        }
        finally {
            es.shutdownNow();
            es.awaitTermination(30, TimeUnit.SECONDS);
        }
    }

    /* When a socket has streams but its handshake fails, close() must still
     * free the native session (and its interrupt pipe), not leak it to
     * finalize(). Linux only, counts /proc/self/fd. */
    @Test(timeout = 120000)
    public void testCloseAfterHandshakeFailDoesNotLeakFds() throws Exception {

        Assume.assumeTrue(new java.io.File("/proc/self/fd").isDirectory());

        String protocol = null;
        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv13Enabled()) {
            protocol = "TLSv1.3";
        }
        Assume.assumeNotNull(protocol);

        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        final int iterations = 200;
        final int warmupIterations = 10;
        final InetAddress loopback = InetAddress.getLoopbackAddress();
        long baseline = -1;
        /* Retain closed sockets so finalize() cannot free a leaked pipe and
         * mask a reverted build. */
        final java.util.List<SSLSocket> retained =
            new java.util.ArrayList<>();

        for (int i = 0; i < iterations; i++) {

            ServerSocket ss = null;
            Socket plain = null;
            SSLSocket cs = null;

            try {
                /* Plain (non-TLS) server that accepts then closes, so the
                 * client handshake fails after the streams are created. */
                ss = WolfSSLTestFactory.createServerSocket(0);
                final ServerSocket srv = ss;
                Thread acceptor = new Thread(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            Socket s = srv.accept();
                            s.close();
                        } catch (Exception e) {
                            /* ignore */
                        }
                    }
                });
                acceptor.setDaemon(true);
                acceptor.start();

                plain = new Socket();
                plain.connect(new InetSocketAddress(loopback,
                    ss.getLocalPort()));
                cs = (SSLSocket)ctx.getSocketFactory()
                    .createSocket(plain, loopback.getHostAddress(),
                        ss.getLocalPort(), false);
                cs.setSoTimeout(10000);

                /* Create the streams, then drive the handshake to failure. */
                cs.getInputStream();
                cs.getOutputStream();
                try {
                    cs.startHandshake();
                    fail("handshake should have failed");
                } catch (IOException e) {
                    /* expected: server closed without doing TLS */
                }
                acceptor.join(5000);
            }
            finally {
                closeQuietly(cs);
                closeQuietly(plain);
                closeQuietly(ss);
            }

            retained.add(cs);

            if (i == warmupIterations) {
                baseline = countOpenFds();
            }
        }

        assertTrue("fd baseline was never recorded", baseline >= 0);
        long after = countOpenFds();
        assertTrue("could not count open fds", after >= 0);
        assertTrue("retained sockets were collected", retained.size() > 0);
        long growth = after - baseline;
        assertTrue("interrupt pipe descriptors leaked after handshake " +
            "failure: " + growth, growth < 100);
    }

    /* close() over a transport that is already closed must still free the
     * native session and its interrupt pipe, not skip cleanup and leak them
     * to finalize(). Linux only, counts /proc/self/fd. */
    @Test(timeout = 120000)
    public void testCloseOverClosedTransportDoesNotLeakFds()
        throws Exception {

        Assume.assumeTrue(new java.io.File("/proc/self/fd").isDirectory());

        String protocol = null;
        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv13Enabled()) {
            protocol = "TLSv1.3";
        }
        Assume.assumeNotNull(protocol);

        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        final int iterations = 200;
        final int warmupIterations = 10;
        final InetAddress loopback = InetAddress.getLoopbackAddress();
        long baseline = -1;
        /* Retain closed sockets so finalize() cannot free a leaked pipe and
         * mask a reverted build. */
        final java.util.List<SSLSocket> retained =
            new java.util.ArrayList<>();

        for (int i = 0; i < iterations; i++) {

            ServerSocket ss = null;
            Socket plain = null;
            SSLSocket cs = null;

            try {
                ss = WolfSSLTestFactory.createServerSocket(0);
                plain = new Socket();
                plain.connect(new InetSocketAddress(loopback,
                    ss.getLocalPort()));

                /* autoClose=false so SSLSocket.close() does not close the
                 * transport. Close it first so close() takes the
                 * already-closed-transport branch. */
                cs = (SSLSocket)ctx.getSocketFactory().createSocket(
                    plain, loopback.getHostAddress(), ss.getLocalPort(), false);
                plain.close();
                cs.close();
            }
            finally {
                closeQuietly(cs);
                closeQuietly(plain);
                closeQuietly(ss);
            }

            retained.add(cs);

            if (i == warmupIterations) {
                baseline = countOpenFds();
            }
        }

        assertTrue("fd baseline was never recorded", baseline >= 0);
        long after = countOpenFds();
        assertTrue("could not count open fds", after >= 0);
        assertTrue("retained sockets were collected", retained.size() > 0);
        long growth = after - baseline;
        assertTrue("interrupt pipe descriptors leaked closing over a " +
            "closed transport: " + growth, growth < 100);
    }

    /* Directed test for the deferred free: a reader keeps reading when close()
     * runs, so close() defers freeSSL() to the reader's exit. Checks the
     * reader's exit frees the interrupt pipe, not finalize(). Linux only,
     * counts /proc/self/fd. */
    @Test(timeout = 120000)
    public void testCloseDuringActiveReadFreesPipe() throws Exception {

        Assume.assumeTrue(new java.io.File("/proc/self/fd").isDirectory());

        String protocol = null;
        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv13Enabled()) {
            protocol = "TLSv1.3";
        }
        Assume.assumeNotNull(protocol);

        this.ctx = tf.createSSLContext(protocol, ctxProvider);
        ExecutorService es = Executors.newCachedThreadPool();

        final int iterations = 200;
        final int warmupIterations = 10;
        final InetAddress loopback = InetAddress.getLoopbackAddress();
        long baseline = -1;
        /* Retain closed sockets so finalize() cannot free a leaked pipe and
         * mask a reverted build. */
        final java.util.List<SSLSocket> retained =
            new java.util.ArrayList<>();

        try {
            for (int i = 0; i < iterations; i++) {

                SSLServerSocket ss = null;
                Socket plain = null;
                SSLSocket cs = null;
                SSLSocket server = null;
                Future<Void> serverFuture = null;

                try {
                    ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
                    ss.setSoTimeout(10000);
                    plain = new Socket();
                    plain.connect(new InetSocketAddress(loopback,
                        ss.getLocalPort()));
                    cs = (SSLSocket)ctx.getSocketFactory()
                        .createSocket(plain, loopback.getHostAddress(),
                            ss.getLocalPort(), false);
                    server = (SSLSocket)ss.accept();

                    /* Server streams bytes so the client read() stays active,
                     * keeping an I/O op in flight when close() runs. */
                    final SSLSocket serverConn = server;
                    serverFuture = es.submit(new Callable<Void>() {
                        @Override
                        public Void call() throws Exception {
                            try {
                                serverConn.startHandshake();
                                OutputStream sout =
                                    serverConn.getOutputStream();
                                byte[] one = new byte[1];
                                while (true) {
                                    sout.write(one);
                                }
                            } catch (Exception e) {
                                /* expected once closed */
                            }
                            return null;
                        }
                    });

                    cs.startHandshake();

                    final InputStream in = cs.getInputStream();
                    final CountDownLatch reading = new CountDownLatch(1);
                    final Throwable[] readExc = new Throwable[1];
                    Future<Void> readFuture = es.submit(
                        new Callable<Void>() {
                            @Override
                            public Void call() throws Exception {
                                byte[] buf = new byte[1];
                                try {
                                    reading.countDown();
                                    while (in.read(buf) >= 0) {
                                        /* keep an I/O op in flight */
                                    }
                                } catch (Throwable t) {
                                    readExc[0] = t;
                                }
                                return null;
                            }
                        });

                    /* Reader is active, so close() defers the free to exit */
                    assertTrue("reader thread never started",
                        reading.await(10, TimeUnit.SECONDS));
                    Thread.sleep(50);

                    cs.close();
                    readFuture.get(30, TimeUnit.SECONDS);

                    /* A freed-session use must not reach the reader. */
                    Throwable t = readExc[0];
                    while (t != null) {
                        String msg = t.getMessage();
                        if (msg != null && msg.contains("has been freed")) {
                            fail("read() used freed WOLFSSL session: " + t);
                        }
                        t = t.getCause();
                    }
                }
                finally {
                    closeQuietly(cs);
                    closeQuietly(server);
                    closeQuietly(ss);
                    closeQuietly(plain);

                    /* Wait for the server writer to exit before the next
                     * iteration opens new sockets. */
                    if (serverFuture != null) {
                        try {
                            serverFuture.get(30, TimeUnit.SECONDS);
                        } catch (Exception e) {
                            /* writer exit races socket close, ignore */
                        }
                    }
                }

                retained.add(cs);

                if (i == warmupIterations) {
                    baseline = countOpenFds();
                }
            }

            /* A deferred free that never runs leaks the 2-descriptor
             * interrupt pipe every measured iteration, several times the
             * bound below, leaving the rest as headroom for unrelated fds. */
            assertTrue("fd baseline was never recorded", baseline >= 0);
            long after = countOpenFds();
            assertTrue("could not count open fds", after >= 0);
            assertTrue("retained sockets were collected", retained.size() > 0);
            long growth = after - baseline;
            assertTrue("interrupt pipe not freed on deferred path: " +
                growth, growth < 100);
        }
        finally {
            es.shutdownNow();
            es.awaitTermination(30, TimeUnit.SECONDS);
        }
    }

    /* WolfSSLSession whose native free fails, so close() has a session
     * cleanup failure to report. */
    private static class FreeFailSession extends WolfSSLSession {

        private final Throwable failure;

        FreeFailSession(WolfSSLContext ctx, Throwable failure)
            throws WolfSSLException {
            super(ctx);
            this.failure = failure;
        }

        @Override
        public void freeSSL() {
            throwUndeclared(this.failure);
        }

        /* Free the real session behind this object, so a test that never
         * reaches freeSSL() does not leak it. */
        void freeSSLForReal() throws WolfSSLJNIException {
            super.freeSSL();
        }
    }

    /* Throw a checked exception that the method does not declare, which is
     * how the JNI layer raises WolfSSLException out of freeSSL(). */
    @SuppressWarnings("unchecked")
    private static <E extends Throwable> void throwUndeclared(Throwable t)
        throws E {
        throw (E)t;
    }

    /* Fail the native session free during close() and check the failure
     * reaches the caller as IOException, after close() has finished closing
     * this socket and its underlying transport. */
    private void checkCloseReportsFreeFailure(Throwable failure)
        throws Exception {

        final InetAddress loopback = InetAddress.getLoopbackAddress();
        ServerSocket ss = null;
        Socket plain = null;
        SSLSocket cs = null;
        WolfSSLContext jniCtx = null;
        FreeFailSession failSsl = null;
        WolfSSLSession origSsl = null;

        try {
            ss = WolfSSLTestFactory.createServerSocket(0);
            plain = new Socket();
            plain.connect(new InetSocketAddress(loopback,
                ss.getLocalPort()));

            /* autoClose true, so close() owns the underlying Socket */
            cs = (SSLSocket)this.ctx.getSocketFactory().createSocket(
                plain, loopback.getHostAddress(), ss.getLocalPort(), true);

            jniCtx = new WolfSSLContext(WolfSSL.SSLv23_ClientMethod());
            failSsl = new FreeFailSession(jniCtx, failure);

            Field sslField = WolfSSLSocket.class.getDeclaredField("ssl");
            sslField.setAccessible(true);
            origSsl = (WolfSSLSession)sslField.get(cs);
            sslField.set(cs, failSsl);

            try {
                cs.close();
                fail("close() did not report the native free failure");
            } catch (IOException e) {
                assertEquals("close() reported the wrong failure",
                    failure, e.getCause());
            }

            assertTrue("close() left the underlying Socket open",
                cs.isClosed());

            /* Drop the injected session, this socket is done with it */
            sslField.set(cs, null);
        }
        finally {
            if (failSsl != null) {
                failSsl.freeSSLForReal();
            }
            if (origSsl != null) {
                origSsl.freeSSL();
            }
            if (jniCtx != null) {
                jniCtx.free();
            }
            closeQuietly(plain);
            closeQuietly(ss);
        }
    }

    /* A native session free that fails must not be swallowed by close() */
    @Test
    public void testCloseReportsNativeFreeFailure() throws Exception {

        String protocol = null;

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv13Enabled()) {
            protocol = "TLSv1.3";
        }
        Assume.assumeNotNull(protocol);

        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        /* freeSSL() declares WolfSSLJNIException, the JNI layer raises
         * WolfSSLException, close() has to report either one */
        checkCloseReportsFreeFailure(
            new WolfSSLJNIException("simulated native free failure"));
        checkCloseReportsFreeFailure(
            new WolfSSLException("simulated native free failure"));
    }

    @Test
    public void testSocketMethodsAfterClose() throws Exception {

        String protocol = null;

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }
        Assume.assumeNotNull(protocol);

        /* create new CTX */
        this.ctx = tf.createSSLContext(protocol, ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));
        final SSLSocket server = (SSLSocket)ss.accept();

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();
                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            cs.startHandshake();

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        cs.close();
        server.close();
        ss.close();

        /* Test calling public SSLSocket methods after close, make sure
         * exception or return value is what we expect. */

        try {
            cs.getApplicationProtocol();
        } catch (Exception e) {
            /* should not throw exception */
            fail("getApplicationProtocol() exception after close()");
        }

        try {
            cs.getEnableSessionCreation();
        } catch (Exception e) {
            /* should not throw exception */
            fail("getEnableSessionCreation() exception after close()");
        }

        try {
            cs.setEnableSessionCreation(true);
        } catch (Exception e) {
            /* should not throw exception */
            fail("setEnableSessionCreation() exception after close()");
        }

        try {
            if (cs.getWantClientAuth() != false) {
                fail("getWantClientAuth() not false after close()");
            }
        } catch (Exception e) {
            /* should not throw exception */
            fail("getWantClientAuth() exception after close()");
        }

        try {
            cs.setWantClientAuth(true);
        } catch (Exception e) {
            /* should not throw exception */
            fail("setWantClientAuth() exception after close()");
        }

        try {
            if (cs.getNeedClientAuth() != false) {
                fail("getNeedClientAuth() not false after close()");
            }
        } catch (Exception e) {
            /* should not throw exception */
            fail("getNeedClientAuth() exception after close()");
        }

        try {
            cs.setNeedClientAuth(true);
        } catch (Exception e) {
            /* should not throw exception */
            fail("setNeedClientAuth() exception after close()");
        }

        try {
            if (cs.getUseClientMode() != true) {
                fail("getUseClientMode() on client not true after close()");
            }
        } catch (Exception e) {
            /* should not throw exception */
            fail("getUseClientMode() exception after close()");
        }

        try {
            cs.setUseClientMode(true);
        } catch (Exception e) {
            /* should not throw exception */
            fail("setUseClientMode() exception after close()");
        }

        try {
            if (cs.getHandshakeSession() != null) {
                fail("getHandshakeSession() not null after close()");
            }
        } catch (Exception e) {
            /* should not throw exception */
            fail("getHandshakeSession() exception after close()");
        }

        try {
            SSLSession closeSess = cs.getSession();
            if (closeSess == null ||
                !closeSess.getCipherSuite().equals("SSL_NULL_WITH_NULL_NULL")) {
                fail("getSession() null or wrong cipher suite after close()");
            }
        } catch (Exception e) {
            /* should not throw exception */
            fail("getSession() exception after close()");
        }

        try {
            if (cs.getEnabledProtocols() != null) {
                fail("getEnabledProtocols() not null after close()");
            }
        } catch (Exception e) {
            /* should not throw exception */
            fail("getEnabledProtocols() exception after close()");
        }

        try {
            cs.setEnabledProtocols(new String[] {"INVALID"});
        } catch (Exception e) {
            /* should not throw exception */
            fail("setEnabledProtocols() exception after close()");
        }

        try {
            cs.setEnabledCipherSuites(new String[] {"INVALID"});
        } catch (Exception e) {
            /* should not throw exception */
            fail("setEnabledCipherSuites() exception after close()");
        }

        try {
            String[] suppProtos = cs.getSupportedProtocols();
            if (suppProtos == null || suppProtos.length == 0) {
                fail("getSupportedProtocols() null or empty after close()");
            }
        } catch (Exception e) {
            /* should not throw exception */
            fail("getSupportedProtocols() exception after close()");
        }

        try {
            String[] suppSuites = cs.getSupportedCipherSuites();
            if (suppSuites == null || suppSuites.length == 0) {
                fail("getSupportedCipherSuites() null or empty after close()");
            }
        } catch (Exception e) {
            /* should not throw exception */
            fail("getSupportedCipherSuites() exception after close()");
        }

        try {
            if (cs.getEnabledCipherSuites() != null) {
                fail("getEnabledCipherSuites() not null after close()");
            }
        } catch (Exception e) {
            /* should not throw exception */
            fail("getEnabledCipherSuites() exception after close()");
        }

    }
    @Test
    public void testAutoSNIProperty() throws Exception {

        /* Save original System property value */
        String originalProp = System.getProperty("wolfjsse.autoSNI");

        try {
            /* Test with autoSNI enabled */
            System.setProperty("wolfjsse.autoSNI", "true");

            /* Create new CTX */
            this.ctx = tf.createSSLContext("TLS", ctxProvider);

            /* Create SSLServerSocket first to get ephemeral port */
            SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

            /* Set up test arguments without explicit SNI configuration.
             * With autoSNI=true, SNI should be automatically set based on
             * hostname */
            TestArgs sArgs = new TestArgs(null,
                            null, true,
                            true,
                            true,
                            null);
            TestArgs cArgs = new TestArgs(null,
                            null,
                            false,
                            false,
                            true,
                            null);

            CountDownLatch sDoneLatch = new CountDownLatch(1);
            CountDownLatch cDoneLatch = new CountDownLatch(1);

            TestServer server =
                new TestServer(this.ctx, ss, sArgs, 1, sDoneLatch);
            server.start();

            TestClient client =
                new TestClient(this.ctx, ss.getLocalPort(), cArgs, cDoneLatch);
            client.start();

            cDoneLatch.await();
            sDoneLatch.await();

            Exception srvException = server.getException();
            if (srvException != null) {
                throw srvException;
            }

            Exception cliException = client.getException();
            if (cliException != null) {
                throw cliException;
            }

            /* Test with autoSNI disabled */
            System.setProperty("wolfjsse.autoSNI", "false");

            ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

            sDoneLatch = new CountDownLatch(1);
            cDoneLatch = new CountDownLatch(1);

            server = new TestServer(this.ctx, ss, sArgs, 1, sDoneLatch);
            server.start();

            client = new TestClient(this.ctx, ss.getLocalPort(), cArgs,
                cDoneLatch);
            client.start();

            cDoneLatch.await();
            sDoneLatch.await();

            srvException = server.getException();
            if (srvException != null) {
                throw srvException;
            }

            cliException = client.getException();
            if (cliException != null) {
                throw cliException;
            }

        } finally {
            /* Restore original property value */
            if (originalProp != null) {
                System.setProperty("wolfjsse.autoSNI", originalProp);
            } else {
                System.setProperty("wolfjsse.autoSNI", "true");
            }
        }
    }

    @Test
    public void testSNIMatchers() throws Exception {

        /* SNI matcher functionality requires wolfSSL 5.7.6 or later.
         * Older versions have a limitation where wolfSSL_SNI_GetRequest()
         * only returns SNI data if native wolfSSL already matched it, but
         * wolfJSSE relies on retrieving the SNI to do matching at the Java
         * level. wolfSSL 5.7.2 added an ignoreStatus parameter to
         * TLSX_SNI_GetRequest(), and wolfSSL 5.7.6 enabled
         * WOLFSSL_ALWAYS_KEEP_SNI by default with --enable-jni (PR 8283),
         * which is required for full SNI matcher rejection behavior. */
        long libVerHex = WolfSSL.getLibVersionHex();
        Assume.assumeTrue(libVerHex >= 0x05007006L);

        /* create new CTX */
        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        /* create SSLServerSocket first to get ephemeral port */
        final SSLServerSocket ss =
            WolfSSLTestFactory.createServerSocket(ctx, 0);

        /* Configure SNI matcher for server*/
        SNIMatcher matcher =
            SNIHostName.createSNIMatcher("www\\.example\\.com");
        Collection<SNIMatcher> matchers = new ArrayList<>();
        matchers.add(matcher);
        SSLParameters sp = ss.getSSLParameters();
        sp.setSNIMatchers(matchers);
        ss.setSSLParameters(sp);

        try {

            /* ------------------------------------ */
            /* Test matched SNI case, should pass */
            /* ------------------------------------ */

            SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
            cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                ss.getLocalPort()));

            /* Set SNI hostname for client */
            SNIHostName serverName = new SNIHostName("www.example.com");
            List<SNIServerName> serverNames = new ArrayList<>();
            serverNames.add(serverName);
            SSLParameters cp = cs.getSSLParameters();
            cp.setServerNames(serverNames);
            cs.setSSLParameters(cp);

            final SSLSocket serverMatched = (SSLSocket)ss.accept();

            ExecutorService es = Executors.newSingleThreadExecutor();
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    try {
                        serverMatched.startHandshake();
                        serverMatched.close();
                    } catch (SSLException e) {
                        fail();
                    }
                    return null;
                }
            });

            cs.startHandshake();
            cs.close();

            es.shutdown();
            serverFuture.get();

            /* ------------------------------------ */
            /* Test unmatched SNI case, should fail */
            /* ------------------------------------ */
            cs = (SSLSocket)ctx.getSocketFactory().createSocket();
            cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                ss.getLocalPort()));

            /* Set non-matching SNI hostname for client */
            serverName = new SNIHostName("www.example.org");
            serverNames = new ArrayList<>();
            serverNames.add(serverName);
            cp = cs.getSSLParameters();
            cp.setServerNames(serverNames);
            cs.setSSLParameters(cp);

            final SSLSocket serverUnmatched = (SSLSocket)ss.accept();

            es = Executors.newSingleThreadExecutor();
            serverFuture = es.submit(() -> {
                try {
                    serverUnmatched.startHandshake();
                    fail("Server handshake succeeded with non-matching SNI");
                } catch (SSLHandshakeException e) {
                    /* Expected failure with non-matching SNI */
                }
                return null;
            });

            try {
                cs.startHandshake();
            } catch (SSLHandshakeException e) {
                /* Expect client to close connection, wolfJSSE does not expect
                 * to an exception. However, SunJSSE will throw an exception */
            }

            es.shutdown();
            serverFuture.get();
            cs.close();

        } catch (Exception e) {
            e.printStackTrace();
            fail("SNI Matcher test failed: " + e.getMessage());

        } finally {
            ss.close();
        }
    }

    /**
     * A handshake that fails by throwing SSLHandshakeException from
     * doHandshake() leaves handshakeStarted true and handshakeComplete
     * false. A later read()/write() must not wait forever on that state.
     * This drives the server-side SNI mismatch path, which throws
     * SSLHandshakeException after the native handshake completes, then
     * confirms a subsequent read() returns instead of hanging.
     */
    @Test
    public void testReadDoesNotHangAfterFailedHandshake()
        throws Exception {

        /* SNI matcher rejection requires wolfSSL 5.7.6 or later, matching
         * testSNIMatchers above. */
        long libVerHex = WolfSSL.getLibVersionHex();
        Assume.assumeTrue(libVerHex >= 0x05007006L);

        this.ctx = tf.createSSLContext("TLS", ctxProvider);

        final SSLServerSocket ss =
            WolfSSLTestFactory.createServerSocket(ctx, 0);

        /* Server accepts only SNI www.example.com */
        SNIMatcher matcher =
            SNIHostName.createSNIMatcher("www\\.example\\.com");
        Collection<SNIMatcher> matchers = new ArrayList<>();
        matchers.add(matcher);
        SSLParameters sp = ss.getSSLParameters();
        sp.setSNIMatchers(matchers);
        ss.setSSLParameters(sp);

        ExecutorService es = Executors.newSingleThreadExecutor();
        SSLSocket cs = null;
        SSLSocket server = null;

        try {
            cs = (SSLSocket)ctx.getSocketFactory().createSocket();
            cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                ss.getLocalPort()));

            /* Non-matching SNI makes the server throw SSLHandshakeException
             * after the native handshake completes. */
            SNIHostName serverName = new SNIHostName("www.example.org");
            List<SNIServerName> serverNames = new ArrayList<>();
            serverNames.add(serverName);
            SSLParameters cp = cs.getSSLParameters();
            cp.setServerNames(serverNames);
            cs.setSSLParameters(cp);

            server = (SSLSocket)ss.accept();
            /* No SO_TIMEOUT on purpose: a timeout would turn a hung
             * handshake wait into a SocketTimeoutException and mask the
             * regression this test detects. */

            final SSLSocket srv = server;
            Future<Void> serverFuture = es.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    try {
                        srv.startHandshake();
                        fail("Server handshake should fail on bad SNI");
                    } catch (SSLHandshakeException e) {
                        /* expected */
                    }

                    /* Must not block on the handshake wait. Any return or
                     * exception is acceptable, only a hang is a failure. */
                    try {
                        srv.getInputStream().read(new byte[16]);
                    } catch (Exception e) {
                        /* SocketException from closed connection expected */
                    }
                    return null;
                }
            });

            try {
                cs.startHandshake();
            } catch (SSLHandshakeException e) {
                /* Client may or may not throw, both are acceptable */
            }

            try {
                serverFuture.get(20, TimeUnit.SECONDS);
            } catch (TimeoutException e) {
                fail("read() hung after a failed handshake");
            }

        } finally {
            es.shutdownNow();
            if (cs != null) {
                try {
                    cs.close();
                } catch (Exception e) {
                    /* ignore close error during cleanup */
                }
            }
            if (server != null) {
                try {
                    server.close();
                } catch (Exception e) {
                    /* ignore close error during cleanup */
                }
            }
            ss.close();
        }
    }

    /**
     * Inner class used to hold configuration options for
     * TestServer and TestClient classes.
     */
    protected class TestArgs
    {
        private String endpointIDAlg = null;
        private String sniName = null;
        private boolean wantClientAuth = true;
        private boolean needClientAuth = true;
        private boolean callStartHandshake = true;
        private X509Certificate expectedPeerCert = null;
        private String[] alpnList = null;
        private String callbackAlpn = null;
        private String expectedAlpn = null;

        public TestArgs() { }

        public TestArgs(String endpointID, String sni,
            boolean wantClientAuth, boolean needClientAuth,
            boolean callStartHandshake, X509Certificate expectedPeerCert) {

            this.endpointIDAlg = endpointID;
            this.sniName = sni;
            this.wantClientAuth = wantClientAuth;
            this.needClientAuth = needClientAuth;
            this.callStartHandshake = callStartHandshake;
            this.expectedPeerCert = expectedPeerCert;
        }

        public void setEndpointIdentificationAlg(String alg) {
            this.endpointIDAlg = alg;
        }

        public String getEndpointIdentificationAlg() {
            return this.endpointIDAlg;
        }

        public void setSNIName(String sni) {
            this.sniName = sni;
        }

        public String getSNIName() {
            return this.sniName;
        }

        public void setWantClientAuth(boolean want) {
            this.wantClientAuth = want;
        }

        public boolean getWantClientAuth() {
            return this.wantClientAuth;
        }

        public void setExpectedPeerCert(X509Certificate cert) {
            this.expectedPeerCert = cert;
        }

        public X509Certificate getExpectedPeerCert() {
            return this.expectedPeerCert;
        }

        public void setNeedClientAuth(boolean need) {
            this.needClientAuth = need;
        }

        public boolean getNeedClientAuth() {
            return this.needClientAuth;
        }

        public void setCallStartHandshake(boolean call) {
            this.callStartHandshake = call;
        }

        public boolean getCallStartHandshake() {
            return this.callStartHandshake;
        }

        public void setAlpnList(String[] alpns) {
            this.alpnList = alpns;
        }

        public String[] getAlpnList() {
            return this.alpnList;
        }

        public void setAlpnForCallback(String alpn) {
            this.callbackAlpn = alpn;
        }

        public String getAlpnForCallback() {
            return this.callbackAlpn;
        }

        public void setExpectedAlpn(String alpn) {
            this.expectedAlpn = alpn;
        }

        public String getExpectedAlpn() {
            return this.expectedAlpn;
        }
    }

    protected class TestServer extends Thread
    {
        private SSLContext ctx;
        private int port;
        private Exception exception = null;
        private TestArgs args = null;
        private int numConnections = 1;
        WolfSSLSocketTest wst;
        SSLServerSocket ss = null;
        CountDownLatch doneLatch = null;

        public TestServer(SSLContext ctx, SSLServerSocket ss,
            TestArgs args, int numConnections, CountDownLatch doneLatch) {
            this.ctx = ctx;
            this.ss = ss;
            this.args = args;
            this.numConnections = numConnections;
            this.doneLatch = doneLatch;
        }

        @Override
        public void run() {

            try {
                for (int i = 0; i < numConnections; i++) {
                    SSLSocket sock = (SSLSocket)ss.accept();
                    sock.setUseClientMode(false);

                    SSLParameters params = sock.getSSLParameters();

                    params.setWantClientAuth(this.args.getWantClientAuth());
                    params.setNeedClientAuth(this.args.getNeedClientAuth());

                    /* Set ALPN list of supported */
                    if (this.args.getAlpnList() != null) {
                        params.setApplicationProtocols(this.args.getAlpnList());
                    }

                    sock.setSSLParameters(params);

                    if (sock.getHandshakeApplicationProtocol() != null) {
                        throw new Exception(
                            "getHandshakeApplicationProtocol() should be " +
                            "null before handshake");
                    }

                    if (sock.getHandshakeApplicationProtocolSelector()
                            != null) {
                        throw new Exception(
                            "getHandshakeApplicationProtocolSelector() " +
                            "should be null before being set");
                    }

                    /* wolfSSL_set_alpn_select_cb() added in wolfSSL 5.6.6 */
                    if (WolfSSL.getLibVersionHex() >= 0x05006006) {
                        /* Set ALPN selector callback if needed, Calls
                         * chooseAppProtocol during handshake to let server
                         * pick desired ALPN value */
                        if (this.args.getAlpnForCallback() != null) {
                            sock.setHandshakeApplicationProtocolSelector(
                                (serverSocket, clientProtocols) -> {
                                SSLSession s =
                                    serverSocket.getHandshakeSession();
                                return chooseAppProtocol(
                                    serverSocket,
                                    clientProtocols,
                                    s.getProtocol(),
                                    s.getCipherSuite());
                            });
                        }
                    }

                    if (this.args.getCallStartHandshake()) {
                        sock.startHandshake();
                    }

                    int in = sock.getInputStream().read();
                    assertEquals(in, (int)'A');
                    sock.getOutputStream().write('B');

                    if (this.args.getExpectedAlpn() != null) {
                        if (!sock.getApplicationProtocol().equals(
                            this.args.getExpectedAlpn())) {
                            throw new Exception(
                                "Expected getApplicationProtocol() " +
                                "did not match actual\n" +
                                "expected: " + this.args.getExpectedAlpn() +
                                "\nactual: " + sock.getApplicationProtocol());
                        }
                    }

                    sock.close();
                }

            } catch (Exception e) {
                this.exception = e;
            } finally {
                this.doneLatch.countDown();
            }
        }

        public String chooseAppProtocol(SSLSocket serverSock,
            List<String> clientProtocols, String protocol,
            String cipherSuite) {

            if (this.args.getAlpnForCallback() == null) {
                /* empty string will ignore ALPN and continue handshake */
                return "";
            }

            return this.args.getAlpnForCallback();
        }

        public Exception getException() {
            return this.exception;
        }
    }

    protected class TestClient extends Thread
    {
        private SSLContext ctx;
        private int srvPort;
        private Exception exception = null;
        private TestArgs args = null;
        WolfSSLSocketTest wst;
        CountDownLatch doneLatch = null;

        public TestClient(SSLContext ctx, int port, TestArgs args,
            CountDownLatch doneLatch) {
            this.ctx = ctx;
            this.srvPort = port;
            this.args = args;
            this.doneLatch = doneLatch;
        }

        @Override
        public void run() {

            try {
                SSLSocket sock = (SSLSocket)ctx.getSocketFactory()
                    .createSocket();
                sock.setUseClientMode(true);
                sock.connect(new InetSocketAddress(
                    InetAddress.getLoopbackAddress(), srvPort));

                SSLParameters params = sock.getSSLParameters();

                /* Enable Endpoint Identification for hostname verification */
                if (this.args.getEndpointIdentificationAlg() != null) {
                    params.setEndpointIdentificationAlgorithm(
                        this.args.getEndpointIdentificationAlg());
                }

                /* Set SNI, used for hostname verification of server cert */
                if (this.args.getSNIName() != null) {
                    SNIHostName sniName = new SNIHostName(
                        this.args.getSNIName());
                    List<SNIServerName> sniNames = new ArrayList<>(1);
                    sniNames.add(sniName);
                    params.setServerNames(sniNames);
                }

                /* Set client ALPN list to include in ClientHello */
                if (this.args.getAlpnList() != null) {
                    params.setApplicationProtocols(this.args.getAlpnList());
                }

                sock.setSSLParameters(params);

                if (sock.getHandshakeApplicationProtocol() != null) {
                    throw new Exception(
                        "getHandshakeApplicationProtocol() should be " +
                        "null before handshake");
                }

                if (this.args.getCallStartHandshake()) {
                    sock.startHandshake();
                }

                sock.getOutputStream().write('A');
                int in = sock.getInputStream().read();
                assertEquals(in, (int)'B');

                if (this.args.getExpectedAlpn() != null) {
                    if (!sock.getApplicationProtocol().equals(
                        this.args.getExpectedAlpn())) {
                        throw new Exception(
                            "Expected getApplicationProtocol() " +
                            "did not match actual\n" +
                            "expected: " + this.args.getExpectedAlpn() +
                            "\nactual: " + sock.getApplicationProtocol());
                    }
                }

                sock.close();

            } catch (Exception e) {
                this.exception = e;
            } finally {
                this.doneLatch.countDown();
            }
        }

        public Exception getException() {
            return this.exception;
        }
    }

    @Test
    public void testDoubleCloseNPERegression()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               IOException {

        /* Test that calling close() when ssl field is null does not cause
         * NullPointerException. This is a regression test for the fix where
         * this.ssl could be null during close() operations. */

        if (sockFactories.size() > 0) {
            SSLSocketFactory sf = sockFactories.get(0);
            SSLSocket sock = null;

            try {
                /* Create unconnected socket to test close() behavior */
                sock = (SSLSocket)sf.createSocket();

                /* Use reflection to simulate the scenario where ssl field
                 * becomes null (as happens after first close or due to
                 * race conditions) */
                if (sock instanceof com.wolfssl.provider.jsse.WolfSSLSocket) {
                    try {
                        Field sslField = com.wolfssl.provider.jsse
                            .WolfSSLSocket.class.getDeclaredField("ssl");
                        sslField.setAccessible(true);
                        sslField.set(sock, null);

                        /* Now call close() with ssl=null - this should NOT
                         * throw NPE if the fix is in place, but WILL throw
                         * NPE with vulnerable code */
                        sock.close();

                    } catch (NoSuchFieldException | IllegalAccessException e) {
                        /* If reflection fails,
                         * skip this specific test but don't fail */
                        System.out.print(" (reflection skipped)");
                    } catch (NullPointerException e) {
                        fail("close() call with null ssl field threw " +
                            "NullPointerException: " + e.getMessage() +
                            ". This indicates the NPE fix is not working.");
                    }
                }

            } catch (IOException e) {
                /* Socket creation failed, but that's not what we're testing */
            }
        }

    }

    @Test
    public void testCloseWithNullEngineHelper()
        throws NoSuchFieldException, IllegalAccessException {

        /* Create a normal WolfSSLSocket first using the factory */
        SSLSocketFactory factory = null;
        for (SSLSocketFactory f : sockFactories) {
            if (f != null) {
                factory = f;
                break;
            }
        }
        assertNotNull("No SSLSocketFactory available for test", factory);

        WolfSSLSocket socket = null;
        try {
            /* Create a socket but don't connect it */
            socket = (WolfSSLSocket) factory.createSocket();

            /* Use reflection to set EngineHelper to null, simulating the
             * scenario where constructor failed after partial
             * initialization */
            Field engineHelperField =
                WolfSSLSocket.class.getDeclaredField("EngineHelper");
            engineHelperField.setAccessible(true);
            engineHelperField.set(socket, null);

        } catch (Exception e) {
            fail("Failed to create test socket or set EngineHelper to null: "
                 + e.getMessage());
        }

        /* Verify that calling close() on the socket with null EngineHelper
         * does not throw NullPointerException */
        try {
            if (socket != null) {
                socket.close();
            }
            /* Test should fail here if NPE occurs */
        } catch (NullPointerException npe) {
            fail("close() threw NullPointerException when EngineHelper " +
                "is null: " + npe.getMessage());
        } catch (IOException e) {
            /* IOException from close() is acceptable */
        }

    }

    /**
     * This test verifies that WolfSSLX509StoreCtx.getCerts() returns
     * certificates in the correct peer to root order during a TLS
     * handshake. Register a custom X509TrustManager (not WolfSSLTrustX509)
     * so that the internal sorting logic in WolfSSLTrustX509 doesn't run.
     * This exposes the raw certificate order coming from the JNI layer.
     */
    @Test
    public void testCertificateChainOrderingFromStoreCtx()
        throws Exception {

        /* Custom TrustManager that checks certificate order */
        final boolean[] wasCalled = {false};
        final boolean[] orderCorrect = {false};
        final String[] errorMsg = {null};
        final int[] chainLen = {0};

        String serverIntCert =
            "examples/certs/intermediate/server-int-ecc-cert.pem";
        String serverIntKey = "examples/certs/ecc-key.pem";
        String intCaCert = "examples/certs/intermediate/ca-int-ecc-cert.pem";
        String int2CaCert =
            "examples/certs/intermediate/ca-int2-ecc-cert.pem";
        String serverEccJKS = "examples/provider/server-ecc.jks";

        if (WolfSSLTestFactory.isAndroid()) {
            serverIntCert = "/data/local/tmp/" + serverIntCert;
            serverIntKey = "/data/local/tmp/" + serverIntKey;
            intCaCert = "/data/local/tmp/" + intCaCert;
            int2CaCert = "/data/local/tmp/" + int2CaCert;
            serverEccJKS = "/data/local/tmp/examples/provider/server-ecc.bks";
        }

        X509TrustManager customTM = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain,
                String authType) throws CertificateException {
                /* Not used in this test */
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain,
                String authType) throws CertificateException {
                wasCalled[0] = true;

                if (chain == null || chain.length == 0) {
                    errorMsg[0] = "Certificate chain is null or empty";
                    throw new CertificateException(errorMsg[0]);
                }

                chainLen[0] = chain.length;

                /* Per RFC 5280, leaf/end-entity certs have
                 * getBasicConstraints() return -1, while CA certs return
                 * >= 0. The first certificate in the chain MUST be the
                 * peer/leaf certificate. */
                int firstCertBC = chain[0].getBasicConstraints();

                if (firstCertBC == -1) {
                    /* First cert is leaf/peer cert, order is correct */
                    orderCorrect[0] = true;

                } else {
                    /* First cert is a CA cert, order is WRONG */
                    orderCorrect[0] = false;
                    errorMsg[0] = "Certificate chain order is incorrect: " +
                        "first cert is CA (BasicConstraints=" + firstCertBC +
                        "), expected leaf/peer cert (BasicConstraints=-1). " +
                        "Chain length: " + chain.length + ". " +
                        "First cert subject: " +
                        chain[0].getSubjectX500Principal().getName();
                    /* NOTE: We don't throw here so test can verify the flag,
                     * but in production a wrapper TrustManager would fail */
                }
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };

        /* Build server KeyStore with intermediate chain from pem files */
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        FileInputStream fis = new FileInputStream(serverIntCert);
        BufferedInputStream bis = new BufferedInputStream(fis);
        X509Certificate serverCert =
            (X509Certificate)cf.generateCertificate(bis);
        bis.close();
        fis.close();

        fis = new FileInputStream(intCaCert);
        bis = new BufferedInputStream(fis);
        X509Certificate intCert = (X509Certificate)cf.generateCertificate(bis);
        bis.close();
        fis.close();

        fis = new FileInputStream(int2CaCert);
        bis = new BufferedInputStream(fis);
        X509Certificate int2Cert = (X509Certificate)cf.generateCertificate(bis);
        bis.close();
        fis.close();

        /* Create KeyStore and add server cert with chain */
        KeyStore serverKeyStore = KeyStore.getInstance(tf.keyStoreType);
        serverKeyStore.load(null, null);

        /* Build certificate chain: server, int2 (immediate issuer), int */
        Certificate[] certChain = new Certificate[3];
        certChain[0] = serverCert;
        certChain[1] = int2Cert;
        certChain[2] = intCert;

        /* Load existing ECC private key from server-ecc.jks, since Java
         * doesn't natively support SEC1 ECC format without Bouncy Castle */
        KeyStore tmpKS = KeyStore.getInstance(tf.keyStoreType);
        fis = new FileInputStream(serverEccJKS);
        tmpKS.load(fis, "wolfSSL test".toCharArray());
        fis.close();

        java.security.PrivateKey privateKey =
            (java.security.PrivateKey)tmpKS.getKey("server-ecc",
                "wolfSSL test".toCharArray());

        /* Add private key with intermediate certificate chain to keystore */
        serverKeyStore.setKeyEntry("server-int-ecc", privateKey,
            "wolfSSL test".toCharArray(), certChain);

        /* Set up server with intermediate certificate chain */
        ExecutorService executor = Executors.newSingleThreadExecutor();
        SSLServerSocket serverSocket = null;

        try {
            KeyManagerFactory serverKM =
                KeyManagerFactory.getInstance("SunX509");
            serverKM.init(serverKeyStore, "wolfSSL test".toCharArray());

            /* Server uses default wolfSSL TrustManager */
            TrustManagerFactory serverTM =
                TrustManagerFactory.getInstance("SunX509");
            serverTM.init(serverKeyStore);

            SSLContext serverCtx =
                SSLContext.getInstance("TLSv1.2", "wolfJSSE");
            serverCtx.init(serverKM.getKeyManagers(),
                           serverTM.getTrustManagers(), null);

            serverSocket =
                WolfSSLTestFactory.createServerSocket(serverCtx, 0);
            final int serverPort = serverSocket.getLocalPort();
            final SSLServerSocket finalServerSocket = serverSocket;

            /* Start server thread */
            Future<Void> serverFuture =
                executor.submit(new Callable<Void>() {
                @Override
                public Void call() throws Exception {
                    SSLSocket serverSock = null;
                    try {
                        serverSock =
                            (SSLSocket)finalServerSocket.accept();
                        InputStream in = serverSock.getInputStream();
                        OutputStream out = serverSock.getOutputStream();

                        /* Simple echo */
                        byte[] buf = new byte[1024];
                        int read = in.read(buf);
                        if (read > 0) {
                            out.write(buf, 0, read);
                        }
                    } finally {
                        if (serverSock != null) {
                            serverSock.close();
                        }
                    }
                    return null;
                }
            });

            /* Set up client with CUSTOM TrustManager (not WolfSSLTrustX509) */
            KeyStore clientKeyStore = KeyStore.getInstance(tf.keyStoreType);
            InputStream stream = new FileInputStream(tf.clientJKS);
            clientKeyStore.load(stream, jksPass);
            stream.close();

            KeyManagerFactory clientKM =
                KeyManagerFactory.getInstance("SunX509");
            clientKM.init(clientKeyStore, jksPass);

            /* Client uses our CUSTOM TrustManager */
            SSLContext clientCtx =
                SSLContext.getInstance("TLSv1.2", "wolfJSSE");
            clientCtx.init(clientKM.getKeyManagers(),
                           new TrustManager[] { customTM }, null);

            /* Connect client */
            SSLSocket clientSocket = null;
            try {
                clientSocket = (SSLSocket)clientCtx.getSocketFactory()
                    .createSocket("localhost", serverPort);

                /* Force handshake - this will call our custom TrustManager */
                clientSocket.startHandshake();

                /* Send test data */
                OutputStream out = clientSocket.getOutputStream();
                out.write("test".getBytes());
                out.flush();

                /* Read response */
                InputStream in = clientSocket.getInputStream();
                byte[] buf = new byte[1024];
                in.read(buf);

            } finally {
                if (clientSocket != null) {
                    clientSocket.close();
                }
            }

            /* Wait for server to finish */
            serverFuture.get(10, TimeUnit.SECONDS);

        } finally {
            if (serverSocket != null) {
                serverSocket.close();
            }
            executor.shutdown();
        }

        /* Verify TrustManager was called */
        assertTrue("Custom TrustManager.checkServerTrusted() was not called",
            wasCalled[0]);

        /* Verify we got a chain with multiple certs */
        assertTrue("Expected chain length > 1, got: " + chainLen[0],
            chainLen[0] > 1);

        assertTrue("Certificate chain order is incorrect: " +
            (errorMsg[0] != null ? errorMsg[0] :
                "first cert was not peer/leaf cert"),
            orderCorrect[0]);

    }

    @Test
    public void testSocketAnonCipherSuiteFiltering() throws Exception {

        String[] allCiphers = WolfSSL.getCiphersIana();
        String anonSuite = null;
        String nonAnonSuite = null;
        for (String s : allCiphers) {
            if (s == null) continue;
            if (s.contains("_anon_") && anonSuite == null) {
                anonSuite = s;
            }
            else if (!s.contains("_anon_") && nonAnonSuite == null) {
                nonAnonSuite = s;
            }
        }

        Assume.assumeNotNull(anonSuite);

        Security.setProperty("wolfjsse.enabledCipherSuites", "");
        SSLContext ctx = tf.createSSLContext("TLS", "wolfJSSE");
        SSLSocket sock = (SSLSocket)ctx.getSocketFactory().createSocket();

        /* Default enabled should not include anon */
        String[] enabled = sock.getEnabledCipherSuites();
        assertNotNull(enabled);
        for (String s : enabled) {
            if (s != null && s.contains("_anon_")) {
                fail("Default enabled should not contain anon: " + s);
            }
        }

        /* Supported should include anon */
        String[] supported = sock.getSupportedCipherSuites();
        assertNotNull(supported);
        boolean foundAnon = false;
        for (String s : supported) {
            if (s != null && s.contains("_anon_")) {
                foundAnon = true;
                break;
            }
        }
        assertTrue("Supported should include anon suites", foundAnon);

        /* Supported superset of enabled */
        List<String> suppList = Arrays.asList(supported);
        for (String s : enabled) {
            assertTrue("Enabled suite not in supported: " + s,
                suppList.contains(s));
        }

        /* Explicit set of anon should succeed */
        sock.setEnabledCipherSuites(new String[] { anonSuite });
        enabled = sock.getEnabledCipherSuites();
        assertNotNull(enabled);
        assertEquals(1, enabled.length);
        assertEquals(anonSuite, enabled[0]);

        /* Roundtrip: set both, get both back */
        sock.setEnabledCipherSuites(new String[] { nonAnonSuite, anonSuite });
        enabled = sock.getEnabledCipherSuites();
        assertEquals(2, enabled.length);

        sock.close();
    }

    @Test
    public void testSSLHandshakeExceptionCauseChain()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException,
               CertificateException, IOException,
               UnrecoverableKeyException, InterruptedException,
               java.util.concurrent.ExecutionException {

        /* Create server context with valid certs */
        SSLContext srvCtx = tf.createSSLContext("TLS", ctxProvider);

        /* Create client context with rejecting TrustManager.
         * When checkServerTrusted() throws CertificateException,
         * wolfJSSE should preserve it as the cause of
         * SSLHandshakeException thrown from startHandshake(). */
        final String rejectMsg = "Intentional test rejection";
        TrustManager[] rejectingTMs = { new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain,
                String authType) throws CertificateException {
            }
            @Override
            public void checkServerTrusted(X509Certificate[] chain,
                String authType) throws CertificateException {
                throw new CertificateException(rejectMsg);
            }
            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }};

        SSLContext cliCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        cliCtx.init(null, rejectingTMs, null);

        /* Create server socket on ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        SSLSocket cs = (SSLSocket)cliCtx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(
            InetAddress.getLoopbackAddress(), ss.getLocalPort()));

        final SSLSocket server = (SSLSocket)ss.accept();

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    server.startHandshake();
                } catch (SSLException e) {
                    /* expected, client will reject server cert */
                }
                return null;
            }
        });

        try {
            cs.startHandshake();
            fail("Expected SSLHandshakeException from rejecting " +
                 "TrustManager");
        } catch (SSLHandshakeException e) {
            /* Verify the cause chain preserves CertificateException */
            Throwable cause = e.getCause();
            assertNotNull(
                "SSLHandshakeException cause should not be null",
                cause);
            assertTrue(
                "Cause should be CertificateException, got: " +
                cause.getClass().getName(),
                cause instanceof CertificateException);
            assertEquals(
                "CertificateException message mismatch",
                rejectMsg, cause.getMessage());
        }

        es.shutdown();
        serverFuture.get();
        cs.close();
        server.close();
        ss.close();

    }
}
