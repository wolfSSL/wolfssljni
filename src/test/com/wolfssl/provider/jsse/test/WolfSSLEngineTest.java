/* WolfSSLEngineTest.java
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

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLException;
import com.wolfssl.provider.jsse.WolfSSLParameters;
import com.wolfssl.provider.jsse.WolfSSLProvider;
import java.io.EOFException;
import java.io.IOException;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.KeyManagementException;
import java.security.KeyStoreException;
import java.security.UnrecoverableKeyException;
import java.security.Provider;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.ArrayList;
import java.net.Socket;
import java.security.Principal;
import java.security.PrivateKey;
import java.net.InetSocketAddress;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.KeyManager;
import javax.net.ssl.TrustManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.X509TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.BrokenBarrierException;
import java.util.concurrent.atomic.AtomicIntegerArray;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;
import org.junit.Assume;
import org.junit.Rule;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.rules.TestRule;
import org.junit.rules.Timeout;
import static org.junit.Assert.assertTrue;

import com.wolfssl.provider.jsse.WolfSSLEngine;
import com.wolfssl.test.TimedTestWatcher;

/**
 *
 * @author wolfSSL
 */
public class WolfSSLEngineTest {

    @Rule
    public TestRule testWatcher = TimedTestWatcher.create();

    public final static char[] jksPass = "wolfSSL test".toCharArray();
    public final static String engineProvider = "wolfJSSE";
    private static WolfSSLTestFactory tf;

    private SSLContext ctx = null;
    private static String allProtocols[] = {
        "TLS",
        "TLSv1",
        "TLSv1.1",
        "TLSv1.2",
        "TLSv1.3",
        "TLS",
        "DTLSv1.3"
    };

    private static ArrayList<String> enabledProtocols =
        new ArrayList<String>();

    /**
     * Global timeout for all tests in this class.
     */
    @Rule
    public Timeout globalTimeout = new Timeout(60, TimeUnit.SECONDS);

    @BeforeClass
    public static void testProviderInstallationAtRuntime()
        throws NoSuchProviderException, WolfSSLException {

        System.out.println("WolfSSLEngine Class");

        /* install wolfJSSE provider at runtime */
        Security.insertProviderAt(new WolfSSLProvider(), 1);

        Provider p = Security.getProvider("wolfJSSE");
        assertNotNull(p);

        /* Start static lists empty so running this again in the same JVM does
         * not add duplicate entries */
        enabledProtocols.clear();

        /* populate enabledProtocols */
        for (int i = 0; i < allProtocols.length; i++) {
            try {
                SSLContext.getInstance(allProtocols[i], "wolfJSSE");
                enabledProtocols.add(allProtocols[i]);

            } catch (NoSuchAlgorithmException e) {
                /* protocol not enabled */
            }
        }

        try {
            tf = new WolfSSLTestFactory();
        } catch (WolfSSLException e) {
            e.printStackTrace();
            throw e;
        }
    }

    @Test
    public void testSSLEngine()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        SSLEngine e;

        /* create new SSLEngine */

        for (int i = 0; i < enabledProtocols.size(); i++) {
            this.ctx = tf.createSSLContext(enabledProtocols.get(i),
                                           engineProvider);
            e = this.ctx.createSSLEngine();
            if (e == null) {
                fail("failed to create engine for " +
                    enabledProtocols.get(i));
            }
        }
    }

    @Test
    public void testSSLEngineSetCipher()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        SSLEngine e;
        String sup[];
        boolean ok = false;

        Assume.assumeTrue(WolfSSL.TLSv12Enabled());

        for (int i = 0; i < enabledProtocols.size(); i++) {

            /* 'TLS' is not a 'supported' protocol from
             * SSLEngine.getSupportedProtocols(). That list returns
             * Strings such as: TLSv1, TLSv1.2, DTLSv1.3, etc. */
            if (enabledProtocols.get(i).equals("TLS")) {
                continue;
            }

            this.ctx = tf.createSSLContext(
                enabledProtocols.get(i), engineProvider);

            e = this.ctx.createSSLEngine();
            if (e == null) {
                fail("failed to create engine");
                return;
            }

            sup = e.getSupportedProtocols();
            for (String x : sup) {
                if (x.equals(enabledProtocols.get(i))) {
                    ok = true;
                }
            }
            if (!ok) {
                fail("failed to find " + enabledProtocols.get(i) +
                    " in supported protocols");
            }

            sup = e.getEnabledProtocols();
            for (String x : sup) {
                if (x.equals(enabledProtocols.get(i))) {
                    ok = true;
                }
            }
            if (!ok) {
                fail("failed to find " + enabledProtocols.get(i) +
                    " in enabled protocols");
            }

            /* check supported cipher suites */
            sup = e.getSupportedCipherSuites();
            e.setEnabledCipherSuites(new String[] {sup[0]});
            if (e.getEnabledCipherSuites() == null ||
                    !sup[0].equals(e.getEnabledCipherSuites()[0])) {
                fail("unexpected empty cipher list");
            }
        }

    }

    /**
     * A handshake with no cipher suite in common must report the native
     * MATCH_SUITE_ERROR from the server SSLEngine. Native wolfSSL compiled
     * with OPENSSL_EXTRA converts that error to SSL_ERROR_SYSCALL in
     * wolfSSL_get_error(), which would otherwise be reported instead.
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

        this.ctx = tf.createSSLContext("TLSv1.2", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        server.setUseClientMode(false);
        server.setEnabledProtocols(new String[] { "TLSv1.2" });
        server.setEnabledCipherSuites(new String[] { srvSuite });

        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);
        client.setUseClientMode(true);
        client.setEnabledProtocols(new String[] { "TLSv1.2" });
        client.setEnabledCipherSuites(new String[] { cliSuite });

        ByteBuffer empty = ByteBuffer.allocate(0);
        ByteBuffer cliToSrv = ByteBuffer.allocate(
            client.getSession().getPacketBufferSize());
        ByteBuffer srvToCli = ByteBuffer.allocate(
            server.getSession().getPacketBufferSize());
        ByteBuffer appData = ByteBuffer.allocate(
            server.getSession().getApplicationBufferSize());
        SSLHandshakeException srvException = null;

        for (int i = 0; i < 20 && srvException == null; i++) {
            client.wrap(empty, cliToSrv);
            cliToSrv.flip();
            try {
                server.unwrap(cliToSrv, appData);
                Runnable task;
                while ((task = server.getDelegatedTask()) != null) {
                    task.run();
                }
                server.wrap(empty, srvToCli);
            } catch (SSLHandshakeException e) {
                srvException = e;
            }
            cliToSrv.compact();

            srvToCli.flip();
            try {
                client.unwrap(srvToCli, appData);
            } catch (SSLException e) {
                /* expected once client processes handshake_failure alert */
            }
            srvToCli.compact();
        }

        assertNotNull("Server handshake should fail with no common suite",
            srvException);
        String msg = srvException.getMessage();
        assertTrue("Server error should report MATCH_SUITE_ERROR, got: " +
            msg, msg.contains(String.valueOf(WolfSSL.MATCH_SUITE_ERROR)));
    }

    @Test
    public void testCipherConnectionTLS()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            for (int i = 0; i < enabledProtocols.size(); i++) {
                if (enabledProtocols.get(i).equals("TLS")) {
                    /* 'TLS' is not a 'supported' protocol from
                     * SSLEngine.getSupportedProtocols(). That list returns
                     * Strings such as: TLSv1, TLSv1.2, DTLSv1.3, etc. */
                    continue;
                }

                testCipherConnectionByProtocol(enabledProtocols.get(i));
            }
        }
    }

    /**
     * Test the connection using the given protocol.
     *
     * Private method, called by testCipherConnectionTLS()
     */
    private void testCipherConnectionByProtocol(String protocol)
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        SSLEngine server;
        SSLEngine client;
        String    cipher = null;
        int ret;
        String[] ciphers;
        String   certType;
        Certificate[] certs;

        /* create new SSLEngine */

        this.ctx = tf.createSSLContext(protocol, engineProvider);
        server = this.ctx.createSSLEngine();
        client = this.ctx.createSSLEngine("wolfSSL client test", 11111);

        ciphers = client.getSupportedCipherSuites();
        certs = server.getSession().getLocalCertificates();
        if (certs == null) {
            fail("no certs available from server SSLEngine.getSession()");
        }
        else {
            /* For (D)TLS 1.3, pick the first available cipher. */
            if (protocol.equals("TLSv1.3") || protocol.equals("DTLSv1.3")) {
                for (String x : ciphers) {
                    if (x.startsWith("TLS_AES_") ||
                        x.startsWith("TLS_CHACHA20_")) {
                        cipher = x;
                        break;
                    }
                }
            }
            else {
                /* TLS 1.2 and below: select cipher based on cert type */
                certType = ((X509Certificate)certs[0]).getSigAlgName();
                if (certType.contains("RSA")) {
                    /* use a ECDHE-RSA suite if available */
                    for (String x : ciphers) {
                        if (x.contains("ECDHE_RSA")) {
                            cipher = x;
                            break;
                        }
                    }
                }
                if (certType.contains("ECDSA")) {
                    /* use a ECDHE-ECDSA suite if available */
                    for (String x : ciphers) {
                        if (x.contains("ECDHE_ECDSA")) {
                            cipher = x;
                            break;
                        }
                    }
                }
            }
        }

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);
        ret = tf.testConnection(server, client, new String[] { cipher },
            new String[] { protocol }, "Test cipher suite");
        if (ret != 0) {
            fail("failed to create engine");
        }

        /* check if inbound is still open */
        if (server.isInboundDone() && client.isInboundDone()) {
            fail("inbound done too early");
        }

        /* check if outbound is still open */
        if (server.isOutboundDone() && client.isOutboundDone()) {
            fail("outbound done too early");
        }

        /* check get client */
        if (!client.getUseClientMode() || server.getUseClientMode()) {
            fail("invalid client mode");
        }

        /* Test closing connection */
        try {
            tf.CloseConnection(server, client, false);
        } catch (SSLException ex) {
            fail("failed to create engine");
        }

        /* check if inbound is still open */
        if (!server.isInboundDone() || !client.isInboundDone()) {
            fail("inbound is not done");
        }

        /* check if outbound is still open */
        if (!server.isOutboundDone() || !client.isOutboundDone()) {
            fail("outbound is not done");
        }

        /* close inbound should do nothing now */
        try {
            server.closeInbound();
        } catch (SSLException ex) {
            fail("close inbound failure");
        }

    }

    @Test
    public void testBeginHandshake()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               SSLException, KeyManagementException, KeyStoreException,
               CertificateException, IOException, UnrecoverableKeyException {

        SSLEngine server;
        SSLEngine client;
        int ret;

        /* create new SSLEngine */

        for (int i = 0; i < enabledProtocols.size(); i++) {

            this.ctx = tf.createSSLContext(
                enabledProtocols.get(i), engineProvider);

            server = this.ctx.createSSLEngine();
            client = this.ctx.createSSLEngine(
                "wolfSSL begin handshake test", 11111);

            /* Calling beginHandshake() before setUseClientMode() should throw
             * IllegalStateException */
            try {
                server.beginHandshake();
                fail("beginHandshake() before setUseClientMode() should " +
                    "throw IllegalStateException");
            } catch (IllegalStateException e) {
                /* expected */
            }

            try {
                client.beginHandshake();
                fail("beginHandshake() before setUseClientMode() should " +
                    "throw IllegalStateException");
            } catch (IllegalStateException e) {
                /* expected */
            }

            /* Set client/server mode, disable auth to simplify tests below */
            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);

            try {
                server.beginHandshake();
                client.beginHandshake();
            } catch (SSLException e) {
                fail("failed to begin handshake");
            }

            ret = tf.testConnection(server, client, null, null,
                "Test in/out bound");
            if (ret != 0) {
                fail("failed to create engine");
            }

            /* Calling beginHandshake() again should throw SSLException
             * since renegotiation is not yet supported in wolfJSSE */
            try {
                server.beginHandshake();
                fail("beginHandshake() called again should throw SSLException");
            } catch (SSLException e) {
                /* expected */
            }
            try {
                client.beginHandshake();
                fail("beginHandshake() called again should throw SSLException");
            } catch (SSLException e) {
                /* expected */
            }
        }

    }

    @Test
    public void testConnectionOutIn()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        SSLEngine server;
        SSLEngine client;
        int ret;

        /* create new SSLEngine */

        for (int i = 0; i < enabledProtocols.size(); i++) {

            this.ctx = tf.createSSLContext(
                enabledProtocols.get(i), engineProvider);

            server = this.ctx.createSSLEngine();
            client = this.ctx.createSSLEngine("wolfSSL in/out test", 11111);

            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);

            ret = tf.testConnection(server, client, null, null,
                "Test in/out bound");
            if (ret != 0) {
                fail("failed to create engine");
            }

            /* check if inbound is still open */
            if (server.isInboundDone() && client.isInboundDone()) {
                fail("inbound done too early");
            }

            /* check if outbound is still open */
            if (server.isOutboundDone() && client.isOutboundDone()) {
                fail("outbound done too early");
            }

            /* close inbound before peer responded to shutdown should fail */
            try {
                server.closeInbound();
                fail("was able to incorrectly close inbound");
            } catch (SSLException ex) {
                /* expected to fail here */
            }
        }

    }

    @Test
    public void testSetUseClientMode()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        SSLEngine client;
        SSLEngine server;

        for (int i = 0; i < enabledProtocols.size(); i++) {

            /* expected to fail, not calling setUseClientMode() */
            this.ctx = tf.createSSLContext(
                enabledProtocols.get(i), engineProvider);

            server = this.ctx.createSSLEngine();
            client = this.ctx.createSSLEngine("wolfSSL test", 11111);
            server.setWantClientAuth(false);
            server.setNeedClientAuth(false);
            try {
                tf.testConnection(server, client, null, null, "Testing");
                fail("did not fail without setUseClientMode()");
            } catch (IllegalStateException e) {
                /* expected */
            }

            /* expected to fail, only calling client.setUseClientMode() */
            server = this.ctx.createSSLEngine();
            client = this.ctx.createSSLEngine("wolfSSL test", 11111);
            server.setWantClientAuth(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);
            try {
                tf.testConnection(server, client, null, null, "Testing");
                fail("did not fail without server.setUseClientMode()");
            } catch (IllegalStateException e) {
                /* expected */
            }

            /* expected to fail, only calling client.setUseClientMode() */
            server = this.ctx.createSSLEngine();
            client = this.ctx.createSSLEngine("wolfSSL test", 11111);
            server.setWantClientAuth(false);
            server.setNeedClientAuth(false);
            server.setUseClientMode(false);
            try {
                tf.testConnection(server, client, null, null, "Testing");
                fail("did not fail without client.setUseClientMode()");
            } catch (IllegalStateException e) {
                /* expected */
            }

            /* expected to succeed, both setUseClientMode() set */
            server = this.ctx.createSSLEngine();
            client = this.ctx.createSSLEngine("wolfSSL test", 11111);
            server.setWantClientAuth(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);
            server.setUseClientMode(false);
            try {
                tf.testConnection(server, client, null, null, "Testing");
            } catch (IllegalStateException e) {
                e.printStackTrace();
                fail("failed with setUseClientMode(), should succeed");
            }
        }

    }

    @Test
    public void testMutualAuth()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        SSLEngine server;
        SSLEngine client;
        int ret;

        /* create new SSLEngine */

        for (int i = 0; i < enabledProtocols.size(); i++) {

            /* success case */
            this.ctx = tf.createSSLContext(
                enabledProtocols.get(i), engineProvider);

            server = this.ctx.createSSLEngine();
            client = this.ctx.createSSLEngine("wolfSSL auth test", 11111);

            server.setWantClientAuth(true);
            server.setNeedClientAuth(true);
            client.setUseClientMode(true);
            server.setUseClientMode(false);
            ret = tf.testConnection(server, client, null, null,
                "Test mutual auth");
            if (ret != 0) {
                fail("failed to create connection with engine");
            }

            /* want client auth should be overwritten by need client auth */
            if (!server.getNeedClientAuth() || server.getWantClientAuth()) {
                fail("failed with mutual auth getter check");
            }

            /* fail case */
            this.ctx = tf.createSSLContext(
                enabledProtocols.get(i), engineProvider,
                tf.createTrustManager("SunX509", tf.serverJKS, engineProvider),
                tf.createKeyManager("SunX509", tf.serverJKS, engineProvider));
            server = this.ctx.createSSLEngine();
            client = this.ctx.createSSLEngine("wolfSSL auth fail test", 11111);

            server.setWantClientAuth(true);
            server.setNeedClientAuth(true);
            client.setUseClientMode(true);
            server.setUseClientMode(false);
            ret = tf.testConnection(server, client, null, null,
                "Test in/out bound");
            if (ret == 0) {
                fail("failed to create engine");
            }
        }

    }

    /**
     * Helper class used with below setWant/NeedClientAuth() test methods.
     *
     * Note that setWantClientAuth() and setNeedClientAuth() are only
     * applicable when called on the server side. But including testing
     * then when called on the client side here as well, for sanity.
     */
    private static class PeerAuthConfig {
        boolean clientWantClientAuth;
        boolean clientNeedClientAuth;
        boolean serverWantClientAuth;
        boolean serverNeedClientAuth;
        boolean expectSuccess;

        public PeerAuthConfig(boolean cwca, boolean cnca, boolean swca,
            boolean snca, boolean ex) {
            this.clientWantClientAuth = cwca;
            this.clientNeedClientAuth = cnca;
            this.serverWantClientAuth = swca;
            this.serverNeedClientAuth = snca;
            this.expectSuccess = ex;
        }
    }

    @Test
    public void testSetWantNeedClientAuth_ClientServerDefaultKeyManager()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        int ret = 0;
        SSLContext cCtx = null;
        SSLContext sCtx = null;
        SSLEngine client = null;
        SSLEngine server = null;

        /* All combinations using DEFAULT X509TrustManager/X509KeyManager
         * from WolfSSLTestFactory. All expected to pass since each since has
         * certs/keys loaded no matter if verify is being done */
        PeerAuthConfig[] configsDefaultManagers = new PeerAuthConfig[] {
            new PeerAuthConfig(true, true, true, true, true),
            new PeerAuthConfig(true, true, true, false, true),
            new PeerAuthConfig(true, true, false, true, true),
            new PeerAuthConfig(true, true, false, false, true),
            new PeerAuthConfig(true, false, true, true, true),
            new PeerAuthConfig(true, false, true, false, true),
            new PeerAuthConfig(true, false, false, true, true),
            new PeerAuthConfig(true, false, false, false, true),
            new PeerAuthConfig(false, true, true, true, true),
            new PeerAuthConfig(false, true, true, false, true),
            new PeerAuthConfig(false, true, false, true, true),
            new PeerAuthConfig(false, true, false, false, true),
            new PeerAuthConfig(false, false, true, true, true),
            new PeerAuthConfig(false, false, true, false, true),
            new PeerAuthConfig(false, false, false, true, true),
            new PeerAuthConfig(false, false, false, false, true)
        };

        for (int i = 0; i < enabledProtocols.size(); i++) {
            for (PeerAuthConfig c : configsDefaultManagers) {

                sCtx = tf.createSSLContext(
                    enabledProtocols.get(i), engineProvider);
                server = sCtx.createSSLEngine();
                server.setUseClientMode(false);
                server.setWantClientAuth(c.serverWantClientAuth);
                server.setNeedClientAuth(c.serverNeedClientAuth);

                cCtx = tf.createSSLContext(
                    enabledProtocols.get(i), engineProvider);
                client = cCtx.createSSLEngine("wolfSSL test case", 11111);
                client.setUseClientMode(true);
                client.setWantClientAuth(c.clientWantClientAuth);
                client.setNeedClientAuth(c.clientNeedClientAuth);

                ret = tf.testConnection(server, client, null, null, "Test");
                if ((c.expectSuccess && ret != 0) ||
                    (!c.expectSuccess && ret == 0)) {
                    fail("SSLEngine want/needClientAuth failed: \n" +
                        "\n  cWantClientAuth = " + c.clientWantClientAuth +
                        "\n  cNeedClientAuth = " + c.clientNeedClientAuth +
                        "\n  sWantClientAuth = " + c.serverWantClientAuth +
                        "\n  sNeedClientAuth = " + c.serverNeedClientAuth +
                        "\n  expectSuccess = " + c.expectSuccess +
                        "\n  got ret = " + ret +
                        "\n  protocol = " + enabledProtocols.get(i));
                }
            }
        }
    }

    @Test
    public void testSetWantNeedClientAuth_ClientNoKeyManager()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        int ret = 0;
        SSLContext cCtx = null;
        SSLContext sCtx = null;
        SSLEngine client = null;
        SSLEngine server = null;

        /* All combinations using 'null' as client KeyManager, so client
         * will not have cert or private key loaded, but server will */
        PeerAuthConfig[] configs = new PeerAuthConfig[] {
            new PeerAuthConfig(true, true, true, true, false),
            new PeerAuthConfig(true, true, true, false, true),
            new PeerAuthConfig(true, true, false, true, false),
            new PeerAuthConfig(true, true, false, false, true),
            new PeerAuthConfig(true, false, true, true, false),
            new PeerAuthConfig(true, false, true, false, true),
            new PeerAuthConfig(true, false, false, true, false),
            new PeerAuthConfig(true, false, false, false, true),
            new PeerAuthConfig(false, true, true, true, false),
            new PeerAuthConfig(false, true, true, false, true),
            new PeerAuthConfig(false, true, false, true, false),
            new PeerAuthConfig(false, true, false, false, true),
            new PeerAuthConfig(false, false, true, true, false),
            new PeerAuthConfig(false, false, true, false, true),
            new PeerAuthConfig(false, false, false, true, false),
            new PeerAuthConfig(false, false, false, false, true)
        };

        for (int i = 0; i < enabledProtocols.size(); i++) {
            for (PeerAuthConfig c : configs) {

                sCtx = tf.createSSLContext(
                    enabledProtocols.get(i), engineProvider);
                server = sCtx.createSSLEngine();
                server.setUseClientMode(false);
                server.setWantClientAuth(c.serverWantClientAuth);
                server.setNeedClientAuth(c.serverNeedClientAuth);

                cCtx = tf.createSSLContextNoDefaults(
                    enabledProtocols.get(i), engineProvider,
                    tf.createTrustManager("SunX509", tf.clientJKS,
                        engineProvider),
                    null);
                client = cCtx.createSSLEngine("wolfSSL test case", 11111);
                client.setUseClientMode(true);
                client.setWantClientAuth(c.clientWantClientAuth);
                client.setNeedClientAuth(c.clientNeedClientAuth);

                ret = tf.testConnection(server, client, null, null, "Test");
                if ((c.expectSuccess && ret != 0) ||
                    (!c.expectSuccess && ret == 0)) {
                    fail("SSLEngine want/needClientAuth failed: \n" +
                        "\n  cWantClientAuth = " + c.clientWantClientAuth +
                        "\n  cNeedClientAuth = " + c.clientNeedClientAuth +
                        "\n  sWantClientAuth = " + c.serverWantClientAuth +
                        "\n  sNeedClientAuth = " + c.serverNeedClientAuth +
                        "\n  expectSuccess = " + c.expectSuccess +
                        "\n  got ret = " + ret +
                        "\n  protocol = " + enabledProtocols.get(i));
                }
            }
        }
    }

    @Test
    public void testSetWantNeedClientAuth_ServerNoKeyManager()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        int ret = 0;
        SSLContext cCtx = null;
        SSLContext sCtx = null;
        SSLEngine client = null;
        SSLEngine server = null;

        /* All combinations using 'null' as server KeyManager, so server
         * will not have cert or private key loaded, but client will.
         * All these should fail, since the server requires a private key
         * be loaded. */
        PeerAuthConfig[] configs = new PeerAuthConfig[] {
            new PeerAuthConfig(true, true, true, true, false),
            new PeerAuthConfig(true, true, true, false, false),
            new PeerAuthConfig(true, true, false, true, false),
            new PeerAuthConfig(true, true, false, false, false),
            new PeerAuthConfig(true, false, true, true, false),
            new PeerAuthConfig(true, false, true, false, false),
            new PeerAuthConfig(true, false, false, true, false),
            new PeerAuthConfig(true, false, false, false, false),
            new PeerAuthConfig(false, true, true, true, false),
            new PeerAuthConfig(false, true, true, false, false),
            new PeerAuthConfig(false, true, false, true, false),
            new PeerAuthConfig(false, true, false, false, false),
            new PeerAuthConfig(false, false, true, true, false),
            new PeerAuthConfig(false, false, true, false, false),
            new PeerAuthConfig(false, false, false, true, false),
            new PeerAuthConfig(false, false, false, false, false)
        };

        for (int i = 0; i < enabledProtocols.size(); i++) {
            for (PeerAuthConfig c : configs) {

                sCtx = tf.createSSLContextNoDefaults(enabledProtocols.get(i),
                    engineProvider,
                    tf.createTrustManager("SunX509", tf.clientJKS,
                        engineProvider),
                    null);
                server = sCtx.createSSLEngine();
                server.setUseClientMode(false);
                server.setWantClientAuth(c.serverWantClientAuth);
                server.setNeedClientAuth(c.serverNeedClientAuth);

                cCtx = tf.createSSLContext(enabledProtocols.get(i),
                    engineProvider);
                client = cCtx.createSSLEngine("wolfSSL test case", 11111);
                client.setUseClientMode(true);
                client.setWantClientAuth(c.clientWantClientAuth);
                client.setNeedClientAuth(c.clientNeedClientAuth);

                ret = tf.testConnection(server, client, null, null, "Test");
                if ((c.expectSuccess && ret != 0) ||
                    (!c.expectSuccess && ret == 0)) {
                    fail("SSLEngine want/needClientAuth failed: \n" +
                        "\n  cWantClientAuth = " + c.clientWantClientAuth +
                        "\n  cNeedClientAuth = " + c.clientNeedClientAuth +
                        "\n  sWantClientAuth = " + c.serverWantClientAuth +
                        "\n  sNeedClientAuth = " + c.serverNeedClientAuth +
                        "\n  expectSuccess = " + c.expectSuccess +
                        "\n  got ret = " + ret +
                        "\n  protocol = " + enabledProtocols.get(i));
                }
            }
        }
    }

    @Test
    public void testSetWantNeedClientAuth_ClientServerExternalTrustAllCerts()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, CertificateException, IOException,
               UnrecoverableKeyException {

        int ret = 0;
        SSLContext cCtx = null;
        SSLContext sCtx = null;
        SSLEngine client = null;
        SSLEngine server = null;

        /* TrustManager that trusts all certificates */
        TrustManager[] trustAllCerts = {
            new X509ExtendedTrustManager() {
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
                public void checkClientTrusted(X509Certificate[] chain,
                    String authType) {
                }
                public void checkClientTrusted(X509Certificate[] chain,
                    String authType, Socket socket) {
                }
                public void checkClientTrusted(X509Certificate[] chain,
                    String authType, SSLEngine engine) {
                }
                public void checkServerTrusted(X509Certificate[] chain,
                    String authType) {
                }
                public void checkServerTrusted(X509Certificate[] chain,
                    String authType, Socket socket) {
                }
                public void checkServerTrusted(X509Certificate[] chain,
                    String authType, SSLEngine engine) {
                }
            }
        };

        /* All combinations using DEFAULT X509TrustManager/X509KeyManager
         * from WolfSSLTestFactory. All expected to pass since each since has
         * certs/keys loaded no matter if verify is being done */
        PeerAuthConfig[] configsDefaultManagers = new PeerAuthConfig[] {
            new PeerAuthConfig(true, true, true, true, true),
            new PeerAuthConfig(true, true, true, false, true),
            new PeerAuthConfig(true, true, false, true, true),
            new PeerAuthConfig(true, true, false, false, true),
            new PeerAuthConfig(true, false, true, true, true),
            new PeerAuthConfig(true, false, true, false, true),
            new PeerAuthConfig(true, false, false, true, true),
            new PeerAuthConfig(true, false, false, false, true),
            new PeerAuthConfig(false, true, true, true, true),
            new PeerAuthConfig(false, true, true, false, true),
            new PeerAuthConfig(false, true, false, true, true),
            new PeerAuthConfig(false, true, false, false, true),
            new PeerAuthConfig(false, false, true, true, true),
            new PeerAuthConfig(false, false, true, false, true),
            new PeerAuthConfig(false, false, false, true, true),
            new PeerAuthConfig(false, false, false, false, true)
        };

        for (int i = 0; i < enabledProtocols.size(); i++) {
            for (PeerAuthConfig c : configsDefaultManagers) {

                sCtx = tf.createSSLContextNoDefaults(enabledProtocols.get(i),
                    engineProvider,
                    trustAllCerts,
                    tf.createKeyManager("SunX509", tf.clientJKS,
                        engineProvider));
                server = sCtx.createSSLEngine();
                server.setUseClientMode(false);
                server.setWantClientAuth(c.serverWantClientAuth);
                server.setNeedClientAuth(c.serverNeedClientAuth);

                cCtx = tf.createSSLContextNoDefaults(enabledProtocols.get(i),
                    engineProvider,
                    trustAllCerts,
                    tf.createKeyManager("SunX509", tf.clientJKS,
                        engineProvider));
                client = cCtx.createSSLEngine("wolfSSL test case", 11111);
                client.setUseClientMode(true);
                client.setWantClientAuth(c.clientWantClientAuth);
                client.setNeedClientAuth(c.clientNeedClientAuth);

                ret = tf.testConnection(server, client, null, null, "Test");
                if ((c.expectSuccess && ret != 0) ||
                    (!c.expectSuccess && ret == 0)) {
                    fail("SSLEngine want/needClientAuth failed: \n" +
                        "\n  cWantClientAuth = " + c.clientWantClientAuth +
                        "\n  cNeedClientAuth = " + c.clientNeedClientAuth +
                        "\n  sWantClientAuth = " + c.serverWantClientAuth +
                        "\n  sNeedClientAuth = " + c.serverNeedClientAuth +
                        "\n  expectSuccess = " + c.expectSuccess +
                        "\n  got ret = " + ret +
                        "\n  protocol = " + enabledProtocols.get(i));
                }
            }
        }
    }

    @Test
    public void testSetWantNeedClientAuth_ExternalTrustNoClientCerts()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, CertificateException, IOException,
               UnrecoverableKeyException {

        int ret = 0;
        SSLContext cCtx = null;
        SSLContext sCtx = null;
        SSLEngine client = null;
        SSLEngine server = null;

        /* TrustManager that trusts no certificates */
        TrustManager[] trustNoClientCerts = {
            new X509ExtendedTrustManager() {
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
                public void checkClientTrusted(X509Certificate[] chain,
                    String authType) throws CertificateException {
                    throw new CertificateException(
                        "fail on purpose / bad cert");
                }
                public void checkClientTrusted(X509Certificate[] chain,
                    String authType, Socket socket)
                    throws CertificateException {
                    throw new CertificateException(
                        "fail on purpose / bad cert");
                }
                public void checkClientTrusted(X509Certificate[] chain,
                    String authType, SSLEngine engine)
                    throws CertificateException {
                    throw new CertificateException(
                        "fail on purpose / bad cert");
                }
                public void checkServerTrusted(X509Certificate[] chain,
                    String authType) throws CertificateException {
                    /* Accept all server certs, not in scope of
                     * setWant/NeedClientAuth() */
                }
                public void checkServerTrusted(X509Certificate[] chain,
                    String authType, Socket socket)
                    throws CertificateException {
                    /* Accept all server certs, not in scope of
                     * setWant/NeedClientAuth() */
                }
                public void checkServerTrusted(X509Certificate[] chain,
                    String authType, SSLEngine engine)
                    throws CertificateException {
                    /* Accept all server certs, not in scope of
                     * setWant/NeedClientAuth() */
                }
            }
        };

        /* All combinations with external X509ExtendedTrustManager registered
         * which will trust NO client certs and ALL server certs. The client
         * presents a cert, so when the server requests one (want or need) it
         * fails validation and the handshake aborts. wantClientAuth only makes
         * an absent client cert non-fatal, matching SunJSSE, so serverWant with
         * a presented-but-rejected cert is expected to fail. Only the cases
         * where the server requests no client cert succeed. */
        PeerAuthConfig[] configsDefaultManagers = new PeerAuthConfig[] {
            new PeerAuthConfig(true, true, true, true, false),
            new PeerAuthConfig(true, true, true, false, false),
            new PeerAuthConfig(true, true, false, true, false),
            new PeerAuthConfig(true, true, false, false, true),
            new PeerAuthConfig(true, false, true, true, false),
            new PeerAuthConfig(true, false, true, false, false),
            new PeerAuthConfig(true, false, false, true, false),
            new PeerAuthConfig(true, false, false, false, true),
            new PeerAuthConfig(false, true, true, true, false),
            new PeerAuthConfig(false, true, true, false, false),
            new PeerAuthConfig(false, true, false, true, false),
            new PeerAuthConfig(false, true, false, false, true),
            new PeerAuthConfig(false, false, true, true, false),
            new PeerAuthConfig(false, false, true, false, false),
            new PeerAuthConfig(false, false, false, true, false),
            new PeerAuthConfig(false, false, false, false, true)
        };

        for (int i = 0; i < enabledProtocols.size(); i++) {
            for (PeerAuthConfig c : configsDefaultManagers) {

                sCtx = tf.createSSLContextNoDefaults(enabledProtocols.get(i),
                    engineProvider,
                    trustNoClientCerts,
                    tf.createKeyManager("SunX509", tf.clientJKS,
                        engineProvider));
                server = sCtx.createSSLEngine();
                server.setUseClientMode(false);
                server.setWantClientAuth(c.serverWantClientAuth);
                server.setNeedClientAuth(c.serverNeedClientAuth);

                cCtx = tf.createSSLContextNoDefaults(enabledProtocols.get(i),
                    engineProvider,
                    trustNoClientCerts,
                    tf.createKeyManager("SunX509", tf.clientJKS,
                        engineProvider));
                client = cCtx.createSSLEngine("wolfSSL test case", 11111);
                client.setUseClientMode(true);
                client.setWantClientAuth(c.clientWantClientAuth);
                client.setNeedClientAuth(c.clientNeedClientAuth);

                ret = tf.testConnection(server, client, null, null, "Test");
                if ((c.expectSuccess && ret != 0) ||
                    (!c.expectSuccess && ret == 0)) {
                    fail("SSLEngine want/needClientAuth failed: \n" +
                        "\n  cWantClientAuth = " + c.clientWantClientAuth +
                        "\n  cNeedClientAuth = " + c.clientNeedClientAuth +
                        "\n  sWantClientAuth = " + c.serverWantClientAuth +
                        "\n  sNeedClientAuth = " + c.serverNeedClientAuth +
                        "\n  expectSuccess = " + c.expectSuccess +
                        "\n  got ret = " + ret +
                        "\n  protocol = " + enabledProtocols.get(i));
                }
            }
        }
    }

    @Test
    public void testReuseSession()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        SSLEngine server;
        SSLEngine client;
        int ret;

        /* wolfjsse.clientSessionCache.disabled could be set in users
         * java.security file which would cause this test to not work
         * properly. Save their setting here, and re-enable session
         * cache for this test */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        try {
            for (int i = 0; i < enabledProtocols.size(); i++) {
                /* create new SSLEngine */
                this.ctx = tf.createSSLContext(enabledProtocols.get(i),
                    engineProvider);
                server = this.ctx.createSSLEngine();
                client = this.ctx.createSSLEngine("wolfSSL client test", 11111);

                server.setUseClientMode(false);
                server.setNeedClientAuth(false);
                client.setUseClientMode(true);
                ret = tf.testConnection(server, client, null, null,
                    "Test reuse");
                if (ret != 0) {
                    fail("failed to create engine");
                }

                try {
                    /* test close connection */
                    tf.CloseConnection(server, client, false);
                } catch (SSLException ex) {
                    fail("failed to create engine");
                }

                server = this.ctx.createSSLEngine();
                client = this.ctx.createSSLEngine("wolfSSL client test", 11111);
                client.setEnableSessionCreation(false);
                server.setUseClientMode(false);
                server.setNeedClientAuth(false);
                client.setUseClientMode(true);
                ret = tf.testConnection(server, client, null, null,
                    "Test reuse");
                if (ret != 0) {
                    fail("failed to create engine");
                }
                try {
                    /* test close connection */
                    tf.CloseConnection(server, client, false);
                } catch (SSLException ex) {
                    fail("failed to create engine");
                }

                if (client.getEnableSessionCreation() ||
                    !server.getEnableSessionCreation()) {
                    fail("bad enabled session creation");
                }
            }

        } finally {
            if (originalProp != null && !originalProp.isEmpty()) {
                Security.setProperty(
                    "wolfjsse.clientSessionCache.disabled", originalProp);
            }
        }
    }

    /**
     * Test that SNI is correctly preserved across TLS session resumption
     * when using SSLEngine. Regression test for the bug where
     * setLocalServerNames() would overwrite session-cached SNI with the
     * autoSNI hostname on resumption.
     */
    @Test
    public void testEngineSessionResumptionSNI()
        throws NoSuchProviderException, NoSuchAlgorithmException,
            KeyManagementException, KeyStoreException, IOException,
            CertificateException, UnrecoverableKeyException {

        /* Requires WOLFSSL_ALWAYS_KEEP_SNI, enabled by default with
         * --enable-jni in wolfSSL 5.7.6+ (PR 8283) */
        Assume.assumeTrue(WolfSSL.getLibVersionHex() >= 0x05007006L);

        Assume.assumeTrue(enabledProtocols.contains("TLSv1.3"));

        /* wolfjsse.clientSessionCache.disabled could be set in users
         * java.security file which would cause this test to not work
         * properly. Save their setting here, and re-enable session
         * cache for this test */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        /* SNI hostname intentionally differs from peer hostname.
         * autoSNI would send "localhost"; the fix sends "www.example.com"
         * from the session cache instead. The server SNI matcher only
         * accepts "www.example.com", so the outcome distinguishes the two. */
        final String sniHostname  = "www.example.com";
        final String peerHostname = "localhost";
        final SNIMatcher matcher  =
            SNIHostName.createSNIMatcher("www\\.example\\.com");

        try {
            int ret;
            SSLEngine client1 = null, client2 = null;
            SSLEngine server1 = null, server2 = null;
            SSLContext ctx13 = tf.createSSLContext("TLSv1.3", engineProvider);

            /* --- Connection #1: explicit SNI, caches it in the session --- */
            try {
                client1 = ctx13.createSSLEngine(peerHostname, 8443);
                client1.setUseClientMode(true);
                SSLParameters cliParams1 = client1.getSSLParameters();
                cliParams1.setServerNames(
                    Arrays.asList(new SNIHostName(sniHostname)));
                client1.setSSLParameters(cliParams1);

                server1 = ctx13.createSSLEngine();
                server1.setUseClientMode(false);
                SSLParameters srvParams1 = server1.getSSLParameters();
                srvParams1.setSNIMatchers(Arrays.asList(matcher));
                server1.setSSLParameters(srvParams1);

                ret = tf.testConnection(server1, client1, null, null, "Hello");
                if (ret != 0) {
                    fail("Initial connection with explicit SNI failed");
                }
            } finally {
                if (server1 != null && client1 != null) {
                    tf.CloseConnection(server1, client1, false);
                }
            }

            /* Connection #2: SNI must come from session cache */
            try {
                client2 = ctx13.createSSLEngine(peerHostname, 8443);
                client2.setUseClientMode(true);
                /* Intentionally no setSSLParameters() with server names.
                 * peerHostname ("localhost") makes
                 * isEngineConnectionWithHost=true and autoSNI=true. Without
                 * the fix, autoSNI would send "localhost" and the server
                 * would reject it. With the fix, the session-cached
                 * "www.example.com" is used instead. */

                server2 = ctx13.createSSLEngine();
                server2.setUseClientMode(false);
                SSLParameters srvParams2 = server2.getSSLParameters();
                srvParams2.setSNIMatchers(Arrays.asList(matcher));
                server2.setSSLParameters(srvParams2);

                ret = tf.testConnection(server2, client2, null, null, "Hello");
            } finally {
                if (server2 != null && client2 != null) {
                    tf.CloseConnection(server2, client2, false);
                }
            }
            if (ret != 0) {
                fail("Resumed connection did not carry session-cached SNI");
            }

        } catch (Exception e) {
            e.printStackTrace();
            fail("testEngineSessionResumptionSNI failed with exception: " + e);
        } finally {
            if (originalProp != null && !originalProp.isEmpty()) {
                Security.setProperty(
                    "wolfjsse.clientSessionCache.disabled", originalProp);
            }
        }
    }

    /**
     * Get SNI from ClientHello of a new client SSLEngine for
     * "www.example.com", after setting each of the given SSLParameters.
     *
     * @return SNI host name, or empty String if none was sent
     */
    private String getClientHelloSNI(SSLParameters... params)
        throws Exception {

        SSLEngine engine = this.ctx.createSSLEngine("www.example.com", 443);
        engine.setUseClientMode(true);
        for (SSLParameters p : params) {
            engine.setSSLParameters(p);
        }

        ByteBuffer out = ByteBuffer.allocate(
            engine.getSession().getPacketBufferSize());
        engine.wrap(ByteBuffer.allocate(0), out);

        byte[] sni = new byte[64];
        int len = WolfSSL.getSNIFromBuffer(
            Arrays.copyOf(out.array(), out.position()),
            (byte)WolfSSL.WOLFSSL_SNI_HOST_NAME, sni);

        return new String(sni, 0, len, StandardCharsets.US_ASCII);
    }

    @Test
    public void testEmptyAndNullServerNames() throws Exception {

        Assume.assumeTrue(WolfSSL.getSNIFromBuffer(new byte[1], (byte)0,
            new byte[0]) != WolfSSL.NOT_COMPILED_IN);

        final List<SNIServerName> names =
            Arrays.asList(new SNIHostName("sni.example.com"));

        SSLParameters unset = new SSLParameters();
        SSLParameters empty = new SSLParameters();
        empty.setServerNames(new ArrayList<SNIServerName>());
        SSLParameters named = new SSLParameters();
        named.setServerNames(names);
        SSLParameters wolfUnset = new WolfSSLParameters();
        SSLParameters wolfNamed = new WolfSSLParameters();
        wolfNamed.setServerNames(names);

        this.ctx = tf.createSSLContext("TLS", engineProvider);

        /* Engine host name is sent if names were never set */
        assertEquals("www.example.com", getClientHelloSNI());
        assertEquals("www.example.com", getClientHelloSNI(unset));

        /* Empty list disables SNI */
        assertEquals("", getClientHelloSNI(empty));
        assertEquals("", getClientHelloSNI(named, empty));

        /* Null keeps names set earlier */
        assertEquals("", getClientHelloSNI(empty, unset));
        assertEquals("sni.example.com", getClientHelloSNI(named, unset));
        assertEquals("sni.example.com", getClientHelloSNI(named, wolfUnset));

        /* Names set on WolfSSLParameters are used */
        assertEquals("sni.example.com", getClientHelloSNI(wolfNamed));
    }

    /**
     * Resumed session sends its cached SNI, even if server names are set to
     * an empty list.
     */
    @Test
    public void testEmptyServerNamesOnResumption() throws Exception {

        /* Requires WOLFSSL_ALWAYS_KEEP_SNI, enabled by default with
         * --enable-jni in wolfSSL 5.7.6+ (PR 8283) */
        Assume.assumeTrue(WolfSSL.getLibVersionHex() >= 0x05007006L);
        Assume.assumeTrue(WolfSSL.getSNIFromBuffer(new byte[1], (byte)0,
            new byte[0]) != WolfSSL.NOT_COMPILED_IN);
        Assume.assumeFalse("true".equalsIgnoreCase(
            Security.getProperty("wolfjsse.clientSessionCache.disabled")));

        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("www.example.com", 443);
        server.setUseClientMode(false);
        client.setUseClientMode(true);

        /* Same protocols and cipher suites as client, needed to resume */
        SSLParameters empty = client.getSSLParameters();
        empty.setServerNames(new ArrayList<SNIServerName>());

        assertEquals("", getClientHelloSNI(empty));
        assertEquals(0,
            tf.testConnection(server, client, null, null, "Hello"));
        tf.CloseConnection(server, client, false);
        assertEquals("www.example.com", getClientHelloSNI(empty));
    }

    /**
     * More extended threading test of SSLEngine class.
     * Launches a simple multi-threaded SSLSocket-based server, which
     * creates a new thread for each incoming client thread. Then, launches
     * "numThreads" concurrent SSLEngine clients which connect to that server.
     * SSLEngine clients use SocketChannel class to communicate with server.
     *
     * CountDownLatch is used with a 10 second timeout on latch.await(), so
     * that this test will time out and return with error instead of
     * infinitely block if SSLEngine threads end up in a bad state or
     * deadlock and never return.
     */
    @Test
    public void testExtendedThreadingUse()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               InterruptedException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               UnrecoverableKeyException {

        /* Number of SSLEngine client threads to start up */
        int numThreads = 50;

        /* Port of internal HTTPS server */
        final int svrPort = 11119;

        /* Create ExecutorService to launch client SSLEngine threads */
        ExecutorService service = Executors.newFixedThreadPool(numThreads);
        final CountDownLatch latch = new CountDownLatch(numThreads);
        final SSLContext localCtx = tf.createSSLContext("TLS", engineProvider);

        /* Used to detect timeout of CountDownLatch, don't run infinitely
         * if SSLEngine threads are stalled out or deadlocked */
        boolean returnWithoutTimeout = true;

        /* Keep track of failure and success count */
        final AtomicIntegerArray failures = new AtomicIntegerArray(1);
        final AtomicIntegerArray success = new AtomicIntegerArray(1);
        failures.set(0, 0);
        success.set(0, 0);

        /* Start up simple TLS test server */
        CountDownLatch serverOpenLatch = new CountDownLatch(1);
        InternalMultiThreadedSSLSocketServer server = null;

        try {
            server = new InternalMultiThreadedSSLSocketServer(svrPort, serverOpenLatch,
                numThreads);
            server.start();

            /* Wait for server thread to start up before connecting clients */
            serverOpenLatch.await();

            /* Start up client threads */
            for (int i = 0; i < numThreads; i++) {
                service.submit(new Runnable() {
                    @Override public void run() {
                        SSLEngineClient client =
                            new SSLEngineClient(localCtx, "localhost", svrPort);
                        try {
                            client.connect();
                        } catch (Exception e) {
                            e.printStackTrace();
                            failures.incrementAndGet(0);
                        }
                        success.incrementAndGet(0);

                        latch.countDown();
                    }
                });
            }

            /* Wait for all client threads to finish, else time out */
            returnWithoutTimeout = latch.await(10, TimeUnit.SECONDS);

            /* check failure count and success count against thread count */
            if (failures.get(0) != 0 || success.get(0) != numThreads) {
                if (returnWithoutTimeout == true) {
                    fail("SSLEngine threading error: " +
                        failures.get(0) + " failures, " +
                        success.get(0) + " success, " +
                        numThreads + " num threads total");
                } else {
                    fail("SSLEngine threading error, threads timed out");
                }
            }

        } finally {
            /* Ensure proper cleanup in all cases */

            /* Close server socket to ensure it's released */
            if (server != null) {
                server.closeSocket();
                try {
                    server.join(1000);
                } catch (InterruptedException e) {
                    /* Ignore */
                }
            }

            /* Shutdown executor service and wait for it to terminate */
            service.shutdown();
            try {
                if (!service.awaitTermination(5, TimeUnit.SECONDS)) {
                    service.shutdownNow();
                }
            } catch (InterruptedException e) {
                service.shutdownNow();
            }
        }
    }

    /**
     * Internal protected class used by testSSLEngineExtendedThreadingUse.
     */
    protected class SSLEngineClient
    {
        /* Server host and port to connect SSLEngine client to */
        private int serverPort;
        private String host;

        /* SSLContext, created beforehand and passed via constructor */
        private SSLContext ctx;

        public SSLEngineClient(SSLContext ctx, String host, int port) {
            this.ctx = ctx;
            this.host = host;
            this.serverPort = port;
        }

        /**
         * After creating SSLEngineClient class, call connect() to
         * connect client to server and send/receive simple test data.
         */
        public void connect() throws Exception {

            SSLEngine engine = null;
            SSLSession sess = null;
            SSLEngineResult result;
            HandshakeStatus hsStatus = null;

            int appBuffSz = 0;
            int packBuffSz = 0;
            ByteBuffer appData = null;
            ByteBuffer netData = null;
            ByteBuffer peerAppData = null;
            ByteBuffer peerNetData = null;
            boolean readAgain = false;

            SocketChannel sock = null;

            /* Create SSLEngine, set as client */
            engine = this.ctx.createSSLEngine(host, serverPort);
            engine.setUseClientMode(true);

            /* Set up ByteBuffers for SSLEngine use */
            sess = engine.getSession();
            appBuffSz = sess.getApplicationBufferSize();
            packBuffSz = sess.getPacketBufferSize();
            appData = ByteBuffer.allocate(appBuffSz);
            netData = ByteBuffer.allocate(packBuffSz);
            peerAppData = ByteBuffer.allocate(appBuffSz);
            peerNetData = ByteBuffer.allocate(packBuffSz);

            /* Create SocketChannel for comm with peer, blocking I/O */
            sock = SocketChannel.open();
            sock.configureBlocking(true);
            sock.connect(new InetSocketAddress(host, serverPort));

            /* Do TLS handshake */
            engine.beginHandshake();

            hsStatus = engine.getHandshakeStatus();
            while (hsStatus != SSLEngineResult.HandshakeStatus.FINISHED &&
                hsStatus != SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING) {
                switch (hsStatus) {
                    case NEED_WRAP:
                        netData.clear();
                        try {
                            result = engine.wrap(appData, netData);
                            hsStatus = engine.getHandshakeStatus();
                        } catch (Exception e) {
                            engine.closeOutbound();
                            throw e;
                        }
                        switch (result.getStatus()) {
                            case OK:
                            case CLOSED:
                                netData.flip();
                                while (netData.hasRemaining()) {
                                    sock.write(netData);
                                }
                                netData.compact();
                                break;
                            case BUFFER_OVERFLOW:
                                /* not handling BUFFER_OVERFLOW for simple
                                 * test case here. Shouldn't happen. */
                                throw new Exception(
                                    "BUFFER_OVERFLOW during engine.wrap()");
                            case BUFFER_UNDERFLOW:
                                /* not handling BUFFER_UNDERFLOW for simple
                                 * test case here. Shouldn't happen. */
                                throw new Exception(
                                    "BUFFER_UNDERFLOW during engine.wrap()");
                            default:
                                throw new Exception("Unknown HandshakeStatus");
                        }
                        break;
                    case NEED_UNWRAP:
                        if (sock.read(peerNetData) < 0) {
                            engine.closeInbound();
                            engine.closeOutbound();
                        }
                        else {
                            peerNetData.flip();
                            try {
                                result = engine.unwrap(peerNetData, peerAppData);
                                peerNetData.compact();
                                hsStatus = engine.getHandshakeStatus();
                            } catch (Exception e) {
                                engine.closeOutbound();
                                throw e;
                            }
                            switch (result.getStatus()) {
                                case OK:
                                    break;
                                case CLOSED:
                                    engine.closeOutbound();
                                    break;
                                case BUFFER_UNDERFLOW:
                                    /* need more data, try to read again */
                                    break;
                                case BUFFER_OVERFLOW:
                                    /* not handling BUFFER_OVERFLOW for simple
                                     * test case here. Shouldn't happen. */
                                    throw new Exception(
                                        "BUFFER_OVERFLOW during engine.unwrap");
                                default:
                                    throw new Exception(
                                        "Unknown HandshakeStatus");
                            }
                        }
                        break;
                    case FINISHED:
                        break;
                    case NOT_HANDSHAKING:
                        break;
                    default:
                        throw new Exception("Invalid HandshakeStatus: " +
                            hsStatus);
                }
                hsStatus = engine.getHandshakeStatus();
            }

            /* write app data */
            appData.clear();
            appData.put("Hello from wolfJSSE".getBytes());
            appData.flip();

            while (appData.hasRemaining()) {
                netData.clear();
                result = engine.wrap(appData, netData);
                switch (result.getStatus()) {
                    case OK:
                        netData.flip();
                        while (netData.hasRemaining()) {
                            sock.write(netData);
                        }
                        break;
                    case CLOSED:
                        engine.closeOutbound();
                        engine.closeInbound();
                        break;
                    case BUFFER_OVERFLOW:
                        throw new Exception(
                            "BUFFER_OVERFLOW during engine.wrap()");
                    case BUFFER_UNDERFLOW:
                        throw new Exception(
                            "BUFFER_UNDERFLOW during engine.wrap()");
                    default:
                        throw new Exception("Unknown HandshakeStatus");
                }
            }

            /* read response (might get TLS 1.3 session ticket instead) */
            peerNetData.clear();
            int recvd = sock.read(peerNetData);
            if (recvd > 0) {
                peerNetData.flip();
                result = engine.unwrap(peerNetData, peerAppData);
                peerNetData.compact();
                switch (result.getStatus()) {
                    case OK:
                        peerAppData.flip();
                        /* not doing anything with returned data */
                        break;
                    case CLOSED:
                        engine.closeOutbound();
                        engine.closeInbound();
                        break;
                    case BUFFER_OVERFLOW:
                        throw new Exception(
                            "BUFFER_OVERFLOW during engine.unwrp()");
                    case BUFFER_UNDERFLOW:
                        /* With TLS 1.3, we may get a session ticket
                         * message post handshake, resulting in BUFFER_UNDERFLOW
                         * status since we read the ticket but didn't get the
                         * chance to read the response waiting from the peer. */
                        sess = engine.getSession();
                        if (sess.getProtocol().equals("TLSv1.3")) {
                            readAgain = true;
                            break;
                        }
                        else {
                            throw new Exception(
                                "BUFFER_UNDERFLOW during engine.unwrap()");
                        }
                    default:
                        throw new Exception("Unknown HandshakeStatus");
                }
            }

            if (readAgain) {
                /* read response */
                peerNetData.clear();
                recvd = sock.read(peerNetData);
                if (recvd > 0) {
                    peerNetData.flip();
                    result = engine.unwrap(peerNetData, peerAppData);
                    peerNetData.compact();
                    switch (result.getStatus()) {
                        case OK:
                            peerAppData.flip();
                            /* not doing anything with returned data */
                            break;
                        case CLOSED:
                            engine.closeOutbound();
                            engine.closeInbound();
                            break;
                        case BUFFER_OVERFLOW:
                            throw new Exception(
                                "BUFFER_OVERFLOW during engine.unwrp()");
                        case BUFFER_UNDERFLOW:
                            throw new Exception(
                                "BUFFER_UNDERFLOW during engine.unwrap()");
                        default:
                            throw new Exception("Unknown HandshakeStatus");
                    }
                }
            }

            /* shutdown */
            engine.closeOutbound();
            while (engine.isOutboundDone() == false) {
                /* get close notify */
                result = engine.wrap(ByteBuffer.allocate(0), netData);
                /* send close notify */
                while (netData.hasRemaining()) {
                    sock.write(netData);
                }
                netData.compact();

            }
            sock.close();
        }
    }

    /**
     * Internal multi-threaded SSLSocket-based server.
     * Used when testing concurrent threaded SSLEngine client connections.
     */
    protected class InternalMultiThreadedSSLSocketServer extends Thread
    {
        private int serverPort;
        private CountDownLatch serverOpenLatch = null;
        private int clientConnections = 1;
        private SSLServerSocket ss = null;

        public InternalMultiThreadedSSLSocketServer(
            int port, CountDownLatch openLatch, int clientConnections) {
            this.serverPort = port;
            serverOpenLatch = openLatch;
            this.clientConnections = clientConnections;
        }

        /**
         * Explicitly closes the server socket if still open
         */
        public void closeSocket() {
            if (ss != null) {
                try {
                    ss.close();
                } catch (IOException e) {
                    e.printStackTrace();
                }
            }
        }

        @Override
        public void run() {
            try {
                SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
                ss = WolfSSLTestFactory.createServerSocket(ctx, serverPort);

                while (clientConnections > 0) {
                    serverOpenLatch.countDown();
                    SSLSocket sock = (SSLSocket)ss.accept();
                    ClientHandler client = new ClientHandler(sock);
                    client.start();
                    clientConnections--;
                }

            } catch (Exception e) {
                e.printStackTrace();
            } finally {
                /* Ensure server socket is closed */
                if (ss != null) {
                    try {
                        ss.close();
                    } catch (IOException e) {
                        e.printStackTrace();
                    }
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
                } catch (Exception e) {
                    e.printStackTrace();
                } finally {
                    /* Ensure socket is closed */
                    try {
                        if (sock != null && !sock.isClosed()) {
                            sock.close();
                        }
                    } catch (IOException e) {
                        e.printStackTrace();
                    }
                }
            }
        }
    } /* InternalMultiThreadedSSLSocketServer */

    @Test
    public void testGetApplicationBufferSize() {

        int appBufSz = 0;
        SSLEngine engine;
        SSLSession session;

        try {
            for (int i = 0; i < enabledProtocols.size(); i++) {
                this.ctx = tf.createSSLContext(enabledProtocols.get(i),
                    engineProvider);

                engine = this.ctx.createSSLEngine("test", 11111);
                session = engine.getSession();
                appBufSz = session.getApplicationBufferSize();

                /* expected to be 16384 */
                if (appBufSz != 16384) {
                    fail("got incorrect application buffer size (" +
                        enabledProtocols.get(i) + ")");
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
            fail("unexpected Exception during getApplicationBufferSize test");
        }

    }

    @Test
    public void testGetPacketBufferSize() {

        int packetBufSz = 0;
        SSLEngine engine;
        SSLSession session;

        try {
            for (int i = 0; i < enabledProtocols.size(); i++) {
                this.ctx = tf.createSSLContext(enabledProtocols.get(i),
                    engineProvider);

                engine = this.ctx.createSSLEngine("test", 11111);
                session = engine.getSession();
                packetBufSz = session.getPacketBufferSize();

                /* expected to be 17k */
                if (packetBufSz != (17 * 1024)) {
                    fail("got incorrect packet buffer size (" +
                        enabledProtocols.get(i) + ")");
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
            fail("unexpected Exception during getPacketBufferSize test");
        }

    }

    @Test
    public void testSSLEngineBigInput() throws Exception {

        int appBufMax, netBufMax;
        int done = 0;
        ByteBuffer cIn;
        ByteBuffer cOut;
        ByteBuffer sIn;
        ByteBuffer sOut;
        ByteBuffer clientToServer;
        ByteBuffer serverToClient;

        /* big input buffer to test, 16k */
        byte[] bigInput = new byte[16384];

        try {
            /* create SSLContext */
            this.ctx = tf.createSSLContext("TLS", engineProvider);

            /* create server SSLEngine */
            SSLEngine server = this.ctx.createSSLEngine();
            server.setUseClientMode(false);
            server.setNeedClientAuth(true);

            /* create client SSLEngine */
            SSLEngine client = this.ctx.createSSLEngine(
                                   "wolfSSL client test", 11111);
            client.setUseClientMode(true);

            SSLSession session = client.getSession();
            appBufMax = session.getApplicationBufferSize();
            netBufMax = session.getPacketBufferSize();

            cIn = ByteBuffer.allocate(appBufMax);
            sIn = ByteBuffer.allocate(netBufMax);
            clientToServer = ByteBuffer.allocate(netBufMax);
            serverToClient = ByteBuffer.allocate(netBufMax);

            /* generate random bytes for input buffer */
            Random rand = new Random();
            rand.nextBytes(bigInput);

            cOut = ByteBuffer.wrap(bigInput);
            sOut = ByteBuffer.wrap("Hello client, from server".getBytes());

            while (!(client.isOutboundDone() && client.isInboundDone()) &&
                   !(server.isOutboundDone() && server.isInboundDone())) {

                client.wrap(cOut, clientToServer);
                server.wrap(sOut, serverToClient);

                clientToServer.flip();
                serverToClient.flip();

                client.unwrap(serverToClient, cIn);
                server.unwrap(clientToServer, sIn);

                clientToServer.compact();
                serverToClient.compact();

                if (done == 0 &&
                    (cOut.limit() == sIn.position()) &&
                    (sOut.limit() == cIn.position())) {

                    /* check server out matches client in */
                    sOut.flip();
                    cIn.flip();

                    if (!sOut.equals(cIn)) {
                        fail("server output does not match client input");
                    }
                    sOut.position(sOut.limit());
                    cIn.position(cIn.limit());
                    sOut.limit(sOut.capacity());
                    cIn.limit(cIn.capacity());

                    /* check client out matches server in */
                    cOut.flip();
                    sIn.flip();

                    if (!cOut.equals(sIn)) {
                        fail("client output does not match server input");
                    }
                    cOut.position(cOut.limit());
                    sIn.position(sIn.limit());
                    cOut.limit(cOut.capacity());
                    sIn.limit(sIn.capacity());

                    /* close client outbound, mark done */
                    client.closeOutbound();
                    done = 1;
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
            fail("failed large input test with Exception");
        }
    }

    @Test
    public void testSSLEngineSplitInput() throws Exception {

        int appBufMax, netBufMax;
        int done = 0;
        ByteBuffer cIn;
        ByteBuffer cOut1;
        ByteBuffer cOut2;
        ByteBuffer[] cOutBuffs = new ByteBuffer[2];
        ByteBuffer[] sOutBuffs = new ByteBuffer[2];
        ByteBuffer sIn;
        ByteBuffer sOut1;
        ByteBuffer sOut2;
        ByteBuffer clientToServer;
        ByteBuffer serverToClient;

        try {
            /* create SSLContext */
            this.ctx = tf.createSSLContext("TLS", engineProvider);

            /* create server SSLEngine */
            SSLEngine server = this.ctx.createSSLEngine();
            server.setUseClientMode(false);
            server.setNeedClientAuth(true);

            /* create client SSLEngine */
            SSLEngine client = this.ctx.createSSLEngine(
                "wolfSSL client test", 11111);
            client.setUseClientMode(true);

            SSLSession session = client.getSession();
            appBufMax = session.getApplicationBufferSize();
            netBufMax = session.getPacketBufferSize();

            cIn = ByteBuffer.allocate(appBufMax);
            sIn = ByteBuffer.allocate(netBufMax);
            clientToServer = ByteBuffer.allocate(netBufMax);
            serverToClient = ByteBuffer.allocate(netBufMax);

            /* Input data split across 2 ByteBuffers on both cli and svr */
            cOut1 = ByteBuffer.wrap("Hello server, ".getBytes());
            cOut2 = ByteBuffer.wrap("from client".getBytes());
            cOutBuffs[0] = cOut1;
            cOutBuffs[1] = cOut2;

            sOut1 = ByteBuffer.wrap("Hello client, ".getBytes());
            sOut2 = ByteBuffer.wrap("from server".getBytes());
            sOutBuffs[0] = sOut1;
            sOutBuffs[1] = sOut2;

            while (!(client.isOutboundDone() && client.isInboundDone()) &&
                   !(server.isOutboundDone() && server.isInboundDone())) {

                client.wrap(cOutBuffs, clientToServer);
                server.wrap(sOutBuffs, serverToClient);

                clientToServer.flip();
                serverToClient.flip();

                client.unwrap(serverToClient, cIn);
                server.unwrap(clientToServer, sIn);

                clientToServer.compact();
                serverToClient.compact();

                if (done == 0 &&
                    ((cOut1.limit() + cOut2.limit()) == sIn.position()) &&
                    ((sOut1.limit() + sOut2.limit()) == cIn.position())) {

                    /* check server out matches client in */
                    ByteBuffer cExpectedIn = ByteBuffer.wrap(
                        "Hello client, from server".getBytes());
                    cIn.flip();

                    if (!cIn.equals(cExpectedIn)) {
                        fail("server output does not match expected");
                    }

                    /* check client out matches server in */
                    ByteBuffer sExpectedIn = ByteBuffer.wrap(
                        "Hello server, from client".getBytes());
                    sIn.flip();

                    if (!sIn.equals(sExpectedIn)) {
                        fail("client output does not match expected");
                    }

                    /* close client outbound, mark done */
                    client.closeOutbound();
                    done = 1;
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
            fail("failed split input test with Exception");
        }
    }

    @Test
    public void testDTLSv13Engine()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, IOException,
               CertificateException, UnrecoverableKeyException {

        /* Skip if DTLSv1.3 not enabled */
        Assume.assumeTrue(enabledProtocols.contains("DTLSv1.3"));

        SSLEngine client = null;
        SSLEngine server = null;

        try {
            /* Create SSLContext */
            this.ctx = tf.createSSLContext("DTLSv1.3", engineProvider);

            /* Create client engine */
            client = this.ctx.createSSLEngine("wolfSSL client", 11111);
            client.setUseClientMode(true);

            /* Create server engine */
            server = this.ctx.createSSLEngine();
            server.setUseClientMode(false);
            server.setNeedClientAuth(true);

            /* Test buffer sizes */
            SSLSession session = client.getSession();
            assertTrue(session.getApplicationBufferSize() > 0);
            assertTrue(session.getPacketBufferSize() > 0);

            /* Test handshake with small app data */
            tf.testConnection(client, server, null, null, "Test Message");

            /* Test handshake with large app data */
            byte[] largeData = new byte[16384];
            new Random().nextBytes(largeData);
            tf.testConnection(client, server, null, null, new String(largeData));

        } catch (Exception e) {
            e.printStackTrace();
            fail("Failed DTLSv1.3 test with exception: " + e);
        }
    }

    /**
     * Internal helper method for testDTLSv13EngineResumeSession.
     */
    private void dtls13ResumeTest(String con1Host, String con2Host,
        boolean expectResume) throws Exception {

        SSLEngine client1 = null;
        SSLEngine client2 = null;
        SSLEngine server1 = null;
        SSLEngine server2 = null;
        boolean resumed = false;

        /* Create SSLContext */
        SSLContext dtlsCtx = tf.createSSLContext("DTLSv1.3", engineProvider);

        /* First connection */
        client1 = dtlsCtx.createSSLEngine(con1Host, 11111);
        client1.setUseClientMode(true);
        server1 = dtlsCtx.createSSLEngine();
        server1.setUseClientMode(false);
        server1.setNeedClientAuth(true);

        /* First handshake */
        tf.testConnection(client1, server1, null, null, "First Connection");

        /* Second connection */
        client2 = dtlsCtx.createSSLEngine(con2Host, 11111);
        client2.setUseClientMode(true);
        server2 = dtlsCtx.createSSLEngine();
        server2.setUseClientMode(false);
        server2.setNeedClientAuth(true);

        /* Second handshake */
        tf.testConnection(client2, server2, null, null, "Second Connection");

        /* Verify session was resumed */
        WolfSSLEngine we = (WolfSSLEngine)client2;
        resumed = we.sessionResumed();

        if (expectResume && !resumed) {
            throw new Exception(
                "Session was not resumed, but should have been");
        }
        else if (!expectResume && resumed) {
            throw new Exception(
                "Session was resumed, but should not have been");
        }
    }

    /**
     * Test that SSLEngine with DTLSv1.3 resumes (and not) as expected.
     */
    @Test
    public void testDTLSv13EngineResumeSession()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, IOException,
               CertificateException, UnrecoverableKeyException {

        /* Skip if DTLSv1.3 not enabled */
        Assume.assumeTrue(enabledProtocols.contains("DTLSv1.3"));

        try {

            /* Test expected resumption case */
            dtls13ResumeTest("wolfSSL client", "wolfSSL client", true);
            /* Test expected not resumption case */
            dtls13ResumeTest("wolfSSL client", "wolfSSL client 2", false);

        } catch (Exception e) {
            e.printStackTrace();
            fail("Failed DTLSv1.3 session resumption test " +
                 "with exception: " + e);
        }
    }

    /**
     * Test for incorrect BUFFER_OVERFLOW handling in non-blocking I/O.
     * Uses real SocketChannel I/O to verify unwrap() correctly handles
     * buffer overflow conditions.
     */
    @Test
    public void testNonBlockingIO() throws Exception {

        for (int i = 0; i < enabledProtocols.size(); i++) {
            String protocol = enabledProtocols.get(i);

            if (protocol.equals("TLS") || protocol.contains("DTLS")) {
                continue;
            }

            final boolean[] serverReady = new boolean[] { false };
            final int[] serverPort = new int[] { 0 };
            final Exception[] serverException = new Exception[] { null };
            final Exception[] clientException = new Exception[] { null };

            /* Barrier to synchronize data transfer phases between threads.
             * With this, both sides should complete each send/receive phase
             * before proceeding, preventing race conditions where one side
             * closes while the other is still processing. */
            final CyclicBarrier dataBarrier = new CyclicBarrier(2);

            Thread serverThread = new Thread() {
                public void run() {
                    try {
                        doNonBlockingIO(protocol, serverPort, serverReady,
                            false, dataBarrier);
                    } catch (Exception e) {
                        serverReady[0] = true;
                        serverException[0] = e;
                        dataBarrier.reset();
                    }
                }
            };

            serverThread.start();
            while (!serverReady[0]) {
                Thread.sleep(50);
            }
            if (serverException[0] != null) {
                throw serverException[0];
            }

            Thread clientThread = new Thread() {
                public void run() {
                    try {
                        doNonBlockingIO(protocol, serverPort, serverReady,
                            true, dataBarrier);
                    } catch (Exception e) {
                        clientException[0] = e;
                        dataBarrier.reset();
                    }
                }
            };

            clientThread.start();

            /* 5 second timeout */
            serverThread.join(5000);
            clientThread.join(5000);

            if (serverThread.isAlive() || clientThread.isAlive()) {
                fail("Test timed out for " + protocol);
            }

            if (serverException[0] != null) {
                throw serverException[0];
            }
            if (clientException[0] != null) {
                throw clientException[0];
            }
        }

    }

    private void doNonBlockingIO(String protocol, int[] serverPort,
        boolean[] serverReady, boolean isClient,
        CyclicBarrier dataBarrier) throws Exception {

        ServerSocketChannel ssc = null;
        SocketChannel sc = null;
        SSLEngine engine = null;

        try {
            SSLContext ctx = tf.createSSLContext(protocol, engineProvider);
            engine = ctx.createSSLEngine("wolfSSL test", 11111);
            engine.setUseClientMode(isClient);
            if (!isClient) {
                engine.setNeedClientAuth(false);
            }

            if (!isClient) {
                ssc = ServerSocketChannel.open();
                ssc.socket().bind(new InetSocketAddress(
                    InetAddress.getLoopbackAddress(), 0));
                serverPort[0] = ssc.socket().getLocalPort();
                serverReady[0] = true;
                sc = ssc.accept();
            } else {
                sc = SocketChannel.open();
                sc.connect(new InetSocketAddress(
                    InetAddress.getLoopbackAddress(), serverPort[0]));
                engine.setEnabledProtocols(new String[] { protocol });
            }

            sc.configureBlocking(false);
            while (!sc.finishConnect()) {
                Thread.sleep(50);
            }

            doHandshake(engine, sc);

            /* Synchronize after handshake to ensure both sides are ready
             * before starting data transfer */
            try {
                dataBarrier.await(5, TimeUnit.SECONDS);
            } catch (BrokenBarrierException e) {
                return;
            }

            /* Phase 1: Server sends, client receives */
            if (!isClient) {
                doDataTransfer(engine, sc, true);
            } else {
                doDataTransfer(engine, sc, false);
            }

            /* Synchronize before phase 2. BrokenBarrierException means
             * peer hit an error and reset barrier - exit gracefully. */
            try {
                dataBarrier.await(5, TimeUnit.SECONDS);
            } catch (BrokenBarrierException e) {
                return;
            }

            /* Phase 2: Client sends, server receives */
            if (!isClient) {
                doDataTransfer(engine, sc, false);
            } else {
                doDataTransfer(engine, sc, true);
            }

            /* Synchronize before closing sockets */
            try {
                dataBarrier.await(5, TimeUnit.SECONDS);
            } catch (BrokenBarrierException e) {
                return;
            }

        } finally {
            /* Abrupt close is ok for test. close_notify may not be sent */
            if (sc != null) {
                try {
                    sc.close();
                } catch (Exception e) {
                    /* Ignore */
                }
            }
            if (ssc != null) {
                try {
                    ssc.close();
                } catch (Exception e) {
                    /* Ignore */
                }
            }
        }
    }

    private void doHandshake(SSLEngine engine, SocketChannel sc)
        throws Exception {

        int netSize = engine.getSession().getPacketBufferSize();
        ByteBuffer localNet = ByteBuffer.allocate(netSize / 10);
        ByteBuffer peerNet = ByteBuffer.allocate(netSize / 10);
        ByteBuffer localApp = ByteBuffer.allocate(0);
        ByteBuffer peerApp = ByteBuffer.allocate(0);

        engine.beginHandshake();
        HandshakeStatus hs = engine.getHandshakeStatus();
        boolean underflow = false;

        while (hs != HandshakeStatus.FINISHED &&
               hs != HandshakeStatus.NOT_HANDSHAKING) {

            /* Check if peer has closed - exit early to prevent timeout */
            if (engine.isInboundDone() || engine.isOutboundDone()) {
                break;
            }

            SSLEngineResult res;
            switch (hs) {
                case NEED_UNWRAP:
                    if (peerNet.position() == 0 || underflow) {
                        if (sc.read(peerNet) < 0) {
                            engine.closeInbound();
                            throw new EOFException();
                        }
                        underflow = false;
                    }
                    peerNet.flip();
                    res = engine.unwrap(peerNet, peerApp);
                    peerNet.compact();
                    hs = res.getHandshakeStatus();

                    if (res.getStatus() ==
                        SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                        int size = engine.getSession().getPacketBufferSize();
                        if (size > peerNet.capacity()) {
                            peerNet = enlargeBuffer(peerNet, size);
                        }
                        underflow = true;
                    } else if (res.getStatus() ==
                        SSLEngineResult.Status.BUFFER_OVERFLOW) {
                        int size = engine.getSession()
                            .getApplicationBufferSize();
                        if (size > peerApp.capacity()) {
                            peerApp = enlargeBuffer(peerApp, size);
                        }
                    }
                    break;

                case NEED_WRAP:
                    localNet.clear();
                    res = engine.wrap(localApp, localNet);
                    hs = res.getHandshakeStatus();
                    if (res.getStatus() == SSLEngineResult.Status.OK) {
                        localNet.flip();
                        while (localNet.hasRemaining()) {
                            sc.write(localNet);
                        }
                    } else if (res.getStatus() ==
                        SSLEngineResult.Status.BUFFER_OVERFLOW) {
                        int size = engine.getSession().getPacketBufferSize();
                        if (size > localNet.capacity()) {
                            localNet = enlargeBuffer(localNet, size);
                        }
                    }
                    break;

                case NEED_TASK:
                    Runnable task;
                    while ((task = engine.getDelegatedTask()) != null) {
                        task.run();
                    }
                    hs = engine.getHandshakeStatus();
                    break;

                default:
                    break;
            }
            hs = engine.getHandshakeStatus();
        }
    }

    private void doDataTransfer(SSLEngine engine, SocketChannel sc,
        boolean send) throws Exception {

        int appSize = engine.getSession().getApplicationBufferSize();
        int netSize = engine.getSession().getPacketBufferSize();

        if (send) {
            /* Large data to span multiple TLS records */
            ByteBuffer appData = ByteBuffer.allocate(
                appSize * (Integer.SIZE / 8));
            appData.putInt(appSize * (Integer.SIZE / 8));
            for (int i = 1; i < appSize; i++) {
                appData.putInt(i);
            }
            appData.flip();
            ByteBuffer netData = ByteBuffer.allocate(netSize / 2);

            while (appData.hasRemaining()) {
                /* Check if peer has closed - exit early to prevent timeout */
                if (engine.isInboundDone() || engine.isOutboundDone()) {
                    break;
                }
                netData.clear();
                SSLEngineResult res = engine.wrap(appData, netData);
                if (res.getStatus() == SSLEngineResult.Status.OK) {
                    netData.flip();
                    try {
                        while (netData.hasRemaining()) {
                            sc.write(netData);
                        }
                    } catch (IOException e) {
                        /* In non-blocking mode with concurrent threads, peer
                         * may close connection during write. This is not an
                         * error - peer may have received all expected data
                         * and initiated shutdown. Break out of loop. */
                        String msg = e.getMessage();
                        if (msg != null && (msg.contains("Connection reset") ||
                                            msg.contains("Broken pipe") ||
                                            msg.contains("Socket closed"))) {
                            break;
                        }
                        throw e;
                    }
                    if (res.getHandshakeStatus() ==
                        HandshakeStatus.NEED_TASK) {
                        Runnable task;
                        while ((task = engine.getDelegatedTask()) != null) {
                            task.run();
                        }
                    }
                } else if (res.getStatus() ==
                    SSLEngineResult.Status.BUFFER_OVERFLOW) {
                    int size = engine.getSession().getPacketBufferSize();
                    if (size > netData.capacity()) {
                        netData = enlargeBuffer(netData, size);
                    }
                }
            }
        } else {
            /* Small buffer to test BUFFER_OVERFLOW logic */
            ByteBuffer appData = ByteBuffer.allocate(appSize / 2);
            ByteBuffer netData = ByteBuffer.allocate(netSize);
            int received = -1;
            boolean needToReadMore = true;

            while (received != 0) {
                /* Check if peer has closed - exit early to prevent timeout */
                if (engine.isInboundDone() || engine.isOutboundDone()) {
                    break;
                }
                if (needToReadMore) {
                    try {
                        if (sc.read(netData) < 0) {
                            break;
                        }
                    } catch (IOException e) {
                        /* In non-blocking mode with concurrent threads, peer
                         * may close connection during read. This is not an
                         * error in the test - it's expected behavior when
                         * testing race conditions. Break out of loop. */
                        String msg = e.getMessage();
                        if (msg != null && (msg.contains("Connection reset") ||
                                            msg.contains("Broken pipe") ||
                                            msg.contains("Socket closed"))) {
                            break;
                        }
                        throw e;
                    }
                }

                netData.flip();
                /* Guard against unwrap on empty buffer after abrupt close. */
                if (!netData.hasRemaining() && engine.isInboundDone()) {
                    break;
                }
                SSLEngineResult res = engine.unwrap(netData, appData);
                netData.compact();

                switch (res.getStatus()) {
                    case OK:
                        if (res.getHandshakeStatus() ==
                            HandshakeStatus.NEED_TASK) {
                            Runnable task;
                            while ((task = engine.getDelegatedTask())
                                != null) {
                                task.run();
                            }
                        }
                        if (received < 0 && res.bytesProduced() >= 4) {
                            received = appData.getInt(0);
                        }
                        appData.clear();
                        received -= res.bytesProduced();
                        needToReadMore = (res.bytesProduced() == 0);
                        break;

                    case BUFFER_OVERFLOW:
                        /* Bug manifests: needToReadMore=false creates
                         * infinite loop if unwrap() falsely returns
                         * BUFFER_OVERFLOW based on ssl.pending(). */
                        int size = engine.getSession()
                            .getApplicationBufferSize();
                        if (size > appData.capacity()) {
                            appData = enlargeBuffer(appData, size);
                        }
                        needToReadMore = false;
                        break;

                    case BUFFER_UNDERFLOW:
                        size = engine.getSession().getPacketBufferSize();
                        if (size > netData.capacity()) {
                            netData = enlargeBuffer(netData, size);
                        }
                        needToReadMore = true;
                        break;

                    default:
                        throw new IOException("Invalid status: " +
                            res.getStatus());
                }
            }
        }
    }

    private ByteBuffer enlargeBuffer(ByteBuffer buffer, int size) {
        ByteBuffer bb = ByteBuffer.allocate(size);
        buffer.flip();
        bb.put(buffer);
        return bb;
    }

    /**
     * Verify getPeerCertificateChain() throws SSLPeerUnverifiedException
     * when no client auth requested, matching SunJSSE/Netty expectations.
     */
    @Test
    @SuppressWarnings("removal")
    public void testGetPeerCertificateChainNoClientAuth() throws Exception {

        String protocol = null;
        for (String p : enabledProtocols) {
            if (!p.equals("TLS") && !p.contains("DTLS")) {
                protocol = p;
                break;
            }
        }

        Assume.assumeNotNull(protocol);

        SSLContext ctx = tf.createSSLContext(protocol, engineProvider);

        SSLEngine server = ctx.createSSLEngine();
        SSLEngine client = ctx.createSSLEngine("localhost", 11111);

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        server.setWantClientAuth(false);
        client.setUseClientMode(true);

        tf.testConnection(server, client, null, null, "No client auth test");

        SSLSession serverSession = server.getSession();

        try {
            javax.security.cert.X509Certificate[] certs =
                serverSession.getPeerCertificateChain();
            fail("Expected SSLPeerUnverifiedException, got " +
                 (certs == null ? "null" : "certs"));
        } catch (SSLPeerUnverifiedException e) {
            /* Expected */
        }

    }
    @Test
    public void testEngineAnonCipherSuiteFiltering() throws Exception {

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
        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine engine = this.ctx.createSSLEngine();

        /* Default enabled should not include anon */
        String[] enabled = engine.getEnabledCipherSuites();
        assertNotNull(enabled);
        for (String s : enabled) {
            if (s != null && s.contains("_anon_")) {
                fail("Default enabled should not contain anon suite: " + s);
            }
        }

        /* Supported should include anon */
        String[] supported = engine.getSupportedCipherSuites();
        assertNotNull(supported);
        boolean foundAnon = false;
        for (String s : supported) {
            if (s != null && s.contains("_anon_")) {
                foundAnon = true;
                break;
            }
        }
        assertTrue("Supported should include anon suites", foundAnon);

        /* Supported should be superset of enabled */
        List<String> suppList = Arrays.asList(supported);
        for (String s : enabled) {
            assertTrue("Enabled suite not in supported: " + s,
                suppList.contains(s));
        }

        /* Explicit set of anon suite should succeed */
        engine.setEnabledCipherSuites(new String[] { anonSuite });
        enabled = engine.getEnabledCipherSuites();
        assertNotNull(enabled);
        assertEquals(1, enabled.length);
        assertEquals(anonSuite, enabled[0]);

        /* Roundtrip: set both anon and non-anon, get both back */
        engine.setEnabledCipherSuites(new String[] { nonAnonSuite, anonSuite });
        enabled = engine.getEnabledCipherSuites();
        assertNotNull(enabled);
        assertEquals(2, enabled.length);

    }

    @Test
    public void testSSLHandshakeExceptionCauseChain()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException,
               CertificateException, IOException, UnrecoverableKeyException {

        final String rejectMsg = "Intentional engine test rejection";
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

        SSLContext srvCtx = tf.createSSLContext("TLS", engineProvider);
        SSLContext cliCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        cliCtx.init(null, rejectingTMs, null);

        SSLEngine server = srvCtx.createSSLEngine();
        SSLEngine client = cliCtx.createSSLEngine("wolfSSL engine test", 11111);
        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);

        server.beginHandshake();
        client.beginHandshake();

        ByteBuffer cliToSer = ByteBuffer.allocateDirect(
            client.getSession().getPacketBufferSize());
        ByteBuffer serToCli = ByteBuffer.allocateDirect(
            server.getSession().getPacketBufferSize());
        ByteBuffer empty = ByteBuffer.allocate(0);
        ByteBuffer sink = ByteBuffer.allocate(
            server.getSession().getApplicationBufferSize());

        boolean sawExpected = false;
        for (int loops = 0; loops < 50 && !sawExpected; loops++) {
            try {
                if (client.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                    client.wrap(empty, cliToSer);
                }
            } catch (SSLHandshakeException e) {
                Throwable cause = e.getCause();
                assertNotNull("SSLHandshakeException cause should not be null",
                    cause);
                assertTrue("Cause should be CertificateException, got: " +
                    cause.getClass().getName(),
                    cause instanceof CertificateException);
                assertEquals("CertificateException message mismatch",
                    rejectMsg, cause.getMessage());
                sawExpected = true;
                break;
            }

            cliToSer.flip();
            if (cliToSer.hasRemaining() &&
                (server.getHandshakeStatus() == HandshakeStatus.NEED_UNWRAP ||
                 server.getHandshakeStatus() ==
                     HandshakeStatus.NOT_HANDSHAKING)) {
                try {
                    server.unwrap(cliToSer, sink);
                } catch (SSLException e) {
                    /* Server may see handshake failure after client reject */
                }
            }
            cliToSer.compact();

            if (server.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
                try {
                    server.wrap(empty, serToCli);
                } catch (SSLException e) {
                    /* Server may fail after client rejection */
                }
            }

            serToCli.flip();
            if (serToCli.hasRemaining() &&
                (client.getHandshakeStatus() == HandshakeStatus.NEED_UNWRAP ||
                 client.getHandshakeStatus() ==
                     HandshakeStatus.NOT_HANDSHAKING)) {
                try {
                    client.unwrap(serToCli, sink);
                } catch (SSLHandshakeException e) {
                    Throwable cause = e.getCause();
                    assertNotNull(
                        "SSLHandshakeException cause " +
                        "should not be null", cause);
                    assertTrue("Cause should be CertificateException, got: " +
                        cause.getClass().getName(),
                        cause instanceof CertificateException);
                    assertEquals("CertificateException message mismatch",
                        rejectMsg, cause.getMessage());
                    sawExpected = true;
                }
            }
            serToCli.compact();
        }

        if (!sawExpected) {
            fail("Expected SSLHandshakeException " +
                "with CertificateException cause");
        }

    }

    @Test
    public void testCloseNotifyTLS13HandshakeStatus()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        /* TLS 1.3 close_notify should return NOT_HANDSHAKING,
         * not NEED_WRAP (RFC 8446 Section 6.1). */

        String[] proto = {"TLSv1.3"};
        this.ctx = tf.createSSLContext("TLSv1.3", engineProvider);
        /* TLS 1.3 not available, skip */
        Assume.assumeNotNull(this.ctx);

        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);
        server.setEnabledProtocols(proto);
        client.setEnabledProtocols(proto);

        server.beginHandshake();
        client.beginHandshake();

        int ret = tf.testConnection(server, client, null, null,
            "close_notify test");
        if (ret != 0) {
            fail("failed to create connection");
        }

        /* Client sends close_notify */
        client.closeOutbound();
        if (client.getHandshakeStatus() != HandshakeStatus.NEED_WRAP) {
            fail("closeOutbound should result in NEED_WRAP");
        }

        ByteBuffer netBuf = ByteBuffer.allocateDirect(
            client.getSession().getPacketBufferSize());
        ByteBuffer empty = ByteBuffer.allocate(
            client.getSession().getApplicationBufferSize());

        /* Wrap the close_notify */
        SSLEngineResult result = client.wrap(ByteBuffer.allocate(0), netBuf);
        if (result.getStatus() != SSLEngineResult.Status.CLOSED) {
            fail("wrap after closeOutbound should return CLOSED");
        }

        /* Server receives close_notify, should get
         * NOT_HANDSHAKING for TLS 1.3 */
        netBuf.flip();
        result = server.unwrap(netBuf, empty);

        /* After receiving close_notify, server sees CLOSED status
         * and calls closeOutbound to initiate its own close */
        if (result.getStatus() == SSLEngineResult.Status.CLOSED) {
            server.closeOutbound();
        }

        HandshakeStatus serverStatus = server.getHandshakeStatus();

        /* After closeOutbound, server needs to wrap its close_notify */
        if (serverStatus == HandshakeStatus.NEED_WRAP) {
            /* Wrap server's close_notify response */
            ByteBuffer serverNet = ByteBuffer.allocateDirect(
                server.getSession().getPacketBufferSize());
            result = server.wrap(ByteBuffer.allocate(0), serverNet);

            serverStatus = server.getHandshakeStatus();

            /* After wrapping close_notify, should be NOT_HANDSHAKING
             * (not stuck in NEED_WRAP forever) */
            if (serverStatus == HandshakeStatus.NEED_WRAP) {
                fail("server stuck in NEED_WRAP after wrapping " +
                    "close_notify response");
            }
        }

        /* Final state should be NOT_HANDSHAKING */
        if (serverStatus != HandshakeStatus.NOT_HANDSHAKING) {
            fail("expected NOT_HANDSHAKING after close_notify " +
                "exchange, got " + serverStatus);
        }

    }

    @Test
    public void testCloseOutboundWithPendingAppData()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        /* After an app calls closeOutbound() on a SSLEngine, unwrap() must
         * continue to deliver incoming peer application data to the app and
         * process the peer's close_notify alert so inbound closes. Native
         * wolfSSL_shutdown() will not process incoming records while
         * decrypted application data is still buffered internally, so unwrap()
         * needs to drain application data itself instead of relying on
         * wolfSSL_shutdown() to consume incoming records. Mirrors the close
         * sequence of the SunJSSE interop test SSLEngine/NoAuthClientAuth.java,
         * which spins forever on wrap()/unwrap() if the peer's close_notify is
         * never processed. */

        for (int i = 0; i < enabledProtocols.size(); i++) {

            /* Skip DTLS, testing in-order TLS close sequence here */
            if (enabledProtocols.get(i).startsWith("DTLS")) {
                continue;
            }

            this.ctx = tf.createSSLContext(
                enabledProtocols.get(i), engineProvider);

            SSLEngine server = this.ctx.createSSLEngine();
            SSLEngine client = this.ctx.createSSLEngine(
                "wolfSSL close pending data test", 11111);

            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);

            int ret = tf.testConnection(server, client, null, null,
                "close pending data test");
            if (ret != 0) {
                fail("failed to create connection: " +
                    enabledProtocols.get(i));
            }

            String msg = "client data sent after server closeOutbound";
            ByteBuffer clientOut = ByteBuffer.wrap(msg.getBytes());
            ByteBuffer empty = ByteBuffer.allocate(0);
            ByteBuffer cliToSer = ByteBuffer.allocateDirect(
                client.getSession().getPacketBufferSize());
            ByteBuffer serToCli = ByteBuffer.allocateDirect(
                server.getSession().getPacketBufferSize());
            ByteBuffer serPlain = ByteBuffer.allocate(
                server.getSession().getApplicationBufferSize());
            ByteBuffer cliPlain = ByteBuffer.allocate(
                client.getSession().getApplicationBufferSize());

            /* Server closes outbound while client app data is still in flight.
             * Drive both engines like an app would until both report closed,
             * bounded by maxLoops to catch a close seq that never completes. */
            server.closeOutbound();

            int loops = 0;
            int maxLoops = 20;
            while ((!server.isInboundDone() || !server.isOutboundDone() ||
                    !client.isInboundDone() || !client.isOutboundDone()) &&
                   (loops++ < maxLoops)) {

                client.wrap(clientOut, cliToSer);
                server.wrap(empty, serToCli);

                cliToSer.flip();
                serToCli.flip();

                if (!client.isInboundDone()) {
                    client.unwrap(serToCli, cliPlain);
                }
                if (!server.isInboundDone()) {
                    server.unwrap(cliToSer, serPlain);
                }

                cliToSer.compact();
                serToCli.compact();
            }

            if (!server.isInboundDone() || !server.isOutboundDone() ||
                !client.isInboundDone() || !client.isOutboundDone()) {
                fail("SSLEngines failed to close within " + maxLoops +
                    " wrap/unwrap iterations after closeOutbound(), " +
                    "peer close_notify possibly not processed: " +
                    enabledProtocols.get(i));
            }

            /* Application data sent by peer after local closeOutbound()
             * must be delivered by unwrap(), not discarded */
            serPlain.flip();
            byte[] received = new byte[serPlain.remaining()];
            serPlain.get(received);
            assertEquals("server did not receive application data sent " +
                "by client during connection close: " +
                enabledProtocols.get(i), msg, new String(received));
        }
    }

    /**
     * unwrap() called after closeOutbound() with an output buffer too
     * small for pending peer app data must return BUFFER_OVERFLOW so app
     * knows to enlarge its buffer. Data must then be delivered when
     * unwrap() is called again with a large enough buffer.
     */
    @Test
    public void testCloseOutboundUnwrapBufferOverflow()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        for (int i = 0; i < enabledProtocols.size(); i++) {

            /* Skip DTLS, testing in-order TLS close sequence here */
            if (enabledProtocols.get(i).startsWith("DTLS")) {
                continue;
            }

            this.ctx = tf.createSSLContext(enabledProtocols.get(i),
                engineProvider);

            SSLEngine server = this.ctx.createSSLEngine();
            SSLEngine client = this.ctx.createSSLEngine(
                "wolfSSL close overflow test", 11111);

            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);

            int ret = tf.testConnection(server, client, null, null,
                "close overflow test");
            if (ret != 0) {
                fail("failed to create connection: " + enabledProtocols.get(i));
            }

            String msg = "client data sent after server closeOutbound";
            ByteBuffer clientOut = ByteBuffer.wrap(msg.getBytes());
            ByteBuffer empty = ByteBuffer.allocate(0);
            ByteBuffer cliToSer = ByteBuffer.allocateDirect(
                client.getSession().getPacketBufferSize());
            ByteBuffer serToCli = ByteBuffer.allocateDirect(
                server.getSession().getPacketBufferSize());
            ByteBuffer tooSmall = ByteBuffer.allocate(1);
            ByteBuffer serPlain = ByteBuffer.allocate(
                server.getSession().getApplicationBufferSize());
            ByteBuffer cliPlain = ByteBuffer.allocate(
                client.getSession().getApplicationBufferSize());

            server.closeOutbound();

            /* Client sends application data after server closed outbound */
            SSLEngineResult result = client.wrap(clientOut, cliToSer);
            if (result.bytesConsumed() != msg.getBytes().length) {
                fail("client wrap() did not consume all application data: " +
                    enabledProtocols.get(i));
            }
            cliToSer.flip();

            /* unwrap() with too small output buffer must return
             * BUFFER_OVERFLOW, CLOSED would mask the need to enlarge the
             * output buffer and pending data would never be delivered */
            result = server.unwrap(cliToSer, tooSmall);
            if (result.getStatus() != SSLEngineResult.Status.BUFFER_OVERFLOW) {
                fail("unwrap() with too small output buffer should return " +
                    "BUFFER_OVERFLOW, got " + result.getStatus() + ": " +
                    enabledProtocols.get(i));
            }
            if (result.bytesProduced() != 0) {
                fail("unwrap() returning BUFFER_OVERFLOW should not " +
                    "produce data: " + enabledProtocols.get(i));
            }

            /* unwrap() again with large enough output buffer must deliver
             * the pending application data */
            result = server.unwrap(cliToSer, serPlain);
            serPlain.flip();
            byte[] received = new byte[serPlain.remaining()];
            serPlain.get(received);
            assertEquals("server did not receive application data after " +
                "BUFFER_OVERFLOW retry: " + enabledProtocols.get(i),
                msg, new String(received));
            serPlain.clear();
            cliToSer.compact();

            /* Finish close sequence, both engines should close cleanly */
            int loops = 0;
            int maxLoops = 20;
            while ((!server.isInboundDone() || !server.isOutboundDone() ||
                    !client.isInboundDone() || !client.isOutboundDone()) &&
                   (loops++ < maxLoops)) {

                client.wrap(clientOut, cliToSer);
                server.wrap(empty, serToCli);

                cliToSer.flip();
                serToCli.flip();

                if (!client.isInboundDone()) {
                    client.unwrap(serToCli, cliPlain);
                }
                if (!server.isInboundDone()) {
                    server.unwrap(cliToSer, serPlain);
                }

                cliToSer.compact();
                serToCli.compact();
            }

            if (!server.isInboundDone() || !server.isOutboundDone() ||
                !client.isInboundDone() || !client.isOutboundDone()) {
                fail("SSLEngines failed to close within " + maxLoops +
                    " wrap/unwrap iterations after closeOutbound(): " +
                    enabledProtocols.get(i));
            }
        }
    }

    @Test
    public void testBufferUnderflowPartialRecord()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException,
               CertificateException, IOException, UnrecoverableKeyException {

        /* Test that unwrap() returns BUFFER_UNDERFLOW with 0 bytes
         * consumed when given a partial TLS record. */

        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);

        server.beginHandshake();
        client.beginHandshake();

        int ret = tf.testConnection(server, client, null, null,
            "underflow test");
        if (ret != 0) {
            fail("failed to create connection");
        }

        /* Client wraps some application data */
        String testData = "Hello from client for underflow test";
        ByteBuffer appBuf = ByteBuffer.wrap(testData.getBytes());
        ByteBuffer netBuf = ByteBuffer.allocateDirect(
            client.getSession().getPacketBufferSize());

        SSLEngineResult result = client.wrap(appBuf, netBuf);
        if (result.getStatus() != SSLEngineResult.Status.OK) {
            fail("wrap failed: " + result.getStatus());
        }
        netBuf.flip();
        int fullRecordLen = netBuf.remaining();

        if (fullRecordLen < 6) {
            fail("TLS record too short to test partial");
        }

        /* Create a partial record (only first 3 bytes of the
         * TLS record header, less than the 5-byte header) */
        ByteBuffer partialBuf = ByteBuffer.allocateDirect(3);
        byte[] partial = new byte[3];
        netBuf.get(partial);
        partialBuf.put(partial);
        partialBuf.flip();

        ByteBuffer outBuf = ByteBuffer.allocate(
            server.getSession().getApplicationBufferSize());

        /* Unwrap partial record: BUFFER_UNDERFLOW expected */
        result = server.unwrap(partialBuf, outBuf);

        if (result.getStatus() != SSLEngineResult.Status.BUFFER_UNDERFLOW) {
            fail("expected BUFFER_UNDERFLOW for partial " +
                 "TLS record, got " + result.getStatus());
        }

        /* Should consume 0 bytes on BUFFER_UNDERFLOW */
        if (result.bytesConsumed() != 0) {
            fail("BUFFER_UNDERFLOW should consume 0 bytes" +
                 ", consumed " + result.bytesConsumed());
        }

    }

    @Test
    public void testHandshakeUnwrapIncrementalStatus()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException,
               CertificateException, IOException,
               UnrecoverableKeyException {

        Assume.assumeTrue(enabledProtocols.contains("TLSv1.3"));

        SSLContext ctx13 = tf.createSSLContext("TLSv1.3", engineProvider);
        SSLEngine server = ctx13.createSSLEngine();
        SSLEngine client = ctx13.createSSLEngine("localhost", 11111);

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);

        server.beginHandshake();
        client.beginHandshake();

        int packetBufSize = client.getSession().getPacketBufferSize();
        int appBufSize = client.getSession().getApplicationBufferSize();

        /* Wrap ClientHello */
        ByteBuffer cliToSrv =
            ByteBuffer.allocateDirect(packetBufSize);
        ByteBuffer emptyApp = ByteBuffer.allocate(0);
        SSLEngineResult result = client.wrap(emptyApp, cliToSrv);
        if (result.getStatus() != SSLEngineResult.Status.OK) {
            fail("client wrap (ClientHello) failed: " + result.getStatus());
        }
        cliToSrv.flip();

        /* Server unwraps ClientHello */
        ByteBuffer srvAppBuf =
            ByteBuffer.allocateDirect(appBufSize);
        result = server.unwrap(cliToSrv, srvAppBuf);
        if (result.getStatus() != SSLEngineResult.Status.OK) {
            fail("server unwrap (ClientHello) failed: " + result.getStatus());
        }

        /* Collect entire TLS 1.3 server first flight (ServerHello,
         * optional Change Cipher Spec, encrypted flight). */
        if (server.getHandshakeStatus() !=
                HandshakeStatus.NEED_WRAP) {
            fail("expected server NEED_WRAP after ClientHello, got: " +
                server.getHandshakeStatus());
        }

        ByteBuffer srvFlight =
            ByteBuffer.allocateDirect(packetBufSize * 4);
        HandshakeStatus hs = server.getHandshakeStatus();
        while (hs == HandshakeStatus.NEED_WRAP) {
            ByteBuffer srvNet =
                ByteBuffer.allocateDirect(packetBufSize);
            result = server.wrap(emptyApp, srvNet);
            if (result.getStatus() != SSLEngineResult.Status.OK) {
                fail("server wrap failed: " + result.getStatus());
            }
            srvNet.flip();
            if (srvNet.remaining() > srvFlight.remaining()) {
                fail("server flight exceeded srvFlight capacity");
            }
            srvFlight.put(srvNet);
            hs = server.getHandshakeStatus();
        }
        srvFlight.flip();

        int total = srvFlight.remaining();
        /* Parse first TLS record header to find exact boundary:
         * type[1] + version[2] + length[2] = 5 bytes. */
        if (total < 5) {
            fail("server flight too small: " + total);
        }
        int firstRecPayload =
            ((srvFlight.get(srvFlight.position() + 3) & 0xFF) << 8)
            | (srvFlight.get(srvFlight.position() + 4) & 0xFF);
        int firstRecordLen = 5 + firstRecPayload;
        if (total < firstRecordLen) {
            fail("first TLS record extends beyond server flight");
        }

        /* Feed exactly the first TLS record to client.unwrap().
         * Peek confirms it is complete, DoHandshake() runs,
         * wolfSSL consumes all bytes and returns WANT_READ. */
        byte[] firstRecBytes = new byte[firstRecordLen];
        srvFlight.get(firstRecBytes);
        ByteBuffer firstRecord = ByteBuffer.wrap(firstRecBytes);

        ByteBuffer cliAppBuf = ByteBuffer.allocateDirect(appBufSize);
        result = client.unwrap(firstRecord, cliAppBuf);

        /* wolfSSL processed first record but needs more data:
         * status must be OK, not BUFFER_UNDERFLOW. */
        if (result.getStatus() != SSLEngineResult.Status.OK) {
            fail("expected Status.OK, got: " + result.getStatus());
        }

        /* Handshake needs more data to continue. */
        if (result.getHandshakeStatus() !=
                SSLEngineResult.HandshakeStatus.NEED_UNWRAP) {
            fail("expected NEED_UNWRAP, got: " + result.getHandshakeStatus());
        }

        /* All bytes consumed via I/O callback. */
        if (result.bytesConsumed() != firstRecordLen) {
            fail("expected " + firstRecordLen + " bytes consumed, got: " +
                result.bytesConsumed());
        }

        /* No application data produced during handshake. */
        if (result.bytesProduced() != 0) {
            fail("expected 0 bytes produced, got: " + result.bytesProduced());
        }

        /* Server flight must contain more than one record so we
         * can feed continuation bytes and exercise contPartialRecord.
         * TLSv1.3 server flight (ServerHello + EncryptedExtensions +
         * Certificate + CertificateVerify + Finished) always spans
         * multiple TLS records. */
        if (srvFlight.remaining() == 0) {
            fail("server flight is a single record; cannot " +
                 "test contPartialRecord continuation path");
        }

        /* contPartialRecord=true from first unwrap skips
         * peek; DoHandshake() gets raw continuation bytes. */
        int contLen = Math.min(3, srvFlight.remaining());
        byte[] contBytes = new byte[contLen];
        srvFlight.get(contBytes);
        ByteBuffer contBuf = ByteBuffer.wrap(contBytes);
        ByteBuffer cliAppBuf2 = ByteBuffer.allocateDirect(appBufSize);
        result = client.unwrap(contBuf, cliAppBuf2);

        /* wolfSSL consumed continuation bytes, needs more:
         * must be Status.OK, not BUFFER_UNDERFLOW. */
        if (result.getStatus() != SSLEngineResult.Status.OK) {
            fail("expected Status.OK for continuation bytes, got: " +
                result.getStatus());
        }

        /* Handshake still needs more data. */
        if (result.getHandshakeStatus() !=
                SSLEngineResult.HandshakeStatus.NEED_UNWRAP) {
            fail("expected NEED_UNWRAP for continuation bytes, got: " +
                result.getHandshakeStatus());
        }

        /* All continuation bytes consumed. */
        if (result.bytesConsumed() != contLen) {
            fail("expected " + contLen + " continuation bytes consumed, got: " +
                result.bytesConsumed());
        }

        /* No application data produced. */
        if (result.bytesProduced() != 0) {
            fail("expected 0 bytes produced, got: " + result.bytesProduced());
        }

    }

    @Test
    public void testHandshakeUnwrapPartialHeader()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException,
               CertificateException, IOException,
               UnrecoverableKeyException {

        /* Test that feeding <5 bytes to client.unwrap() during
         * handshake returns BUFFER_UNDERFLOW with 0 bytes consumed.
         * Exercises the inRemaining < TLS_RECORD_HEADER_LEN branch
         * of peekTlsRecordHeader(). */
        Assume.assumeTrue(enabledProtocols.contains("TLSv1.3"));

        SSLContext ctx13 = tf.createSSLContext("TLSv1.3", engineProvider);
        SSLEngine server = ctx13.createSSLEngine();
        SSLEngine client = ctx13.createSSLEngine("localhost", 11111);

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);

        server.beginHandshake();
        client.beginHandshake();

        int packetBufSize = client.getSession().getPacketBufferSize();
        int appBufSize = client.getSession().getApplicationBufferSize();

        /* Wrap ClientHello to put client into NEED_UNWRAP state */
        ByteBuffer cliToSrv =
            ByteBuffer.allocateDirect(packetBufSize);
        ByteBuffer emptyApp = ByteBuffer.allocate(0);
        SSLEngineResult result = client.wrap(emptyApp, cliToSrv);
        if (result.getStatus() != SSLEngineResult.Status.OK) {
            fail("client wrap (ClientHello) failed: " + result.getStatus());
        }

        if (client.getHandshakeStatus() !=
                SSLEngineResult.HandshakeStatus.NEED_UNWRAP) {
            fail("expected NEED_UNWRAP after ClientHello, got: " +
                client.getHandshakeStatus());
        }

        /* Feed 2 bytes: less than the 5-byte TLS record header.
         * Peek must signal BUFFER_UNDERFLOW without calling into
         * wolfSSL, so 0 bytes are consumed. */
        ByteBuffer partialHeader = ByteBuffer.wrap(new byte[] { 0x16, 0x03 });
        ByteBuffer cliAppBuf = ByteBuffer.allocateDirect(appBufSize);
        result = client.unwrap(partialHeader, cliAppBuf);

        if (result.getStatus() != SSLEngineResult.Status.BUFFER_UNDERFLOW) {
            fail("expected BUFFER_UNDERFLOW for partial header, got: " +
                result.getStatus());
        }

        if (result.bytesConsumed() != 0) {
            fail("BUFFER_UNDERFLOW must consume 0 bytes, consumed: " +
                result.bytesConsumed());
        }

        /* Engine must remain in NEED_UNWRAP after underflow. */
        if (result.getHandshakeStatus() !=
            SSLEngineResult.HandshakeStatus.NEED_UNWRAP) {
            fail("expected NEED_UNWRAP after underflow, got: " +
                 result.getHandshakeStatus());
        }

    }

    @Test
    public void testHandshakeUnwrapOversizedRecord()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException,
               CertificateException, IOException,
               UnrecoverableKeyException {

        /* Test that a partial record whose header claims
         * recLen > MAX_RECORD_SIZE (but <= packetBufferSize - 5)
         * returns BUFFER_UNDERFLOW with 0 bytes consumed. Prior to
         * fixing the MAX_RECORD_SIZE cap, this range bypassed the
         * peek entirely and wolfSSL would consume partial bytes. */
        Assume.assumeTrue(enabledProtocols.contains("TLSv1.3"));

        SSLContext ctx13 = tf.createSSLContext("TLSv1.3", engineProvider);
        SSLEngine server = ctx13.createSSLEngine();
        SSLEngine client = ctx13.createSSLEngine("localhost", 11111);

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);

        server.beginHandshake();
        client.beginHandshake();

        int packetBufSize = client.getSession().getPacketBufferSize();
        int appBufSize = client.getSession().getApplicationBufferSize();

        /* Wrap ClientHello to put client into NEED_UNWRAP state */
        ByteBuffer cliToSrv = ByteBuffer.allocateDirect(packetBufSize);
        ByteBuffer emptyApp = ByteBuffer.allocate(0);
        SSLEngineResult result = client.wrap(emptyApp, cliToSrv);
        if (result.getStatus() != SSLEngineResult.Status.OK) {
            fail("client wrap (ClientHello) failed: " + result.getStatus());
        }

        if (client.getHandshakeStatus() !=
                SSLEngineResult.HandshakeStatus.NEED_UNWRAP) {
            fail("expected NEED_UNWRAP after ClientHello, got: " +
                 client.getHandshakeStatus());
        }

        /* recLen = MAX_RECORD_SIZE + 1 must fit within
         * packetBufferSize (header not counted). Skip if not,
         * which would indicate an unusual build configuration. */
        int oversizedRecLen = WolfSSL.MAX_RECORD_SIZE + 1;
        Assume.assumeFalse(oversizedRecLen > packetBufSize - 5);

        /* Craft a 5-byte TLS record header: content type
         * handshake(0x16), version TLS 1.2 record layer(0x0303),
         * length = MAX_RECORD_SIZE + 1. Valid content-type and
         * version bytes ensure the plausibility guard in
         * peekTlsRecordHeader() does not filter the header before
         * the length check. */
        byte recLenHi = (byte) ((oversizedRecLen >> 8) & 0xFF);
        byte recLenLo = (byte) (oversizedRecLen & 0xFF);
        ByteBuffer fakeHeader = ByteBuffer.wrap(new byte[] {
            0x16, 0x03, 0x03, recLenHi, recLenLo
        });

        ByteBuffer cliAppBuf =
            ByteBuffer.allocateDirect(appBufSize);
        result = client.unwrap(fakeHeader, cliAppBuf);

        if (result.getStatus() != SSLEngineResult.Status.BUFFER_UNDERFLOW) {
            fail("expected BUFFER_UNDERFLOW for oversized partial " +
                 "record, got: " + result.getStatus());
        }

        if (result.bytesConsumed() != 0) {
            fail("BUFFER_UNDERFLOW must consume 0 bytes, consume: " +
                result.bytesConsumed());
        }

        /* Engine must remain in NEED_UNWRAP after underflow. */
        if (result.getHandshakeStatus() !=
                SSLEngineResult.HandshakeStatus.NEED_UNWRAP) {
            fail("expected NEED_UNWRAP after underflow, got: " +
                 result.getHandshakeStatus());
        }

    }

    @Test
    public void testBufferOverflowSmallOutput()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException, CertificateException,
               IOException, UnrecoverableKeyException {

        /* Test BUFFER_OVERFLOW with small output, then retry
         * with larger buffer. */

        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);

        server.beginHandshake();
        client.beginHandshake();

        int ret = tf.testConnection(server, client, null, null,
            "overflow test");
        if (ret != 0) {
            fail("failed to create connection");
        }

        /* Client wraps application data large enough to overflow
         * a small output buffer */
        byte[] bigData = new byte[1024];
        new Random().nextBytes(bigData);
        ByteBuffer appBuf = ByteBuffer.wrap(bigData);
        ByteBuffer netBuf = ByteBuffer.allocateDirect(
            client.getSession().getPacketBufferSize());

        SSLEngineResult result = client.wrap(appBuf, netBuf);
        if (result.getStatus() != SSLEngineResult.Status.OK) {
            fail("wrap failed: " + result.getStatus());
        }
        netBuf.flip();

        /* Try to unwrap into a tiny output buffer (64 bytes for
         * 1024 bytes of plaintext) */
        ByteBuffer tinyOut = ByteBuffer.allocate(64);
        ByteBuffer netCopy = netBuf.duplicate();

        result = server.unwrap(netCopy, tinyOut);

        if (result.getStatus() != SSLEngineResult.Status.BUFFER_OVERFLOW) {
            fail("expected BUFFER_OVERFLOW for small output buffer, got: " +
                result.getStatus());
        }

        /* Now retry with a properly-sized buffer */
        ByteBuffer properOut = ByteBuffer.allocate(
            server.getSession().getApplicationBufferSize());

        result = server.unwrap(netBuf, properOut);

        if (result.getStatus() != SSLEngineResult.Status.OK) {
            fail("unwrap with proper buffer should succeed, got " +
                result.getStatus());
        }

        /* Verify we got the data */
        properOut.flip();
        if (properOut.remaining() != bigData.length) {
            fail("expected " + bigData.length + " bytes, got " +
                 properOut.remaining());
        }

        byte[] received = new byte[properOut.remaining()];
        properOut.get(received);
        if (!java.util.Arrays.equals(received, bigData)) {
            fail("received data does not match sent data");
        }

    }

    @Test
    public void testWrapPartialDrainOffsetUpdate()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyManagementException, KeyStoreException,
               CertificateException, IOException,
               UnrecoverableKeyException,
               NoSuchFieldException, IllegalAccessException {

        /* CopyOutPacket() must decrement internalIOSendBufOffset after a
         * partial drain, otherwise stale ciphertext gets re-emitted. */
        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);

        server.beginHandshake();
        client.beginHandshake();

        int ret = tf.testConnection(server, client, null, null,
            "partial drain test");
        if (ret != 0) {
            fail("failed to create connection");
        }

        /* Inject marker of size packetSz + 1000 so first drain copies
         * packetSz bytes and leaves 1000 bytes queued. */
        int packetSz = client.getSession().getPacketBufferSize();
        int queuedSz = packetSz + 1000;
        byte[] marker = new byte[queuedSz];
        for (int i = 0; i < queuedSz; i++) {
            marker[i] = (byte)((i * 31) & 0xFF);
        }

        Field bufField =
            WolfSSLEngine.class.getDeclaredField("internalIOSendBuf");
        Field bufSzField =
            WolfSSLEngine.class.getDeclaredField("internalIOSendBufSz");
        Field offField =
            WolfSSLEngine.class.getDeclaredField("internalIOSendBufOffset");
        bufField.setAccessible(true);
        bufSzField.setAccessible(true);
        offField.setAccessible(true);

        bufField.set(client, marker);
        bufSzField.setInt(client, queuedSz);
        offField.setInt(client, queuedSz);

        /* First wrap: out buffer sized exactly to packetBufferSize so
         * the guard passes but CopyOutPacket partial-drains. */
        ByteBuffer empty = ByteBuffer.allocate(0);
        ByteBuffer firstOut = ByteBuffer.allocate(packetSz);
        SSLEngineResult result = client.wrap(empty, firstOut);

        if (result.bytesProduced() != packetSz) {
            fail("first wrap expected " + packetSz + " produced, got " +
                result.bytesProduced());
        }

        /* Fix-sensitive check: unfixed code leaves offset at queuedSz. */
        int offAfterFirst = offField.getInt(client);
        if (offAfterFirst != queuedSz - packetSz) {
            fail("internalIOSendBufOffset not decremented after " +
                 "partial drain: expected " + (queuedSz - packetSz) +
                 ", got " + offAfterFirst);
        }

        /* Second wrap: must drain only the remainder; unfixed code
         * would re-emit packetSz stale bytes instead. */
        ByteBuffer secondOut = ByteBuffer.allocate(packetSz);
        result = client.wrap(empty, secondOut);

        int expectedRemainder = queuedSz - packetSz;
        if (result.bytesProduced() != expectedRemainder) {
            fail("second wrap expected " + expectedRemainder +
                 " produced (remainder only), got " + result.bytesProduced() +
                 " - stale bytes re-sent after partial drain");
        }

        if (offField.getInt(client) != 0) {
            fail("internalIOSendBufOffset not reset to 0 after " +
                 "remainder drained");
        }

        /* Full integrity check: concatenated drained output must equal
         * the original injected marker exactly. */
        firstOut.flip();
        secondOut.flip();
        byte[] drained = new byte[queuedSz];
        firstOut.get(drained, 0, packetSz);
        secondOut.get(drained, packetSz, expectedRemainder);
        if (!Arrays.equals(marker, drained)) {
            fail("drained output does not match injected queue");
        }
    }

    /* Regression: closeOutbound() before handshake must also close
     * inbound, otherwise isInboundDone() never returns true. */
    @Test
    public void testCloseOutboundBeforeHandshake() throws Exception {
        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine e = this.ctx.createSSLEngine();
        e.setUseClientMode(true);
        e.closeOutbound();
        assertTrue(e.isOutboundDone());
        assertTrue(e.isInboundDone());
    }

    /* closeOutbound() during handshake must still produce close_notify from
     * wrap(), otherwise isOutboundDone() never returns true and the peer is
     * left waiting. Native wolfSSL after 5.9.2 does not send close_notify from
     * wolfSSL_shutdown() before the handshake finishes. */
    @Test
    public void testCloseOutboundDuringHandshake() throws Exception {

        int loops;
        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);
        server.setUseClientMode(false);
        client.setUseClientMode(true);

        int netSz = 4 * Math.max(server.getSession().getPacketBufferSize(),
            client.getSession().getPacketBufferSize());
        ByteBuffer empty = ByteBuffer.allocate(0);
        ByteBuffer cliToSer = ByteBuffer.allocateDirect(netSz);
        ByteBuffer serToCli = ByteBuffer.allocateDirect(netSz);
        ByteBuffer serPlain = ByteBuffer.allocate(
            server.getSession().getApplicationBufferSize());

        /* ClientHello to server, server sends its flight which the client
         * never receives */
        client.wrap(empty, cliToSer);
        cliToSer.flip();
        server.unwrap(cliToSer, serPlain);
        cliToSer.clear();
        server.wrap(empty, serToCli);
        assertEquals(HandshakeStatus.NEED_UNWRAP, client.getHandshakeStatus());

        /* Client gives up on the handshake */
        client.closeOutbound();
        loops = 0;
        while (!client.isOutboundDone() && loops++ < 10) {
            SSLEngineResult r = client.wrap(empty, cliToSer);
            assertEquals(SSLEngineResult.Status.CLOSED, r.getStatus());
        }
        assertTrue("isOutboundDone() should be true after closeOutbound() " +
            "during handshake", client.isOutboundDone());
        assertTrue("wrap() should produce close_notify",
            cliToSer.position() > 0);

        /* Server should see the connection closed, not keep waiting. It may
         * fail the handshake on the alerts, TLS 1.3 servers expect encrypted
         * records at this point. */
        cliToSer.flip();
        loops = 0;
        try {
            while (!server.isInboundDone() && cliToSer.hasRemaining() &&
                   loops++ < 10) {
                server.unwrap(cliToSer, serPlain);
            }
        } catch (SSLHandshakeException e) {
            /* expected, peer closed during handshake */
        }
        assertTrue("server should read the client alerts",
            cliToSer.position() > 0);
        assertTrue("server isInboundDone() should be true after " +
            "client closed during handshake", server.isInboundDone());
    }

    /* DTLS SSLEngine wrap() produces one record per call. Closing during
     * handshake can queue two alerts (user_canceled then close_notify),
     * close_notify must still be produced before isOutboundDone() is true. */
    @Test
    public void testDTLSCloseOutboundDuringHandshake() throws Exception {

        int loops = 0;
        boolean gotCloseNotify = false;

        Assume.assumeTrue(enabledProtocols.contains("DTLSv1.3"));

        this.ctx = tf.createSSLContext("DTLSv1.3", engineProvider);
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);
        client.setUseClientMode(true);

        ByteBuffer empty = ByteBuffer.allocate(0);
        ByteBuffer out = ByteBuffer.allocateDirect(
            client.getSession().getPacketBufferSize());

        /* ClientHello, client never receives a response */
        client.wrap(empty, out);
        client.closeOutbound();

        while (!client.isOutboundDone() && loops++ < 10) {
            out.clear();
            SSLEngineResult r = client.wrap(empty, out);
            assertEquals(SSLEngineResult.Status.CLOSED, r.getStatus());
            out.flip();
            if (out.remaining() > 0) {
                /* One plaintext alert record: 13 byte DTLS header, then alert
                 * level and description */
                assertEquals("wrap() should produce one DTLS record", 15,
                    out.remaining());
                assertEquals("record should be an alert", 21, out.get(0));
                if (out.get(14) == 0) {
                    gotCloseNotify = true;
                }
            }
        }
        assertTrue("isOutboundDone() should be true after closeOutbound() " +
            "during handshake", client.isOutboundDone());
        assertTrue("wrap() should produce close_notify", gotCloseNotify);
    }

    /* Return true if data holds a plaintext close_notify alert record.
     * Record header is 5 bytes for TLS, 13 bytes for DTLS. */
    private static boolean hasCloseNotify(ByteBuffer data, int hdrSz) {

        int pos = 0;

        while (pos + hdrSz <= data.limit()) {
            int type = data.get(pos) & 0xff;
            int len = ((data.get(pos + hdrSz - 2) & 0xff) << 8) |
                (data.get(pos + hdrSz - 1) & 0xff);
            if (type == 21 && len == 2 && pos + hdrSz + 2 <= data.limit() &&
                data.get(pos + hdrSz + 1) == 0) {
                return true;
            }
            pos += hdrSz + len;
        }
        return false;
    }

    /* closeOutbound() during handshake, then unwrap() of the peer's flight
     * before wrap(), as a loop following NEED_UNWRAP would do. unwrap() must
     * not fail, and later wrap() calls must still produce close_notify. */
    @Test
    public void testCloseOutboundDuringHandshakeUnwrapFirst()
        throws Exception {

        List<String> protocols = new ArrayList<String>();
        protocols.add("TLS");
        if (enabledProtocols.contains("DTLSv1.3")) {
            protocols.add("DTLSv1.3");
        }

        for (String proto : protocols) {
            int loops = 0;
            int hdrSz = proto.startsWith("DTLS") ? 13 : 5;
            this.ctx = tf.createSSLContext(proto, engineProvider);
            SSLEngine server = this.ctx.createSSLEngine();
            SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);
            server.setUseClientMode(false);
            client.setUseClientMode(true);

            int netSz = 4 * Math.max(
                server.getSession().getPacketBufferSize(),
                client.getSession().getPacketBufferSize());
            ByteBuffer empty = ByteBuffer.allocate(0);
            ByteBuffer cliToSer = ByteBuffer.allocateDirect(netSz);
            ByteBuffer serToCli = ByteBuffer.allocateDirect(netSz);
            ByteBuffer plain = ByteBuffer.allocate(Math.max(
                server.getSession().getApplicationBufferSize(),
                client.getSession().getApplicationBufferSize()));

            /* ClientHello to server, server flight back to client */
            client.wrap(empty, cliToSer);
            cliToSer.flip();
            server.unwrap(cliToSer, plain);
            cliToSer.clear();
            server.wrap(empty, serToCli);
            serToCli.flip();

            /* Client gives up, then unwraps the server flight first */
            client.closeOutbound();
            client.unwrap(serToCli, plain);

            while (!client.isOutboundDone() && loops++ < 10) {
                SSLEngineResult r = client.wrap(empty, cliToSer);
                assertEquals(proto, SSLEngineResult.Status.CLOSED,
                    r.getStatus());
            }
            assertTrue(proto + ": isOutboundDone() should be true after " +
                "closeOutbound() and unwrap() during handshake",
                client.isOutboundDone());
            cliToSer.flip();
            assertTrue(proto + ": wrap() should produce close_notify",
                hasCloseNotify(cliToSer, hdrSz));
        }
    }

    /* Server SSLEngine with session creation disabled and no cached session
     * fails the handshake. Closing it afterwards must let isOutboundDone()
     * return true instead of leaving undeliverable alerts buffered. */
    @Test
    public void testSessionCreationDisabledThenClose() throws Exception {

        int loops;
        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);
        server.setUseClientMode(false);
        client.setUseClientMode(true);
        server.setEnableSessionCreation(false);

        int netSz = 4 * Math.max(server.getSession().getPacketBufferSize(),
            client.getSession().getPacketBufferSize());
        ByteBuffer empty = ByteBuffer.allocate(0);
        ByteBuffer cliToSer = ByteBuffer.allocateDirect(netSz);
        ByteBuffer serToCli = ByteBuffer.allocateDirect(netSz);
        ByteBuffer serPlain = ByteBuffer.allocate(
            server.getSession().getApplicationBufferSize());

        client.wrap(empty, cliToSer);
        cliToSer.flip();
        try {
            server.unwrap(cliToSer, serPlain);
            fail("unwrap() should fail when session creation is disabled");
        } catch (SSLHandshakeException e) {
            /* expected, new session not allowed */
        }

        server.closeOutbound();
        loops = 0;
        while (!server.isOutboundDone() && loops++ < 10) {
            try {
                server.wrap(empty, serToCli);
            } catch (SSLHandshakeException e) {
                break;
            }
        }
        assertTrue("isOutboundDone() should be true after closeOutbound() " +
            "on failed handshake", server.isOutboundDone());
    }

    /* Regression for wrap(ByteBuffer[], ofst, len, out) when ofst > 0:
     * pos[]/limit[] OOB and null-check loop bound. */
    @Test
    public void testWrapWithBufferArrayOffset() throws Exception {
        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);
        server.setUseClientMode(false);
        client.setUseClientMode(true);
        server.beginHandshake();
        client.beginHandshake();
        assertEquals(0, tf.testConnection(server, client, null, null, "x"));

        byte[] payload = "real-payload".getBytes();
        ByteBuffer[] in = {ByteBuffer.wrap("DECOY".getBytes()),
            ByteBuffer.wrap(payload)};
        ByteBuffer net = ByteBuffer.allocateDirect(
            client.getSession().getPacketBufferSize());

        SSLEngineResult r = client.wrap(in, 1, 1, net);
        assertEquals(SSLEngineResult.Status.OK, r.getStatus());
        assertEquals(0, in[0].position());
        assertEquals(payload.length, in[1].position());

        net.flip();
        ByteBuffer plain = ByteBuffer.allocate(
            server.getSession().getApplicationBufferSize());
        assertEquals(SSLEngineResult.Status.OK,
            server.unwrap(net, plain).getStatus());
        plain.flip();
        byte[] got = new byte[plain.remaining()];
        plain.get(got);
        assertArrayEquals(payload, got);
    }

    /* Direct regression: wrap() null-check must reach in[ofst+len-1]. */
    @Test(expected = SSLException.class)
    public void testWrapRejectsNullAtOffset() throws Exception {
        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine c = this.ctx.createSSLEngine("wolfSSL test", 11111);
        c.setUseClientMode(true);
        ByteBuffer[] in = {ByteBuffer.wrap("x".getBytes()), null};
        c.wrap(in, 1, 1, ByteBuffer.allocateDirect(
            c.getSession().getPacketBufferSize()));
    }

    /* Direct regression: unwrap() readOnly-check must reach
     * out[ofst+length-1]. */
    @Test(expected = java.nio.ReadOnlyBufferException.class)
    public void testUnwrapRejectsReadOnlyAtOffset() throws Exception {
        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine s = this.ctx.createSSLEngine();
        s.setUseClientMode(false);
        ByteBuffer[] out = {ByteBuffer.allocate(64),
            ByteBuffer.allocate(64).asReadOnlyBuffer()};
        s.unwrap(ByteBuffer.allocateDirect(
            s.getSession().getPacketBufferSize()), out, 1, 1);
    }

    /* Verify unwrap() with ofst > 0 placed all `data` bytes into
     * out[2] and out[3], and that bytesProduced matches. Regression
     * for the `idx + ofst >= length` copy-loop bound in unwrap. */
    private void assertOffsetUnwrapOk(SSLEngineResult result,
        ByteBuffer[] outArr, byte[] data) {

        assertEquals(data.length, result.bytesProduced());
        assertEquals(0, outArr[0].position());
        assertEquals(0, outArr[1].position());

        outArr[2].flip();
        outArr[3].flip();
        int n2 = outArr[2].remaining();
        int n3 = outArr[3].remaining();
        assertEquals(data.length, n2 + n3);

        byte[] got = new byte[n2 + n3];
        outArr[2].get(got, 0, n2);
        outArr[3].get(got, n2, n3);
        assertTrue(java.util.Arrays.equals(got, data));
    }

    /* Wrap `data` from client and return server's network buffer
     * positioned for unwrap(). */
    private ByteBuffer wrapForServer(SSLEngine client, byte[] data)
        throws SSLException {

        ByteBuffer netBuf = ByteBuffer.allocateDirect(
            client.getSession().getPacketBufferSize());
        SSLEngineResult r = client.wrap(ByteBuffer.wrap(data), netBuf);
        assertEquals(SSLEngineResult.Status.OK, r.getStatus());
        netBuf.flip();
        return netBuf;
    }

    @Test
    public void testUnwrapOffsetMultipleBuffers() throws Exception {

        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);
        server.setUseClientMode(false);
        client.setUseClientMode(true);
        assertEquals(0, tf.testConnection(server, client, null, null, "x"));

        byte[] data = new byte[1024];
        new Random().nextBytes(data);
        ByteBuffer netBuf = wrapForServer(client, data);

        ByteBuffer[] outArr = new ByteBuffer[] {
            ByteBuffer.allocate(600), ByteBuffer.allocate(600),
            ByteBuffer.allocate(600), ByteBuffer.allocate(600)
        };
        SSLEngineResult r = server.unwrap(netBuf, outArr, 2, 2);
        assertEquals(SSLEngineResult.Status.OK, r.getStatus());
        assertOffsetUnwrapOk(r, outArr, data);
    }

    @Test
    public void testUnwrapPendingAppDataWithOffset() throws Exception {

        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);
        server.setUseClientMode(false);
        client.setUseClientMode(true);
        assertEquals(0, tf.testConnection(server, client, null, null, "x"));

        byte[] data = new byte[1024];
        new Random().nextBytes(data);
        ByteBuffer netBuf = wrapForServer(client, data);

        /* First unwrap into too-small output stashes pendingAppData */
        SSLEngineResult r = server.unwrap(netBuf, ByteBuffer.allocate(64));
        assertEquals(SSLEngineResult.Status.BUFFER_OVERFLOW, r.getStatus());

        ByteBuffer[] outArr = new ByteBuffer[] {
            ByteBuffer.allocate(600), ByteBuffer.allocate(600),
            ByteBuffer.allocate(600), ByteBuffer.allocate(600)
        };
        r = server.unwrap(netBuf, outArr, 2, 2);
        assertOffsetUnwrapOk(r, outArr, data);
    }

    @Test
    public void testUnwrapPendingAppDataReStashWithOffset()
        throws Exception {

        this.ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine server = this.ctx.createSSLEngine();
        SSLEngine client = this.ctx.createSSLEngine("wolfSSL test", 11111);
        server.setUseClientMode(false);
        client.setUseClientMode(true);
        assertEquals(0, tf.testConnection(server, client, null, null, "x"));

        byte[] data = new byte[1024];
        new Random().nextBytes(data);
        ByteBuffer netBuf = wrapForServer(client, data);

        /* First unwrap stashes pendingAppData */
        SSLEngineResult r = server.unwrap(netBuf, ByteBuffer.allocate(64));
        assertEquals(SSLEngineResult.Status.BUFFER_OVERFLOW, r.getStatus());

        /* Second unwrap: ofst > 0 but total still too small;
         * pendingAppData must survive intact for a later call */
        ByteBuffer[] tooSmall = new ByteBuffer[] {
            ByteBuffer.allocate(200), ByteBuffer.allocate(200),
            ByteBuffer.allocate(200), ByteBuffer.allocate(200)
        };
        r = server.unwrap(netBuf, tooSmall, 2, 2);
        assertEquals(SSLEngineResult.Status.BUFFER_OVERFLOW, r.getStatus());

        /* Third unwrap: ofst > 0 with room drains the stash */
        ByteBuffer[] outArr = new ByteBuffer[] {
            ByteBuffer.allocate(600), ByteBuffer.allocate(600),
            ByteBuffer.allocate(600), ByteBuffer.allocate(600)
        };
        r = server.unwrap(netBuf, outArr, 2, 2);
        assertOffsetUnwrapOk(r, outArr, data);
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

        SSLContext localCtx = tf.createSSLContext(protocol, engineProvider);
        SSLEngine engine = localCtx.createSSLEngine();

        /* Install a selector */
        engine.setHandshakeApplicationProtocolSelector(
            (e, protos) -> protos.isEmpty() ? "" : protos.get(0));

        /* Skip if the native ALPN select callback is not available */
        Assume.assumeNotNull(
            engine.getHandshakeApplicationProtocolSelector());

        /* Passing null must clear the installed selector */
        engine.setHandshakeApplicationProtocolSelector(null);
        assertNull(engine.getHandshakeApplicationProtocolSelector());
    }

    @Test
    public void testClearedAlpnSelectorRevertsToSSLParameters()
        throws Exception {

        String protocol = null;
        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv13Enabled()) {
            protocol = "TLSv1.3";
        }
        Assume.assumeNotNull(protocol);

        SSLContext localCtx = tf.createSSLContext(protocol, engineProvider);
        SSLEngine server = localCtx.createSSLEngine();
        SSLEngine client = localCtx.createSSLEngine("test", 11111);
        server.setUseClientMode(false);
        client.setUseClientMode(true);

        String[] protos = new String[] { "h2" };

        /* Server offers "h2" via SSLParameters, installs a selector, then
         * clears it. ALPN must fall back to the SSLParameters list. */
        SSLParameters sp = server.getSSLParameters();
        sp.setApplicationProtocols(protos);
        server.setSSLParameters(sp);

        server.setHandshakeApplicationProtocolSelector((e, p) -> "h2");
        /* Skip if the native ALPN select callback is not available */
        Assume.assumeNotNull(
            server.getHandshakeApplicationProtocolSelector());
        server.setHandshakeApplicationProtocolSelector(null);

        SSLParameters cp = client.getSSLParameters();
        cp.setApplicationProtocols(protos);
        client.setSSLParameters(cp);

        if (tf.testConnection(server, client, null, null,
                "alpn revert") != 0) {
            fail("failed to complete handshake");
        }

        /* Cleared selector reverts to SSLParameters, so "h2" is negotiated.
         * A still-registered NOACK callback would leave this empty. */
        assertEquals("h2", server.getApplicationProtocol());
    }

    @Test
    public void testKeyManagerSeesHandshakeSession() throws Exception {

        final X509KeyManager base = (X509KeyManager)tf.createKeyManager(
            "SunX509", tf.serverJKS, engineProvider)[0];
        final SSLSession[] seen = new SSLSession[1];
        final boolean[] called = new boolean[1];

        /* SunJSSE gives KeyManager callbacks a non-null handshake session,
         * KeyManagers often read SNI from it */
        X509ExtendedKeyManager km = new X509ExtendedKeyManager() {
            @Override
            public String chooseEngineServerAlias(String keyType,
                Principal[] issuers, SSLEngine engine) {
                called[0] = true;
                seen[0] = engine.getHandshakeSession();
                return base.chooseServerAlias(keyType, issuers, null);
            }
            @Override
            public String chooseServerAlias(String keyType,
                Principal[] issuers, Socket socket) {
                return base.chooseServerAlias(keyType, issuers, socket);
            }
            @Override
            public String chooseClientAlias(String[] keyType,
                Principal[] issuers, Socket socket) {
                return base.chooseClientAlias(keyType, issuers, socket);
            }
            @Override
            public String[] getServerAliases(String keyType,
                Principal[] issuers) {
                return base.getServerAliases(keyType, issuers);
            }
            @Override
            public String[] getClientAliases(String keyType,
                Principal[] issuers) {
                return base.getClientAliases(keyType, issuers);
            }
            @Override
            public X509Certificate[] getCertificateChain(String alias) {
                return base.getCertificateChain(alias);
            }
            @Override
            public PrivateKey getPrivateKey(String alias) {
                return base.getPrivateKey(alias);
            }
        };

        SSLContext localCtx = tf.createSSLContext(
            "TLS", engineProvider, null, new KeyManager[] { km });
        SSLEngine server = localCtx.createSSLEngine();
        server.setUseClientMode(false);
        server.beginHandshake();

        assertTrue("chooseEngineServerAlias() not called", called[0]);
        assertNotNull(seen[0]);
    }

    @Test
    public void testGetHandshakeSessionNullBeforeHandshake()
        throws Exception {

        String protocol = null;
        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv13Enabled()) {
            protocol = "TLSv1.3";
        }
        Assume.assumeTrue(protocol != null);

        SSLContext localCtx = tf.createSSLContext(protocol, engineProvider);
        SSLEngine engine = localCtx.createSSLEngine("test", 11111);

        /* a fresh engine is not handshaking, so reports no session */
        assertNull(engine.getHandshakeSession());

        /* once the handshake has begun the session becomes available */
        engine.setUseClientMode(true);
        engine.beginHandshake();
        assertNotNull(engine.getHandshakeSession());
    }

    @Test
    public void testSwitchClientModeBeforeHandshake() throws Exception {

        for (String protocol : new String[] { "TLSv1.2", "TLSv1.3" }) {
            if (!enabledProtocols.contains(protocol)) {
                continue;
            }

            SSLContext localCtx = tf.createSSLContext(protocol, engineProvider);
            SSLEngine server = localCtx.createSSLEngine();
            SSLEngine client = localCtx.createSSLEngine("test", 11111);

            server.setUseClientMode(true);
            client.setUseClientMode(false);

            /* Loads key and cert without starting handshake */
            server.getSession();
            client.getSession();

            server.setUseClientMode(false);
            client.setUseClientMode(true);

            assertEquals(0, tf.testConnection(server, client,
                null, null, "Testing"));
        }
    }

    @Test
    public void testSetUseClientModeRejectedAfterHandshakeBegun()
        throws Exception {

        String protocol = null;
        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv13Enabled()) {
            protocol = "TLSv1.3";
        }
        Assume.assumeTrue(protocol != null);

        SSLContext localCtx = tf.createSSLContext(protocol, engineProvider);
        SSLEngine client = localCtx.createSSLEngine("test", 11111);
        client.setUseClientMode(true);

        /* Once the handshake has begun, mode changes must be rejected */
        client.beginHandshake();

        try {
            client.setUseClientMode(false);
            fail("setUseClientMode() allowed after handshake began");
        } catch (IllegalArgumentException e) {
            /* expected */
        }

        assertTrue(client.getUseClientMode());
    }

    @Test
    public void testSignatureSchemesCommaSpaceParsedForHandshake()
        throws Exception {

        Assume.assumeTrue(WolfSSL.TLSv12Enabled() &&
            WolfSSL.RsaEnabled() && WolfSSL.EccEnabled());

        /* Server offers ECDSA then RSA (comma-space) via the system property,
         * and its cert is RSA. If the second (RSA) scheme is dropped due to
         * the leading space, the server has no usable signature algorithm and
         * cannot sign the ECDHE ServerKeyExchange, so the handshake fails. */
        String savedProp =
            System.getProperty("jdk.tls.server.SignatureSchemes");
        System.setProperty("jdk.tls.server.SignatureSchemes",
            "ecdsa_secp256r1_sha256, rsa_pkcs1_sha256");

        try {
            KeyManager[] serverKm = tf.createKeyManager("SunX509",
                tf.serverRSAJKS, engineProvider);
            TrustManager[] clientTm = tf.createTrustManager("SunX509",
                tf.caServerJKS, engineProvider);
            SSLContext serverCtx = tf.createSSLContext("TLSv1.2",
                engineProvider, null, serverKm);
            SSLContext clientCtx = tf.createSSLContext("TLSv1.2",
                engineProvider, clientTm, null);

            SSLEngine server = serverCtx.createSSLEngine();
            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            SSLEngine client = clientCtx.createSSLEngine("test", 11111);
            client.setUseClientMode(true);

            int ret = tf.testConnection(server, client,
                new String[] { "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" },
                new String[] { "TLSv1.2" }, "sig scheme comma-space");
            assertEquals("handshake should succeed with the RSA scheme " +
                "retained after the comma", 0, ret);
        } finally {
            if (savedProp != null) {
                System.setProperty("jdk.tls.server.SignatureSchemes",
                    savedProp);
            } else {
                System.clearProperty("jdk.tls.server.SignatureSchemes");
            }
        }
    }

    /**
     * TLS 1.3 client unwrap() with no session ticket from the server.
     * Saving the session must not read the caller's input, which made
     * BUFFER_OVERFLOW consume input and swallowed the next record. The
     * session is also saved on close, so the close_notify exchange is
     * run as well.
     */
    @Test
    public void testUnwrapTls13WithoutSessionTicket() throws Exception {

        Assume.assumeTrue(enabledProtocols.contains("TLSv1.3"));
        try {
            SSLContext.getInstance("TLSv1.3", "SunJSSE");
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            Assume.assumeNoException("SunJSSE TLS 1.3 not available", e);
        }

        /* SunJSSE sends no TLS 1.3 ticket when the session timeout is
         * over the 7 day ticket lifetime limit */
        SSLContext srvCtx = tf.createSSLContext("TLSv1.3", "SunJSSE");
        srvCtx.getServerSessionContext().setSessionTimeout(604801);
        SSLContext cliCtx = tf.createSSLContext("TLSv1.3", engineProvider);

        SSLEngine server = srvCtx.createSSLEngine();
        SSLEngine client = cliCtx.createSSLEngine("localhost", 11111);
        server.setUseClientMode(false);
        client.setUseClientMode(true);
        assertEquals(0, tf.testConnection(server, client, null,
            new String[] { "TLSv1.3" }, "no ticket test"));

        ByteBuffer net = ByteBuffer.allocate(
            2 * server.getSession().getPacketBufferSize());
        ByteBuffer plain = ByteBuffer.allocate(
            client.getSession().getApplicationBufferSize());
        byte[] big = new byte[1000];
        Arrays.fill(big, (byte)'a');

        /* Record larger than output buffer */
        server.wrap(ByteBuffer.wrap(big), net);
        net.flip();
        SSLEngineResult res = client.unwrap(net, ByteBuffer.allocate(512));
        assertEquals(SSLEngineResult.Status.BUFFER_OVERFLOW,
            res.getStatus());
        assertEquals("BUFFER_OVERFLOW consumed input", 0,
            res.bytesConsumed());
        res = client.unwrap(net, plain);
        assertEquals(SSLEngineResult.Status.OK, res.getStatus());
        assertEquals(big.length, res.bytesProduced());
        assertEquals(0, net.remaining());

        /* Two records in one input buffer */
        net.clear();
        plain.clear();
        server.wrap(ByteBuffer.wrap("first".getBytes()), net);
        server.wrap(ByteBuffer.wrap("second".getBytes()), net);
        net.flip();
        int netSize = net.remaining();
        int consumed = 0;
        for (int i = 0; i < 4 && net.hasRemaining(); i++) {
            res = client.unwrap(net, plain);
            assertEquals(SSLEngineResult.Status.OK, res.getStatus());
            consumed += res.bytesConsumed();
        }
        assertEquals("input not fully consumed", netSize, consumed);
        assertEquals("firstsecond",
            new String(plain.array(), 0, plain.position()));

        /* Session is saved again on close. That path must not read
         * input either, close_notify exchange should complete normally */
        assertEquals(0, tf.CloseConnection(server, client, false));
        assertTrue(client.isOutboundDone());
        assertTrue(client.isInboundDone());
    }

    /* Set a System property, or clear it if value is null */
    private static void setSysProp(String name, String value) {
        if (value == null) {
            System.clearProperty(name);
        }
        else {
            System.setProperty(name, value);
        }
    }

    /**
     * Handshake where server and client each use their own
     * jdk.tls.useExtendedMasterSecret / jdk.tls.allowLegacyMasterSecret
     * values (null leaves the property unset). System properties are JVM
     * wide and read when the engine initializes, so each engine is
     * initialized with beginHandshake() under its own values.
     *
     * @return 0 on success, -1 on failure
     */
    private int emsHandshake(String protocol, String srvUseEMS,
        String srvAllowLegacy, String cliUseEMS, String cliAllowLegacy)
        throws Exception {

        final String useProp = "jdk.tls.useExtendedMasterSecret";
        final String legacyProp = "jdk.tls.allowLegacyMasterSecret";
        String savedUse = System.getProperty(useProp);
        String savedLegacy = System.getProperty(legacyProp);

        try {
            SSLEngine server = tf.createSSLContext(protocol, engineProvider)
                .createSSLEngine();
            SSLEngine client = tf.createSSLContext(protocol, engineProvider)
                .createSSLEngine("wolfSSL EMS test", 11111);
            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);
            server.setEnabledProtocols(new String[] { protocol });
            client.setEnabledProtocols(new String[] { protocol });

            setSysProp(useProp, srvUseEMS);
            setSysProp(legacyProp, srvAllowLegacy);
            server.beginHandshake();

            setSysProp(useProp, cliUseEMS);
            setSysProp(legacyProp, cliAllowLegacy);
            client.beginHandshake();

            return tf.testConnection(server, client, null, null, "EMS test");

        } finally {
            setSysProp(useProp, savedUse);
            setSysProp(legacyProp, savedLegacy);
        }
    }

    /* Native wolfSSL_RequireExtendedMasterSecret() is in 5.9.4+ */
    private static void assumeRequireEMSSupported() {
        Assume.assumeTrue(WolfSSL.TLSv12Enabled() &&
            WolfSSL.isEnabledTLSExtendedMasterSecret() == 1 &&
            WolfSSL.getLibVersionHex() >= 0x05009004L);
    }

    @Test
    public void testAllowLegacyMasterSecretFalseWithEMSPeers()
        throws Exception {

        assumeRequireEMSSupported();

        /* Both sides require EMS and support it */
        assertEquals("TLS 1.2 handshake with EMS required on both sides",
            0, emsHandshake("TLSv1.2", null, "false", null, "false"));

        /* TLS 1.3 has its own key schedule, not affected */
        if (WolfSSL.TLSv13Enabled()) {
            assertEquals("TLS 1.3 handshake with EMS required on both sides",
                0, emsHandshake("TLSv1.3", null, "false", null, "false"));
        }
    }

    @Test
    public void testAllowLegacyMasterSecretFalseServerRejectsNoEMS()
        throws Exception {

        assumeRequireEMSSupported();

        /* Control: legacy master secret allowed by default */
        assertEquals("non-EMS client, server default", 0,
            emsHandshake("TLSv1.2", null, null, "false", null));

        assertEquals("non-EMS client, server requires EMS", -1,
            emsHandshake("TLSv1.2", null, "false", "false", null));

        /* EXT_MASTER_SECRET_NEEDED_E */
        assertTrue(String.valueOf(tf.lastConnectionException),
            String.valueOf(tf.lastConnectionException).endsWith(": -414"));
    }

    @Test
    public void testAllowLegacyMasterSecretFalseClientRejectsNoEMS()
        throws Exception {

        assumeRequireEMSSupported();

        /* Control: legacy master secret allowed by default */
        assertEquals("non-EMS server, client default", 0,
            emsHandshake("TLSv1.2", "false", null, null, null));

        assertEquals("non-EMS server, client requires EMS", -1,
            emsHandshake("TLSv1.2", "false", null, null, "false"));

        /* EXT_MASTER_SECRET_NEEDED_E */
        assertTrue(String.valueOf(tf.lastConnectionException),
            String.valueOf(tf.lastConnectionException).endsWith(": -414"));

        /* Ignored when the client also disables EMS, as in SunJSSE */
        assertEquals("allowLegacyMasterSecret=false ignored with " +
            "useExtendedMasterSecret=false", 0,
            emsHandshake("TLSv1.2", "false", null, "false", "false"));
    }

    /**
     * Test jdk.tls.allowLegacyMasterSecret=false when native wolfSSL cannot
     * require EMS (EMS not compiled in, or wolfSSL older than 5.9.4).
     * Session setup should fail closed if TLS 1.2 is enabled, but succeed
     * if only TLS 1.3 is enabled, the SSLContext is (D)TLS 1.3 only, or EMS
     * is disabled.
     */
    @Test
    public void testAllowLegacyMasterSecretFalseUnsupported()
        throws Exception {

        final String legacyProp = "jdk.tls.allowLegacyMasterSecret";
        String savedLegacy = System.getProperty(legacyProp);

        /* Skip if TLS 1.2 is not compiled in, or native wolfSSL can
         * require EMS */
        Assume.assumeTrue(WolfSSL.TLSv12Enabled());
        Assume.assumeFalse(WolfSSL.isEnabledTLSExtendedMasterSecret() == 1 &&
            WolfSSL.getLibVersionHex() >= 0x05009004L);

        /* Fails closed when TLS 1.2 is enabled */
        SSLEngine client = tf.createSSLContext("TLSv1.2", engineProvider)
            .createSSLEngine("wolfSSL EMS test", 11111);
        client.setUseClientMode(true);
        client.setEnabledProtocols(new String[] { "TLSv1.2" });
        try {
            setSysProp(legacyProp, "false");
            client.beginHandshake();
            fail("beginHandshake() should throw SSLException when EMS " +
                "cannot be required");
        } catch (SSLException e) {
            assertTrue(e.getMessage(),
                e.getMessage().contains(legacyProp + "=false"));
        } finally {
            setSysProp(legacyProp, savedLegacy);
        }

        /* TLS 1.3 only, no legacy master secret */
        if (WolfSSL.TLSv13Enabled()) {
            client = tf.createSSLContext("TLS", engineProvider)
                .createSSLEngine("wolfSSL EMS test", 11111);
            client.setUseClientMode(true);
            client.setEnabledProtocols(new String[] { "TLSv1.3" });
            try {
                setSysProp(legacyProp, "false");
                client.beginHandshake();
            } finally {
                setSysProp(legacyProp, savedLegacy);
            }

            assertEquals("TLS 1.3 handshake with allowLegacyMasterSecret=false",
                0, emsHandshake("TLSv1.3", null, "false", null, "false"));
        }

        /* (D)TLS 1.3-only SSLContext, even though its default enabled
         * protocols list includes TLSv1.2 */
        for (String proto : new String[] { "TLSv1.3", "DTLSv1.3" }) {
            if (!enabledProtocols.contains(proto)) {
                continue;
            }
            client = tf.createSSLContext(proto, engineProvider)
                .createSSLEngine("wolfSSL EMS test", 11111);
            client.setUseClientMode(true);
            try {
                setSysProp(legacyProp, "false");
                client.beginHandshake();
            } finally {
                setSysProp(legacyProp, savedLegacy);
            }
        }

        /* Ignored when EMS is disabled */
        assertEquals("allowLegacyMasterSecret=false ignored with " +
            "useExtendedMasterSecret=false", 0,
            emsHandshake("TLSv1.2", "false", "false", "false", "false"));
    }

    /**
     * Test that jdk.tls.allowLegacyMasterSecret only accepts "true" or
     * "false" (case insensitive). Any other value should make session setup
     * fail with SSLException, even when EMS is disabled, as in SunJSSE.
     */
    @Test
    public void testAllowLegacyMasterSecretInvalidValue()
        throws Exception {

        final String useProp = "jdk.tls.useExtendedMasterSecret";
        final String legacyProp = "jdk.tls.allowLegacyMasterSecret";
        String savedUse = System.getProperty(useProp);
        String savedLegacy = System.getProperty(legacyProp);
        String proto = WolfSSL.TLSv13Enabled() ? "TLSv1.3" : "TLSv1.2";

        /* { useExtendedMasterSecret, allowLegacyMasterSecret } */
        String[][] vals = {
            { null, "flase" }, { null, "" }, { null, " false" },
            { "false", "flase" }
        };

        for (String[] val : vals) {
            SSLEngine client = tf.createSSLContext("TLS", engineProvider)
                .createSSLEngine("wolfSSL EMS test", 11111);
            client.setUseClientMode(true);
            try {
                setSysProp(useProp, val[0]);
                setSysProp(legacyProp, val[1]);
                client.beginHandshake();
                fail("beginHandshake() should throw SSLException with " +
                    useProp + "=" + val[0] + ", " +
                    legacyProp + "=\"" + val[1] + "\"");
            } catch (SSLException e) {
                assertTrue(e.getMessage(), e.getMessage().contains(legacyProp));
            } finally {
                setSysProp(useProp, savedUse);
                setSysProp(legacyProp, savedLegacy);
            }
        }

        /* Value is case insensitive */
        assertEquals("handshake with allowLegacyMasterSecret=TRUE", 0,
            emsHandshake(proto, null, "TRUE", null, "TRUE"));
    }
}
