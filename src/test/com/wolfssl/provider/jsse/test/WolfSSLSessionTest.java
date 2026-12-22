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

package com.wolfssl.provider.jsse.test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Enumeration;
import java.util.Map;
import java.util.HashMap;

import java.util.concurrent.Callable;
import java.util.concurrent.Future;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import java.io.FileInputStream;
import java.io.IOException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.Provider;
import java.security.Security;
import java.security.KeyStoreException;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.ServerSocket;
import java.nio.ByteBuffer;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.CertificateEncodingException;
import javax.net.ssl.SSLContext;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManager;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionBindingEvent;
import javax.net.ssl.SSLSessionBindingListener;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLHandshakeException;

import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TestRule;

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLException;
import com.wolfssl.WolfSSLJNIException;
import com.wolfssl.provider.jsse.WolfSSLEngine;
import com.wolfssl.provider.jsse.WolfSSLImplementSSLSession;
import com.wolfssl.provider.jsse.WolfSSLProvider;
import com.wolfssl.provider.jsse.WolfSSLX509;
import com.wolfssl.provider.jsse.WolfSSLX509X;
import com.wolfssl.test.TimedTestWatcher;

public class WolfSSLSessionTest {

    @Rule
    public TestRule testWatcher = TimedTestWatcher.create();

    public final static char[] jksPass = "wolfSSL test".toCharArray();
    public final static String engineProvider = "wolfJSSE";
    private static WolfSSLTestFactory tf;

    @BeforeClass
    public static void testProviderInstallationAtRuntime()
        throws NoSuchProviderException, WolfSSLException {

        System.out.println("WolfSSLImplementSSLSession Class");

        /* install wolfJSSE provider at runtime */
        Security.insertProviderAt(new WolfSSLProvider(), 1);

        Provider p = Security.getProvider("wolfJSSE");
        assertNotNull(p);

        /* Can throw WolfSSLException on error */
        tf = new WolfSSLTestFactory();
    }


    @Test
    @SuppressWarnings("removal")
    public void testSessionTimeAndCerts()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        SSLSession session;

        SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine client = ctx.createSSLEngine("server", 12345);
        SSLEngine server = ctx.createSSLEngine();
        if (client == null || server == null) {
            fail("failed to create engine");
            return;
        }

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);
        ret = tf.testConnection(server, client, null, null, "Test reuse");
        if (ret != 0) {
            fail("failed to connect");
        }

        session = client.getSession();
        if (session.getCreationTime() <= 0) {
            fail("failed to get creation time");
        }

        if (session.getCreationTime() > session.getLastAccessedTime() ||
                session.getLastAccessedTime() <= 0) {
            fail("failed creation time does not equal accessed time");
        }

        /* test certificates */
        session = client.getSession();
        /* TODO changes back to != null once we can check for client auth */
        if (session.getLocalPrincipal() == null) {
            fail("Principal is null when it should not be");
        }

        try {
            /* @TODO make match SunJSSE better */
            session.getPeerPrincipal().getName();
        } catch (SSLPeerUnverifiedException e) {
            fail("failed to find peer principal");
        }

        try {
            session.getPeerCertificateChain();
        } catch (SSLPeerUnverifiedException e) {
            fail("failed to get peer certificate chain");
        }
    }

    /**
     * X509KeyManager that returns reusable WolfSSLX509 chain instances,
     * mirroring WolfSSLKeyX509's cached chain. Other operations delegate.
     */
    private static class ReusableWolfCertKeyManager
        implements X509KeyManager {

        private final X509KeyManager delegate;
        private final Map<String, X509Certificate[]> wolfChains =
            new HashMap<String, X509Certificate[]>();

        ReusableWolfCertKeyManager(X509KeyManager delegate) {
            this.delegate = delegate;
        }

        @Override
        public synchronized X509Certificate[] getCertificateChain(
            String alias) {
            X509Certificate[] cached = wolfChains.get(alias);
            if (cached == null) {
                X509Certificate[] real = delegate.getCertificateChain(alias);
                if (real == null) {
                    return null;
                }
                cached = new X509Certificate[real.length];
                try {
                    for (int i = 0; i < real.length; i++) {
                        cached[i] = new WolfSSLX509(real[i].getEncoded());
                    }
                } catch (WolfSSLException | CertificateEncodingException e) {
                    throw new RuntimeException(e);
                }
                wolfChains.put(alias, cached);
            }
            return cached;
        }

        @Override
        public String chooseClientAlias(String[] keyType, Principal[] issuers,
            Socket socket) {
            return delegate.chooseClientAlias(keyType, issuers, socket);
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers,
            Socket socket) {
            return delegate.chooseServerAlias(keyType, issuers, socket);
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return delegate.getClientAliases(keyType, issuers);
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return delegate.getServerAliases(keyType, issuers);
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return delegate.getPrivateKey(alias);
        }

        synchronized void freeAll() {
            for (X509Certificate[] chain : wolfChains.values()) {
                for (X509Certificate cert : chain) {
                    if (cert instanceof WolfSSLX509) {
                        ((WolfSSLX509)cert).free();
                    }
                }
            }
            wolfChains.clear();
        }
    }

    @Test
    @SuppressWarnings("removal")
    public void testGetLocalPrincipalPreservesKeyManagerChain()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        SSLContext serverCtx = tf.createSSLContext("TLS", engineProvider);

        KeyManager[] baseKm =
            tf.createKeyManager("SunX509", tf.clientJKS, engineProvider);
        TrustManager[] clientTm =
            tf.createTrustManager("SunX509", tf.caJKS, engineProvider);
        ReusableWolfCertKeyManager wolfKmImpl =
            new ReusableWolfCertKeyManager((X509KeyManager)baseKm[0]);
        KeyManager[] wolfKm = new KeyManager[] { wolfKmImpl };
        SSLContext clientCtx = SSLContext.getInstance("TLS", engineProvider);
        clientCtx.init(wolfKm, clientTm, null);

        try {
            SSLEngine server = serverCtx.createSSLEngine();
            SSLEngine client = clientCtx.createSSLEngine("server", 12345);
            if (client == null || server == null) {
                fail("failed to create engine");
                return;
            }

            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);
            if (tf.testConnection(server, client, null, null,
                    "local principal reuse") != 0) {
                fail("failed to connect");
            }

            SSLSession session = client.getSession();

            assertNotNull(session.getLocalPrincipal());

            /* Chain must still be usable after the local-principal query. */
            Certificate[] local = session.getLocalCertificates();
            assertNotNull(local);
            assertTrue(local.length > 0);
            assertNotNull(local[0].getEncoded());
        } finally {
            wolfKmImpl.freeAll();
        }
    }

    @Test
    public void testLocalIdentityIsPerSessionNotContextWide()
        throws Exception {

        Assume.assumeTrue(WolfSSL.TLSv12Enabled() && WolfSSL.RsaEnabled());

        String[] cipher =
            new String[] { "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" };
        String[] proto = new String[] { "TLSv1.2" };

        /* Server KeyManager over a multi-alias store, wrapped so each
         * connection can be forced to present a chosen alias. */
        KeyManager[] baseKm =
            tf.createKeyManager("SunX509", tf.allJKS, engineProvider);
        ForcedAliasKeyManager km =
            new ForcedAliasKeyManager((X509KeyManager)baseKm[0]);
        TrustManager[] clientTm =
            tf.createTrustManager("SunX509", tf.caJKS, engineProvider);

        SSLContext serverCtx = tf.createSSLContext(
            "TLSv1.2", engineProvider, null, new KeyManager[] { km });
        SSLContext clientCtx = tf.createSSLContext(
            "TLSv1.2", engineProvider, clientTm, null);

        /* First connection presents the "server" alias */
        km.setForcedServerAlias("server");
        SSLEngine server1 = serverCtx.createSSLEngine();
        server1.setUseClientMode(false);
        SSLEngine client1 = clientCtx.createSSLEngine("test", 11111);
        client1.setUseClientMode(true);
        assertEquals(0,
            tf.testConnection(server1, client1, cipher, proto, "one"));
        SSLSession session1 = server1.getSession();

        /* Second connection uses a distinct peer so it does a full handshake
         * and presents the "client" alias instead of resuming. */
        km.setForcedServerAlias("client");
        SSLEngine server2 = serverCtx.createSSLEngine();
        server2.setUseClientMode(false);
        SSLEngine client2 = clientCtx.createSSLEngine("test2", 22222);
        client2.setUseClientMode(true);
        assertEquals(0,
            tf.testConnection(server2, client2, cipher, proto, "two"));
        assertFalse(((WolfSSLEngine)server2).sessionResumed());
        SSLSession session2 = server2.getSession();

        /* The earlier session must still report its own local identity, not
         * the alias the later connection selected from the shared store. */
        Principal p1 = session1.getLocalPrincipal();
        Principal p2 = session2.getLocalPrincipal();
        assertNotNull(p1);
        assertNotNull(p2);
        assertNotEquals(p1, p2);

        Certificate[] c1 = session1.getLocalCertificates();
        Certificate[] c2 = session2.getLocalCertificates();
        assertNotNull(c1);
        assertNotNull(c2);
        assertFalse(c1[0].equals(c2[0]));
    }

    @Test
    public void testLocalIdentityNullWhenNoX509KeyManager()
        throws Exception {

        /* A KeyManager array with no X509KeyManager leaves the auth store's
         * X509KeyManager null. The local-identity accessors then return null
         * rather than throwing. */
        KeyManager[] km = new KeyManager[] { new KeyManager() { } };
        SSLContext ctx =
            tf.createSSLContext("TLS", engineProvider, null, km);
        SSLSession session = ctx.createSSLEngine().getSession();

        assertNull(session.getLocalCertificates());
        assertNull(session.getLocalPrincipal());
    }

    @Test
    public void testLocalIdentityNullWhenNoClientAliasSelected()
        throws Exception {

        Assume.assumeTrue(WolfSSL.TLSv12Enabled() && WolfSSL.RsaEnabled());

        String[] cipher = new String[] {
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" };
        String[] proto = new String[] { "TLSv1.2" };

        /* Server presents "server" alias and does not request client auth.
         * Client's selected alias is controlled by the test. */
        KeyManager[] serverBase =
            tf.createKeyManager("SunX509", tf.allJKS, engineProvider);
        ForcedAliasKeyManager serverKm =
            new ForcedAliasKeyManager((X509KeyManager)serverBase[0]);
        serverKm.setForcedServerAlias("server");
        KeyManager[] clientBase =
            tf.createKeyManager("SunX509", tf.allJKS, engineProvider);
        ForcedAliasKeyManager clientKm =
            new ForcedAliasKeyManager((X509KeyManager)clientBase[0]);
        TrustManager[] clientTm =
            tf.createTrustManager("SunX509", tf.caJKS, engineProvider);

        SSLContext serverCtx = tf.createSSLContext(
            "TLSv1.2", engineProvider, null, new KeyManager[] { serverKm });
        SSLContext clientCtx = tf.createSSLContext(
            "TLSv1.2", engineProvider, clientTm, new KeyManager[] { clientKm });

        /* First connection: client selects no local alias */
        clientKm.setForcedClientAlias(null);
        SSLEngine server1 = serverCtx.createSSLEngine();
        server1.setUseClientMode(false);
        SSLEngine client1 = clientCtx.createSSLEngine("test", 11111);
        client1.setUseClientMode(true);
        assertEquals(0,
            tf.testConnection(server1, client1, cipher, proto, "one"));
        SSLSession session1 = client1.getSession();

        /* Second connection selects a real alias, changing the shared
         * auth-store alias. Uses a distinct peer so it does not resume the
         * first session (which would share the same session object). */
        clientKm.setForcedClientAlias("client");
        SSLEngine server2 = serverCtx.createSSLEngine();
        server2.setUseClientMode(false);
        SSLEngine client2 = clientCtx.createSSLEngine("test2", 22222);
        client2.setUseClientMode(true);
        assertEquals(0,
            tf.testConnection(server2, client2, cipher, proto, "two"));

        /* The first client sent no local certificate, so its session must
         * report no local identity, not the later connection's alias. */
        assertNull(session1.getLocalCertificates());
        assertNull(session1.getLocalPrincipal());
    }

    @Test
    public void testLocalIdentityUpdatedWhenResumptionDeclined()
        throws Exception {

        Assume.assumeTrue(WolfSSL.TLSv13Enabled() && WolfSSL.RsaEnabled());

        /* Second connection selects a different alias, or none */
        checkDeclinedResumptionEngine("resume-declined", "server");
        checkDeclinedResumptionEngine("resume-declined-none", null);
    }

    @Test
    public void testLocalIdentityUpdatedWhenResumptionDeclinedSocket()
        throws Exception {

        Assume.assumeTrue(WolfSSL.TLSv13Enabled() && WolfSSL.RsaEnabled());

        ForcedAliasKeyManager serverKm = forcedAliasKm();
        serverKm.setForcedServerAlias("server");
        ForcedAliasKeyManager clientKm = forcedAliasKm();
        CountingTrustManager clientTm = countingTm();
        SSLContext serverCtx = serverCtx(serverKm);
        SSLContext serverCtx2 = serverCtx(serverKm);
        SSLContext clientCtx = clientCtx(clientKm, clientTm);

        /* One listening port keeps the client session cache key the same,
         * each accepted socket is wrapped with the chosen server context */
        try (ServerSocket listener = WolfSSLTestFactory.createServerSocket(0)) {
            listener.setSoTimeout(10000);

            clientKm.setForcedClientAlias("client");
            socketConnection(listener, serverCtx, clientCtx);

            clientKm.setForcedClientAlias("server");
            int checks = clientTm.serverChecks;
            SSLSession session2 =
                socketConnection(listener, serverCtx2, clientCtx);
            assertTrue("second handshake was resumed",
                clientTm.serverChecks > checks);
            assertLocalIdentity(session2, clientKm, "server");

            clientKm.setForcedClientAlias("client");
            checks = clientTm.serverChecks;
            SSLSession session3 =
                socketConnection(listener, serverCtx2, clientCtx);
            assertEquals("third handshake was not resumed", checks,
                clientTm.serverChecks);
            assertLocalIdentity(session3, clientKm, "server");
        }
    }

    @Test
    public void testPlaceholderSessionReportsOwnLocalIdentity()
        throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled());

        ForcedAliasKeyManager km = forcedAliasKm();
        SSLContext ctx = tf.createSSLContext(
            "TLS", engineProvider, null, new KeyManager[] { km });

        /* getSession() before a handshake chooses each engine's alias */
        km.setForcedServerAlias("server");
        SSLEngine a = ctx.createSSLEngine();
        a.setUseClientMode(false);
        a.getSession();

        km.setForcedServerAlias("client");
        SSLEngine b = ctx.createSSLEngine();
        b.setUseClientMode(false);
        b.getSession();

        assertLocalIdentity(a.getSession(), km, "server");
        assertLocalIdentity(b.getSession(), km, "client");
    }

    @Test
    public void testClosedSocketSessionReportsOwnLocalIdentity()
        throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled());

        ForcedAliasKeyManager km = forcedAliasKm();
        km.setForcedServerAlias("server");
        final SSLContext ctx = tf.createSSLContext(
            "TLS", engineProvider, null, new KeyManager[] { km });
        SSLContext clientCtx = tf.createSSLContext("TLS", engineProvider,
            tf.createTrustManager("SunX509", tf.caJKS, engineProvider), null);
        final AtomicReference<SSLSocket> serverSock =
            new AtomicReference<SSLSocket>();

        /* Server socket loads "server" and completes a handshake */
        try (ServerSocket listener = WolfSSLTestFactory.createServerSocket(0)) {
            listener.setSoTimeout(10000);
            final int port = listener.getLocalPort();
            ExecutorService es = Executors.newSingleThreadExecutor();
            try {
                Future<Void> srv = es.submit(() -> {
                    Socket plain = listener.accept();
                    SSLSocket s = (SSLSocket)ctx.getSocketFactory()
                        .createSocket(plain, "localhost", port, true);
                    serverSock.set(s);
                    s.setUseClientMode(false);
                    s.startHandshake();
                    s.getOutputStream().write('A');
                    s.getInputStream().read();
                    s.close();
                    return null;
                });
                try (SSLSocket c = (SSLSocket)clientCtx.getSocketFactory()
                        .createSocket("localhost", port)) {
                    c.setSoTimeout(10000);
                    assertEquals('A', c.getInputStream().read());
                }
                srv.get(10, TimeUnit.SECONDS);
            } finally {
                es.shutdownNow();
            }
        }

        /* Another connection on this context then chooses "client" */
        km.setForcedServerAlias("client");
        SSLEngine engine = ctx.createSSLEngine();
        engine.setUseClientMode(false);
        engine.getSession();

        /* Closed socket keeps its own identity */
        SSLSession closed = serverSock.get().getSession();
        assertEquals("SSL_NULL_WITH_NULL_NULL", closed.getCipherSuite());
        assertLocalIdentity(closed, km, "server");

        /* Socket that never loaded a key reports none */
        SSLSocket unused = (SSLSocket)ctx.getSocketFactory().createSocket();
        unused.close();
        assertLocalIdentity(unused.getSession(), km, null);
    }

    @Test
    public void testLocalIdentityChosenAtHandshake() throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled());

        ForcedAliasKeyManager km = forcedAliasKm();
        SSLContext ctx = identityCtx(km, null);
        SSLEngine server = ctx.createSSLEngine();
        SSLEngine client = ctx.createSSLEngine("alias-change", 44444);
        server.setUseClientMode(false);
        client.setUseClientMode(true);

        /* KeyManager may answer differently by the time of handshake, ex:
         * once SNI is known or after its keys are reloaded */
        km.setForcedServerAlias("client");
        SSLSession early = server.getSession();
        assertLocalIdentity(early, km, "client");
        km.setForcedServerAlias("server");

        assertEquals(0, tf.testConnection(server, client, null, null, "alias"));
        assertIdentities(server.getSession(), client.getSession(), km, null);
        assertLocalIdentity(early, km, "server");
    }

    @Test
    public void testLocalIdentityChosenBySNI() throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled());
        Assume.assumeTrue(WolfSSL.getSNIFromBuffer(new byte[1], (byte)0,
            new byte[0]) != WolfSSL.NOT_COMPILED_IN);

        final List<SNIServerName> sni =
            Arrays.asList(new SNIHostName("www.example.com"));

        final int[] calls = new int[1];

        /* Default is "client" for server, no alias for client */
        ForcedAliasKeyManager km = new ForcedAliasKeyManager(forcedAliasKm()) {
            private boolean sniMatches(SSLEngine engine) {
                calls[0]++;
                return sni.equals(((ExtendedSSLSession)
                    engine.getHandshakeSession()).getRequestedServerNames());
            }

            @Override
            public String chooseEngineServerAlias(String keyType,
                Principal[] issuers, SSLEngine engine) {
                return sniMatches(engine) ? "server" : "client";
            }

            @Override
            public String chooseEngineClientAlias(String[] keyType,
                Principal[] issuers, SSLEngine engine) {
                return sniMatches(engine) ? "client" : null;
            }
        };
        SSLContext ctx = identityCtx(km, null);
        SSLEngine server = ctx.createSSLEngine();
        SSLEngine client = ctx.createSSLEngine();

        /* Server must use names from ClientHello, not its own */
        server.setUseClientMode(false);
        SSLParameters params = server.getSSLParameters();
        params.setNeedClientAuth(true);
        params.setServerNames(Arrays.asList(new SNIHostName("unused")));
        server.setSSLParameters(params);
        assertLocalIdentity(server.getSession(), km, "client");

        /* Client must keep names set before its mode */
        params = client.getSSLParameters();
        params.setServerNames(sni);
        client.setSSLParameters(params);
        client.setUseClientMode(true);
        assertEquals(sni, ((ExtendedSSLSession)client.getSession())
            .getRequestedServerNames());

        /* Start server with ClientHello, testConnection() may wrap() first */
        ByteBuffer hello = ByteBuffer.allocateDirect(
            client.getSession().getPacketBufferSize());
        client.wrap(ByteBuffer.allocate(0), hello);
        hello.flip();
        server.unwrap(hello, ByteBuffer.allocate(
            server.getSession().getApplicationBufferSize()));

        assertEquals(0, tf.testConnection(server, client, null, null, "sni"));
        assertIdentities(server.getSession(), client.getSession(), km,
            "client");

        /* Empty list clears names set earlier, without choosing an alias */
        calls[0] = 0;
        client = ctx.createSSLEngine();
        client.setUseClientMode(true);
        client.setSSLParameters(params);
        params.setServerNames(new ArrayList<SNIServerName>());
        client.setSSLParameters(params);
        assertEquals(0, calls[0]);
        client.beginHandshake();
        assertLocalIdentity(client.getSession(), km, null);
    }

    @Test
    public void testLocalIdentityKeptOnHandshakeRetry() throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled());

        ForcedAliasKeyManager km = forcedAliasKm();
        SSLContext ctx = identityCtx(km, null);
        SSLEngine server = ctx.createSSLEngine();
        SSLEngine client = ctx.createSSLEngine("retry", 44444);
        server.setUseClientMode(false);
        client.setUseClientMode(true);

        /* Loads "server", then fails to start handshake */
        server.setEnableSessionCreation(false);
        try {
            server.beginHandshake();
            fail("handshake started with session creation disabled");
        } catch (SSLHandshakeException e) {
            /* expected */
        }

        /* Retry must not choose alias or load key and cert again */
        km.setForcedServerAlias("client");
        server.setEnableSessionCreation(true);
        assertEquals(0,
            tf.testConnection(server, client, null, null, "retry"));
        assertIdentities(server.getSession(),
            client.getSession(), km, null);
    }

    @Test
    public void testUnusableKeyReportedAtHandshake() throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled());

        /* Valid alias and chain, but private key has no encoding */
        ForcedAliasKeyManager km = new ForcedAliasKeyManager(forcedAliasKm()) {
            @Override
            public PrivateKey getPrivateKey(String alias) {
                return new PrivateKey() {
                    @Override
                    public String getAlgorithm() {
                        return "RSA";
                    }

                    @Override
                    public String getFormat() {
                        return "PKCS#8";
                    }

                    @Override
                    public byte[] getEncoded() {
                        return null;
                    }
                };
            }
        };
        SSLContext ctx = identityCtx(km, "client");

        SSLEngine engine = ctx.createSSLEngine();
        engine.setUseClientMode(false);
        assertNotNull(engine.getSession());
        try {
            engine.beginHandshake();
            fail("SSLEngine handshake started with unusable key");
        } catch (SSLException e) {
            assertTrue(e.getCause() instanceof WolfSSLException);
        }

        try (ServerSocket listener = WolfSSLTestFactory.createServerSocket(0);
             SSLSocket sock = (SSLSocket)ctx.getSocketFactory().createSocket(
                InetAddress.getLoopbackAddress(), listener.getLocalPort())) {

            sock.setSoTimeout(10000);
            assertNotNull(sock.getInputStream());
            try {
                sock.startHandshake();
                fail("SSLSocket handshake started with unusable key");
            } catch (SSLException e) {
                assertTrue(e.getCause() instanceof WolfSSLException);
            }
        }
    }

    @Test
    public void testLocalIdentityAfterClientModeSwitch() throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled());

        /* Client side selects its own alias, or none */
        for (String clientAlias : new String[] { "client", null }) {
            ForcedAliasKeyManager km = forcedAliasKm();
            SSLContext ctx = identityCtx(km, clientAlias);
            SSLEngine server = ctx.createSSLEngine();
            SSLEngine client = ctx.createSSLEngine("mode-switch", 44444);

            /* getSession() chooses an alias for the mode set so far */
            server.setUseClientMode(true);
            server.getSession();
            client.setUseClientMode(false);
            client.getSession();

            server.setUseClientMode(false);
            server.setWantClientAuth(true);
            client.setUseClientMode(true);
            assertLocalIdentity(server.getSession(), km, "server");
            assertLocalIdentity(client.getSession(), km, clientAlias);

            assertEquals(0, tf.testConnection(server, client, null,
                null, "switch"));
            assertIdentities(server.getSession(), client.getSession(),
                km, clientAlias);
        }
    }

    @Test
    public void testLocalIdentityAfterClientModeSwitchSocket()
        throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled());

        for (String clientAlias : new String[] { "client", null }) {
            ForcedAliasKeyManager km = forcedAliasKm();
            SSLContext ctx = identityCtx(km, clientAlias);
            ExecutorService es = Executors.newSingleThreadExecutor();

            try (SSLServerSocket ss =
                    WolfSSLTestFactory.createServerSocket(ctx, 0);
                 SSLSocket server = (SSLSocket)ctx.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(),
                        ss.getLocalPort());
                 SSLSocket client = (SSLSocket)ss.accept()) {

                server.setSoTimeout(10000);
                client.setSoTimeout(10000);

                /* Must not load key and cert for the mode set so far */
                server.getInputStream();
                client.getInputStream();

                server.setUseClientMode(false);
                server.setWantClientAuth(true);
                client.setUseClientMode(true);

                Future<Void> f = es.submit(() -> {
                    server.startHandshake();
                    server.getOutputStream().write('A');
                    return null;
                });
                client.startHandshake();
                assertEquals('A', client.getInputStream().read());
                f.get(10, TimeUnit.SECONDS);
                assertIdentities(server.getSession(),
                    client.getSession(), km, clientAlias);
            } finally {
                es.shutdownNow();
            }
        }
    }

    /* Context for both sides, client side selects clientAlias */
    private SSLContext identityCtx(ForcedAliasKeyManager km,
        String clientAlias) throws Exception {

        km.setForcedServerAlias("server");
        km.setForcedClientAlias(clientAlias);
        return tf.createSSLContext("TLS", engineProvider,
            tf.createTrustManager("SunX509", tf.caJKS, engineProvider),
            new KeyManager[] { km });
    }

    /* Each side reports, and sent its peer, the cert for its own alias */
    private static void assertIdentities(SSLSession server,
        SSLSession client, X509KeyManager km, String clientAlias)
        throws Exception {

        assertLocalIdentity(server, km, "server");
        assertLocalIdentity(client, km, clientAlias);
        assertEquals(km.getCertificateChain("server")[0],
            client.getPeerCertificates()[0]);

        if (clientAlias != null) {
            assertEquals(km.getCertificateChain(clientAlias)[0],
                server.getPeerCertificates()[0]);
            return;
        }
        try {
            server.getPeerCertificates();
            fail("client without an alias sent a certificate");
        } catch (SSLPeerUnverifiedException e) {
            /* expected */
        }
    }

    /* SSLEngine connections to one peer: 1 caches a session with "client",
     * 2 offers it to a new server context that can't resume it and selects
     * alias2, 3 resumes session 2 while selecting "client". Sessions 2 and
     * 3 must both report alias2's identity. */
    private void checkDeclinedResumptionEngine(String host, String alias2)
        throws Exception {

        String[] proto = new String[] { "TLSv1.3" };
        ForcedAliasKeyManager serverKm = forcedAliasKm();
        serverKm.setForcedServerAlias("server");
        ForcedAliasKeyManager clientKm = forcedAliasKm();
        CountingTrustManager clientTm = countingTm();
        SSLContext serverCtx = serverCtx(serverKm);
        SSLContext serverCtx2 = serverCtx(serverKm);
        SSLContext clientCtx = clientCtx(clientKm, clientTm);

        clientKm.setForcedClientAlias("client");
        SSLEngine server1 = serverCtx.createSSLEngine();
        server1.setUseClientMode(false);
        SSLEngine client1 = clientCtx.createSSLEngine(host, 33333);
        client1.setUseClientMode(true);
        assertEquals(0,
            tf.testConnection(server1, client1, null, proto, "one"));

        /* A resumed session skips server cert verification */
        clientKm.setForcedClientAlias(alias2);
        int checks = clientTm.serverChecks;
        SSLEngine server2 = serverCtx2.createSSLEngine();
        server2.setUseClientMode(false);
        SSLEngine client2 = clientCtx.createSSLEngine(host, 33333);
        client2.setUseClientMode(true);
        assertEquals(0,
            tf.testConnection(server2, client2, null, proto, "two"));
        assertTrue("second handshake was resumed",
            clientTm.serverChecks > checks);
        assertLocalIdentity(client2.getSession(), clientKm, alias2);

        /* beginHandshake() updates session values mid-handshake */
        clientKm.setForcedClientAlias("client");
        checks = clientTm.serverChecks;
        SSLEngine server3 = serverCtx2.createSSLEngine();
        server3.setUseClientMode(false);
        SSLEngine client3 = clientCtx.createSSLEngine(host, 33333);
        client3.setUseClientMode(true);
        client3.beginHandshake();
        assertEquals(0,
            tf.testConnection(server3, client3, null, proto, "three"));
        assertEquals("third handshake was not resumed", checks,
            clientTm.serverChecks);
        assertLocalIdentity(client3.getSession(), clientKm, alias2);
    }

    /* One SSLSocket handshake on the next accepted connection. The client
     * reads a byte so any session ticket is processed before close. */
    private SSLSession socketConnection(final ServerSocket listener,
        final SSLContext srvCtx, SSLContext cliCtx) throws Exception {

        final int port = listener.getLocalPort();
        ExecutorService es = Executors.newSingleThreadExecutor();
        SSLSession session;

        try {
            Future<Void> srv = es.submit(() -> {
                try (Socket plain = listener.accept();
                    SSLSocket s = (SSLSocket)srvCtx.getSocketFactory()
                        .createSocket(plain, "localhost", port, true)) {
                    s.setUseClientMode(false);
                    s.startHandshake();
                    s.getOutputStream().write('A');
                    s.getOutputStream().flush();
                    s.getInputStream().read();
                }
                return null;
            });

            try (SSLSocket c = (SSLSocket)cliCtx.getSocketFactory()
                    .createSocket("localhost", port)) {
                c.setSoTimeout(10000);
                c.startHandshake();
                assertEquals('A', c.getInputStream().read());
                session = c.getSession();
            }
            srv.get(10, TimeUnit.SECONDS);
        } finally {
            es.shutdownNow();
        }
        return session;
    }

    /* Session reports alias's cert and principal, or none if alias is null */
    private static void assertLocalIdentity(SSLSession session,
        X509KeyManager km, String alias) {

        if (alias == null) {
            assertNull(session.getLocalCertificates());
            assertNull(session.getLocalPrincipal());
            return;
        }
        X509Certificate expected = km.getCertificateChain(alias)[0];
        Certificate[] local = session.getLocalCertificates();
        assertNotNull(local);
        assertEquals(expected, local[0]);
        assertEquals(expected.getSubjectX500Principal(),
            session.getLocalPrincipal());
    }

    private ForcedAliasKeyManager forcedAliasKm() throws Exception {
        KeyManager[] base =
            tf.createKeyManager("SunX509", tf.allJKS, engineProvider);
        return new ForcedAliasKeyManager((X509KeyManager)base[0]);
    }

    private CountingTrustManager countingTm() throws Exception {
        return new CountingTrustManager((X509TrustManager)
            tf.createTrustManager("SunX509", tf.caJKS, engineProvider)[0]);
    }

    private SSLContext serverCtx(ForcedAliasKeyManager km) throws Exception {
        return tf.createSSLContext(
            "TLSv1.3", engineProvider, null, new KeyManager[] { km });
    }

    private SSLContext clientCtx(ForcedAliasKeyManager km,
        CountingTrustManager tm) throws Exception {
        return tf.createSSLContext("TLSv1.3", engineProvider,
            new TrustManager[] { tm }, new KeyManager[] { km });
    }

    /* X509TrustManager wrapper counting server cert checks, which only happen
     * on a full handshake. */
    private static class CountingTrustManager
        extends X509ExtendedTrustManager {

        private final X509TrustManager base;
        private volatile int serverChecks = 0;

        CountingTrustManager(X509TrustManager base) {
            this.base = base;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType)
            throws CertificateException {
            base.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType)
            throws CertificateException {
            serverChecks++;
            base.checkServerTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType,
            Socket socket) throws CertificateException {
            base.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType,
            Socket socket) throws CertificateException {
            serverChecks++;
            base.checkServerTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType,
            SSLEngine engine) throws CertificateException {
            base.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType,
            SSLEngine engine) throws CertificateException {
            serverChecks++;
            base.checkServerTrusted(chain, authType);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return base.getAcceptedIssuers();
        }
    }

    /* X509KeyManager wrapper which lets a test force the client/server alias
     * that a connection presents. Each choose method returns its forced alias
     * (null = select no local cert). cert and key lookups delegate to base. */
    private static class ForcedAliasKeyManager extends X509ExtendedKeyManager {
        private final X509KeyManager base;
        private volatile String forcedServerAlias = null;
        private volatile String forcedClientAlias = null;

        ForcedAliasKeyManager(X509KeyManager base) {
            this.base = base;
        }

        void setForcedServerAlias(String alias) {
            this.forcedServerAlias = alias;
        }

        void setForcedClientAlias(String alias) {
            this.forcedClientAlias = alias;
        }

        @Override
        public String chooseEngineServerAlias(String keyType,
            Principal[] issuers, SSLEngine engine) {
            return this.forcedServerAlias;
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers,
            Socket socket) {
            return this.forcedServerAlias;
        }

        @Override
        public String chooseEngineClientAlias(String[] keyType,
            Principal[] issuers, SSLEngine engine) {
            return this.forcedClientAlias;
        }

        @Override
        public String chooseClientAlias(String[] keyType, Principal[] issuers,
            Socket socket) {
            return this.forcedClientAlias;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return base.getCertificateChain(alias);
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return base.getPrivateKey(alias);
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return base.getServerAliases(keyType, issuers);
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return base.getClientAliases(keyType, issuers);
        }
    }

    @Test
    @SuppressWarnings("removal")
    public void testNullSession()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        SSLSession session;

        SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine client = ctx.createSSLEngine("server", 12345);
        SSLEngine server = ctx.createSSLEngine();
        if (client == null || server == null) {
            fail("failed to create engine");
            return;
        }
        /* get null session since handshake not done */
        session = client.getSession();

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);
        ret = tf.testConnection(server, client, null, null, "Test reuse");
        if (ret != 0) {
            fail("failed to create engine");
        }

        /* session stored before handshake should still be null */
        if (session.getId() == null) {
            fail("failed to get ID");
        }

        if (session.getId().length != 0) {
            fail("ID longer than expected");
        }

        try {
            session.getPeerCertificates();
            fail("Unexpected peer certificates found");
        } catch (SSLPeerUnverifiedException e) {
            /* expected to fail with unverified exception */
        }

        if (!session.getCipherSuite().equals("SSL_NULL_WITH_NULL_NULL")) {
            fail("Unexpected cipher suite found");
        }

        if (!session.getProtocol().equals("NONE")) {
            fail("Unexpected protocol found");
        }

        try {
            session.getPeerPrincipal();
            fail("Unexpected peer principal found");
        } catch (SSLPeerUnverifiedException e) {
            /* expected to fail here */
        }

        try {
            session.getPeerCertificateChain();
            fail("Unexpected peer certificate chain found");
        } catch (SSLPeerUnverifiedException e) {
            /* expected to fail here */
        }
    }


    @Test
    public void testBinding()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        String[] values;
        listner bound  = new listner();
        listner bound2 = new listner();

        SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine client = ctx.createSSLEngine("server", 12345);
        SSLEngine server = ctx.createSSLEngine();
        if (client == null || server == null) {
            fail("failed to create engine");
            return;
        }
        SSLSession session = client.getSession();
        session.putValue("testing", bound);
        bound.setInvalid();

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);
        ret = tf.testConnection(server, client, null, null, "Test reuse");
        if (ret != 0) {
            fail("failed to create engine");
        }

        /* override null session set before handshake */
        session = client.getSession();
        session.putValue("testing", bound);
        if (!bound.checkID(session.getId())) {
            fail("test of ID failed");
        }

        if (!bound.checkPeer("server", 12345)) {
            fail("test of port and host fail");

        }

        try {
            if (session.getPeerCertificates() != null) {
                Certificate[] certs = session.getPeerCertificates();

                if (certs.length != 1) {
                    fail("unexpected number of peer certs found");
                }

                if (!certs[0].getType().equals("X.509")) {
                    fail("unexpected cert type found");
                }

                /* Check that Certificate[] returned from getPeerCertificates()
                 * is actually of subclass type X509Certificate[]. If not and
                 * we try to cast back to it, we should get a
                 * ClassCastException */
                try {
                    X509Certificate[] xCerts = (X509Certificate[])certs;
                    assertNotNull(xCerts);
                } catch (ClassCastException e) {
                    fail("getPeerCertificates() did not return array of type " +
                         "X509Certificate[]");
                }
            }
        } catch (SSLPeerUnverifiedException e) {
            fail("failed to get peer certificate");
        }

        if (!bound.checkCipher(server.getSession().getCipherSuite())) {
            fail("unexpected cipher suite");
        }

        session.removeValue("testing");
        if (bound.isBound) {
            fail("bound when should not be");
        }
        session.putValue("testing", bound);
        if (!bound.isBound) {
            fail("not bound when should be");
        }
        session.putValue("testing", bound2);
        if (!bound2.isBound || bound.isBound) {
            fail("override failed");
        }

        if (!bound2.checkPeer("server", 12345)) {
            fail("test of port and host fail");
        }

        if (!session.getValue("testing").equals(bound2)) {
            fail("failed to get value");
        }

        if (session.getValue("bad") != null) {
            fail("able to get bogus value");
        }

        session.putValue("testing 2", bound);
        values = session.getValueNames();
        if (values.length != 2) {
            fail("unexpected number of values");
        }

        if (!values[0].equals("testing 2") || !values[1].equals("testing")) {
            fail("unexpected value names");
        }

        try {
            session.removeValue("bad");
        } catch (IllegalArgumentException ex) {
            fail("could not remove a bogus value");
        }

        try {
            session.removeValue(null);
            fail("null sanity check failed");
        } catch (IllegalArgumentException ex) {
            /* expected to throw exception */
        }

        if (!server.getSession().getProtocol().equals(
                client.getSession().getProtocol())) {
            fail("protocols do not match");
        }
    }

    /**
     * Test that SSLSession.getPeerCertificates() returns the full cert chain
     * sent by the peer, peer cert first, matching expected JSSE behavior.
     */
    @Test
    @SuppressWarnings("removal")
    public void testGetPeerCertificatesReturnsFullChain()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        byte[][] derChain;
        SSLContext ctxClient;
        SSLContext ctxServer;
        SSLEngine client;
        SSLEngine server;
        Certificate[] expectedCerts;
        KeyStore serverStore;
        KeyStore clientStore;
        javax.security.cert.X509Certificate[] oldPeerCerts;

        /* Server key store holds server cert followed by the CA signer,
         * both are sent to the client during the handshake */
        serverStore = KeyStore.getInstance(tf.keyStoreType);
        try (FileInputStream stream = new FileInputStream(tf.serverRSAJKS)) {
            serverStore.load(stream, WolfSSLTestFactory.jksPass);
        }
        expectedCerts = serverStore.getCertificateChain("server-rsa");
        assertNotNull(expectedCerts);

        /* Sanity check that the test key store still holds a chain, if it
         * only has the peer cert this test can not detect a regression */
        Assume.assumeTrue(expectedCerts.length > 1);

        Assume.assumeTrue(WolfSSL.sessionCertsEnabled());

        ctxClient = tf.createSSLContext("TLS", engineProvider,
            tf.createTrustManager("SunX509", tf.caServerJKS, engineProvider),
            tf.createKeyManager("SunX509", tf.clientRSAJKS, engineProvider));
        ctxServer = tf.createSSLContext("TLS", engineProvider,
            tf.createTrustManager("SunX509", tf.caClientJKS, engineProvider),
            tf.createKeyManager("SunX509", tf.serverRSAJKS, engineProvider));

        client = ctxClient.createSSLEngine("wolfSSL client test", 11111);
        server = ctxServer.createSSLEngine();

        client.setUseClientMode(true);
        server.setUseClientMode(false);
        /* Client auth on to cover server side. client-rsa.jks has one self
         * signed cert, so that leg checks the leaf only. */
        server.setNeedClientAuth(true);

        ret = tf.testConnection(server, client, null, null,
            "Test peer cert chain");
        if (ret != 0) {
            fail("failed to connect");
        }

        checkPeerChain(client.getSession().getPeerCertificates(),
            expectedCerts, "client side");

        /* Deprecated getPeerCertificateChain() reports the same chain */
        oldPeerCerts = client.getSession().getPeerCertificateChain();
        assertNotNull(oldPeerCerts);
        derChain = new byte[oldPeerCerts.length][];
        try {
            for (int i = 0; i < oldPeerCerts.length; i++) {
                derChain[i] = oldPeerCerts[i].getEncoded();
            }
        } catch (javax.security.cert.CertificateEncodingException e) {
            fail("failed to get encoding of peer certificate: " + e);
        } finally {
            freeX509XCerts(oldPeerCerts);
        }
        checkPeerChainDER(derChain, expectedCerts,
            "client side deprecated API");

        /* Server side sees the client's chain from the same code path */
        clientStore = KeyStore.getInstance(tf.keyStoreType);
        try (FileInputStream stream =
                new FileInputStream(tf.clientRSAJKS)) {
            clientStore.load(stream, WolfSSLTestFactory.jksPass);
        }
        expectedCerts = clientStore.getCertificateChain("client-rsa");
        assertNotNull(expectedCerts);

        checkPeerChain(server.getSession().getPeerCertificates(),
            expectedCerts, "server side");
    }

    /**
     * Test that a resumed session still reports the certificates from the
     * handshake that created it. No Certificate message is received on a
     * resumed connection, so wolfJSSE serves them from the certs cached during
     * the original handshake.
     */
    @Test
    public void testGetPeerCertificatesOnResumedSession()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        SSLContext ctx;
        SSLEngine client;
        SSLEngine server;
        Certificate[] firstCerts;
        Certificate[] resumedCerts;
        byte[] firstId;

        /* Make sure session cache is not disabled for resume test */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        try {

            ctx = tf.createSSLContext("TLS", engineProvider);

            client = ctx.createSSLEngine("wolfSSL peer chain test", 11111);
            server = ctx.createSSLEngine();
            client.setUseClientMode(true);
            server.setUseClientMode(false);
            server.setNeedClientAuth(false);

            ret = tf.testConnection(server, client, null, null,
                "Test resume 1");
            if (ret != 0) {
                fail("failed to connect");
            }

            try {
                firstCerts = client.getSession().getPeerCertificates();
            } catch (SSLPeerUnverifiedException e) {
                fail("failed to get peer certificates: " + e);
                return;
            }
            assertNotNull(firstCerts);
            firstId = client.getSession().getId();

            /* Second connection off the same context, resumes the session */
            client = ctx.createSSLEngine("wolfSSL peer chain test", 11111);
            server = ctx.createSSLEngine();
            client.setUseClientMode(true);
            server.setUseClientMode(false);
            server.setNeedClientAuth(false);

            ret = tf.testConnection(server, client, null, null,
                "Test resume 2");
            if (ret != 0) {
                fail("failed to connect for resumption");
            }

            try {
                resumedCerts = client.getSession().getPeerCertificates();
            } catch (SSLPeerUnverifiedException e) {
                fail("failed to get resumed peer certificates: " + e);
                return;
            }

            /* Matching session IDs confirm the session resumed */
            assertArrayEquals("second connection did not resume the session",
                firstId, client.getSession().getId());

            assertNotNull(resumedCerts);
            assertEquals("resumed session peer chain length changed",
                firstCerts.length, resumedCerts.length);

            for (int i = 0; i < firstCerts.length; i++) {
                assertArrayEquals("resumed session cert mismatch at index " + i,
                    firstCerts[i].getEncoded(), resumedCerts[i].getEncoded());
            }

        } finally {
            if (originalProp != null && !originalProp.isEmpty()) {
                Security.setProperty(
                    "wolfjsse.clientSessionCache.disabled", originalProp);
            }
        }
    }

    /**
     * An invalidated session must not be resumed. Establish a session, mark
     * it invalid, then reconnect and verify a new session (different ID) is
     * negotiated instead of resuming the invalidated one.
     */
    @Test
    public void testInvalidatedSessionNotResumed()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        SSLContext ctx;
        SSLEngine client;
        SSLEngine server;
        byte[] firstId;
        byte[] secondId;

        /* Make sure session cache is not disabled for this test */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        try {
            ctx = tf.createSSLContext("TLS", engineProvider);

            client = ctx.createSSLEngine("wolfSSL invalidate test", 11111);
            server = ctx.createSSLEngine();
            client.setUseClientMode(true);
            server.setUseClientMode(false);
            server.setNeedClientAuth(false);

            ret = tf.testConnection(server, client, null, null,
                "Test invalidate 1");
            if (ret != 0) {
                fail("failed to connect");
            }

            firstId = client.getSession().getId();
            assertNotNull(firstId);
            assertFalse("empty session ID", firstId.length == 0);

            /* Invalidate the cached session before reconnecting */
            client.getSession().invalidate();

            client = ctx.createSSLEngine("wolfSSL invalidate test", 11111);
            server = ctx.createSSLEngine();
            client.setUseClientMode(true);
            server.setUseClientMode(false);
            server.setNeedClientAuth(false);

            ret = tf.testConnection(server, client, null, null,
                "Test invalidate 2");
            if (ret != 0) {
                fail("failed to connect second time");
            }

            secondId = client.getSession().getId();
            assertNotNull(secondId);

            /* Invalidated session must not resume, so the new session must
             * have a different ID. */
            assertFalse("invalidated session was resumed",
                Arrays.equals(firstId, secondId));

        } finally {
            if (originalProp != null && !originalProp.isEmpty()) {
                Security.setProperty(
                    "wolfjsse.clientSessionCache.disabled", originalProp);
            }
        }
    }

    /**
     * Verify peer certs match the expected chain.
     */
    private void checkPeerChain(Certificate[] peerCerts,
        Certificate[] expectedCerts, String desc)
        throws CertificateException {

        byte[][] derChain;

        assertNotNull(peerCerts);

        derChain = new byte[peerCerts.length][];
        for (int i = 0; i < peerCerts.length; i++) {
            derChain[i] = peerCerts[i].getEncoded();
        }

        checkPeerChainDER(derChain, expectedCerts, desc);
    }

    /**
     * Verify DER encoded peer certs match the expected chain. Only the peer
     * cert is available when native wolfSSL has not been compiled with
     * SESSION_CERTS.
     */
    private void checkPeerChainDER(byte[][] derChain,
        Certificate[] expectedCerts, String desc)
        throws CertificateException {

        assertNotNull(derChain);
        assertEquals(desc + ": unexpected peer chain length",
            expectedCerts.length, derChain.length);

        for (int i = 0; i < expectedCerts.length; i++) {
            assertArrayEquals(desc + ": cert mismatch at index " + i,
                expectedCerts[i].getEncoded(), derChain[i]);
        }
    }

    /**
     * Test that SSLSession.getPeerCertificates() reports the peer cert at
     * index zero when the peer cert is large.
     *
     * Native wolfSSL skips certs of MAX_X509_SIZE or larger when storing the
     * peer chain. The peer's own cert is skipped the same way, which would
     * otherwise leave the issuing CA at index zero and make both
     * getPeerCertificates()[0] and getPeerPrincipal() report the CA.
     *
     * The generated leaf clears the 2048 byte MAX_X509_SIZE default, so the
     * skip is exercised on default native wolfSSL builds. Builds raising
     * MAX_X509_SIZE, for example those enabling ML-DSA (8192), store the leaf
     * normally and exercise the ordinary path, since native wolfSSL cannot
     * generate a cert larger than WC_MAX_X509_GEN (4096 bytes).
     */
    @Test
    @SuppressWarnings("removal")
    public void testGetPeerCertificatesLargePeerCert()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException,
               WolfSSLException, WolfSSLJNIException {

        int ret;
        KeyStore[] stores;
        X509Certificate leafCert;
        SSLContext ctxClient;
        SSLContext ctxServer;
        SSLEngine client;
        SSLEngine server;
        SSLSession session;
        Certificate[] peerCerts;

        Assume.assumeFalse(WolfSSLTestFactory.isAndroid());
        /* Without SESSION_CERTS no chain stored, skip test */
        Assume.assumeTrue(WolfSSL.sessionCertsEnabled());

        stores = tf.generateLargeLeafChain();
        leafCert = (X509Certificate)stores[0].getCertificateChain(
            WolfSSLTestFactory.largeLeafAlias)[0];

        /* Sanity check the leaf really is over the MAX_X509_SIZE default,
         * otherwise this duplicates the normal peer chain test */
        if (leafCert.getEncoded().length <= 2048) {
            fail("generated leaf certificate too small to test large peer " +
                 "certificate handling, size " +
                 leafCert.getEncoded().length);
        }

        ctxServer = tf.createSSLContext("TLS", engineProvider,
            tf.createTrustManager("SunX509", stores[1], engineProvider),
            tf.createKeyManager("SunX509", stores[0], engineProvider));
        /* No client key material, NoDefaults avoids both the test factory
         * default and the WolfSSLAuthStore default substitution */
        ctxClient = tf.createSSLContextNoDefaults("TLS", engineProvider,
            tf.createTrustManager("SunX509", stores[1], engineProvider), null);

        client = ctxClient.createSSLEngine("large.example.com", 11111);
        server = ctxServer.createSSLEngine();

        client.setUseClientMode(true);
        server.setUseClientMode(false);
        server.setNeedClientAuth(false);

        ret = tf.testConnection(server, client, null, null,
            "Test large peer cert");
        if (ret != 0) {
            fail("failed to connect with large peer certificate");
        }

        session = client.getSession();

        try {
            peerCerts = session.getPeerCertificates();
        } catch (SSLPeerUnverifiedException e) {
            fail("failed to get peer certificates: " + e);
            return;
        }

        assertNotNull(peerCerts);
        /* [leaf, CA] whether or not native skipped the leaf, so a silent
         * fall back to the peer cert alone shows up here */
        assertEquals("unexpected peer chain length", 2, peerCerts.length);

        /* Peer cert must be first */
        assertArrayEquals("peer cert at index 0 was not the peer's own cert",
            leafCert.getEncoded(), peerCerts[0].getEncoded());

        /* getPeerPrincipal() re-reads index zero */
        try {
            assertEquals("getPeerPrincipal() did not match peer cert subject",
                leafCert.getSubjectX500Principal(), session.getPeerPrincipal());
        } catch (SSLPeerUnverifiedException e) {
            fail("failed to get peer principal: " + e);
        }

        /* Deprecated API reports the same peer cert */
        javax.security.cert.X509Certificate[] oldCerts = null;
        try {
            oldCerts = session.getPeerCertificateChain();
            assertNotNull(oldCerts);
            assertArrayEquals("deprecated API peer cert at index 0 was not " +
                "the peer's own cert", leafCert.getEncoded(),
                oldCerts[0].getEncoded());
        } catch (SSLPeerUnverifiedException |
                 javax.security.cert.CertificateEncodingException e) {
            fail("failed to get peer certificate chain: " + e);
        } finally {
            freeX509XCerts(oldCerts);
        }
    }

    /**
     * Free native memory held by WolfSSLX509X certs from the deprecated
     * getPeerCertificateChain(), rather than waiting on the finalizer.
     */
    @SuppressWarnings("removal")
    private void freeX509XCerts(javax.security.cert.X509Certificate[] certs) {

        if (certs == null) {
            return;
        }

        for (int i = 0; i < certs.length; i++) {
            if (certs[i] instanceof WolfSSLX509X) {
                ((WolfSSLX509X)certs[i]).free();
            }
        }
    }

    @Test
    public void testSessionContext()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        SSLSession session;
        SSLSessionContext context;

        SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine client = ctx.createSSLEngine("server", 12345);
        SSLEngine server = ctx.createSSLEngine();
        if (client == null || server == null) {
            fail("failed to create engine");
            return;
        }

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);
        ret = tf.testConnection(server, client, null, null, "Test reuse");
        if (ret != 0) {
            fail("failed to create engine");
        }
        session = client.getSession();
        context = session.getSessionContext();

        if (!session.getProtocol().equals("TLSv1.3")) {
            /* TLSv1.3 uses session tickets */
            context.setSessionTimeout(100);
            if (context.getSessionTimeout() != 100) {
                fail("failed to set session timeout");
            }
        }

        /* @TODO difference in cache size for SunJSSE vs wolfJSSE  0 vs 33 */
        context.getSessionCacheSize();

        /* @TODO additional tests around setting session cache size */
        context.setSessionCacheSize(2);
    }

    @Test
    public void testSessionCacheSizeZeroKeepsSessions()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        /* Make sure the client session cache is not disabled */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        try {
            SSLContext ctx = tf.createSSLContext("TLS", engineProvider);

            /* Zero cache size means unlimited, per SSLSessionContext */
            SSLSessionContext cctx = ctx.getClientSessionContext();
            cctx.setSessionCacheSize(0);

            SSLEngine client = ctx.createSSLEngine("server", 12345);
            SSLEngine server = ctx.createSSLEngine();
            if (client == null || server == null) {
                fail("failed to create engine");
                return;
            }

            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);
            if (tf.testConnection(server, client, null, null,
                    "cache size zero") != 0) {
                fail("failed to connect");
            }

            assertTrue(cctx.getIds().hasMoreElements());
            /* Hold engine so its session is not GC-invalidated above */
            assertNotNull(client);
        } finally {
            if (originalProp != null && !originalProp.isEmpty()) {
                Security.setProperty(
                    "wolfjsse.clientSessionCache.disabled", originalProp);
            }
        }
    }

    private static int countSessionIds(SSLSessionContext context) {
        int count = 0;
        Enumeration<byte[]> ids = context.getIds();
        while (ids.hasMoreElements()) {
            ids.nextElement();
            count++;
        }
        return count;
    }

    @Test
    public void testResizeCacheKeepsExistingSessions()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        /* Make sure the client session cache is not disabled */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        try {
            SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
            SSLSessionContext cctx = ctx.getClientSessionContext();

            /* Hold engines so cached sessions are not GC-invalidated before
             * the count is checked */
            SSLEngine[] clients = new SSLEngine[2];

            /* Cache two client sessions to distinct peers */
            for (int i = 0; i < clients.length; i++) {
                SSLEngine client =
                    ctx.createSSLEngine("server" + i, 11111 + i);
                SSLEngine server = ctx.createSSLEngine();
                if (client == null || server == null) {
                    fail("failed to create engine");
                    return;
                }

                server.setUseClientMode(false);
                server.setNeedClientAuth(false);
                client.setUseClientMode(true);
                if (tf.testConnection(server, client, null, null,
                        "resize keep") != 0) {
                    fail("failed to connect");
                }
                clients[i] = client;
            }

            int before = countSessionIds(cctx);
            assertTrue(before >= 2);

            /* Shrinking the cache must not drop already-cached sessions */
            cctx.setSessionCacheSize(1);

            assertEquals(before, countSessionIds(cctx));
            assertNotNull(clients[clients.length - 1]);
        } finally {
            if (originalProp != null && !originalProp.isEmpty()) {
                Security.setProperty(
                    "wolfjsse.clientSessionCache.disabled", originalProp);
            }
        }
    }

    @Test
    public void testSessionCacheEvictsOldestBeyondLimit()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        /* Make sure the client session cache is not disabled */
        String originalProp = Security.getProperty(
            "wolfjsse.clientSessionCache.disabled");
        Security.setProperty("wolfjsse.clientSessionCache.disabled", "false");

        try {
            SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
            SSLSessionContext cctx = ctx.getClientSessionContext();
            cctx.setSessionCacheSize(2);

            /* Hold engines so cached sessions are not GC-invalidated before
             * the count is checked */
            SSLEngine[] clients = new SSLEngine[4];

            /* Caching more sessions than the limit must evict the oldest */
            for (int i = 0; i < clients.length; i++) {
                SSLEngine client =
                    ctx.createSSLEngine("server" + i, 11111 + i);
                SSLEngine server = ctx.createSSLEngine();
                if (client == null || server == null) {
                    fail("failed to create engine");
                    return;
                }

                server.setUseClientMode(false);
                server.setNeedClientAuth(false);
                client.setUseClientMode(true);
                if (tf.testConnection(server, client, null, null,
                        "cache evict") != 0) {
                    fail("failed to connect");
                }
                clients[i] = client;
            }

            int cached = countSessionIds(cctx);
            assertTrue("cache must be capped at the limit", cached <= 2);
            assertTrue("sessions should still be cached", cached >= 1);
            assertNotNull(clients[clients.length - 1]);
        } finally {
            if (originalProp != null && !originalProp.isEmpty()) {
                Security.setProperty(
                    "wolfjsse.clientSessionCache.disabled", originalProp);
            }
        }
    }

    @Test
    public void testGetSessionInSocketConnection() throws Exception {

        String protocol = null;
        SSLContext ctx = null;

        if (WolfSSL.TLSv12Enabled()) {
            protocol = "TLSv1.2";
        } else if (WolfSSL.TLSv11Enabled()) {
            protocol = "TLSv1.1";
        } else if (WolfSSL.TLSv1Enabled()) {
            protocol = "TLSv1.0";
        }

        Assume.assumeNotNull(protocol);

        /* create new CTX */
        ctx = tf.createSSLContext(protocol, engineProvider);

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);

        SSLSocket cs = (SSLSocket)ctx.getSocketFactory().createSocket();
        cs.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),
            ss.getLocalPort()));
        final SSLSocket server = (SSLSocket)ss.accept();
        server.setNeedClientAuth(true);

        ExecutorService es = Executors.newSingleThreadExecutor();
        Future<Void> serverFuture = es.submit(new Callable<Void>() {
            @Override
            public Void call() throws Exception {
                try {
                    testSSLSession(server, false);
                    server.startHandshake();
                    testSSLSession(server, true);

                } catch (SSLException e) {
                    fail();
                }
                return null;
            }
        });

        try {
            testSSLSession(cs, false);
            cs.startHandshake();
            testSSLSession(cs, true);

        } catch (SSLHandshakeException e) {
            fail();
        }

        es.shutdown();
        serverFuture.get();
        testSSLSession(cs, true);
        cs.close();
        testSSLSession(cs, true);
        testSSLSession(server, true);
        server.close();
        testSSLSession(server, true);
        ss.close();
    }

    /* Tests that setting/restricting TLS Signature Schemes with the
     * 'jdk.tls.client.SignatureSchemes' and 'jdk.tls.server.SignatureSchemes'
     * system properties works as expected.
     */
    @Test
    public void testSignatureSchemes()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        String cSigSchemes = "jdk.tls.client.SignatureSchemes";
        String sSigSchemes = "jdk.tls.server.SignatureSchemes";
        String origClient = System.getProperty(cSigSchemes);
        String origServer = System.getProperty(sSigSchemes);

        try {
            /* Case 1: Mismatching schemes - Should Fail */
            /* Client: ECDSA only */
            System.setProperty(cSigSchemes, "ecdsa_secp256r1_sha256");
            /* Server: RSA only */
            System.setProperty(sSigSchemes, "rsa_pkcs1_sha256");

            SSLContext ctx1 = tf.createSSLContext("TLS", engineProvider);
            SSLEngine client = ctx1.createSSLEngine("server", 12345);
            SSLEngine server = ctx1.createSSLEngine();

            if (client == null || server == null) {
                fail("failed to create engine");
                return;
            }

            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);

            /* Handshake should fail due to signature scheme mismatch */
            ret = tf.testConnection(server, client, null, null,
                "Test sig mismatch");

            if (ret == 0) {
                fail("Handshake succeeded with mismatching signature schemes");
            }

            /* Case 2: Matching schemes - Should Pass */
            if (WolfSSL.EccEnabled()) {
                System.setProperty(cSigSchemes, "ecdsa_secp256r1_sha256");
                System.setProperty(sSigSchemes, "ecdsa_secp256r1_sha256");
            }
            else {
                System.setProperty(cSigSchemes, "rsa_pkcs1_sha256");
                System.setProperty(sSigSchemes, "rsa_pkcs1_sha256");
            }

            /* Create new SSLContext to ensure clean state */
            SSLContext ctx2 = tf.createSSLContext("TLS", engineProvider);
            client = ctx2.createSSLEngine("server", 12345);
            server = ctx2.createSSLEngine();

            if (client == null || server == null) {
                fail("failed to create engine");
                return;
            }

            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);

            ret = tf.testConnection(server, client, null, null,
                "Test sig match");
            if (ret != 0) {
                fail("Handshake failed with matching signature schemes");
            }

        } finally {
            /* Restore properties */
            if (origClient != null) {
                System.setProperty(cSigSchemes, origClient);
            } else {
                System.clearProperty(cSigSchemes);
            }

            if (origServer != null) {
                System.setProperty(sSigSchemes, origServer);
            } else {
                System.clearProperty(sSigSchemes);
            }
        }
    }

    /* Tests that signature scheme tokens not supported by the native
     * wolfSSL build are ignored rather than failing the connection,
     * matching the JDK contract that providers ignore unknown signature
     * scheme names. ML-DSA scheme names are accepted by wolfJSSE, but
     * native wolfSSL_set1_sigalgs_list() may not accept them. The
     * handshake must succeed using the remaining classical scheme whether
     * or not native ML-DSA sigalg list support is available.
     */
    @Test
    public void testSignatureSchemesUnsupportedTokenIgnored()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        String cSigSchemes = "jdk.tls.client.SignatureSchemes";
        String sSigSchemes = "jdk.tls.server.SignatureSchemes";
        String origClient = System.getProperty(cSigSchemes);
        String origServer = System.getProperty(sSigSchemes);
        String schemes;

        if (WolfSSL.EccEnabled()) {
            schemes = "mldsa65,ecdsa_secp256r1_sha256";
        }
        else {
            schemes = "mldsa65,rsa_pkcs1_sha256";
        }

        try {
            System.setProperty(cSigSchemes, schemes);
            System.setProperty(sSigSchemes, schemes);

            SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
            SSLEngine client = ctx.createSSLEngine("server", 12345);
            SSLEngine server = ctx.createSSLEngine();

            if (client == null || server == null) {
                fail("failed to create engine");
                return;
            }

            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);

            ret = tf.testConnection(server, client, null, null,
                "Test unsupported scheme ignored");
            if (ret != 0) {
                fail("Handshake failed, unsupported scheme token in " +
                     "SignatureSchemes property should be ignored");
            }

        } finally {
            /* Restore properties */
            if (origClient != null) {
                System.setProperty(cSigSchemes, origClient);
            } else {
                System.clearProperty(cSigSchemes);
            }

            if (origServer != null) {
                System.setProperty(sSigSchemes, origServer);
            } else {
                System.clearProperty(sSigSchemes);
            }
        }
    }

    /* Tests that a SignatureSchemes property list containing no usable
     * schemes fails with SSLException during handshake setup, matching
     * SunJSSE behavior when a restriction yields no supported schemes.
     * Uses a scheme name that will never be recognized.
     */
    @Test
    public void testSignatureSchemesAllUnsupportedFailsClosed()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        String cSigSchemes = "jdk.tls.client.SignatureSchemes";
        String sSigSchemes = "jdk.tls.server.SignatureSchemes";
        String origClient = System.getProperty(cSigSchemes);
        String origServer = System.getProperty(sSigSchemes);

        try {
            System.setProperty(cSigSchemes, "bogus_scheme_sha256");
            System.setProperty(sSigSchemes, "bogus_scheme_sha256");

            SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
            SSLEngine client = ctx.createSSLEngine("server", 12345);
            SSLEngine server = ctx.createSSLEngine();

            if (client == null || server == null) {
                fail("failed to create engine");
                return;
            }

            server.setUseClientMode(false);
            server.setNeedClientAuth(false);
            client.setUseClientMode(true);

            ret = tf.testConnection(server, client, null, null,
                "Test all-unsupported schemes");
            if (ret == 0) {
                fail("Handshake succeeded but SignatureSchemes property " +
                     "with no usable schemes should fail connection setup");
            }

        } finally {
            /* Restore properties */
            if (origClient != null) {
                System.setProperty(cSigSchemes, origClient);
            } else {
                System.clearProperty(cSigSchemes);
            }

            if (origServer != null) {
                System.setProperty(sSigSchemes, origServer);
            } else {
                System.clearProperty(sSigSchemes);
            }
        }
    }

    /**
     * Test SSLSession.hashCode().
     *
     * Verifies that WolfSSLImplementSSLSession declares its own hashCode()
     * method (not just inherited from Object). Tests hashCode consistency
     * and that different sessions produce different hash codes.
     */
    @Test
    public void testSessionHashCode()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        SSLSession session;

        SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine client = ctx.createSSLEngine("localhost", 12345);
        SSLEngine server = ctx.createSSLEngine();

        if (client == null || server == null) {
            fail("failed to create engine");
            return;
        }

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);

        ret = tf.testConnection(server, client, null, null, "Test hashCode");
        if (ret != 0) {
            fail("failed to create connection");
            return;
        }

        session = client.getSession();
        if (session == null) {
            fail("SSLEngine.getSession() returned null");
            return;
        }

        /* Test that hashCode() method is declared in the session class
         * (not just inherited from Object). */
        try {
            session.getClass().getDeclaredMethod("hashCode", new Class<?>[0]);
        } catch (NoSuchMethodException e) {
            fail("SSLSession class does not declare hashCode() method");
            return;
        }

        /* Test that hashCode() returns consistent value */
        int hash1 = session.hashCode();
        int hash2 = session.hashCode();
        if (hash1 != hash2) {
            fail("SSLSession.hashCode() not consistent: " +
                 hash1 + " != " + hash2);
            return;
        }

        /* Test that different session has different hashCode.
         * Create another connection */
        SSLContext ctx2 = tf.createSSLContext("TLS", engineProvider);
        SSLEngine client2 = ctx2.createSSLEngine("localhost", 54321);
        SSLEngine server2 = ctx2.createSSLEngine();

        server2.setUseClientMode(false);
        server2.setNeedClientAuth(false);
        client2.setUseClientMode(true);

        ret = tf.testConnection(server2, client2, null, null,
            "Test hashCode 2");
        if (ret != 0) {
            fail("failed to create second connection");
            return;
        }

        SSLSession session2 = client2.getSession();
        if (session2 == null) {
            fail("Second SSLEngine.getSession() returned null");
            return;
        }

        /* Test different sessions should have different hashCodes */
        int hash3 = session2.hashCode();
        if (hash1 == hash3) {
            /* Not a hard failure, just a warning since hashCode collisions
             * are technically allowed */
            System.out.println(" (warning: hash collision)");
        }
    }

    @Test
    public void testSessionEquals()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        int ret;
        SSLSession session;

        SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine client = ctx.createSSLEngine("localhost", 12345);
        SSLEngine server = ctx.createSSLEngine();

        if (client == null || server == null) {
            fail("failed to create engine");
            return;
        }

        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);

        ret = tf.testConnection(server, client, null, null, "Test equals");
        if (ret != 0) {
            fail("failed to create connection");
            return;
        }

        session = client.getSession();
        if (session == null) {
            fail("SSLEngine.getSession() returned null");
            return;
        }

        /* Test that equals() method is declared in the session class
         * (not just inherited from Object). */
        try {
            session.getClass().getDeclaredMethod("equals",
                new Class<?>[] { Object.class });
        } catch (NoSuchMethodException e) {
            fail("SSLSession class does not declare equals() method");
            return;
        }

        /* Test reflexivity: session.equals(session) should be true */
        if (!session.equals(session)) {
            fail("SSLSession.equals() reflexivity failed");
            return;
        }

        /* Test null: session.equals(null) should be false */
        if (session.equals(null)) {
            fail("SSLSession.equals(null) should return false");
            return;
        }

        /* Test different type: session.equals(Object) should return false
         * when passed an incompatible type. This is intentional to verify
         * the equals() implementation handles type mismatches correctly. */
        Object differentType = "not a session";
        if (session.equals(differentType)) {
            fail("SSLSession.equals(Object) should return false for " +
                 "incompatible type");
            return;
        }

        /* Test hashCode/equals contract: equal objects must have same hash */
        if (session.equals(session) &&
            session.hashCode() != session.hashCode()) {
            fail("Equal sessions have different hashCodes");
            return;
        }
    }

    @Test
    public void testSessionHashCodeBeforeHandshake()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine engine = ctx.createSSLEngine("localhost", 12345);

        if (engine == null) {
            fail("failed to create engine");
            return;
        }

        engine.setUseClientMode(true);

        /* Get session before handshake - may have null session ID */
        SSLSession session = engine.getSession();
        if (session == null) {
            /* Some implementations return null before handshake */
            return;
        }

        /* Test that hashCode() does not throw even if getId() returns
         * null or empty (session not yet established) */
        try {
            int hash = session.hashCode();
            /* hashCode should work without throwing */
        } catch (Exception e) {
            fail("hashCode() threw exception before handshake: " +
                 e.getMessage());
            return;
        }

        /* Test that equals() does not throw either */
        try {
            boolean eq = session.equals(session);
        } catch (Exception e) {
            fail("equals() threw exception before handshake: " +
                 e.getMessage());
            return;
        }
    }

    /**
     * Test SSLSocket.getSession() and calling methods on the
     * SSLSession retrieved. */
    private void testSSLSession(SSLSocket sock, boolean handshakeDone)
        throws Exception {

        int ret;
        String val;
        Certificate[] certs;
        byte[] id;
        SSLSession session;

        if (sock == null) {
            throw new Exception("SSLSocket was null in testSSLSession");
        }

        session = sock.getSession();
        if (session == null) {
            throw new Exception("SSLSocket.getSession() returned null");
        }

        val = session.getCipherSuite();
        if (val == null || val.isEmpty()) {
            throw new Exception(
                "SSLSession.getCipherSuite() was null or empty");
        }

        val = session.getProtocol();
        if (val == null || val.isEmpty()) {
            throw new Exception(
                "SSLSession.getProtocol() was null or empty");
        }

        val = session.getPeerHost();
        if (handshakeDone && !sock.isClosed() &&
            (val == null || val.isEmpty())) {
            throw new Exception(
                "SSLSession.getPeerHost() was null or empty");
        }

        ret = session.getPeerPort();
        if (ret == 0) {
            throw new Exception("SSLSession.getPeerPort() was 0");
        }

        certs = session.getLocalCertificates();
        if (certs == null || certs.length == 0) {
            throw new Exception(
                "SSLSession.getLocalCertificates() was null or 0 length");
        }

        try {
            certs = session.getPeerCertificates();
            if (handshakeDone && (certs == null || certs.length == 0)) {
                throw new Exception(
                    "SSLSession.getPeerCertificates was null or 0 length");
            }
        } catch (SSLPeerUnverifiedException e) {
            if (handshakeDone && !sock.isClosed()) {
                throw new Exception(
                    "SSLSession.getPeerCertificates threw " +
                    "SSLPeerUnverifiedException when handshake was done: " + e);
            }
        }

        id = session.getId();
        if (!sock.isClosed() && (id == null || id.length == 0)) {
            throw new Exception("SSLSession.getId() was null or 0 length");
        }

        if (!sock.isClosed() && !session.isValid()) {
            throw new Exception("SSLSession.isValid() is false");
        }

        ret = session.getPacketBufferSize();
        if (ret == 0) {
            throw new Exception("SSLSession.getPacketBufferSize() is 0");
        }

        ret = session.getApplicationBufferSize();
        if (ret == 0) {
            throw new Exception("SSLSession.getApplicationBufferSize() is 0");
        }
    }

    @Test
    public void testCopyConstructorPreservesSNIServerNames()
        throws NoSuchAlgorithmException, KeyManagementException,
               KeyStoreException, CertificateException, IOException,
               NoSuchProviderException, UnrecoverableKeyException {

        SSLContext ctx = tf.createSSLContext("TLS", engineProvider);
        SSLEngine engine = ctx.createSSLEngine("localhost", 12345);
        if (engine == null) {
            fail("failed to create engine");
        }
        engine.setUseClientMode(true);

        /* setSSLParameters() stores server names in the engine session */
        SSLParameters params = engine.getSSLParameters();
        params.setServerNames(Arrays.asList(new SNIHostName("localhost")));
        engine.setSSLParameters(params);

        WolfSSLImplementSSLSession orig =
            (WolfSSLImplementSSLSession)engine.getSession();
        assertNotNull(orig);
        List<SNIServerName> names = orig.getSNIServerNames();
        assertNotNull(names);
        assertEquals(1, names.size());

        WolfSSLImplementSSLSession copy = new WolfSSLImplementSSLSession(orig);
        assertEquals(names, copy.getSNIServerNames());
    }


    private class listner implements SSLSessionBindingListener {
        private SSLSession ses;
        private boolean isBound = false;

        /**
         * Used to test if the right session was passed in
         * @param in ID to compare to local ID
         * @return true on success
         */
        protected boolean checkID(byte[] in) {
            int i;
            byte id[] = ses.getId();

            if (id.length != in.length) {
                return false;
            }

            for (i = 0; i < id.length; i++) {
                if (id[i] != in[i])
                    return false;
            }
            return true;
        }

        /**
         * Used to test host and port
         * @param host host to compare
         * @param port port to compare
         * @return true on success
         */
        protected boolean checkPeer(String host, int port) {
            if (!ses.getPeerHost().equals(host) || ses.getPeerPort() != port)
                return false;
            return true;
        }

        protected void setInvalid() {
            ses.invalidate();
        }

        protected boolean checkCipher(String in) {
            return in.equals(ses.getCipherSuite());
        }

        @Override
        public void valueBound(SSLSessionBindingEvent event) {
            ses = event.getSession();
            isBound = true;
       }

        @Override
        public void valueUnbound(SSLSessionBindingEvent event) {
            isBound = false;
        }
    }
}

