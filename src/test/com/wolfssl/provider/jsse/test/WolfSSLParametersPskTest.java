/* WolfSSLParametersPskTest.java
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
import com.wolfssl.WolfSSLSession;
import com.wolfssl.WolfSSLPskClientCallback;
import com.wolfssl.WolfSSLPskServerCallback;
import com.wolfssl.provider.jsse.WolfSSLProvider;
import com.wolfssl.provider.jsse.WolfSSLParameters;
import com.wolfssl.test.TimedTestWatcher;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;

import java.nio.ByteBuffer;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TestRule;
import org.junit.rules.Timeout;

/**
 * Tests for PSK support via WolfSSLParameters.
 *
 * @author wolfSSL
 */
public class WolfSSLParametersPskTest {

    @Rule
    public TestRule testWatcher = TimedTestWatcher.create();

    private static final String engineProvider = "wolfJSSE";
    private static String pskCipher = null;

    @Rule
    public Timeout globalTimeout = new Timeout(60, TimeUnit.SECONDS);

    private static WolfSSLPskClientCallback testClientCb =
        new WolfSSLPskClientCallback() {
            public long pskClientCallback(WolfSSLSession ssl, String hint,
                StringBuffer identity, long idMaxLen, byte[] key,
                long keyMaxLen) {

                String id = "Client_identity";
                if (id.length() > idMaxLen ||
                    keyMaxLen < 4) {
                    return 0;
                }
                identity.append(id);
                key[0] = 26;
                key[1] = 43;
                key[2] = 60;
                key[3] = 77;
                return 4;
            }
        };

    private static WolfSSLPskServerCallback testServerCb =
        new WolfSSLPskServerCallback() {
            public long pskServerCallback(WolfSSLSession ssl, String identity,
                byte[] key, long keyMaxLen) {

                if (!"Client_identity".equals(identity)) {
                    return 0;
                }
                if (keyMaxLen < 4) {
                    return 0;
                }
                key[0] = 26;
                key[1] = 43;
                key[2] = 60;
                key[3] = 77;
                return 4;
            }
        };

    @BeforeClass
    public static void testSetup() throws WolfSSLException {

        System.out.println("WolfSSLParametersPskTest Class");

        /* Install wolfJSSE provider */
        Security.insertProviderAt(new WolfSSLProvider(), 1);
        Provider p = Security.getProvider(engineProvider);
        assertNotNull(p);

        /* Skip all tests if PSK not compiled in */
        Assume.assumeTrue("PSK not enabled, skipping PSK tests",
            WolfSSL.isEnabledPSK() == 1);

        /* Find an available PSK cipher suite, preferring ephemeral
         * (ECDHE > DHE) over static PSK */
        try {
            String ecdhe = null;
            String dhe = null;
            String plain = null;
            String[] suites = null;

            SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
            ctx.init(null, null, null);
            suites = ctx.createSSLEngine().getSupportedCipherSuites();

            for (String s : suites) {
                if (s.startsWith("TLS_ECDHE_PSK_WITH_")) {
                    if (ecdhe == null || s.contains("GCM")) {
                        ecdhe = s;
                    }
                }
                else if (s.startsWith("TLS_DHE_PSK_WITH_")) {
                    if (dhe == null || s.contains("GCM")) {
                        dhe = s;
                    }
                }
                else if (s.startsWith("TLS_PSK_WITH_")) {
                    if (plain == null) {
                        plain = s;
                    }
                }
            }
            if (ecdhe != null) {
                pskCipher = ecdhe;
            }
            else if (dhe != null) {
                pskCipher = dhe;
            }
            else {
                pskCipher = plain;
            }

        } catch (Exception e) {
            /* ignore */
        }

        Assume.assumeTrue("No PSK cipher suite available", pskCipher != null);
    }

    @Test
    public void testExtendsSSLParameters() {
        WolfSSLParameters wp = new WolfSSLParameters();
        assertTrue(wp instanceof SSLParameters);
    }

    @Test
    public void testGetSetPskClientCb() {
        WolfSSLParameters wp = new WolfSSLParameters();
        assertNull(wp.getPskClientCb());

        wp.setPskClientCb(testClientCb);
        assertEquals(testClientCb, wp.getPskClientCb());

        wp.setPskClientCb(null);
        assertNull(wp.getPskClientCb());
    }

    @Test
    public void testGetSetPskServerCb() {
        WolfSSLParameters wp = new WolfSSLParameters();
        assertNull(wp.getPskServerCb());

        wp.setPskServerCb(testServerCb);
        assertEquals(testServerCb, wp.getPskServerCb());

        wp.setPskServerCb(null);
        assertNull(wp.getPskServerCb());
    }

    @Test
    public void testGetSetPskIdentityHint() {
        WolfSSLParameters wp = new WolfSSLParameters();
        assertNull(wp.getPskIdentityHint());

        wp.setPskIdentityHint("test_hint");
        assertEquals("test_hint", wp.getPskIdentityHint());

        wp.setPskIdentityHint(null);
        assertNull(wp.getPskIdentityHint());
    }

    @Test
    public void testGetSetKeepArrays() {
        WolfSSLParameters wp = new WolfSSLParameters();
        assertFalse(wp.getKeepArrays());

        wp.setKeepArrays(true);
        assertTrue(wp.getKeepArrays());

        wp.setKeepArrays(false);
        assertFalse(wp.getKeepArrays());
    }

    @Test
    public void testUseCipherSuitesOrderDefault() {
        WolfSSLParameters wp = new WolfSSLParameters();
        assertTrue("useCipherSuitesOrder should default to true",
            wp.getUseCipherSuitesOrder());
    }

    @Test
    public void testUseCipherSuitesOrderGetSet() {
        WolfSSLParameters wp = new WolfSSLParameters();

        wp.setUseCipherSuitesOrder(false);
        assertFalse(wp.getUseCipherSuitesOrder());

        wp.setUseCipherSuitesOrder(true);
        assertTrue(wp.getUseCipherSuitesOrder());
    }

    @Test
    public void testPskFieldsNotLeakedViaGetSSLParameters()
        throws Exception {

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);
        SSLEngine engine = ctx.createSSLEngine();

        /* getSSLParameters() returns a standard SSLParameters, PSK fields
         * should not leak through */
        SSLParameters sp = engine.getSSLParameters();
        assertNotNull(sp);
        if (sp instanceof WolfSSLParameters) {
            WolfSSLParameters wp = (WolfSSLParameters)sp;
            assertNull(wp.getPskClientCb());
            assertNull(wp.getPskServerCb());
            assertNull(wp.getPskIdentityHint());
            assertFalse(wp.getKeepArrays());
        }
    }

    @Test
    public void testPskClearedOnPlainSSLParamsImport()
        throws Exception {

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);

        SSLEngine serverEngine = ctx.createSSLEngine();
        serverEngine.setUseClientMode(false);

        /* Set WolfSSLParameters with PSK callbacks on server */
        WolfSSLParameters serverParams = new WolfSSLParameters();
        serverParams.setPskServerCb(testServerCb);
        serverParams.setPskIdentityHint("wolfssl hint");
        serverParams.setCipherSuites(new String[] {pskCipher});
        serverEngine.setSSLParameters(serverParams);

        /* Overwrite with plain SSLParameters, should clear PSK
         * callbacks but keep PSK cipher suite to force PSK path */
        SSLParameters plainParams = new SSLParameters();
        plainParams.setCipherSuites(new String[] {pskCipher});
        serverEngine.setSSLParameters(plainParams);

        SSLEngine clientEngine = ctx.createSSLEngine("localhost", 0);
        clientEngine.setUseClientMode(true);

        WolfSSLParameters clientParams = new WolfSSLParameters();
        clientParams.setPskClientCb(testClientCb);
        clientParams.setCipherSuites(new String[] {pskCipher});
        clientEngine.setSSLParameters(clientParams);

        /* Handshake should fail because server PSK callback was
         * cleared by the plain SSLParameters import */
        boolean handshakeSucceeded = false;
        try {
            doInMemoryHandshake(clientEngine, serverEngine);
            handshakeSucceeded = true;
        } catch (Exception e) {
            /* Expected: handshake fails without PSK callback */
        } catch (AssertionError e) {
            /* Expected: doInMemoryHandshake loop exhausted */
        }

        assertFalse("PSK handshake should fail after PSK callback cleared by " +
            "plain SSLParameters import", handshakeSucceeded);

        clientEngine.closeOutbound();
        serverEngine.closeOutbound();
    }

    @Test
    public void testPskEngineHandshake() throws Exception {

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);

        SSLEngine serverEngine = ctx.createSSLEngine();
        serverEngine.setUseClientMode(false);

        WolfSSLParameters serverParams = new WolfSSLParameters();
        serverParams.setPskServerCb(testServerCb);
        serverParams.setPskIdentityHint("wolfssl hint");
        serverParams.setCipherSuites(
            new String[]{pskCipher});
        serverEngine.setSSLParameters(serverParams);

        SSLEngine clientEngine = ctx.createSSLEngine("localhost", 0);
        clientEngine.setUseClientMode(true);

        WolfSSLParameters clientParams = new WolfSSLParameters();
        clientParams.setPskClientCb(testClientCb);
        clientParams.setCipherSuites(
            new String[]{pskCipher});
        clientEngine.setSSLParameters(clientParams);

        /* Do in-memory handshake */
        doInMemoryHandshake(clientEngine, serverEngine);

        /* Verify handshake completed */
        assertEquals(HandshakeStatus.NOT_HANDSHAKING,
            clientEngine.getHandshakeStatus());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING,
            serverEngine.getHandshakeStatus());

        clientEngine.closeOutbound();
        serverEngine.closeOutbound();
    }

    /**
     * PSK suites are not enabled by default, but must be used if PSK is set
     * without cipher suites.
     */
    @Test
    public void testPskEngineHandshakeNoCipherSuites() throws Exception {

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);

        SSLEngine serverEngine = ctx.createSSLEngine();
        serverEngine.setUseClientMode(false);
        /* Setting back default suites does not count as choosing suites */
        serverEngine.setSSLParameters(serverEngine.getSSLParameters());
        WolfSSLParameters serverParams = new WolfSSLParameters();
        serverParams.setPskServerCb(testServerCb);
        serverEngine.setSSLParameters(serverParams);

        SSLEngine clientEngine = ctx.createSSLEngine("localhost", 0);
        clientEngine.setUseClientMode(true);
        WolfSSLParameters clientParams = new WolfSSLParameters();
        clientParams.setPskClientCb(testClientCb);
        clientEngine.setSSLParameters(clientParams);

        doInMemoryHandshake(clientEngine, serverEngine);

        assertTrue(clientEngine.getSession().getCipherSuite()
            .contains("PSK"));

        clientEngine.closeOutbound();
        serverEngine.closeOutbound();
    }

    /**
     * Cipher suites set earlier must be kept if PSK is set without any.
     */
    @Test
    public void testPskKeepsEarlierCipherSuites() throws Exception {

        String[] suites = new String[] {pskCipher};
        WolfSSLParameters params = new WolfSSLParameters();
        params.setPskServerCb(testServerCb);

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);

        SSLEngine engine = ctx.createSSLEngine();
        engine.setEnabledCipherSuites(suites);
        engine.setSSLParameters(params);
        assertArrayEquals(suites, engine.getEnabledCipherSuites());

        SSLServerSocket ss = (SSLServerSocket)ctx.getServerSocketFactory()
            .createServerSocket();
        ss.setEnabledCipherSuites(suites);
        ss.setSSLParameters(params);
        assertArrayEquals(suites, ss.getEnabledCipherSuites());
        ss.close();
    }

    /**
     * Default cipher suites must be restored when PSK is cleared.
     */
    @Test
    public void testPskClearedRestoresDefaultCipherSuites() throws Exception {

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);
        SSLEngine engine = ctx.createSSLEngine();
        String[] defaults = engine.getEnabledCipherSuites();

        WolfSSLParameters params = new WolfSSLParameters();
        params.setPskClientCb(testClientCb);
        engine.setSSLParameters(params);
        engine.setSSLParameters(new SSLParameters());
        assertArrayEquals(defaults, engine.getEnabledCipherSuites());
    }

    @Test
    public void testPskEngineHandshakeNoServerHint() throws Exception {

        final String[] recvHint = new String[]{ "__unset__" };

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);

        SSLEngine serverEngine = ctx.createSSLEngine();
        serverEngine.setUseClientMode(false);

        /* Server does not set an identity hint, which is optional */
        WolfSSLParameters serverParams = new WolfSSLParameters();
        serverParams.setPskServerCb(testServerCb);
        serverParams.setCipherSuites(new String[]{pskCipher});
        serverEngine.setSSLParameters(serverParams);

        SSLEngine clientEngine = ctx.createSSLEngine("localhost", 0);
        clientEngine.setUseClientMode(true);

        WolfSSLParameters clientParams = new WolfSSLParameters();
        clientParams.setPskClientCb(new WolfSSLPskClientCallback() {
            public long pskClientCallback(WolfSSLSession ssl, String hint,
                StringBuffer identity, long idMaxLen, byte[] key,
                long keyMaxLen) {

                recvHint[0] = hint;
                return testClientCb.pskClientCallback(ssl, hint, identity,
                    idMaxLen, key, keyMaxLen);
            }
        });
        clientParams.setCipherSuites(new String[]{pskCipher});
        clientEngine.setSSLParameters(clientParams);

        doInMemoryHandshake(clientEngine, serverEngine);

        assertEquals(HandshakeStatus.NOT_HANDSHAKING,
            clientEngine.getHandshakeStatus());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING,
            serverEngine.getHandshakeStatus());

        /* Absent server hint arrives as an empty String, not a failure */
        assertNotNull("PSK client callback did not receive a hint",
            recvHint[0]);
        assertEquals("", recvHint[0]);

        clientEngine.closeOutbound();
        serverEngine.closeOutbound();
    }

    @Test
    public void testPskKeyArrayZeroedAfterCallback() throws Exception {

        final byte[][] cliKey = new byte[1][];
        final byte[][] srvKey = new byte[1][];

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);

        SSLEngine serverEngine = ctx.createSSLEngine();
        serverEngine.setUseClientMode(false);

        /* Callbacks retain the key array they fill */
        WolfSSLParameters serverParams = new WolfSSLParameters();
        serverParams.setPskServerCb(new WolfSSLPskServerCallback() {
            public long pskServerCallback(WolfSSLSession ssl,
                String identity, byte[] key, long keyMaxLen) {

                srvKey[0] = key;
                return testServerCb.pskServerCallback(ssl, identity,
                    key, keyMaxLen);
            }
        });
        serverParams.setCipherSuites(new String[]{pskCipher});
        serverEngine.setSSLParameters(serverParams);

        SSLEngine clientEngine = ctx.createSSLEngine("localhost", 0);
        clientEngine.setUseClientMode(true);

        WolfSSLParameters clientParams = new WolfSSLParameters();
        clientParams.setPskClientCb(new WolfSSLPskClientCallback() {
            public long pskClientCallback(WolfSSLSession ssl, String hint,
                StringBuffer identity, long idMaxLen, byte[] key,
                long keyMaxLen) {

                cliKey[0] = key;
                return testClientCb.pskClientCallback(ssl, hint, identity,
                    idMaxLen, key, keyMaxLen);
            }
        });
        clientParams.setCipherSuites(new String[]{pskCipher});
        clientEngine.setSSLParameters(clientParams);

        doInMemoryHandshake(clientEngine, serverEngine);

        assertEquals(HandshakeStatus.NOT_HANDSHAKING,
            clientEngine.getHandshakeStatus());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING,
            serverEngine.getHandshakeStatus());

        assertNotNull(cliKey[0]);
        assertNotNull(srvKey[0]);
        assertArrayEquals(new byte[cliKey[0].length], cliKey[0]);
        assertArrayEquals(new byte[srvKey[0].length], srvKey[0]);

        clientEngine.closeOutbound();
        serverEngine.closeOutbound();
    }

    @Test
    public void testPskKeyArrayZeroedOnCallbackFailure() throws Exception {

        final byte[][] cliKey = new byte[1][];
        boolean handshakeSucceeded = false;

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);

        SSLEngine serverEngine = ctx.createSSLEngine();
        serverEngine.setUseClientMode(false);

        WolfSSLParameters serverParams = new WolfSSLParameters();
        serverParams.setPskServerCb(testServerCb);
        serverParams.setCipherSuites(new String[]{pskCipher});
        serverEngine.setSSLParameters(serverParams);

        SSLEngine clientEngine = ctx.createSSLEngine("localhost", 0);
        clientEngine.setUseClientMode(true);

        /* Fill the key but return failure */
        WolfSSLParameters clientParams = new WolfSSLParameters();
        clientParams.setPskClientCb(new WolfSSLPskClientCallback() {
            public long pskClientCallback(WolfSSLSession ssl, String hint,
                StringBuffer identity, long idMaxLen, byte[] key,
                long keyMaxLen) {

                cliKey[0] = key;
                testClientCb.pskClientCallback(ssl, hint, identity,
                    idMaxLen, key, keyMaxLen);
                return 0;
            }
        });
        clientParams.setCipherSuites(new String[]{pskCipher});
        clientEngine.setSSLParameters(clientParams);

        try {
            doInMemoryHandshake(clientEngine, serverEngine);
            handshakeSucceeded = true;
        } catch (Exception e) {
            /* Expected: client PSK callback failed */
        } catch (AssertionError e) {
            /* Expected: doInMemoryHandshake loop exhausted */
        }

        assertFalse("PSK handshake should fail when client callback " +
            "returns 0", handshakeSucceeded);
        assertNotNull(cliKey[0]);
        assertArrayEquals(new byte[cliKey[0].length], cliKey[0]);

        clientEngine.closeOutbound();
        serverEngine.closeOutbound();
    }

    @Test
    public void testPskEngineIdentityMaxLength() throws Exception {

        List<String> recvIds = new ArrayList<String>();

        /* TLS 1.3 builds raise idMaxLen past the TLS 1.2 ClientKeyExchange
         * identity limit, so only TLS 1.3 can send an identity that long */
        Assume.assumeTrue(WolfSSL.TLSv13Enabled());

        assertTrue("Identity of idMaxLen bytes rejected",
            pskEngineHandshakeIdentity("a", recvIds));

        /* One byte over idMaxLen, as one extra 'a' or as a two byte last
         * character in idMaxLen characters */
        for (String tail : new String[] { "aa", "\u00e9" }) {
            recvIds.clear();
            assertFalse("Identity over idMaxLen bytes accepted",
                pskEngineHandshakeIdentity(tail, recvIds));
            assertTrue("Server received a truncated identity",
                recvIds.isEmpty());
        }
    }

    /* Run a PSK handshake with a client identity of idMaxLen - 1 'a'
     * characters followed by tail, return true if it completes. The server
     * records each identity received and only accepts the one sent. */
    private boolean pskEngineHandshakeIdentity(final String tail,
        final List<String> recvIds) throws Exception {

        final String[] sentId = new String[1];
        boolean handshakeSucceeded = false;

        SSLContext ctx = SSLContext.getInstance("TLSv1.3", engineProvider);
        ctx.init(null, null, null);

        SSLEngine serverEngine = ctx.createSSLEngine();
        serverEngine.setUseClientMode(false);

        WolfSSLParameters serverParams = new WolfSSLParameters();
        serverParams.setPskServerCb(new WolfSSLPskServerCallback() {
            public long pskServerCallback(WolfSSLSession ssl,
                String identity, byte[] key, long keyMaxLen) {

                recvIds.add(identity);
                if (!identity.equals(sentId[0]) || keyMaxLen < 4) {
                    return 0;
                }
                key[0] = 26;
                key[1] = 43;
                key[2] = 60;
                key[3] = 77;
                return 4;
            }
        });
        serverEngine.setSSLParameters(serverParams);

        SSLEngine clientEngine = ctx.createSSLEngine("localhost", 0);
        clientEngine.setUseClientMode(true);

        WolfSSLParameters clientParams = new WolfSSLParameters();
        clientParams.setPskClientCb(new WolfSSLPskClientCallback() {
            public long pskClientCallback(WolfSSLSession ssl, String hint,
                StringBuffer identity, long idMaxLen, byte[] key,
                long keyMaxLen) {

                char[] id = new char[(int)idMaxLen - 1];
                Arrays.fill(id, 'a');
                sentId[0] = new String(id) + tail;
                identity.append(sentId[0]);
                if (keyMaxLen < 4) {
                    return 0;
                }
                key[0] = 26;
                key[1] = 43;
                key[2] = 60;
                key[3] = 77;
                return 4;
            }
        });
        clientEngine.setSSLParameters(clientParams);

        try {
            doInMemoryHandshake(clientEngine, serverEngine);
            handshakeSucceeded = true;
        } catch (Exception e) {
            /* Handshake failed */
        } catch (AssertionError e) {
            /* doInMemoryHandshake loop exhausted */
        }

        clientEngine.closeOutbound();
        serverEngine.closeOutbound();

        return handshakeSucceeded;
    }

    @Test
    public void testPskEngineKeepArrays() throws Exception {

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);

        SSLEngine serverEngine = ctx.createSSLEngine();
        serverEngine.setUseClientMode(false);

        WolfSSLParameters serverParams = new WolfSSLParameters();
        serverParams.setPskServerCb(testServerCb);
        serverParams.setPskIdentityHint("wolfssl hint");
        serverParams.setKeepArrays(true);
        serverParams.setCipherSuites(new String[]{pskCipher});
        serverEngine.setSSLParameters(serverParams);

        SSLEngine clientEngine = ctx.createSSLEngine("localhost", 0);
        clientEngine.setUseClientMode(true);

        WolfSSLParameters clientParams = new WolfSSLParameters();
        clientParams.setPskClientCb(testClientCb);
        clientParams.setKeepArrays(true);
        clientParams.setCipherSuites(new String[]{pskCipher});
        clientEngine.setSSLParameters(clientParams);

        doInMemoryHandshake(clientEngine, serverEngine);

        assertEquals(HandshakeStatus.NOT_HANDSHAKING,
            clientEngine.getHandshakeStatus());

        clientEngine.closeOutbound();
        serverEngine.closeOutbound();
    }

    @Test
    public void testPskSocketHandshake() throws Exception {

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);

        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
        int port = ss.getLocalPort();

        final CountDownLatch latch = new CountDownLatch(1);
        final Exception[] serverEx = new Exception[1];

        /* Server thread */
        Thread serverThread = new Thread(() -> {
            try {
                SSLSocket serverSock = (SSLSocket)ss.accept();

                WolfSSLParameters sp = new WolfSSLParameters();
                sp.setPskServerCb(testServerCb);
                sp.setPskIdentityHint("wolfssl hint");
                sp.setCipherSuites(new String[]{pskCipher});
                serverSock.setSSLParameters(sp);

                serverSock.startHandshake();

                /* Read/write to confirm connection */
                InputStream in = serverSock.getInputStream();
                OutputStream out = serverSock.getOutputStream();
                byte[] buf = new byte[64];
                int n = in.read(buf);
                out.write(buf, 0, n);

                serverSock.close();

            } catch (Exception e) {
                serverEx[0] = e;
            } finally {
                latch.countDown();
            }
        });
        serverThread.start();

        try {
            SSLSocket clientSock = (SSLSocket)
                ctx.getSocketFactory().createSocket(
                    InetAddress.getLoopbackAddress(), port);

            WolfSSLParameters cp = new WolfSSLParameters();
            cp.setPskClientCb(testClientCb);
            cp.setCipherSuites(new String[]{pskCipher});
            clientSock.setSSLParameters(cp);

            clientSock.startHandshake();

            /* Send data and read echo */
            OutputStream out = clientSock.getOutputStream();
            InputStream in = clientSock.getInputStream();
            out.write("hello".getBytes());
            byte[] buf = new byte[64];
            int n = in.read(buf);
            assertEquals("hello", new String(buf, 0, n));

            clientSock.close();

        } finally {
            ss.close();
        }

        assertTrue("Server thread timed out",
            latch.await(10, TimeUnit.SECONDS));

        if (serverEx[0] != null) {
            fail("Server thread failed: " + serverEx[0].getMessage());
        }
    }

    @Test
    public void testPskSocketKeepArrays() throws Exception {

        SSLContext ctx = SSLContext.getInstance("TLSv1.2", engineProvider);
        ctx.init(null, null, null);

        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(ctx, 0);
        int port = ss.getLocalPort();

        final CountDownLatch latch = new CountDownLatch(1);
        final Exception[] serverEx = new Exception[1];

        Thread serverThread = new Thread(() -> {
            try {
                SSLSocket serverSock = (SSLSocket)ss.accept();

                WolfSSLParameters sp = new WolfSSLParameters();
                sp.setPskServerCb(testServerCb);
                sp.setPskIdentityHint("wolfssl hint");
                sp.setKeepArrays(true);
                sp.setCipherSuites(new String[]{pskCipher});
                serverSock.setSSLParameters(sp);

                serverSock.startHandshake();

                InputStream in = serverSock.getInputStream();
                OutputStream out = serverSock.getOutputStream();
                byte[] buf = new byte[64];
                int n = in.read(buf);
                out.write(buf, 0, n);

                serverSock.close();

            } catch (Exception e) {
                serverEx[0] = e;
            } finally {
                latch.countDown();
            }
        });
        serverThread.start();

        try {
            SSLSocket clientSock = (SSLSocket)
                ctx.getSocketFactory().createSocket(
                    InetAddress.getLoopbackAddress(), port);

            WolfSSLParameters cp = new WolfSSLParameters();
            cp.setPskClientCb(testClientCb);
            cp.setKeepArrays(true);
            cp.setCipherSuites(new String[]{pskCipher});
            clientSock.setSSLParameters(cp);

            clientSock.startHandshake();

            OutputStream out = clientSock.getOutputStream();
            InputStream in = clientSock.getInputStream();
            out.write("hello".getBytes());
            byte[] buf = new byte[64];
            int n = in.read(buf);
            assertEquals("hello", new String(buf, 0, n));

            clientSock.close();

        } finally {
            ss.close();
        }

        assertTrue("Server thread timed out",
            latch.await(10, TimeUnit.SECONDS));

        if (serverEx[0] != null) {
            fail("Server thread failed: " + serverEx[0].getMessage());
        }
    }

    /**
     * Perform SSLEngine handshake using in-memory buffers (no sockets). Data
     * produced by one engine is fed directly to the other.
     */
    private void doInMemoryHandshake(SSLEngine client, SSLEngine server)
        throws Exception {

        int netSize = Math.max(client.getSession().getPacketBufferSize(),
            server.getSession().getPacketBufferSize());
        int appSize = Math.max(
            client.getSession().getApplicationBufferSize(),
            server.getSession().getApplicationBufferSize());

        /* Network buffers: client writes to cToS, server reads from cToS.
         * Server writes to sToC, client reads from sToC. */
        ByteBuffer cToS = ByteBuffer.allocate(netSize);
        ByteBuffer sToC = ByteBuffer.allocate(netSize);
        ByteBuffer clientApp = ByteBuffer.allocate(appSize);
        ByteBuffer serverApp = ByteBuffer.allocate(appSize);
        ByteBuffer emptyApp = ByteBuffer.allocate(0);

        client.beginHandshake();
        server.beginHandshake();

        HandshakeStatus chs = client.getHandshakeStatus();
        HandshakeStatus shs = server.getHandshakeStatus();

        int maxLoops = 200;
        int loops = 0;

        while (loops < maxLoops) {
            boolean cDone =
                (chs == HandshakeStatus.NOT_HANDSHAKING ||
                 chs == HandshakeStatus.FINISHED);
            boolean sDone =
                (shs == HandshakeStatus.NOT_HANDSHAKING ||
                 shs == HandshakeStatus.FINISHED);
            if (cDone && sDone) {
                break;
            }

            /* Process client side */
            if (chs == HandshakeStatus.NEED_WRAP) {
                SSLEngineResult res = client.wrap(emptyApp, cToS);
                chs = res.getHandshakeStatus();
            }
            else if (chs == HandshakeStatus.NEED_UNWRAP) {
                sToC.flip();
                SSLEngineResult res = client.unwrap(sToC, clientApp);
                sToC.compact();
                chs = res.getHandshakeStatus();
            }
            else if (chs == HandshakeStatus.NEED_TASK) {
                Runnable task;
                while ((task =
                    client.getDelegatedTask()) != null) {
                    task.run();
                }
                chs = client.getHandshakeStatus();
            }

            /* Process server side */
            if (shs == HandshakeStatus.NEED_WRAP) {
                SSLEngineResult res = server.wrap(emptyApp, sToC);
                shs = res.getHandshakeStatus();
            }
            else if (shs == HandshakeStatus.NEED_UNWRAP) {
                cToS.flip();
                SSLEngineResult res = server.unwrap(cToS, serverApp);
                cToS.compact();
                shs = res.getHandshakeStatus();
            }
            else if (shs == HandshakeStatus.NEED_TASK) {
                Runnable task;
                while ((task =
                    server.getDelegatedTask()) != null) {
                    task.run();
                }
                shs = server.getHandshakeStatus();
            }
            loops++;
        }

        if (loops >= maxLoops) {
            fail("Handshake did not complete in " + maxLoops +
                " iterations, chs=" + chs + " shs=" + shs);
        }
    }
}
