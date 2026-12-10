/* WolfSSLX509Test.java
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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.SignatureException;
import java.security.KeyStoreException;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import java.security.KeyFactory;
import java.security.NoSuchProviderException;
import java.security.UnrecoverableKeyException;
import java.security.Principal;
import javax.security.auth.Subject;
import javax.security.auth.x500.X500Principal;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Date;
import java.util.Set;
import java.util.List;
import java.util.ArrayList;
import java.util.Collection;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLPeerUnverifiedException;

import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TestRule;

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLCertificate;
import com.wolfssl.WolfSSLException;
import com.wolfssl.WolfSSLX509Name;
import com.wolfssl.test.WolfSSLTestCommon;
import com.wolfssl.provider.jsse.WolfSSLProvider;
import com.wolfssl.provider.jsse.WolfSSLX509;
import com.wolfssl.provider.jsse.WolfSSLX509X;
import com.wolfssl.test.TimedTestWatcher;

@SuppressWarnings("removal")
public class WolfSSLX509Test {

    @Rule
    public TestRule testWatcher = TimedTestWatcher.create();

    private static WolfSSLTestFactory tf;
    private String provider = "wolfJSSE";
    private javax.security.cert.X509Certificate[] certs;

    /* Common test setup fields */
    private WolfSSLX509 x509;
    private Principal issuerDN;
    private Principal subjectDN;

    @BeforeClass
    public static void testProviderInstallationAtRuntime()
        throws NoSuchProviderException {

        System.out.println("WolfSSLX509 Class");

        /* install wolfJSSE provider at runtime */
        Security.insertProviderAt(new WolfSSLProvider(), 1);


        Provider p = Security.getProvider("wolfJSSE");
        assertNotNull(p);

        try {
            tf = new WolfSSLTestFactory();
        } catch (WolfSSLException e) {
            e.printStackTrace();
        }
    }

    /* getPublicKey() must handle every public key type the native layer
     * reports supporting, including EdDSA (Ed25519/Ed448) and RSASSA-PSS. */
    @Test
    public void testGetPublicKeyEdDSAAndRsaPss() throws Exception {

        String[][] testCerts = {
            { "examples/certs/ed25519/server-ed25519.der", "EdDSA" },
            { "examples/certs/ed448/server-ed448.der", "EdDSA" },
            { "examples/certs/rsapss/server-rsapss.der", "RSASSA-PSS" },
        };

        int verified = 0;

        for (String[] c : testCerts) {
            /* Skip a type whose JCA KeyFactory this JDK lacks */
            try {
                KeyFactory.getInstance(c[1]);
            } catch (NoSuchAlgorithmException e) {
                continue;
            }

            byte[] der = Files.readAllBytes(
                Paths.get(WolfSSLTestCommon.getPath(c[0])));

            WolfSSLX509 x;
            try {
                x = new WolfSSLX509(der);
            } catch (WolfSSLException e) {
                /* key type not compiled into this wolfSSL build */
                continue;
            }
            try {
                assertNotNull(c[0], x.getPublicKey());
                verified++;
            } finally {
                x.free();
            }
        }

        /* Report skipped, not passed, when no key type could be exercised */
        Assume.assumeTrue(
            "no EdDSA or RSASSA-PSS support in this JDK/wolfSSL build",
            verified > 0);
    }

    @Before
    public void setupCommonX509Objects() throws Exception {
        byte[] der = tf.getCert("server");
        x509 = new WolfSSLX509(der);
        issuerDN = x509.getIssuerDN();
        subjectDN = x509.getSubjectDN();
    }

    /* Self-signed cert whose subject and issuer use DC (domainComponent)
     * RDNs, an attribute type outside the reformat tag table.
     * DN: DC=com, DC=example, CN=test.example.com */
    private static final String DC_RDN_CERT_DER =
        "MIIDczCCAlugAwIBAgIUJvqgr93mm9aonQB+pyzrjyu7TBowDQYJKoZIhvcN" +
        "AQELBQAwSTETMBEGCgmSJomT8ixkARkWA2NvbTEXMBUGCgmSJomT8ixkARkW" +
        "B2V4YW1wbGUxGTAXBgNVBAMMEHRlc3QuZXhhbXBsZS5jb20wHhcNMjYwODI0" +
        "MjA0NjUyWhcNMzYwODIxMjA0NjUyWjBJMRMwEQYKCZImiZPyLGQBGRYDY29t" +
        "MRcwFQYKCZImiZPyLGQBGRYHZXhhbXBsZTEZMBcGA1UEAwwQdGVzdC5leGFt" +
        "cGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALAo9F5Q" +
        "xsEOHMFK0sNiHi5HUscCQWtFxA5AlH9mqfgSAYbEpm9YmHbvgBH2Mvc5vEZY" +
        "hB1CRQT7pipS4iXUG+7cnz7M8YyKUuh5TtQTIARaPu2ZpTHOxQ2QMip/eHsI" +
        "l8IggiVZZuJcnXHj1nrB8pcx4wreXyi+7r7INViffNV61bGOes6ftIH/sptD" +
        "Sw0CXQUf1KfiM1rXaXw8cezYmmJWFoie0R6tbrMEfTRAKb1j4IEqWa3e7Krq" +
        "+bZEmiw5kfP2vlEW2w+TylNWOm7uQu742VAJnIqgZ3nnVPxqd/5Ef5E8sMmI" +
        "Xy/F+rhEFxZtmAiDnBflmPypXSp0w5c01P0CAwEAAaNTMFEwHQYDVR0OBBYE" +
        "FPHoxpJFtgM3/ntZjdyu3Zy2CtSnMB8GA1UdIwQYMBaAFPHoxpJFtgM3/ntZ" +
        "jdyu3Zy2CtSnMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEB" +
        "AJvFrnuTfU9MNTRCJGM3JAyex5RK3g5/SOs6uBjM8A1oM5NzTuZrjQzFWMtd" +
        "srS8HMIoatKOxGYJUU1OHy4JpfF6Rfv38+q6QuugemIGmDjBEqmO100ZoYgF" +
        "ppujEABELIyMpvqp48e6U8uo1mRoK8BWp4KeZiPo7jzi32HoDkeu+ZUNvn1G" +
        "0DwgDiYl5ailSofBKplprpI77hx11fypekatWqsfR01Q/0OEkSsj/gO50em1" +
        "VAMUYB1v8WXAivovfkUjx+J8xaund6Tx595jTHMOpQMckM/4C2ecvmixEKrF" +
        "uz8gim9WCP+Pe6WZI948Kia+btaslCf58Y6/qrgJTJE=";

    @Test
    public void testGetSubjectIssuerDNUnrecognizedRdnTerminates()
        throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled());

        byte[] der = Base64.getDecoder().decode(DC_RDN_CERT_DER);
        final WolfSSLX509 cert = new WolfSSLX509(der);

        /* Reversed DN, matching getSubjectX500Principal() output. */
        final String expected = "CN=test.example.com, DC=example, DC=com";
        final String[] result = new String[2];

        /* Run in a worker thread so a non-terminating reformat shows up as
         * a still-alive thread instead of hanging the whole test run. */
        Thread worker = new Thread(new Runnable() {
            public void run() {
                result[0] = cert.getSubjectDN().getName();
                result[1] = cert.getIssuerDN().getName();
            }
        });
        worker.setDaemon(true);
        worker.start();
        worker.join(5000);

        assertFalse("getSubjectDN/getIssuerDN did not terminate on an " +
            "unrecognized RDN type", worker.isAlive());
        assertEquals(expected, result[0]);
        assertEquals(expected, result[1]);
    }

    @Test
    public void testGetExtensionValueMatchesJdk() throws Exception {

        /* Native wolfSSL stores the DER extension value from 5.8.4 */
        Assume.assumeTrue(WolfSSL.getLibVersionHex() >= 0x05008004);

        byte[] der = tf.getCert("server");
        X509Certificate jdkCert = (X509Certificate)CertificateFactory
            .getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(der));
        WolfSSLX509 cert = new WolfSSLX509(der);

        /* SKID, AKID (over 127 bytes, long form length), basic constraints,
         * SAN, extended key usage */
        for (String oid : new String[] { "2.5.29.14", "2.5.29.35",
                "2.5.29.19", "2.5.29.17", "2.5.29.37" }) {
            assertNotNull(oid, jdkCert.getExtensionValue(oid));
            assertArrayEquals(oid, jdkCert.getExtensionValue(oid),
                cert.getExtensionValue(oid));
        }

        /* CRL distribution points, not present in this cert */
        assertNull(cert.getExtensionValue("2.5.29.31"));

        /* SAN over 255 bytes, two octet long form length */
        der = Files.readAllBytes(Paths.get(WolfSSLTestCommon.getPath(
            "examples/certs/san-test/san-test-all-types.der")));
        jdkCert = (X509Certificate)CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(der));
        cert = new WolfSSLX509(der);
        assertArrayEquals(jdkCert.getExtensionValue("2.5.29.17"),
            cert.getExtensionValue("2.5.29.17"));
    }

    @Test
    public void testGetExtensionValueNullWithoutDerValue() throws Exception {

        Assume.assumeTrue(WolfSSL.getLibVersionHex() < 0x05008004);

        /* SKID is present but not stored as DER */
        WolfSSLX509 cert = new WolfSSLX509(tf.getCert("server"));
        assertNull(cert.getExtensionValue("2.5.29.14"));
    }

    @Test
    public void testGetExtendedKeyUsageBadOid() throws Exception {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());
        Assume.assumeTrue(WolfSSL.getLibVersionHex() > 0x05006003);

        WolfSSLCertificate pem = new WolfSSLCertificate(
            WolfSSLTestCommon.getPath(
                "examples/certs/test/eku-bad-oid-cert.pem"),
            WolfSSL.SSL_FILETYPE_PEM);
        WolfSSLX509 cert = new WolfSSLX509(pem.getDer());
        pem.free();

        try {
            cert.getExtendedKeyUsage();
            fail("Expected CertificateParsingException");
        } catch (CertificateParsingException e) {
            /* expected */
        }
    }

    @Test
    public void testGetExtendedKeyUsageFreedCert() throws Exception {

        WolfSSLX509 x509 = new WolfSSLX509(tf.getCert("server"));

        /* Free the wrapped cert, ex: free() racing on another thread */
        Field f = WolfSSLX509.class.getDeclaredField("cert");
        f.setAccessible(true);
        ((WolfSSLCertificate)f.get(x509)).free();

        try {
            x509.getExtendedKeyUsage();
            fail("Expected IllegalStateException");
        } catch (IllegalStateException e) {
            /* expected */
        }
    }

    @Test
    public void testGetKeyUsageMatchesJdk() throws Exception {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        for (String path : new String[] {
                "examples/certs/test/ku-bit9-cert.pem",
                "examples/certs/test/ku-bit15-cert.pem",
                "examples/certs/test/ku-bit10-bit12-cert.pem" }) {
            WolfSSLCertificate pem = new WolfSSLCertificate(
                WolfSSLTestCommon.getPath(path), WolfSSL.SSL_FILETYPE_PEM);
            byte[] der = pem.getDer();
            pem.free();

            X509Certificate jdkCert = (X509Certificate)CertificateFactory
                .getInstance("X.509").generateCertificate(
                    new ByteArrayInputStream(der));
            boolean[] wolfKu = new WolfSSLX509(der).getKeyUsage();
            assertNotNull(path, wolfKu);
            assertArrayEquals(path, jdkCert.getKeyUsage(), wolfKu);
        }
    }

    @Test
    public void testFreedCertNotReportedAsCA() throws Exception {

        WolfSSLX509 ca = new WolfSSLX509(tf.getCert("ca"));
        assertTrue("CA cert not reported as CA",
            ca.getBasicConstraints() >= 0);

        ca.free();
        assertEquals(-1, ca.getBasicConstraints());
    }

    @Test
    public void testServerParsing() {
        try {
            X509Certificate x509, ca;
            byte[] der;
            der = tf.getCert("server");
            x509 = new WolfSSLX509(der);
            try {
                x509.checkValidity();
            } catch (CertificateExpiredException |
                    CertificateNotYetValidException e) {
                fail("certificate not valid");
            }

            if (x509.getBasicConstraints() <=0) {
                fail("certificate does not have basic constraint set to true");
            }

            der = tf.getCert("ca");
            ca = new WolfSSLX509(der);
            try {
                WolfSSLX509X x509x = new WolfSSLX509X(x509.getEncoded());
                PublicKey pkey = ca.getPublicKey();
                x509.verify(pkey);
                x509x.verify(pkey);
            } catch (InvalidKeyException | NoSuchProviderException |
                    SignatureException | javax.security.cert.CertificateException e) {
                fail("certificate not valid");
            }
        } catch (KeyStoreException | WolfSSLException | NoSuchAlgorithmException |
                CertificateException | IOException e) {
            fail("general parsing failure");
        }
    }


    @Test
    public void testExtensions() {

        X509Certificate x509;
        javax.security.cert.X509Certificate x509X;
        int i;
        Set<String> oids;
        String [] o;

        /* check key usage */
        boolean[] keyUsage;
        boolean[] expected = {true,false,false,false,false,true,true,false,false};
        String[] expectCrit = {"2.5.29.15" , "2.5.29.19"};
        String[] expectNonCrit = {"2.5.29.14"};

        /* skip if wolfSSL compiled with NO_FILESYSTEM */
        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        try {
            x509 = new WolfSSLX509(tf.googleCACert);

            keyUsage = x509.getKeyUsage();
            if (keyUsage.length != expected.length) {
                fail("unexpected key usage found");
            }

            for (i = 0; i < expected.length; i++) {
                if (keyUsage[i] != expected[i])  {
                    fail("unexpected key usage found");
                }
            }

            oids = x509.getCriticalExtensionOIDs();
            o = oids.toArray(new String[oids.size()]);
            if (o.length != expectCrit.length) {
                fail("unexpected crit extension length");
            }
            for (i = 0; i < o.length; i++) {
                if (!o[i].equals(expectCrit[i])) {
                    fail("unexpected crit extension found");
                }
            }

            oids = x509.getNonCriticalExtensionOIDs();
            o = oids.toArray(new String[oids.size()]);
            if (o.length != expectNonCrit.length) {
                fail("unexpected non crit extension length");
            }
            for (i = 0; i < o.length; i++) {
                if (!o[i].equals(expectNonCrit[i])) {
                    fail("unexpected non crit extension found");
                }
            }

            if (x509.hasUnsupportedCriticalExtension()) {
                fail("unexpected crit extension found");
            }

            /* @TODO testing for correctness of return value */
            if ((WolfSSL.getLibVersionHex() >= 0x05008004) &&
                (x509.getExtensionValue("2.5.29.19") == null)) {
                fail("failed to find basic constraint extension");
            }

             if (!x509.getSigAlgOID().equals("1.2.840.113549.1.1.12")) {
                 fail("unexpected sig alg OID found");
             }

             x509X = new WolfSSLX509X(x509.getEncoded());
             if (!x509X.getSigAlgOID().equals("1.2.840.113549.1.1.12")) {
                 fail("unexpected sig alg OID found");
             }
        } catch (Exception ex) {
            fail("unexpected exception found");
        }
    }

    @Test
    public void testCriticalExtensionOIDsEmptyNotNull() {

        WolfSSLX509 x509;
        Set<String> crit;
        Set<String> nonCrit;

        /* skip if wolfSSL compiled with NO_FILESYSTEM */
        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        try {
            /* client-cert.der has non-critical extensions present but none
             * marked critical. A cert that has extensions must return a
             * possibly-empty Set from getCriticalExtensionOIDs(), not null. */
            x509 = new WolfSSLX509(tf.clientCertDer);

            crit = x509.getCriticalExtensionOIDs();
            assertNotNull(crit);
            assertTrue(crit.isEmpty());

            nonCrit = x509.getNonCriticalExtensionOIDs();
            assertNotNull(nonCrit);
            assertFalse(nonCrit.isEmpty());

        } catch (Exception ex) {
            fail("unexpected exception found");
        }
    }

    @Test
    public void testX509XValidity() {
        WolfSSLX509X x509;

        /* skip if wolfSSL compiled with NO_FILESYSTEM */
        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        try {
            x509 = new WolfSSLX509X(tf.googleCACert);
            x509.checkValidity();
            x509.checkValidity(new Date());
        } catch (WolfSSLException | javax.security.cert.CertificateExpiredException |
                javax.security.cert.CertificateNotYetValidException e) {
            fail("failed date validity test");
        }
   }

    @Test
    public void testTBS() {
        byte[] tbs;
        int i;
        WolfSSLX509 x509;

        /* skip if wolfSSL compiled with NO_FILESYSTEM */
        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        try {
            x509 = new WolfSSLX509(tf.googleCACert);
            tbs = x509.getTBSCertificate();
            if (tbs == null) {
                fail("failed to get TBS cert");
                return;
            }

            if (tbs.length != expectedTbs.length) {
                fail("unexpected tbs length");
            }

            for (i = 0; i < tbs.length; i++) {
                if (tbs[i] != expectedTbs[i]) {
                    fail("unexpected TBS cert");
                }
            }

        } catch (CertificateEncodingException | WolfSSLException e) {
            fail("unexpected TBS cert");
        }
    }

    @Test
    public void testPublicKey() {
        KeyStore store;
        InputStream stream;
        WolfSSLX509 ca;
        WolfSSLX509X cax;
        PublicKey pkey;
        byte[] key;

        try {
            store = KeyStore.getInstance(tf.keyStoreType);
            stream = new FileInputStream(tf.allJKS);

            store.load(stream, WolfSSLTestFactory.jksPass);
            stream.close();
            ca = new WolfSSLX509(store.getCertificate("ca").getEncoded());
            cax = new WolfSSLX509X(ca.getEncoded());
            pkey = cax.getPublicKey();
            if (pkey == null) {
                fail("failed to get public key");
            }

            pkey = ca.getPublicKey();

            if (!pkey.getFormat().equals("X.509")) {
                fail("unexpected public key format");
            }

            if (!pkey.getAlgorithm().equals("RSA")) {
                fail("unexpected public key algorithm found");
            }

            key = pkey.getEncoded();
            for (int i = 0; i < key.length; i++) {
                if (key[i] != expectedPkey[i]) {
                    fail("unexpected public key found");
                }
            }
        } catch (KeyStoreException | WolfSSLException |
                NoSuchAlgorithmException | CertificateException |
                IOException e) {
            fail("failed");
        }
    }

    @Test
    public void testVerifyProvider() {
        KeyStore store;
        InputStream stream;
        WolfSSLX509 server, ca;
        WolfSSLX509X serverx;
        Provider[] p;
        Provider sigProvider = null;

        try {
            /* check if signature providers available */
            p = Security.getProviders();
            for (Provider x : p) {
                if (x.getService("Signature","SHA256withRSA") != null) {
                    sigProvider = x;
                    break;
                }
            }
            Assume.assumeFalse(
                sigProvider == null || WolfSSLTestFactory.isAndroid());

            store = KeyStore.getInstance(tf.keyStoreType);
            stream = new FileInputStream(tf.allJKS);
            store.load(stream, WolfSSLTestFactory.jksPass);
            stream.close();
            server = new WolfSSLX509(store.getCertificate("server").getEncoded());
            ca = new WolfSSLX509(store.getCertificate("ca").getEncoded());

            try {
                serverx = new WolfSSLX509X(server.getEncoded());
                server.verify(ca.getPublicKey(), sigProvider);
                serverx.verify(ca.getPublicKey(), sigProvider.getName());
            } catch (InvalidKeyException | SignatureException |
                    NoSuchProviderException | javax.security.cert.CertificateException e) {
                fail("failed to verify certificate");
            }

            try {
                server.verify(ca.getPublicKey(), sigProvider.getName());
            } catch (InvalidKeyException | SignatureException |
                    NoSuchProviderException e) {
                fail("failed to verify certificate");
            }

            try {
                server.verify(server.getPublicKey(), sigProvider);
                fail("able to verify when should not have been");
            } catch (InvalidKeyException | SignatureException e) {
                /* expected fail case */
            }

        } catch (KeyStoreException | NoSuchAlgorithmException |
                CertificateException | IOException | WolfSSLException e) {
            e.printStackTrace();
            fail("general failure");
        }
    }


    @Test
    public void testGetters()
        throws NoSuchAlgorithmException, KeyStoreException,
               KeyManagementException, IOException, CertificateException,
               NoSuchProviderException, UnrecoverableKeyException {

        SSLEngine server;
        SSLEngine client;
        int ret;
        SSLContext ctxClient;
        SSLContext ctxServer;

        ctxClient = tf.createSSLContext("TLS", provider,
                    tf.createTrustManager("SunX509", tf.caServerJKS, provider),
                    tf.createKeyManager("SunX509", tf.clientRSAJKS, provider));
        ctxServer = tf.createSSLContext("TLS", provider,
                    tf.createTrustManager("SunX509", tf.caClientJKS, provider),
                    tf.createKeyManager("SunX509", tf.serverRSAJKS, provider));

        server = ctxServer.createSSLEngine();
        client = ctxClient.createSSLEngine("wolfSSL client test", 11111);

        /* make connection using RSA certificate */
        server.setUseClientMode(false);
        server.setNeedClientAuth(false);
        client.setUseClientMode(true);
        ret = tf.testConnection(server, client, null, null,
            "Test cipher suite");
        if (ret != 0) {
            fail("failed to create engine");
        }

        try {
            java.security.cert.X509Certificate x509 = null;
            javax.security.cert.X509Certificate peer = null;
            java.security.cert.Certificate local[];

            /* getPeerCertificateChain() returns array of javax.security.cert.X509Certificate */
            certs = client.getSession().getPeerCertificateChain();
            if (certs == null) {
                fail("failed to get peer certificate chain");
            }
            /* @TODO certs.length != 2 test */
            peer = certs[0];


            /* getLocalCertificates() returns array of java.security.cert.Certificate */
            local = (X509Certificate[]) server.getSession().getLocalCertificates();
            if (local == null) {
                fail("failed to get local certificate");
                return;
            }
            /* @TODO local.length != 2 test */

            /* check that getLocalCertificates() returned type X509Certificate */
            if (local[0].getType().equals("X.509")) {
                x509 = (X509Certificate)local[0];
            } else {
                fail("getLocalCertificates() did not return X509Certificate type");
            }

            if (x509.getVersion() != 3 || peer.getVersion() != 2) {
                fail("unexpected x509 version");
            }

            if (!x509.getSigAlgName().equals(peer.getSigAlgName())) {
                fail("failed to match sig alg name");
            }

            /* check serial numbers */
           if (x509.getSerialNumber().intValue() !=
                   peer.getSerialNumber().intValue()) {
               fail("failed to match serial number");
           }


           if (!x509.getNotBefore().before(new Date()) ||
                   !peer.getNotBefore().before(new Date())) {
               fail("failed date not before");
           }

           if (!x509.getNotAfter().after(new Date()) ||
                   !peer.getNotAfter().after(new Date())) {
               fail("failed date not after");
           }

           /* Android KeyStore formats x509 getName() differently than peer getName() */
           if (!WolfSSLTestFactory.isAndroid()) {
               if (!x509.getSubjectDN().getName().equals(
                       peer.getSubjectDN().getName())) {
                   fail("subject DN does not match");
               }

               if (!x509.getIssuerDN().getName().equals(
                       peer.getIssuerDN().getName())) {
                   fail("issuer DN does not match");
               }
           }

           if (peer.toString() == null || x509.toString() == null) {
               fail("failed to get cert string");
           }

           /* check encoding can be parsed (throws exception if not).
            * Use WolfSSLX509 for tests below to ensure we are using our
            * implementation of X509Certificate. */
           WolfSSLX509 tmp;
           tmp = new WolfSSLX509(peer.getEncoded());
           tmp = new WolfSSLX509(x509.getEncoded());

           /* test getter for signature, correctness of return is tested in
            * WolfSSLCertificateTest */
           if (x509.getSignature() == null) {
               fail("failed to get cert signature");
           }

           try {
               tmp.getIssuerUniqueID();
               fail("getIssuerUniqueID implemented without test case");
           } catch (Exception ex) {
               /* @TODO not supported */
           }

           try {
               tmp.getSubjectUniqueID();
               fail("getSubjectUniqueID implemented without test case");
           } catch (Exception ex) {
               /* @TODO not supported */
           }

           try {
               tmp.getSigAlgParams();
               fail("getSigAlgParams implemented without test case");
           } catch (Exception ex) {
               /* @TODO not supported */
           }

           try {
               peer.getSigAlgParams();
               fail("getSigAlgParams implemented without test case");
           } catch (Exception ex) {
               /* @TODO not supported */
           }

           try {
               peer.getSigAlgParams();
               fail("getSigAlgParams implemented without test case");
           } catch (Exception ex) {
               /* @TODO not supported */
           }

        } catch (SSLPeerUnverifiedException | WolfSSLException |
                CertificateEncodingException |
                javax.security.cert.CertificateEncodingException e) {
            fail("failed to get peer certificate chain");
        }
    }

    @Test
    public void testSubjectAlternativeNames() {

        X509Certificate x509;
        int ALT_DNS_NAME = 2; /* dNSName type */

        /* skip if wolfSSL compiled with NO_FILESYSTEM */
        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        /* populate known alt name list for example.com cert, for comparison */
        List<String> expected = new ArrayList<>();
        expected.add("www.example.org");
        expected.add("example.com");
        expected.add("example.edu");
        expected.add("example.net");
        expected.add("example.org");
        expected.add("www.example.com");
        expected.add("www.example.edu");
        expected.add("www.example.net");

        /* list to hold found altNames */
        List<String> found = new ArrayList<>();

        try {
            x509 = new WolfSSLX509(tf.exampleComCert);

            Collection<?> subjectAltNames = x509.getSubjectAlternativeNames();
            if (subjectAltNames == null) {
                fail("subjectAltNames Collection was null");
            }

            for (Object subjectAltName : subjectAltNames) {
                List<?> entry = (List<?>)subjectAltName;
                if (entry == null || entry.size() < 2) {
                    fail("subjectAltName List<?> null or length < 2");
                }
                Integer altNameType = (Integer)entry.get(0);
                if (altNameType == null) {
                    fail("subjectAltName List[0] was null, should be Integer");
                }
                if (altNameType != ALT_DNS_NAME) {
                    fail("subjectAltName type is not ALT_DNS_NAME (2)");
                }
                String altName = (String)entry.get(1);
                if (altName == null) {
                    fail("Individual altName was null, should not be");
                }
                found.add(altName);
            }

            if (found.size() != expected.size()) {
                fail("altName list size differs from expected size, " +
                     "found: " + found.size() + ", expected: " +
                     expected.size());
            }

            /* RFC 5280 does not specify an order for SANs, so compare
             * contents without depending on order */
            for (String expectedName : expected) {
                if (!found.contains(expectedName)) {
                    fail("expected altName not found: " + expectedName);
                }
            }
            for (String foundName : found) {
                if (!expected.contains(foundName)) {
                    fail("unexpected altName found: " + foundName);
                }
            }

        } catch (Exception ex) {
            fail("unexpected exception found");
        }
    }

    @Test
    public void testWolfSSLPrincipalToString() {
        try {
            assertNotNull("issuerDN should not be null", issuerDN);
            assertNotNull("subjectDN should not be null", subjectDN);

            /* Test that toString() returns a non-null, non-empty string */
            String issuerString = issuerDN.toString();
            String subjectString = subjectDN.toString();

            assertNotNull("issuerDN.toString() should not be null",
                issuerString);
            assertNotNull("subjectDN.toString() should not be null",
                subjectString);
            assertFalse("issuerDN.toString() should not be empty",
                issuerString.isEmpty());
            assertFalse("subjectDN.toString() should not be empty",
                subjectString.isEmpty());

            /* Test that toString() returns the same value as getName() */
            assertEquals("issuerDN.toString() should equal getName()",
                        issuerDN.getName(), issuerString);
            assertEquals("subjectDN.toString() should equal getName()",
                        subjectDN.getName(), subjectString);

        } catch (Exception e) {
            fail("Exception during WolfSSLPrincipal toString test: " +
                e.getMessage());
        }
    }

    @Test
    public void testWolfSSLPrincipalGetName() {
        try {
            assertNotNull("issuerDN should not be null", issuerDN);
            assertNotNull("subjectDN should not be null", subjectDN);

            /* Test that getName() returns formatted DN strings */
            String issuerName = issuerDN.getName();
            String subjectName = subjectDN.getName();

            assertNotNull("issuerDN.getName() should not be null",
                issuerName);
            assertNotNull("subjectDN.getName() should not be null",
                subjectName);
            assertFalse("issuerDN.getName() should not be empty",
                issuerName.isEmpty());
            assertFalse("subjectDN.getName() should not be empty",
                subjectName.isEmpty());

            /* Test that names contain expected DN components */
            /* Names should be in "DN=value, DN=value" format,
             * not "/DN=value" */
            assertTrue("issuer name should not start with /",
                       !issuerName.startsWith("/"));
            assertTrue("subject name should not start with /",
                       !subjectName.startsWith("/"));

        } catch (Exception e) {
            fail("Exception during WolfSSLPrincipal getName test: " +
                e.getMessage());
        }
    }

    @Test
    public void testWolfSSLPrincipalInterfaceImplementation() {
        try {
            assertNotNull("issuerDN should not be null", issuerDN);
            assertNotNull("subjectDN should not be null", subjectDN);

            /* Test that objects implement Principal interface */
            assertTrue("issuerDN should implement Principal",
                       issuerDN instanceof Principal);
            assertTrue("subjectDN should implement Principal",
                       subjectDN instanceof Principal);

            /* Test equals() behavior -
             * same principal should be equal to itself */
            assertTrue("issuerDN should equal itself",
                       issuerDN.equals(issuerDN));
            assertTrue("subjectDN should equal itself",
                       subjectDN.equals(subjectDN));

            /* Test hashCode() consistency */
            int issuerHash1 = issuerDN.hashCode();
            int issuerHash2 = issuerDN.hashCode();
            int subjectHash1 = subjectDN.hashCode();
            int subjectHash2 = subjectDN.hashCode();

            assertEquals("issuerDN hashCode should be consistent",
                        issuerHash1, issuerHash2);
            assertEquals("subjectDN hashCode should be consistent",
                        subjectHash1, subjectHash2);

        } catch (Exception e) {
            fail("Exception during WolfSSLPrincipal interface test: " +
                 e.getMessage());
        }
    }

    @Test
    public void testGetExtendedKeyUsage() {
        X509Certificate x509;
        List<String> eku;

        /* skip if wolfSSL compiled with NO_FILESYSTEM */
        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        try {
            /* Test with server certificate which has Extended Key Usage
             * extension with serverAuth and clientAuth */
            byte[] der = tf.getCert("server");
            x509 = new WolfSSLX509(der);
            eku = x509.getExtendedKeyUsage();

            /* Server cert should have EKU extension */
            if (eku == null) {
                fail("getExtendedKeyUsage() returned null for server cert");
            }

            /* Server cert should have serverAuth (1.3.6.1.5.5.7.3.1) and
             * clientAuth (1.3.6.1.5.5.7.3.2) */
            if (eku.size() != 2) {
                fail("Expected 2 EKU OIDs, got: " + eku.size());
            }

            if (!eku.contains("1.3.6.1.5.5.7.3.1")) {
                fail("Missing serverAuth OID 1.3.6.1.5.5.7.3.1");
            }

            if (!eku.contains("1.3.6.1.5.5.7.3.2")) {
                fail("Missing clientAuth OID 1.3.6.1.5.5.7.3.2");
            }

            /* Verify all OIDs are properly formatted */
            for (String oid : eku) {
                if (oid == null || oid.isEmpty()) {
                    fail("EKU OID is null or empty");
                }
                if (!oid.matches("^[0-9]+(\\.[0-9]+)*$")) {
                    fail("Invalid OID format: " + oid);
                }
            }

        } catch (Exception ex) {
            ex.printStackTrace();
            fail("unexpected exception: " + ex.getMessage());
        }
    }

    @Test
    public void testWolfSSLPrincipalImplies() {
        Subject emptySubject, subjectWithPrincipals;

        try {
            assertNotNull("issuerDN should not be null", issuerDN);
            assertNotNull("subjectDN should not be null", subjectDN);

            /* Test implies() with null Subject */
            assertTrue("implies(null) should return false",
                       !issuerDN.implies(null));
            assertTrue("implies(null) should return false",
                       !subjectDN.implies(null));

            /* Test implies() with empty Subject */
            emptySubject = new Subject();
            assertTrue("implies(empty Subject) should return false",
                       !issuerDN.implies(emptySubject));
            assertTrue("implies(empty Subject) should return false",
                       !subjectDN.implies(emptySubject));

            /* Test implies() with Subject containing different principals */
            subjectWithPrincipals = new Subject();
            subjectWithPrincipals.getPrincipals().add(issuerDN);
            subjectWithPrincipals.getPrincipals().add(subjectDN);

            /* Default implementation should return true when Subject
             * contains the same principal (equals() returns true) */
            assertTrue("implies() should return true when Subject " +
                "contains this principal",
                issuerDN.implies(subjectWithPrincipals));
            assertTrue("implies() should return true when Subject " +
                "contains this principal",
                subjectDN.implies(subjectWithPrincipals));

            /* Test implies() with Subject containing only one principal */
            Subject subjectWithIssuerOnly = new Subject();
            subjectWithIssuerOnly.getPrincipals().add(issuerDN);

            assertTrue("issuerDN.implies() should return true when Subject " +
                "contains issuerDN",
                issuerDN.implies(subjectWithIssuerOnly));
            assertTrue("subjectDN.implies() should return false when " +
                "Subject doesn't contain subjectDN",
                !subjectDN.implies(subjectWithIssuerOnly));

            /* Test implies() with Subject containing only other principal */
            Subject subjectWithSubjectOnly = new Subject();
            subjectWithSubjectOnly.getPrincipals().add(subjectDN);

            assertTrue("subjectDN.implies() should return true when " +
                "Subject contains subjectDN",
                subjectDN.implies(subjectWithSubjectOnly));
            assertTrue("issuerDN.implies() should return false when " +
                "Subject doesn't contain issuerDN",
                !issuerDN.implies(subjectWithSubjectOnly));

        } catch (Exception e) {
            fail("Exception during WolfSSLPrincipal implies test: " +
                e.getMessage());
        }
    }

    @Test
    public void testX500Principal() {
        try {
            assertNotNull("x509 should not be null", x509);

            /* Test getSubjectX500Principal() */
            X500Principal subjectX500 = x509.getSubjectX500Principal();
            assertNotNull("getSubjectX500Principal() should not return null",
                subjectX500);

            /* Test getIssuerX500Principal() */
            X500Principal issuerX500 = x509.getIssuerX500Principal();
            assertNotNull("getIssuerX500Principal() should not return null",
                issuerX500);

            /* Verify X500Principal contains expected values.
             * Server cert subject should contain "www.example.com" */
            String subjectName = subjectX500.getName();
            assertNotNull("X500Principal.getName() should not be null",
                subjectName);
            assertTrue("Subject should contain CN",
                subjectName.contains("CN="));

            String issuerName = issuerX500.getName();
            assertNotNull("Issuer X500Principal.getName() should not be null",
                issuerName);
            assertTrue("Issuer should contain CN",
                issuerName.contains("CN="));

            /* Test that X500Principal can be used to compare certs */
            byte[] der = tf.getCert("server");
            WolfSSLX509 x509_2 = new WolfSSLX509(der);
            X500Principal subjectX500_2 = x509_2.getSubjectX500Principal();
            X500Principal issuerX500_2 = x509_2.getIssuerX500Principal();

            assertTrue("X500Principal.equals() should return true for " +
                "same cert", subjectX500.equals(subjectX500_2));
            assertTrue("Issuer X500Principal.equals() should return true " +
                "for same cert", issuerX500.equals(issuerX500_2));

            /* Test with different cert (CA cert) */
            byte[] caDer = tf.getCert("ca");
            WolfSSLX509 caX509 = new WolfSSLX509(caDer);
            X500Principal caSubjectX500 = caX509.getSubjectX500Principal();
            X500Principal caIssuerX500 = caX509.getIssuerX500Principal();

            assertNotNull("CA cert getSubjectX500Principal() should not " +
                "be null", caSubjectX500);
            assertNotNull("CA cert getIssuerX500Principal() should not " +
                "be null", caIssuerX500);

            /* Server cert issuer should match CA cert subject for
             * chain-signed certs */
            assertTrue("Server issuer should match CA subject",
                issuerX500.equals(caSubjectX500));

            /* Clean up */
            x509_2.free();
            caX509.free();

        } catch (Exception e) {
            fail("Exception during X500Principal test: " + e.getMessage());
        }
    }

    @Test
    public void testGetSerialNumberHighBitMatchesJdk() throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled());

        BigInteger expectedSerial = new BigInteger(
            "80112233445566778899AABBCCDDEEFF", 16);
        Date now = new Date();
        Date later = new Date(now.getTime() + 86400000L);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        WolfSSLCertificate gen = new WolfSSLCertificate();
        WolfSSLCertificate genSmall = new WolfSSLCertificate();
        WolfSSLX509Name name = new WolfSSLX509Name();
        WolfSSLX509 wolfCert = null;
        WolfSSLX509 negWolfCert = null;
        WolfSSLX509 v1PosWolfCert = null;
        WolfSSLX509 v1NegWolfCert = null;
        try {
            name.setCommonName("highbit-serial.example.com");
            try {
                gen.setNotBefore(now);
                gen.setNotAfter(later);
                gen.setSerialNumber(expectedSerial);
                gen.setSubjectName(name);
                gen.setPublicKey(kp.getPublic());
                /* Before signCert(), DER is not yet generated */
                assertEquals(expectedSerial, gen.getSerial());
                gen.signCert(kp.getPrivate(), "SHA256");
            } catch (WolfSSLException e) {
                String msg = e.getMessage();
                if (msg != null && (msg.contains("NOT_COMPILED_IN") ||
                    msg.contains(String.valueOf(WolfSSL.NOT_COMPILED_IN)))) {
                    Assume.assumeNoException(
                        "Certificate generation not compiled in", e);
                }
                throw e;
            }

            byte[] der = gen.getDer();
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate jdkCert = (X509Certificate)cf.generateCertificate(
                new ByteArrayInputStream(der));
            wolfCert = new WolfSSLX509(der);

            assertEquals(expectedSerial, jdkCert.getSerialNumber());
            assertEquals(jdkCert.getSerialNumber(), wolfCert.getSerialNumber());
            /* Second call exercises cached serialNumber path */
            assertEquals(jdkCert.getSerialNumber(), wolfCert.getSerialNumber());

            /* Non-conforming certificate with negative DER serial (02 01 FF =
             * -1) must also match JDK X509Certificate.getSerialNumber(). */
            genSmall.setNotBefore(now);
            genSmall.setNotAfter(later);
            genSmall.setSerialNumber(BigInteger.valueOf(0x42));
            genSmall.setSubjectName(name);
            genSmall.setPublicKey(kp.getPublic());
            genSmall.signCert(kp.getPrivate(), "SHA256");

            byte[] negDer = genSmall.getDer();
            int patched = 0;
            for (int i = 0; i + 2 < negDer.length && i < 32; i++) {
                if (negDer[i] == 0x02 && negDer[i + 1] == 0x01 &&
                    negDer[i + 2] == 0x42) {
                    negDer[i + 2] = (byte)0xFF;
                    patched++;
                    break;
                }
            }
            assertEquals("Expected to locate 1-byte serial TLV", 1, patched);

            X509Certificate negJdkCert =
                (X509Certificate)cf.generateCertificate(
                    new ByteArrayInputStream(negDer));
            negWolfCert = new WolfSSLX509(negDer);

            assertEquals(BigInteger.valueOf(-1), negJdkCert.getSerialNumber());
            assertEquals(negJdkCert.getSerialNumber(),
                negWolfCert.getSerialNumber());

            /* Overwriting a negative-serial cert (-1, 0xFF) with the positive
             * serial of the same magnitude (255, 0x00 0xFF) must return +255,
             * not the stale negative DER serial. */
            WolfSSLCertificate negReloaded = new WolfSSLCertificate(negDer,
                WolfSSL.SSL_FILETYPE_ASN1);
            try {
                assertEquals(BigInteger.valueOf(-1), negReloaded.getSerial());
                negReloaded.setSerialNumber(BigInteger.valueOf(255));
                assertEquals(BigInteger.valueOf(255), negReloaded.getSerial());
            } finally {
                negReloaded.free();
            }

            /* X.509 v1 certificates omit the [0] EXPLICIT version tag (0xA0).
             * Verify both high-bit positive and negative serials match JDK. */
            byte[] v1PosDer = stripV3VersionTag(der);
            X509Certificate v1PosJdkCert =
                (X509Certificate)cf.generateCertificate(
                    new ByteArrayInputStream(v1PosDer));
            v1PosWolfCert = new WolfSSLX509(v1PosDer);
            assertEquals(1, v1PosJdkCert.getVersion());
            assertEquals(expectedSerial, v1PosJdkCert.getSerialNumber());
            assertEquals(v1PosJdkCert.getSerialNumber(),
                v1PosWolfCert.getSerialNumber());

            byte[] v1NegDer = stripV3VersionTag(negDer);
            X509Certificate v1NegJdkCert =
                (X509Certificate)cf.generateCertificate(
                    new ByteArrayInputStream(v1NegDer));
            v1NegWolfCert = new WolfSSLX509(v1NegDer);
            assertEquals(1, v1NegJdkCert.getVersion());
            assertEquals(BigInteger.valueOf(-1),
                v1NegJdkCert.getSerialNumber());
            assertEquals(v1NegJdkCert.getSerialNumber(),
                v1NegWolfCert.getSerialNumber());

            /* Freed WolfSSLX509 must return null, not stale cached value */
            wolfCert.free();
            assertNull(wolfCert.getSerialNumber());
            wolfCert = null;
        } finally {
            if (v1NegWolfCert != null) {
                v1NegWolfCert.free();
            }
            if (v1PosWolfCert != null) {
                v1PosWolfCert.free();
            }
            if (negWolfCert != null) {
                negWolfCert.free();
            }
            if (wolfCert != null) {
                wolfCert.free();
            }
            name.free();
            genSmall.free();
            gen.free();
        }
    }

    /* Strip the 5-byte v3 [0] EXPLICIT version TLV (A0 03 02 01 02) from a
     * DER-encoded 2048-bit RSA cert (2-byte 0x82 SEQUENCE lengths) to form
     * a parseable X.509 v1 certificate for serial-parsing tests. */
    private static byte[] stripV3VersionTag(byte[] der) {
        assertEquals(0x30, der[0] & 0xFF);
        assertEquals(0x82, der[1] & 0xFF);
        int certLen = ((der[2] & 0xFF) << 8) | (der[3] & 0xFF);
        assertEquals(0x30, der[4] & 0xFF);
        assertEquals(0x82, der[5] & 0xFF);
        int tbsLen = ((der[6] & 0xFF) << 8) | (der[7] & 0xFF);
        /* Verify A0 03 02 01 02 starts at offset 8 */
        assertEquals(0xA0, der[8] & 0xFF);
        assertEquals(0x03, der[9] & 0xFF);

        byte[] out = new byte[der.length - 5];
        System.arraycopy(der, 0, out, 0, 8);
        System.arraycopy(der, 13, out, 8, der.length - 13);

        int newCertLen = certLen - 5;
        int newTbsLen = tbsLen - 5;
        out[2] = (byte)((newCertLen >> 8) & 0xFF);
        out[3] = (byte)(newCertLen & 0xFF);
        out[6] = (byte)((newTbsLen >> 8) & 0xFF);
        out[7] = (byte)(newTbsLen & 0xFF);
        return out;
    }

    private byte[] expectedTbs = {
        (byte)0x30, (byte)0x82, (byte)0x03, (byte)0x3f,
        (byte)0xa0, (byte)0x03, (byte)0x02, (byte)0x01,
        (byte)0x02, (byte)0x02, (byte)0x0d, (byte)0x02,
        (byte)0x03, (byte)0xe5, (byte)0xae, (byte)0xc5,
        (byte)0x8d, (byte)0x04, (byte)0x25, (byte)0x1a,
        (byte)0xab, (byte)0x11, (byte)0x25, (byte)0xaa,
        (byte)0x30, (byte)0x0d, (byte)0x06, (byte)0x09,
        (byte)0x2a, (byte)0x86, (byte)0x48, (byte)0x86,
        (byte)0xf7, (byte)0x0d, (byte)0x01, (byte)0x01,
        (byte)0x0c, (byte)0x05, (byte)0x00, (byte)0x30,
        (byte)0x47, (byte)0x31, (byte)0x0b, (byte)0x30,
        (byte)0x09, (byte)0x06, (byte)0x03, (byte)0x55,
        (byte)0x04, (byte)0x06, (byte)0x13, (byte)0x02,
        (byte)0x55, (byte)0x53, (byte)0x31, (byte)0x22,
        (byte)0x30, (byte)0x20, (byte)0x06, (byte)0x03,
        (byte)0x55, (byte)0x04, (byte)0x0a, (byte)0x13,
        (byte)0x19, (byte)0x47, (byte)0x6f, (byte)0x6f,
        (byte)0x67, (byte)0x6c, (byte)0x65, (byte)0x20,
        (byte)0x54, (byte)0x72, (byte)0x75, (byte)0x73,
        (byte)0x74, (byte)0x20, (byte)0x53, (byte)0x65,
        (byte)0x72, (byte)0x76, (byte)0x69, (byte)0x63,
        (byte)0x65, (byte)0x73, (byte)0x20, (byte)0x4c,
        (byte)0x4c, (byte)0x43, (byte)0x31, (byte)0x14,
        (byte)0x30, (byte)0x12, (byte)0x06, (byte)0x03,
        (byte)0x55, (byte)0x04, (byte)0x03, (byte)0x13,
        (byte)0x0b, (byte)0x47, (byte)0x54, (byte)0x53,
        (byte)0x20, (byte)0x52, (byte)0x6f, (byte)0x6f,
        (byte)0x74, (byte)0x20, (byte)0x52, (byte)0x32,
        (byte)0x30, (byte)0x1e, (byte)0x17, (byte)0x0d,
        (byte)0x31, (byte)0x36, (byte)0x30, (byte)0x36,
        (byte)0x32, (byte)0x32, (byte)0x30, (byte)0x30,
        (byte)0x30, (byte)0x30, (byte)0x30, (byte)0x30,
        (byte)0x5a, (byte)0x17, (byte)0x0d, (byte)0x33,
        (byte)0x36, (byte)0x30, (byte)0x36, (byte)0x32,
        (byte)0x32, (byte)0x30, (byte)0x30, (byte)0x30,
        (byte)0x30, (byte)0x30, (byte)0x30, (byte)0x5a,
        (byte)0x30, (byte)0x47, (byte)0x31, (byte)0x0b,
        (byte)0x30, (byte)0x09, (byte)0x06, (byte)0x03,
        (byte)0x55, (byte)0x04, (byte)0x06, (byte)0x13,
        (byte)0x02, (byte)0x55, (byte)0x53, (byte)0x31,
        (byte)0x22, (byte)0x30, (byte)0x20, (byte)0x06,
        (byte)0x03, (byte)0x55, (byte)0x04, (byte)0x0a,
        (byte)0x13, (byte)0x19, (byte)0x47, (byte)0x6f,
        (byte)0x6f, (byte)0x67, (byte)0x6c, (byte)0x65,
        (byte)0x20, (byte)0x54, (byte)0x72, (byte)0x75,
        (byte)0x73, (byte)0x74, (byte)0x20, (byte)0x53,
        (byte)0x65, (byte)0x72, (byte)0x76, (byte)0x69,
        (byte)0x63, (byte)0x65, (byte)0x73, (byte)0x20,
        (byte)0x4c, (byte)0x4c, (byte)0x43, (byte)0x31,
        (byte)0x14, (byte)0x30, (byte)0x12, (byte)0x06,
        (byte)0x03, (byte)0x55, (byte)0x04, (byte)0x03,
        (byte)0x13, (byte)0x0b, (byte)0x47, (byte)0x54,
        (byte)0x53, (byte)0x20, (byte)0x52, (byte)0x6f,
        (byte)0x6f, (byte)0x74, (byte)0x20, (byte)0x52,
        (byte)0x32, (byte)0x30, (byte)0x82, (byte)0x02,
        (byte)0x22, (byte)0x30, (byte)0x0d, (byte)0x06,
        (byte)0x09, (byte)0x2a, (byte)0x86, (byte)0x48,
        (byte)0x86, (byte)0xf7, (byte)0x0d, (byte)0x01,
        (byte)0x01, (byte)0x01, (byte)0x05, (byte)0x00,
        (byte)0x03, (byte)0x82, (byte)0x02, (byte)0x0f,
        (byte)0x00, (byte)0x30, (byte)0x82, (byte)0x02,
        (byte)0x0a, (byte)0x02, (byte)0x82, (byte)0x02,
        (byte)0x01, (byte)0x00, (byte)0xce, (byte)0xde,
        (byte)0xfd, (byte)0xa6, (byte)0xfb, (byte)0xec,
        (byte)0xec, (byte)0x14, (byte)0x34, (byte)0x3c,
        (byte)0x07, (byte)0x06, (byte)0x5a, (byte)0x6c,
        (byte)0x59, (byte)0xf7, (byte)0x19, (byte)0x35,
        (byte)0xdd, (byte)0xf7, (byte)0xc1, (byte)0x9d,
        (byte)0x55, (byte)0xaa, (byte)0xd3, (byte)0xcd,
        (byte)0x3b, (byte)0xa4, (byte)0x93, (byte)0x72,
        (byte)0xef, (byte)0x0a, (byte)0xfa, (byte)0x6d,
        (byte)0x9d, (byte)0xf6, (byte)0xf0, (byte)0x85,
        (byte)0x80, (byte)0x5b, (byte)0xa1, (byte)0x48,
        (byte)0x52, (byte)0x9f, (byte)0x39, (byte)0xc5,
        (byte)0xb7, (byte)0xee, (byte)0x28, (byte)0xac,
        (byte)0xef, (byte)0xcb, (byte)0x76, (byte)0x68,
        (byte)0x14, (byte)0xb9, (byte)0xdf, (byte)0xad,
        (byte)0x01, (byte)0x6c, (byte)0x99, (byte)0x1f,
        (byte)0xc4, (byte)0x22, (byte)0x1d, (byte)0x9f,
        (byte)0xfe, (byte)0x72, (byte)0x77, (byte)0xe0,
        (byte)0x2c, (byte)0x5b, (byte)0xaf, (byte)0xe4,
        (byte)0x04, (byte)0xbf, (byte)0x4f, (byte)0x72,
        (byte)0xa0, (byte)0x1a, (byte)0x34, (byte)0x98,
        (byte)0xe8, (byte)0x39, (byte)0x68, (byte)0xec,
        (byte)0x95, (byte)0x25, (byte)0x7b, (byte)0x76,
        (byte)0xa1, (byte)0xe6, (byte)0x69, (byte)0xb9,
        (byte)0x85, (byte)0x19, (byte)0xbd, (byte)0x89,
        (byte)0x8c, (byte)0xfe, (byte)0xad, (byte)0xed,
        (byte)0x36, (byte)0xea, (byte)0x73, (byte)0xbc,
        (byte)0xff, (byte)0x83, (byte)0xe2, (byte)0xcb,
        (byte)0x7d, (byte)0xc1, (byte)0xd2, (byte)0xce,
        (byte)0x4a, (byte)0xb3, (byte)0x8d, (byte)0x05,
        (byte)0x9e, (byte)0x8b, (byte)0x49, (byte)0x93,
        (byte)0xdf, (byte)0xc1, (byte)0x5b, (byte)0xd0,
        (byte)0x6e, (byte)0x5e, (byte)0xf0, (byte)0x2e,
        (byte)0x30, (byte)0x2e, (byte)0x82, (byte)0xfc,
        (byte)0xfa, (byte)0xbc, (byte)0xb4, (byte)0x17,
        (byte)0x0a, (byte)0x48, (byte)0xe5, (byte)0x88,
        (byte)0x9b, (byte)0xc5, (byte)0x9b, (byte)0x6b,
        (byte)0xde, (byte)0xb0, (byte)0xca, (byte)0xb4,
        (byte)0x03, (byte)0xf0, (byte)0xda, (byte)0xf4,
        (byte)0x90, (byte)0xb8, (byte)0x65, (byte)0x64,
        (byte)0xf7, (byte)0x5c, (byte)0x4c, (byte)0xad,
        (byte)0xe8, (byte)0x7e, (byte)0x66, (byte)0x5e,
        (byte)0x99, (byte)0xd7, (byte)0xb8, (byte)0xc2,
        (byte)0x3e, (byte)0xc8, (byte)0xd0, (byte)0x13,
        (byte)0x9d, (byte)0xad, (byte)0xee, (byte)0xe4,
        (byte)0x45, (byte)0x7b, (byte)0x89, (byte)0x55,
        (byte)0xf7, (byte)0x8a, (byte)0x1f, (byte)0x62,
        (byte)0x52, (byte)0x84, (byte)0x12, (byte)0xb3,
        (byte)0xc2, (byte)0x40, (byte)0x97, (byte)0xe3,
        (byte)0x8a, (byte)0x1f, (byte)0x47, (byte)0x91,
        (byte)0xa6, (byte)0x74, (byte)0x5a, (byte)0xd2,
        (byte)0xf8, (byte)0xb1, (byte)0x63, (byte)0x28,
        (byte)0x10, (byte)0xb8, (byte)0xb3, (byte)0x09,
        (byte)0xb8, (byte)0x56, (byte)0x77, (byte)0x40,
        (byte)0xa2, (byte)0x26, (byte)0x98, (byte)0x79,
        (byte)0xc6, (byte)0xfe, (byte)0xdf, (byte)0x25,
        (byte)0xee, (byte)0x3e, (byte)0xe5, (byte)0xa0,
        (byte)0x7f, (byte)0xd4, (byte)0x61, (byte)0x0f,
        (byte)0x51, (byte)0x4b, (byte)0x3c, (byte)0x3f,
        (byte)0x8c, (byte)0xda, (byte)0xe1, (byte)0x70,
        (byte)0x74, (byte)0xd8, (byte)0xc2, (byte)0x68,
        (byte)0xa1, (byte)0xf9, (byte)0xc1, (byte)0x0c,
        (byte)0xe9, (byte)0xa1, (byte)0xe2, (byte)0x7f,
        (byte)0xbb, (byte)0x55, (byte)0x3c, (byte)0x76,
        (byte)0x06, (byte)0xee, (byte)0x6a, (byte)0x4e,
        (byte)0xcc, (byte)0x92, (byte)0x88, (byte)0x30,
        (byte)0x4d, (byte)0x9a, (byte)0xbd, (byte)0x4f,
        (byte)0x0b, (byte)0x48, (byte)0x9a, (byte)0x84,
        (byte)0xb5, (byte)0x98, (byte)0xa3, (byte)0xd5,
        (byte)0xfb, (byte)0x73, (byte)0xc1, (byte)0x57,
        (byte)0x61, (byte)0xdd, (byte)0x28, (byte)0x56,
        (byte)0x75, (byte)0x13, (byte)0xae, (byte)0x87,
        (byte)0x8e, (byte)0xe7, (byte)0x0c, (byte)0x51,
        (byte)0x09, (byte)0x10, (byte)0x75, (byte)0x88,
        (byte)0x4c, (byte)0xbc, (byte)0x8d, (byte)0xf9,
        (byte)0x7b, (byte)0x3c, (byte)0xd4, (byte)0x22,
        (byte)0x48, (byte)0x1f, (byte)0x2a, (byte)0xdc,
        (byte)0xeb, (byte)0x6b, (byte)0xbb, (byte)0x44,
        (byte)0xb1, (byte)0xcb, (byte)0x33, (byte)0x71,
        (byte)0x32, (byte)0x46, (byte)0xaf, (byte)0xad,
        (byte)0x4a, (byte)0xf1, (byte)0x8c, (byte)0xe8,
        (byte)0x74, (byte)0x3a, (byte)0xac, (byte)0xe7,
        (byte)0x1a, (byte)0x22, (byte)0x73, (byte)0x80,
        (byte)0xd2, (byte)0x30, (byte)0xf7, (byte)0x25,
        (byte)0x42, (byte)0xc7, (byte)0x22, (byte)0x3b,
        (byte)0x3b, (byte)0x12, (byte)0xad, (byte)0x96,
        (byte)0x2e, (byte)0xc6, (byte)0xc3, (byte)0x76,
        (byte)0x07, (byte)0xaa, (byte)0x20, (byte)0xb7,
        (byte)0x35, (byte)0x49, (byte)0x57, (byte)0xe9,
        (byte)0x92, (byte)0x49, (byte)0xe8, (byte)0x76,
        (byte)0x16, (byte)0x72, (byte)0x31, (byte)0x67,
        (byte)0x2b, (byte)0x96, (byte)0x7e, (byte)0x8a,
        (byte)0xa3, (byte)0xc7, (byte)0x94, (byte)0x56,
        (byte)0x22, (byte)0xbf, (byte)0x6a, (byte)0x4b,
        (byte)0x7e, (byte)0x01, (byte)0x21, (byte)0xb2,
        (byte)0x23, (byte)0x32, (byte)0xdf, (byte)0xe4,
        (byte)0x9a, (byte)0x44, (byte)0x6d, (byte)0x59,
        (byte)0x5b, (byte)0x5d, (byte)0xf5, (byte)0x00,
        (byte)0xa0, (byte)0x1c, (byte)0x9b, (byte)0xc6,
        (byte)0x78, (byte)0x97, (byte)0x8d, (byte)0x90,
        (byte)0xff, (byte)0x9b, (byte)0xc8, (byte)0xaa,
        (byte)0xb4, (byte)0xaf, (byte)0x11, (byte)0x51,
        (byte)0x39, (byte)0x5e, (byte)0xd9, (byte)0xfb,
        (byte)0x67, (byte)0xad, (byte)0xd5, (byte)0x5b,
        (byte)0x11, (byte)0x9d, (byte)0x32, (byte)0x9a,
        (byte)0x1b, (byte)0xbd, (byte)0xd5, (byte)0xba,
        (byte)0x5b, (byte)0xa5, (byte)0xc9, (byte)0xcb,
        (byte)0x25, (byte)0x69, (byte)0x53, (byte)0x55,
        (byte)0x27, (byte)0x5c, (byte)0xe0, (byte)0xca,
        (byte)0x36, (byte)0xcb, (byte)0x88, (byte)0x61,
        (byte)0xfb, (byte)0x1e, (byte)0xb7, (byte)0xd0,
        (byte)0xcb, (byte)0xee, (byte)0x16, (byte)0xfb,
        (byte)0xd3, (byte)0xa6, (byte)0x4c, (byte)0xde,
        (byte)0x92, (byte)0xa5, (byte)0xd4, (byte)0xe2,
        (byte)0xdf, (byte)0xf5, (byte)0x06, (byte)0x54,
        (byte)0xde, (byte)0x2e, (byte)0x9d, (byte)0x4b,
        (byte)0xb4, (byte)0x93, (byte)0x30, (byte)0xaa,
        (byte)0x81, (byte)0xce, (byte)0xdd, (byte)0x1a,
        (byte)0xdc, (byte)0x51, (byte)0x73, (byte)0x0d,
        (byte)0x4f, (byte)0x70, (byte)0xe9, (byte)0xe5,
        (byte)0xb6, (byte)0x16, (byte)0x21, (byte)0x19,
        (byte)0x79, (byte)0xb2, (byte)0xe6, (byte)0x89,
        (byte)0x0b, (byte)0x75, (byte)0x64, (byte)0xca,
        (byte)0xd5, (byte)0xab, (byte)0xbc, (byte)0x09,
        (byte)0xc1, (byte)0x18, (byte)0xa1, (byte)0xff,
        (byte)0xd4, (byte)0x54, (byte)0xa1, (byte)0x85,
        (byte)0x3c, (byte)0xfd, (byte)0x14, (byte)0x24,
        (byte)0x03, (byte)0xb2, (byte)0x87, (byte)0xd3,
        (byte)0xa4, (byte)0xb7, (byte)0x02, (byte)0x03,
        (byte)0x01, (byte)0x00, (byte)0x01, (byte)0xa3,
        (byte)0x42, (byte)0x30, (byte)0x40, (byte)0x30,
        (byte)0x0e, (byte)0x06, (byte)0x03, (byte)0x55,
        (byte)0x1d, (byte)0x0f, (byte)0x01, (byte)0x01,
        (byte)0xff, (byte)0x04, (byte)0x04, (byte)0x03,
        (byte)0x02, (byte)0x01, (byte)0x86, (byte)0x30,
        (byte)0x0f, (byte)0x06, (byte)0x03, (byte)0x55,
        (byte)0x1d, (byte)0x13, (byte)0x01, (byte)0x01,
        (byte)0xff, (byte)0x04, (byte)0x05, (byte)0x30,
        (byte)0x03, (byte)0x01, (byte)0x01, (byte)0xff,
        (byte)0x30, (byte)0x1d, (byte)0x06, (byte)0x03,
        (byte)0x55, (byte)0x1d, (byte)0x0e, (byte)0x04,
        (byte)0x16, (byte)0x04, (byte)0x14, (byte)0xbb,
        (byte)0xff, (byte)0xca, (byte)0x8e, (byte)0x23,
        (byte)0x9f, (byte)0x4f, (byte)0x99, (byte)0xca,
        (byte)0xdb, (byte)0xe2, (byte)0x68, (byte)0xa6,
        (byte)0xa5, (byte)0x15, (byte)0x27, (byte)0x17,
        (byte)0x1e, (byte)0xd9, (byte)0x0e
    };

    private byte[] expectedPkey = {
        (byte)0x30, (byte)0x82, (byte)0x01, (byte)0x22,
        (byte)0x30, (byte)0x0D, (byte)0x06, (byte)0x09,
        (byte)0x2A, (byte)0x86, (byte)0x48, (byte)0x86,
        (byte)0xF7, (byte)0x0D, (byte)0x01, (byte)0x01,
        (byte)0x01, (byte)0x05, (byte)0x00, (byte)0x03,
        (byte)0x82, (byte)0x01, (byte)0x0F, (byte)0x00,
        (byte)0x30, (byte)0x82, (byte)0x01, (byte)0x0A,
        (byte)0x02, (byte)0x82, (byte)0x01, (byte)0x01,
        (byte)0x00, (byte)0xBF, (byte)0x0C, (byte)0xCA,
        (byte)0x2D, (byte)0x14, (byte)0xB2, (byte)0x1E,
        (byte)0x84, (byte)0x42, (byte)0x5B, (byte)0xCD,
        (byte)0x38, (byte)0x1F, (byte)0x4A, (byte)0xF2,
        (byte)0x4D, (byte)0x75, (byte)0x10, (byte)0xF1,
        (byte)0xB6, (byte)0x35, (byte)0x9F, (byte)0xDF,
        (byte)0xCA, (byte)0x7D, (byte)0x03, (byte)0x98,
        (byte)0xD3, (byte)0xAC, (byte)0xDE, (byte)0x03,
        (byte)0x66, (byte)0xEE, (byte)0x2A, (byte)0xF1,
        (byte)0xD8, (byte)0xB0, (byte)0x7D, (byte)0x6E,
        (byte)0x07, (byte)0x54, (byte)0x0B, (byte)0x10,
        (byte)0x98, (byte)0x21, (byte)0x4D, (byte)0x80,
        (byte)0xCB, (byte)0x12, (byte)0x20, (byte)0xE7,
        (byte)0xCC, (byte)0x4F, (byte)0xDE, (byte)0x45,
        (byte)0x7D, (byte)0xC9, (byte)0x72, (byte)0x77,
        (byte)0x32, (byte)0xEA, (byte)0xCA, (byte)0x90,
        (byte)0xBB, (byte)0x69, (byte)0x52, (byte)0x10,
        (byte)0x03, (byte)0x2F, (byte)0xA8, (byte)0xF3,
        (byte)0x95, (byte)0xC5, (byte)0xF1, (byte)0x8B,
        (byte)0x62, (byte)0x56, (byte)0x1B, (byte)0xEF,
        (byte)0x67, (byte)0x6F, (byte)0xA4, (byte)0x10,
        (byte)0x41, (byte)0x95, (byte)0xAD, (byte)0x0A,
        (byte)0x9B, (byte)0xE3, (byte)0xA5, (byte)0xC0,
        (byte)0xB0, (byte)0xD2, (byte)0x70, (byte)0x76,
        (byte)0x50, (byte)0x30, (byte)0x5B, (byte)0xA8,
        (byte)0xE8, (byte)0x08, (byte)0x2C, (byte)0x7C,
        (byte)0xED, (byte)0xA7, (byte)0xA2, (byte)0x7A,
        (byte)0x8D, (byte)0x38, (byte)0x29, (byte)0x1C,
        (byte)0xAC, (byte)0xC7, (byte)0xED, (byte)0xF2,
        (byte)0x7C, (byte)0x95, (byte)0xB0, (byte)0x95,
        (byte)0x82, (byte)0x7D, (byte)0x49, (byte)0x5C,
        (byte)0x38, (byte)0xCD, (byte)0x77, (byte)0x25,
        (byte)0xEF, (byte)0xBD, (byte)0x80, (byte)0x75,
        (byte)0x53, (byte)0x94, (byte)0x3C, (byte)0x3D,
        (byte)0xCA, (byte)0x63, (byte)0x5B, (byte)0x9F,
        (byte)0x15, (byte)0xB5, (byte)0xD3, (byte)0x1D,
        (byte)0x13, (byte)0x2F, (byte)0x19, (byte)0xD1,
        (byte)0x3C, (byte)0xDB, (byte)0x76, (byte)0x3A,
        (byte)0xCC, (byte)0xB8, (byte)0x7D, (byte)0xC9,
        (byte)0xE5, (byte)0xC2, (byte)0xD7, (byte)0xDA,
        (byte)0x40, (byte)0x6F, (byte)0xD8, (byte)0x21,
        (byte)0xDC, (byte)0x73, (byte)0x1B, (byte)0x42,
        (byte)0x2D, (byte)0x53, (byte)0x9C, (byte)0xFE,
        (byte)0x1A, (byte)0xFC, (byte)0x7D, (byte)0xAB,
        (byte)0x7A, (byte)0x36, (byte)0x3F, (byte)0x98,
        (byte)0xDE, (byte)0x84, (byte)0x7C, (byte)0x05,
        (byte)0x67, (byte)0xCE, (byte)0x6A, (byte)0x14,
        (byte)0x38, (byte)0x87, (byte)0xA9, (byte)0xF1,
        (byte)0x8C, (byte)0xB5, (byte)0x68, (byte)0xCB,
        (byte)0x68, (byte)0x7F, (byte)0x71, (byte)0x20,
        (byte)0x2B, (byte)0xF5, (byte)0xA0, (byte)0x63,
        (byte)0xF5, (byte)0x56, (byte)0x2F, (byte)0xA3,
        (byte)0x26, (byte)0xD2, (byte)0xB7, (byte)0x6F,
        (byte)0xB1, (byte)0x5A, (byte)0x17, (byte)0xD7,
        (byte)0x38, (byte)0x99, (byte)0x08, (byte)0xFE,
        (byte)0x93, (byte)0x58, (byte)0x6F, (byte)0xFE,
        (byte)0xC3, (byte)0x13, (byte)0x49, (byte)0x08,
        (byte)0x16, (byte)0x0B, (byte)0xA7, (byte)0x4D,
        (byte)0x67, (byte)0x00, (byte)0x52, (byte)0x31,
        (byte)0x67, (byte)0x23, (byte)0x4E, (byte)0x98,
        (byte)0xED, (byte)0x51, (byte)0x45, (byte)0x1D,
        (byte)0xB9, (byte)0x04, (byte)0xD9, (byte)0x0B,
        (byte)0xEC, (byte)0xD8, (byte)0x28, (byte)0xB3,
        (byte)0x4B, (byte)0xBD, (byte)0xED, (byte)0x36,
        (byte)0x79, (byte)0x02, (byte)0x03, (byte)0x01,
        (byte)0x00, (byte)0x01
    };
}
