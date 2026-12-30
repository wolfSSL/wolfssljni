/* WolfSSLTrustX509Test.java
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
import com.wolfssl.WolfSSLCertificate;
import com.wolfssl.WolfSSLException;
import com.wolfssl.WolfSSLCertManager;
import com.wolfssl.provider.jsse.WolfSSLProvider;
import com.wolfssl.test.WolfSSLCertManagerTest;
import com.wolfssl.provider.jsse.WolfSSLTrustX509;
import com.wolfssl.provider.jsse.WolfSSLX509;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Base64;
import java.io.File;
import java.io.FileInputStream;
import java.io.BufferedInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringWriter;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.time.Duration;
import java.time.Instant;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.SignatureException;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.CertificateParsingException;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.InvalidAlgorithmParameterException;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.net.Socket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.KeyManager;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.CertPathTrustManagerParameters;
import javax.net.ssl.KeyStoreBuilderParameters;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.fail;
import static org.junit.Assert.*;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TestRule;

import com.wolfssl.test.TimedTestWatcher;

/**
 *
 * @author wolfSSL
 */
public class WolfSSLTrustX509Test {

    @Rule
    public TestRule testWatcher = TimedTestWatcher.create();

    private static WolfSSLTestFactory tf;
    private String provider = "wolfJSSE";

    @BeforeClass
    public static void testProviderInstallationAtRuntime()
        throws NoSuchProviderException {

        System.out.println("WolfSSLTrustX509 Class");

        /* install wolfJSSE provider at runtime */
        Security.insertProviderAt(new WolfSSLProvider(), 1);

        Provider p = Security.getProvider("wolfJSSE");
        assertNotNull(p);

        try {
            tf = new WolfSSLTestFactory();
        } catch (WolfSSLException e) {
            e.printStackTrace();
            return;
        }

    }

    /* Testing WolfSSLTrustX509.getAcceptedIssuers() with all.jks */
    @Test
    public void testCAParsing()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        X509Certificate cas[];

        String OU[] = { "OU=ECC", "OU=Programming-2048", "OU=Support",
            "OU=Support_1024", "OU=Consulting", "OU=Development",
            "OU=Fast", "OU=Consulting_1024", "OU=Programming-1024" };

        int i = 0;
        int expected = OU.length;

        /* @TODO finding that BKS has different order of certs */
        Assume.assumeFalse(WolfSSLTestFactory.isAndroid());

        /* wolfSSL only returns a list of CA's, server-ecc basic constraint is
         * set to false so it is not added as a CA */
        if (this.provider != null && this.provider.equals("wolfJSSE") &&
            !WolfSSL.trustPeerCertEnabled()) {
            /* one less than SunJSSE because of server-ecc */
            expected = expected - 1;
        }

        tm = tf.createTrustManager("SunX509", tf.allJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];
        cas = x509tm.getAcceptedIssuers();
        if (cas == null) {
            fail("no CAs where found");
            return;
        }

        if (cas.length != expected) {
            fail("wrong number of CAs found: found " + cas.length +
                 ", expected " + expected);
        }

        for (String x: OU) {
            if (this.provider != null &&
                provider.equals("wolfJSSE") && x.equals("OU=ECC")) {
                /* skip checking ECC certs, since not all Java versions
                 * support them */
                if (WolfSSL.trustPeerCertEnabled()) {
                    i++;
                }
                continue;
            }

            if (!cas[i].getSubjectDN().getName().contains(x)) {
                fail("wrong CA found");
            }
            i++;

        }
    }

    @Test
    public void testUseBeforeInit()
        throws NoSuchProviderException, NoSuchAlgorithmException {
        TrustManagerFactory tmf;
        KeyManagerFactory kmf;

        /* @TODO finding that BKS has different order of certs */
        Assume.assumeFalse(WolfSSLTestFactory.isAndroid());

        tmf = TrustManagerFactory.getInstance("SunX509", provider);
        if (tmf == null) {
            fail("failed to get instance of trustmanager factory");
            return;
        }

        try {
            tmf.getTrustManagers();
            fail("getTrustManagers() before init() did not throw an error");
        } catch (IllegalStateException e) {
            /* Expected, TrustManagerFactory not yet initialized */
        }

        kmf = KeyManagerFactory.getInstance("SunX509", provider);
        if (kmf == null) {
            fail("failed to get instance of keymanager factory");
            return;
        }

        try {
            kmf.getKeyManagers();
            fail("getKeyManagers() before init() did not throw an error");
        } catch (IllegalStateException e) {
            /* Expected, KeyManagerFactory not yet initialized */
        }

    }

    /* Testing WolfSSLTrustX509.getAcceptedIssuers() with server.jks */
    @Test
    public void testServerParsing()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        X509Certificate cas[];

        String OU[] = { "OU=Support", "OU=ECC" };

        int i = 0;
        int expected = OU.length;

        /* @TODO finding that BKS has different order of certs */
        Assume.assumeFalse(WolfSSLTestFactory.isAndroid());

        /* wolfSSL only returns a list of CA's, server-ecc basic constraint is
         * set to false so it is not added as a CA */
        if (this.provider != null && this.provider.equals("wolfJSSE") &&
            !WolfSSL.trustPeerCertEnabled()) {
            /* one less than SunJSSE because of server-ecc */
            expected = expected - 1;
        }

        tm = tf.createTrustManager("SunX509", tf.serverJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];
        cas = x509tm.getAcceptedIssuers();
        if (cas == null) {
            fail("no CAs were found");
            return;
        }

        if (cas.length != expected) {
            fail("wrong number of CAs found: found " + cas.length +
                 ", expected " + expected);
        }

        for (String x : OU) {
            if (this.provider != null &&
                provider.equals("wolfJSSE") && x.equals("OU=ECC")) {
                continue;
            }

            if (!cas[i].getSubjectDN().getName().contains(x)) {
                fail("wrong CA found");
            }
            i++;

        }
    }

    /* Testing WolfSSLTrustX509.getAcceptedIssuers() with all_mixed.jks */
    @Test
    public void testCAParsingMixed()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        X509Certificate cas[];

        String OU[] = { "OU=Consulting", "OU=Programming-2048", "OU=Fast",
            "OU=Support", "OU=ECC", "OU=Programming-1024", "OU=Consulting_1024",
            "OU=Support_1024" };

        int i = 0, j;
        int expected = OU.length;

        /* @TODO finding that BKS has different order of certs */
        Assume.assumeFalse(WolfSSLTestFactory.isAndroid());
        /* wolfSSL only returns a list of CA's, server-ecc basic constraint is
         * set to false so it is not added as a CA */
        if (this.provider != null && this.provider.equals("wolfJSSE") &&
            !WolfSSL.trustPeerCertEnabled()) {
            /* one less than SunJSSE because of server-ecc */
            expected = expected - 1;
        }

        tm = tf.createTrustManager("SunX509", tf.allMixedJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];
        cas = x509tm.getAcceptedIssuers();
        if (cas == null) {
            fail("no CAs where found");
            return;
        }

        if (cas.length != expected) {
            fail("wrong number of CAs found: found " + cas.length +
                 ", expected " + expected);
        }

        for (j = 0; j < OU.length && i < cas.length; j++) {
            if (this.provider != null &&
                    provider.equals("wolfJSSE") && OU[j].equals("OU=ECC")) {
                /* skip checking ECC certs, since not all Java versions
                 * support them */
                if (WolfSSL.trustPeerCertEnabled()) {
                    i++;
                }
                continue;
            }

            if (!cas[i].getSubjectDN().getName().contains(OU[j])) {
                fail("wrong CA found");
            }
            i++;

        }
    }

    @Test
    public void testSystemLoad()
        throws NoSuchAlgorithmException, KeyStoreException, IOException,
               CertificateException, NoSuchProviderException {

        String file = System.getProperty("javax.net.ssl.trustStore");
        TrustManager[] tm;

        if (file == null) {
            String home = System.getenv("JAVA_HOME");
            if (home != null) {
                File f = new File(home.concat("lib/security/jssecacerts"));
                if (f.exists()) {
                    tm = tf.createTrustManager(
                        "SunX509", (String)null, provider);
                    if (tm == null) {
                        fail("failed to create trustmanager with default");
                    }
                    return;
                }
                else {
                    f = new File(home.concat("lib/security/cacerts"));
                    if (f.exists()) {
                        tm = tf.createTrustManager(
                            "SunX509", (String)null, provider);
                        if (tm == null) {
                            fail("failed to create trustmanager with default");
                        }
                        return;
                    }
                }
            }
        }
        else {
            tm = tf.createTrustManager("SunX509", (String)null, provider);
            if (tm == null) {
                fail("failed to create trustmanager with default");
            }
            return;
        }

        /* case of no default found */
    }

    @Test
    public void testVerify()
        throws NoSuchProviderException, NoSuchAlgorithmException,
            KeyStoreException, FileNotFoundException, IOException,
            CertificateException, NoSuchAlgorithmException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        X509Certificate cas[];
        InputStream stream;
        KeyStore ks;

        /* success case */
        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];
        cas = x509tm.getAcceptedIssuers();
        if (cas == null) {
            fail("no CAs where found");
            return;
        }

        ks = KeyStore.getInstance(tf.keyStoreType);
        stream = new FileInputStream(tf.serverJKS);
        ks.load(stream, "wolfSSL test".toCharArray());
        stream.close();
        try {
            x509tm.checkServerTrusted(new X509Certificate[] {
            (X509Certificate)ks.getCertificate("server") }, "RSA");
        }
        catch (Exception e) {
            fail("failed to verify");
        }

        /* fail case */
        tm = tf.createTrustManager("SunX509", tf.serverJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];
        cas = x509tm.getAcceptedIssuers();
        if (cas == null) {
            fail("no CAs where found");
        }

        ks = KeyStore.getInstance(tf.keyStoreType);
        stream = new FileInputStream(tf.clientJKS);
        ks.load(stream, "wolfSSL test".toCharArray());
        stream.close();
        try {
            x509tm.checkServerTrusted(new X509Certificate[] {
            (X509Certificate)ks.getCertificate("ca-ecc-cert") }, "ECC");
            fail("able to verify when should not have");
        }
        catch (Exception e) {
            /* expected to error out */
        }
    }

    @Test
    public void testVerifyRsaPss()
        throws NoSuchProviderException, NoSuchAlgorithmException,
            KeyStoreException, FileNotFoundException, IOException,
            CertificateException {

        /* skip if RSA_PSS is not compiled in at native level */
        Assume.assumeTrue(WolfSSL.RsaPssEnabled());

        TrustManager[] tm;
        X509TrustManager x509tm;
        X509Certificate cas[];
        InputStream stream;
        KeyStore ks;

        tm = tf.createTrustManager("SunX509", tf.caServerJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }

        x509tm = (X509TrustManager) tm[0];
        cas = x509tm.getAcceptedIssuers();
        if (cas == null) {
            fail("no CAs where found");
            return;
        }

        ks = KeyStore.getInstance(tf.keyStoreType);
        stream = new FileInputStream(tf.serverRSAPSSJKS);
        ks.load(stream, "wolfSSL test".toCharArray());
        stream.close();
        try {
            x509tm.checkServerTrusted(new X509Certificate[] {
            (X509Certificate)ks.getCertificate("server-rsapss") },
                "RSASSA-PSS");
        }
        catch (Exception e) {
            e.printStackTrace();
            fail("failed to verify");
        }

    }

    @Test
    public void testCheckServerTrustedWithChain()
        throws NoSuchProviderException, NoSuchAlgorithmException,
            KeyStoreException, FileNotFoundException, IOException,
            CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        FileInputStream fis = null;
        BufferedInputStream bis = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        String rsaServerCert =
            "examples/certs/intermediate/server-int-cert.pem";
        String rsaInt1Cert = "examples/certs/intermediate/ca-int-cert.pem";
        String rsaInt2Cert = "examples/certs/intermediate/ca-int2-cert.pem";

        String eccServerCert =
            "examples/certs/intermediate/server-int-ecc-cert.pem";
        String eccInt1Cert = "examples/certs/intermediate/ca-int-ecc-cert.pem";
        String eccInt2Cert = "examples/certs/intermediate/ca-int2-ecc-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            rsaServerCert = "/data/local/tmp/" + rsaServerCert;
            rsaInt1Cert = "/data/local/tmp/" + rsaInt1Cert;
            rsaInt2Cert = "/data/local/tmp/" + rsaInt2Cert;

            eccServerCert = "/data/local/tmp/" + eccServerCert;
            eccInt1Cert = "/data/local/tmp/" + eccInt1Cert;
            eccInt2Cert = "/data/local/tmp/" + eccInt2Cert;
        }

        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }

        x509tm = (X509TrustManager) tm[0];

        /* ---------- RSA Based Chain ---------- */

        /* build up X509Certificate[] chain */
        certArray = new X509Certificate[3];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(rsaServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 1 */
        fis = new FileInputStream(rsaInt1Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 2 */
        fis = new FileInputStream(rsaInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-cert.pem) should be in caJKS */
        try {
            x509tm.checkServerTrusted(certArray, "RSA");
        } catch (CertificateException e) {
            fail("Failed verify of RSA chain with intermediates");
        }

        /* ---------- ECC Based Chain ---------- */

        /* build up X509Certificate[] chain */
        certArray = new X509Certificate[3];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(eccServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 1 */
        fis = new FileInputStream(eccInt1Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 2 */
        fis = new FileInputStream(eccInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-ecc-cert.pem) should be in caJKS */
        try {
            x509tm.checkServerTrusted(certArray, "ECC");
        } catch (CertificateException e) {
            fail("Failed verify of ECC chain with intermediates");
        }

    }

    @Test
    public void testCheckServerTrustedWithBadChainCert()
        throws NoSuchProviderException, NoSuchAlgorithmException,
            KeyStoreException, FileNotFoundException, IOException,
            CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        FileInputStream fis = null;
        BufferedInputStream bis = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        String rsaServerCert =
            "examples/certs/intermediate/server-int-cert.pem";
        /* wrong/bad CA as intermediate, should not verify. Using int CA
         * from ECC chain but correct one is from RSA chain. */
        String rsaInt1CertWrong =
            "examples/certs/intermediate/ca-int2-ecc-cert.pem";
        String rsaInt2Cert =
            "examples/certs/intermediate/ca-int2-cert.pem";

        String eccServerCert =
            "examples/certs/intermediate/server-int-ecc-cert.pem";
        /* wrong/bad CA as intermediate, should not verify. Using int CA
         * from RSA chain but correct one is from ECC chain. */
        String eccInt1CertWrong =
            "examples/certs/intermediate/ca-int-cert.pem";
        String eccInt2Cert =
            "examples/certs/intermediate/ca-int2-ecc-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            rsaServerCert = "/data/local/tmp/" + rsaServerCert;
            rsaInt1CertWrong = "/data/local/tmp/" + rsaInt1CertWrong;
            rsaInt2Cert = "/data/local/tmp/" + rsaInt2Cert;

            eccServerCert = "/data/local/tmp/" + eccServerCert;
            eccInt1CertWrong = "/data/local/tmp/" + eccInt1CertWrong;
            eccInt2Cert = "/data/local/tmp/" + eccInt2Cert;
        }

        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }

        x509tm = (X509TrustManager) tm[0];

        /* ---------- RSA Based Chain ---------- */

        /* build up X509Certificate[] chain */
        certArray = new X509Certificate[3];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(rsaServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 1 (wrong one, should cause error) */
        fis = new FileInputStream(rsaInt1CertWrong);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 2 */
        fis = new FileInputStream(rsaInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-cert.pem) should be in caJKS */
        try {
            x509tm.checkServerTrusted(certArray, "RSA");
            fail("Verified RSA chain with bad CA, but shouldn't have");
        } catch (CertificateException e) {
            /* expected, should fail with wrong intermediate chain CA */
        }

        /* ---------- ECC Based Chain ---------- */

        /* build up X509Certificate[] chain */
        certArray = new X509Certificate[3];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(eccServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 1 (wrong one, should cause error) */
        fis = new FileInputStream(eccInt1CertWrong);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 2 */
        fis = new FileInputStream(eccInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-ecc-cert.pem) should be in caJKS */
        try {
            x509tm.checkServerTrusted(certArray, "ECC");
            fail("Verified RSA chain with bad CA, but shouldn't have");
        } catch (CertificateException e) {
            /* expected, should fail with wrong intermediate chain CA */
        }

    }

    @Test
    public void testCheckServerTrustedWithWrongChain()
        throws NoSuchProviderException, NoSuchAlgorithmException,
            KeyStoreException, FileNotFoundException, IOException,
            CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        FileInputStream fis = null;
        BufferedInputStream bis = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        /* server/peer cert is ECC, but is using RSA example chain. Should
         * not verify correctly */
        String rsaServerCert =
            "examples/certs/intermediate/server-int-ecc-cert.pem";
        String rsaInt1Cert = "examples/certs/intermediate/ca-int-cert.pem";
        String rsaInt2Cert = "examples/certs/intermediate/ca-int2-cert.pem";

        /* server/peer cert is RSA, but is using ECC example chain. Should
         * not verify correctly */
        String eccServerCert =
            "examples/certs/intermediate/server-int-cert.pem";
        String eccInt1Cert = "examples/certs/intermediate/ca-int-ecc-cert.pem";
        String eccInt2Cert = "examples/certs/intermediate/ca-int2-ecc-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            rsaServerCert = "/data/local/tmp/" + rsaServerCert;
            rsaInt1Cert = "/data/local/tmp/" + rsaInt1Cert;
            rsaInt2Cert = "/data/local/tmp/" + rsaInt2Cert;

            eccServerCert = "/data/local/tmp/" + eccServerCert;
            eccInt1Cert = "/data/local/tmp/" + eccInt1Cert;
            eccInt2Cert = "/data/local/tmp/" + eccInt2Cert;
        }

        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }

        x509tm = (X509TrustManager) tm[0];

        /* ---------- ECC Peer Cert, RSA chain ---------- */

        /* build up X509Certificate[] chain */
        certArray = new X509Certificate[3];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(rsaServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 1 (wrong one, should cause error) */
        fis = new FileInputStream(rsaInt1Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 2 */
        fis = new FileInputStream(rsaInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-ecc-cert.pem) should be in caJKS */
        try {
            x509tm.checkServerTrusted(certArray, "ECC");
            fail("Verified cert with wrong chain, should not happen");
        } catch (CertificateException e) {
            /* expected, should fail with wrong intermediate chain CA */
        }

        /* ---------- RSA Peer Cert, ECC chain ---------- */

        /* build up X509Certificate[] chain */
        certArray = new X509Certificate[3];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(eccServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 1 (wrong one, should cause error) */
        fis = new FileInputStream(eccInt1Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 2 */
        fis = new FileInputStream(eccInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-cert.pem) should be in caJKS */
        try {
            x509tm.checkServerTrusted(certArray, "RSA");
            fail("Verified cert with wrong chain, should not happen");
        } catch (CertificateException e) {
            /* expected, should fail with wrong intermediate chain CA */
        }

    }

    @Test
    public void testCheckServerTrustedMissingChain()
        throws NoSuchProviderException, NoSuchAlgorithmException,
            KeyStoreException, FileNotFoundException, IOException,
            CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        FileInputStream fis = null;
        BufferedInputStream bis = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        /* RSA chain, missing intermediate CA 1 */
        String rsaServerCert =
            "examples/certs/intermediate/server-int-cert.pem";
        String rsaInt2Cert =
            "examples/certs/intermediate/ca-int2-cert.pem";

        /* ECC chain, missing intermediate CA 1 */
        String eccServerCert =
            "examples/certs/intermediate/server-int-ecc-cert.pem";
        String eccInt2Cert =
            "examples/certs/intermediate/ca-int2-ecc-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            rsaServerCert = "/data/local/tmp/" + rsaServerCert;
            rsaInt2Cert = "/data/local/tmp/" + rsaInt2Cert;

            eccServerCert = "/data/local/tmp/" + eccServerCert;
            eccInt2Cert = "/data/local/tmp/" + eccInt2Cert;
        }

        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }

        x509tm = (X509TrustManager) tm[0];

        /* ---------- RSA Cert Chain ---------- */

        /* build up X509Certificate[] chain, missing intermediate 1 */
        certArray = new X509Certificate[2];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(rsaServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 2 */
        fis = new FileInputStream(rsaInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* try to verify chain, root (certs/ca-cert.pem) should be in caJKS */
        try {
            x509tm.checkServerTrusted(certArray, "RSA");
            fail("Did not fail verify like expected when missing intermediate");
        } catch (CertificateException e) {
            /* Expected, missing intermediate 1 from chain */
        }

        /* ---------- ECC Cert Chain ---------- */

        /* build up X509Certificate[] chain, missing intermediate 1 */
        certArray = new X509Certificate[2];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(eccServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 2 */
        fis = new FileInputStream(eccInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* try to verify chain, root (certs/ca-cert.pem) should be in caJKS */
        try {
            x509tm.checkServerTrusted(certArray, "ECC");
            fail("Did not fail verify like expected when missing intermediate");
        } catch (CertificateException e) {
            /* Expected, missing intermediate 1 from chain */
        }

    }

    @Test
    public void testCheckServerTrustedWithChainWrongOrder()
        throws NoSuchProviderException, NoSuchAlgorithmException,
            KeyStoreException, FileNotFoundException, IOException,
            CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        FileInputStream fis = null;
        BufferedInputStream bis = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        /* RSA chain, out of order intermediate CAs */
        String rsaServerCert =
            "examples/certs/intermediate/server-int-cert.pem";
        String rsaInt1Cert =
            "examples/certs/intermediate/ca-int-cert.pem";
        String rsaInt2Cert =
            "examples/certs/intermediate/ca-int2-cert.pem";

        /* ECC chain, out of order intermediate CAs */
        String eccServerCert =
            "examples/certs/intermediate/server-int-ecc-cert.pem";
        String eccInt1Cert =
            "examples/certs/intermediate/ca-int-ecc-cert.pem";
        String eccInt2Cert =
            "examples/certs/intermediate/ca-int2-ecc-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            rsaServerCert = "/data/local/tmp/" + rsaServerCert;
            rsaInt1Cert = "/data/local/tmp/" + rsaInt1Cert;
            rsaInt2Cert = "/data/local/tmp/" + rsaInt2Cert;

            eccServerCert = "/data/local/tmp/" + eccServerCert;
            eccInt1Cert = "/data/local/tmp/" + eccInt1Cert;
            eccInt2Cert = "/data/local/tmp/" + eccInt2Cert;
        }

        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }

        x509tm = (X509TrustManager) tm[0];

        /* ---------- RSA Cert Chain ---------- */

        /* build up X509Certificate[] chain, out of order intermediates */
        certArray = new X509Certificate[3];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(rsaServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 2 */
        fis = new FileInputStream(rsaInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 1 */
        fis = new FileInputStream(rsaInt1Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-cert.pem) should be in caJKS */
        try {
            x509tm.checkServerTrusted(certArray, "RSA");
        } catch (CertificateException e) {
            fail("Failed verify of RSA chain with intermediates");
        }

        /* ---------- ECC Cert Chain ---------- */

        /* build up X509Certificate[] chain, out of order intermediates */
        certArray = new X509Certificate[3];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(eccServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 2 */
        fis = new FileInputStream(eccInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 1 */
        fis = new FileInputStream(eccInt1Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-ecc-cert.pem) should be in caJKS */
        try {
            x509tm.checkServerTrusted(certArray, "ECC");
        } catch (CertificateException e) {
            fail("Failed verify of ECC chain with intermediates");
        }

    }

    @Test
    public void testCheckServerTrustedWithChainReturnsChain()
        throws NoSuchProviderException, NoSuchAlgorithmException,
            KeyStoreException, FileNotFoundException, IOException,
            CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        WolfSSLTrustX509 wolfX509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        FileInputStream fis = null;
        BufferedInputStream bis = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> retChain = null;

        /* RSA chain */
        String rsaServerCert =
            "examples/certs/intermediate/server-int-cert.pem";
        String rsaInt1Cert = "examples/certs/intermediate/ca-int-cert.pem";
        String rsaInt2Cert = "examples/certs/intermediate/ca-int2-cert.pem";

        /* ECC chain */
        String eccServerCert =
            "examples/certs/intermediate/server-int-ecc-cert.pem";
        String eccInt1Cert = "examples/certs/intermediate/ca-int-ecc-cert.pem";
        String eccInt2Cert = "examples/certs/intermediate/ca-int2-ecc-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            rsaServerCert = "/data/local/tmp/" + rsaServerCert;
            rsaInt1Cert = "/data/local/tmp/" + rsaInt1Cert;
            rsaInt2Cert = "/data/local/tmp/" + rsaInt2Cert;

            eccServerCert = "/data/local/tmp/" + eccServerCert;
            eccInt1Cert = "/data/local/tmp/" + eccInt1Cert;
            eccInt2Cert = "/data/local/tmp/" + eccInt2Cert;
        }

        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }

        x509tm = (X509TrustManager) tm[0];

        /* checkServerTrusted() that returns List<X509Certificate> is non
         * standard, must call directly from WolfSSLTrustX509. Called by
         * okhttp on Android. */
        wolfX509tm = (WolfSSLTrustX509)x509tm;

        /* ---------- RSA Cert Chain ---------- */

        /* build up X509Certificate[] chain, out of order intermediates */
        certArray = new X509Certificate[3];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(rsaServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 1 */
        fis = new FileInputStream(rsaInt1Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 2 */
        fis = new FileInputStream(rsaInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-cert.pem) should be in caJKS */
        try {
            /* hostname cert pinning not supported yet by wolfJSSE */
            retChain = wolfX509tm.checkServerTrusted(certArray,
                                                     "RSA", "localhost");
        } catch (CertificateException e) {
            fail("Failed verify of RSA chain with intermediates");
        }

        if (retChain == null) {
            fail("checkServerTrusted() did not return expected List of certs");
        }

        /* cert chain returned should include peer, ints, and root */
        if (retChain.size() != 4) {
            fail("checkServerTrusted() didn't return expected number of certs");
        }

        /* ---------- ECC Cert Chain ---------- */

        /* build up X509Certificate[] chain, out of order intermediates */
        certArray = new X509Certificate[3];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(eccServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 1 */
        fis = new FileInputStream(eccInt1Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 2 */
        fis = new FileInputStream(eccInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-ecc-cert.pem) should be in caJKS */
        try {
            /* hostname cert pinning not supported yet by wolfJSSE */
            retChain = wolfX509tm.checkServerTrusted(certArray,
                                                     "ECC", "localhost");
        } catch (CertificateException e) {
            fail("Failed verify of ECC chain with intermediates");
        }

        if (retChain == null) {
            fail("checkServerTrusted() did not return expected List of certs");
        }

        /* cert chain returned should include peer, ints, and root */
        if (retChain.size() != 4) {
            fail("checkServerTrusted() didn't return expected number of certs");
        }

    }

    @Test
    public void testCheckServerTrustedWithDuplicatedRootInChain()
        throws NoSuchProviderException, NoSuchAlgorithmException,
            KeyStoreException, FileNotFoundException, IOException,
            CertificateException {

        int rootCount = 0;
        TrustManager[] tm;
        X509TrustManager x509tm;
        WolfSSLTrustX509 wolfX509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        FileInputStream fis = null;
        BufferedInputStream bis = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> retChain = null;

        /* RSA chain, including root (which is already in caJKS) */
        String rsaServerCert =
            "examples/certs/intermediate/server-int-cert.pem";
        String rsaInt2Cert = "examples/certs/intermediate/ca-int2-cert.pem";
        String rsaInt1Cert = "examples/certs/intermediate/ca-int-cert.pem";
        String rsaRootCert = "examples/certs/ca-cert.pem";

        /* ECC chain, including root (which is already in caJKS) */
        String eccServerCert =
            "examples/certs/intermediate/server-int-ecc-cert.pem";
        String eccInt2Cert = "examples/certs/intermediate/ca-int2-ecc-cert.pem";
        String eccInt1Cert = "examples/certs/intermediate/ca-int-ecc-cert.pem";
        String eccRootCert = "examples/certs/ca-ecc-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            rsaServerCert = "/data/local/tmp/" + rsaServerCert;
            rsaInt1Cert = "/data/local/tmp/" + rsaInt1Cert;
            rsaInt2Cert = "/data/local/tmp/" + rsaInt2Cert;
            rsaRootCert = "/data/local/tmp/" + rsaRootCert;

            eccServerCert = "/data/local/tmp/" + eccServerCert;
            eccInt1Cert = "/data/local/tmp/" + eccInt1Cert;
            eccInt2Cert = "/data/local/tmp/" + eccInt2Cert;
            eccRootCert = "/data/local/tmp/" + eccRootCert;
        }

        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }

        x509tm = (X509TrustManager) tm[0];

        /* checkServerTrusted() that returns List<X509Certificate> is non
         * standard, must call directly from WolfSSLTrustX509. Called by
         * okhttp on Android. */
        wolfX509tm = (WolfSSLTrustX509)x509tm;

        /* ---------- RSA Cert Chain ---------- */

        /* build up X509Certificate[] chain, out of order intermediates */
        certArray = new X509Certificate[4];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(rsaServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 1 */
        fis = new FileInputStream(rsaInt1Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 2 */
        fis = new FileInputStream(rsaInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[3]: root CA */
        fis = new FileInputStream(rsaRootCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[3] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-cert.pem) should be in caJKS */
        try {
            /* hostname cert pinning not supported yet by wolfJSSE */
            retChain = wolfX509tm.checkServerTrusted(certArray,
                                                     "RSA", "localhost");
        } catch (CertificateException e) {
            fail("Failed verify of RSA chain with intermediates");
        }

        if (retChain == null) {
            fail("checkServerTrusted() did not return expected List of certs");
        }

        /* cert chain returned should include peer, ints, and root, but
         * not a duplicate of root if in both TrustStore and chain */
        if (retChain.size() != 4) {
            fail("checkServerTrusted() didn't return expected number of certs");
        }

        /* make sure root is not in chain twice */
        rootCount = 0;
        for (X509Certificate x509Cert : retChain) {
            if (x509Cert.equals(cert)) {
                rootCount++;
            }
        }
        if (rootCount != 1) {
            fail("checkServerTrusted() contained more than one copy of root");
        }

        /* ---------- ECC Cert Chain ---------- */

        /* build up X509Certificate[] chain, out of order intermediates */
        certArray = new X509Certificate[4];

        /* certArray[0]: server/peer cert */
        fis = new FileInputStream(eccServerCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[0] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[1]: intermediate CA 1 */
        fis = new FileInputStream(eccInt1Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[1] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[2]: intermediate CA 2 */
        fis = new FileInputStream(eccInt2Cert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[2] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* certArray[3]: root CA */
        fis = new FileInputStream(eccRootCert);
        bis = new BufferedInputStream(fis);
        cert = cf.generateCertificate(bis);
        certArray[3] = (X509Certificate)cert;
        bis.close();
        fis.close();

        /* verify chain, root (certs/ca-ecc-cert.pem) should be in caJKS */
        try {
            /* hostname cert pinning not supported yet by wolfJSSE */
            retChain = wolfX509tm.checkServerTrusted(certArray,
                                                     "ECC", "localhost");
        } catch (CertificateException e) {
            fail("Failed verify of ECC chain with intermediates");
        }

        if (retChain == null) {
            fail("checkServerTrusted() did not return expected List of certs");
        }

        /* cert chain returned should include peer, ints, and root, but
         * not a duplicate of root if in both TrustStore and chain */
        if (retChain.size() != 4) {
            fail("checkServerTrusted() didn't return expected number of certs");
        }

        /* make sure root is not in chain twice */
        rootCount = 0;
        for (X509Certificate x509Cert : retChain) {
            if (x509Cert.equals(cert)) {
                rootCount++;
            }
        }
        if (rootCount != 1) {
            fail("checkServerTrusted() contained more than one copy of root");
        }

    }

    /**
     * Test Android-specific checkServerTrusted method with OCSP and
     * SCT parameters.
     */
    @Test
    public void testCheckServerTrustedAndroid()
        throws Exception {

        WolfSSLTrustX509 wolfX509tm = null;
        TrustManagerFactory tmf;
        TrustManager[] tm;
        KeyStore caJKS;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> retChain = null;
        byte[] dummyOcspData = new byte[] { 0x01, 0x02, 0x03 };
        byte[] dummySctData = new byte[] { 0x04, 0x05, 0x06 };

        String rsaServerCert =
            "examples/certs/intermediate/server-int-cert.pem";
        String intCACert1 =
            "examples/certs/intermediate/ca-int2-cert.pem";
        String intCACert2 =
            "examples/certs/intermediate/ca-int-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            rsaServerCert = "/data/local/tmp/" + rsaServerCert;
            intCACert1 = "/data/local/tmp/" + intCACert1;
            intCACert2 = "/data/local/tmp/" + intCACert2;
        }

        try {
            X509Certificate serverCert;
            X509Certificate intCert1;
            X509Certificate intCert2;

            try (BufferedInputStream bis = new BufferedInputStream(
                    new FileInputStream(rsaServerCert))) {
                serverCert = (X509Certificate)cf.generateCertificate(bis);
            }

            try (BufferedInputStream bis = new BufferedInputStream(
                    new FileInputStream(intCACert1))) {
                intCert1 = (X509Certificate)cf.generateCertificate(bis);
            }

            try (BufferedInputStream bis = new BufferedInputStream(
                    new FileInputStream(intCACert2))) {
                intCert2 = (X509Certificate)cf.generateCertificate(bis);
            }

            X509Certificate[] certArray = new X509Certificate[] {
                serverCert, intCert1, intCert2 };

            caJKS = KeyStore.getInstance(tf.keyStoreType);
            try (FileInputStream stream = new FileInputStream(tf.caJKS)) {
                caJKS.load(stream, "wolfSSL test".toCharArray());
            }

            tmf = TrustManagerFactory.getInstance("X509", "wolfJSSE");
            tmf.init(caJKS);
            tm = tmf.getTrustManagers();

            if (tm.length != 1) {
                fail("TrustManagerFactory did not return single TrustManager");
            }

            wolfX509tm = (WolfSSLTrustX509)tm[0];

            /* Test with null OCSP and SCT data, should behave identically to
             * the 3-parameter method. */
            try {
                retChain = wolfX509tm.checkServerTrusted(certArray,
                    null, null, "RSA", "localhost");
            } catch (CertificateException e) {
                fail("checkServerTrusted failed: " + e.getMessage());
            }

            if (retChain == null) {
                fail("checkServerTrusted() did not return expected " +
                    "List of certs");
            }

            /* cert chain returned should include peer, ints, and root */
            if (retChain.size() != 4) {
                fail("checkServerTrusted() didn't return expected " +
                    "number of certs, got: " + retChain.size());
            }

            /* Test with invalid OCSP data, should fail, SCT data is currently
             * ignored (not supported in native wolfSSL, so dummy SCT is ok. */
            try {
                retChain = wolfX509tm.checkServerTrusted(certArray,
                    dummyOcspData, dummySctData, "RSA", "localhost");

                fail("checkServerTrusted with invalid OCSP data " +
                    "should have thrown CertificateException");

            } catch (CertificateException e) {
                /* Expected */
            }

            /* Test with null OCSP data (a valid use case) */
            try {
                retChain = wolfX509tm.checkServerTrusted(certArray,
                    null, dummySctData, "RSA", "localhost");

            } catch (CertificateException e) {
                fail("checkServerTrusted with null OCSP failed: " +
                    e.getMessage());
            }

            if (retChain == null) {
                fail("checkServerTrusted() with null OCSP did not " +
                    "return expected List of certs");
            }

            if (retChain.size() != 4) {
                fail("checkServerTrusted() with null OCSP didn't " +
                    "return expected number of certs, got: " +
                    retChain.size());
            }

        } catch (Exception e) {
            fail("checkServerTrusted test failed with: " + e.getMessage());
        }

    }

    @Test
    public void testUsingRsaPssCert()
        throws Exception {

        /* skip if RSA_PSS or TLS 1.3 are not compiled in at native level */
        Assume.assumeTrue(WolfSSL.RsaPssEnabled());
        Assume.assumeTrue(WolfSSL.TLSv13Enabled());

        /* Skip on Android: Android's BKS KeyStore implementation cannot
         * extract RSA-PSS private keys. When calling store.getKey() for an
         * RSA-PSS key, it returns null. */
        Assume.assumeFalse(WolfSSLTestFactory.isAndroid());

        SSLContext srvCtx = tf.createSSLContext("TLSv1.3", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", tf.serverRSAPSSJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.3", provider,
            tf.createTrustManager("SunX509", tf.caServerJKS, provider),
            tf.createKeyManager("SunX509", tf.clientRSAPSSJKS, provider));

        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, true, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, true, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);
        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("RSA_PSS cert test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();
        Exception cliException = client.getException();
        if (srvException != null || cliException != null) {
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

    @Test
    public void testX509ExtTrustMgrInternal()
        throws CertificateException, IOException, Exception {

        /* Basic SSLSocket success case, SNI matches server cert CN */
        testX509ExtTrustMgrSSLSocketBasicSuccess();

        /* Basic SSLSocket success case, SNI matches server cert CN,
         * do not call startHandshake(), should still succeed */
        testX509ExtTrustMgrSSLSocketNoStartHandshakeSuccess();
        testX509ExtTrustMgrSSLSocketNoClientStartHandshakeSuccess();
        testX509ExtTrustMgrSSLSocketNoServerStartHandshakeSuccess();

        /* Basic SSLSocket fail case, SNI does not match server cert CN */
        testX509ExtTrustMgrSSLSocketBasicFail();

        /* SSLSocket should fail if trying to use bad endoint alg */
        testX509ExtTrustMgrSSLSocketEndpointAlgFail();

        /* SSLSocket should succeed if server cert changes after resume */
        testX509ExtTrustMgrSSLSocketCertChangeSuccess();

        /* Basic SSLEngine success case, HTTPS hostname verification,
         * SNI matches server cert CN */
        testX509ExtTrustMgrSSLEngineBasicSuccess();

        /* Basic SSLEngine success case, LDAPS hostname verification,
         * SNI matches server cert CN */
        testX509ExtTrustMgrSSLEngineBasicSuccessLDAPS();

        /* Basic SSLEngine fail case, HTTPS hostname verification,
         * SNI does not match server cert CN */
        testX509ExtTrustMgrSSLEngineBasicFail();

        /* Basic SSLEngine fail case, LDAPS hostname verification,
         * SNI does not match server cert CN */
        testX509ExtTrustMgrSSLEngineBasicFailLDAPS();

        /* LDAPS hostname verification test, wildcard failures */
        testX509ExtTrustMgrSSLEngineWildcardFailLDAPS();

        /* LDAPS hostname verification test, wildcard success */
        testX509ExtTrustMgrSSLEngineWildcardSuccessLDAPS();

        /* SSLEngine LDAPS should fail when only SNI matches server cert */
        testX509ExtTrustMgrSSLEngineLDAPSIgnoresSNIFail();

    }

    private void testX509ExtTrustMgrSSLSocketBasicSuccess()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caServerJKS, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, true, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, true, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager basic test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();
        Exception cliException = client.getException();
        if (srvException != null || cliException != null) {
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

    private void testX509ExtTrustMgrSSLSocketNoStartHandshakeSuccess()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caServerJKS, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, false, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, false, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager no startHandshake() test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();
        Exception cliException = client.getException();
        if (srvException != null || cliException != null) {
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

    private void testX509ExtTrustMgrSSLSocketNoClientStartHandshakeSuccess()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caServerJKS, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, true, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, false, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager no startHandshake() test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();
        Exception cliException = client.getException();
        if (srvException != null || cliException != null) {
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

    private void testX509ExtTrustMgrSSLSocketNoServerStartHandshakeSuccess()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caServerJKS, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, false, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, true, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager no startHandshake() test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();
        Exception cliException = client.getException();
        if (srvException != null || cliException != null) {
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

    private void testX509ExtTrustMgrSSLSocketBasicFail()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caServerJKS, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, true, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        /* Correct SNI is www.wolfssl.com, this should cause a failure */
        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.invalid.com", false, false, true, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("X509ExtendedTrustManager basic test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();

        if (srvException == null) {
            throw new Exception("Expecting exception but did not get one");
        }
    }

    private void testX509ExtTrustMgrSSLSocketEndpointAlgFail()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caServerJKS, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, true, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        /* We only support "HTTPS" and "LDAPS" as an endpoint algorithms.
         * Setting "BADTYPE" should fail as unsupported */
        TestArgs clientArgs = new TestArgs(
            "BADTYPE", "www.wolfssl.com", false, false, true, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("X509ExtendedTrustManager basic test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();
        Exception cliException = client.getException();

        if (srvException == null && cliException == null) {
            throw new Exception("Expecting exception but did not get one");
        }
    }

    private void testX509ExtTrustMgrSSLEngineBasicSuccess()
        throws CertificateException, IOException, Exception {

        int ret;
        SSLEngine client;
        SSLEngine server;

        SSLContext ctx = tf.createSSLContext("TLS", provider);
        server = ctx.createSSLEngine();
        client = ctx.createSSLEngine("wolfSSL auth test", 11111);

        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);
        client.setUseClientMode(true);
        server.setUseClientMode(false);

        SSLParameters cliParams = client.getSSLParameters();

        /* Enable Endpoint Identification for hostname verification on client */
        cliParams.setEndpointIdentificationAlgorithm("HTTPS");

        /* Set SNI, used for hostname verification of server cert. Peer cert
         * has altName set to "example.com". */
        SNIHostName sniName = new SNIHostName("example.com");
        List<SNIServerName> sniNames = new ArrayList<>(1);
        sniNames.add(sniName);
        cliParams.setServerNames(sniNames);

        client.setSSLParameters(cliParams);

        ret = tf.testConnection(server, client, null, null, "Test mutual auth");
        if (ret != 0) {
            throw new Exception("Failed SSLEngine connection");
        }
    }

    private void testX509ExtTrustMgrSSLEngineBasicSuccessLDAPS()
        throws CertificateException, IOException, Exception {

        int ret;
        SSLEngine client;
        SSLEngine server;

        SSLContext ctx = tf.createSSLContext("TLS", provider);
        server = ctx.createSSLEngine();
        client = ctx.createSSLEngine("example.com", 11111);

        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);
        client.setUseClientMode(true);
        server.setUseClientMode(false);

        SSLParameters cliParams = client.getSSLParameters();

        /* Enable Endpoint Identification for hostname verification on client */
        cliParams.setEndpointIdentificationAlgorithm("LDAPS");

        /* Not setting SNI, since LDAPS hostname verification requires server
         * name to come directly from when connection was made. Peer cert
         * has altName set to "example.com" */

        client.setSSLParameters(cliParams);

        ret = tf.testConnection(server, client, null, null, "Test mutual auth");
        if (ret != 0) {
            throw new Exception("Failed SSLEngine connection");
        }
    }

    private void testX509ExtTrustMgrSSLEngineBasicFail()
        throws CertificateException, IOException, Exception {

        int ret;
        SSLEngine client;
        SSLEngine server;

        SSLContext ctx = tf.createSSLContext("TLS", provider);
        server = ctx.createSSLEngine();
        client = ctx.createSSLEngine("wolfSSL auth test", 11111);

        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);
        client.setUseClientMode(true);
        server.setUseClientMode(false);

        SSLParameters cliParams = client.getSSLParameters();

        /* Enable Endpoint Identification for hostname verification on client */
        cliParams.setEndpointIdentificationAlgorithm("HTTPS");

        /* Set SNI, used for hostname verification of server cert. Peer cert
         * has altName set to "example.com", so "www.invalid.com" should cause
         * a failure. */
        SNIHostName sniName = new SNIHostName("www.invalid.com");
        List<SNIServerName> sniNames = new ArrayList<>(1);
        sniNames.add(sniName);
        cliParams.setServerNames(sniNames);

        client.setSSLParameters(cliParams);

        ret = tf.testConnection(server, client, null, null, "Test mutual auth");
        if (ret == 0) {
            throw new Exception("Expected connection to fail, but did not");
        }
    }

    private void testX509ExtTrustMgrSSLEngineBasicFailLDAPS()
        throws CertificateException, IOException, Exception {

        int ret;
        SSLEngine client;
        SSLEngine server;

        SSLContext ctx = tf.createSSLContext("TLS", provider);
        server = ctx.createSSLEngine();
        /* Setting wrong hostname */
        client = ctx.createSSLEngine("www.invalid.com", 11111);

        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);
        client.setUseClientMode(true);
        server.setUseClientMode(false);

        SSLParameters cliParams = client.getSSLParameters();

        /* Enable Endpoint Identification for hostname verification on client */
        cliParams.setEndpointIdentificationAlgorithm("LDAPS");

        client.setSSLParameters(cliParams);

        ret = tf.testConnection(server, client, null, null, "Test mutual auth");
        if (ret == 0) {
            throw new Exception("Expected connection to fail, but did not");
        }
    }

    private void testX509ExtTrustMgrSSLEngineWildcardFailLDAPS()
        throws CertificateException, IOException, Exception {

        int ret;
        SSLContext srvCtx = null;
        SSLContext cliCtx = null;
        KeyStore srvCertStore = null;
        SSLEngine client = null;
        SSLEngine server = null;
        SSLParameters cliParams = null;

        /* Generate new KeyStore with new self-signed cert. CN is set to
         * invalidname.com so we don't match on that. Subject altName is
         * set to '*.example.com' */
        srvCertStore = tf.generateSelfSignedCertJKS(
            "invalidname.com", "*.example.com", true);

        srvCtx = tf.createSSLContext("TLS", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", srvCertStore, provider));

        cliCtx = tf.createSSLContext("TLS", provider,
            tf.createTrustManager("SunX509", srvCertStore, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* --------------------------------------------------------------------
         * LDAPS hostname verification should fail for 'example.com', since
         * altName contains '*.example.com'
         * ------------------------------------------------------------------ */
        server = srvCtx.createSSLEngine();
        client = cliCtx.createSSLEngine("example.com", 11111);

        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);
        client.setUseClientMode(true);
        server.setUseClientMode(false);

        /* Enable Endpoint Identification for hostname verification on client.
         * Not setting SNI, since LDAPS hostname verification requires server
         * name to come directly from when connection was made. Peer cert
         * has altName set to "example.com" */
        cliParams = client.getSSLParameters();
        cliParams.setEndpointIdentificationAlgorithm("LDAPS");
        client.setSSLParameters(cliParams);

        ret = tf.testConnection(server, client, null, null, "Test mutual auth");
        if (ret == 0) {
            throw new Exception(
                "Should fail SSLEngine connection, but succeeded");
        }

        /* --------------------------------------------------------------------
         * LDAPS hostname verification should fail for 'a.b.example.com', since
         * altName contains '*.example.com' and LDAPS only matches left-most
         * wildcard.
         * ------------------------------------------------------------------ */
        server = srvCtx.createSSLEngine();
        client = cliCtx.createSSLEngine("a.b.example.com", 11111);

        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);
        client.setUseClientMode(true);
        server.setUseClientMode(false);

        /* Enable Endpoint Identification for hostname verification on client.
         * Not setting SNI, since LDAPS hostname verification requires server
         * name to come directly from when connection was made. Peer cert
         * has altName set to "example.com" */
        cliParams = client.getSSLParameters();
        cliParams.setEndpointIdentificationAlgorithm("LDAPS");
        client.setSSLParameters(cliParams);

        ret = tf.testConnection(server, client, null, null, "Test mutual auth");
        if (ret == 0) {
            throw new Exception(
                "Should fail SSLEngine connection, but succeeded");
        }

        /* --------------------------------------------------------------------
         * LDAPS hostname verification should fail for 'a.example*.com', since
         * altName contains '*.example.com' and LDAPS only matches left-most
         * wildcard.
         * ------------------------------------------------------------------ */
        server = srvCtx.createSSLEngine();
        client = cliCtx.createSSLEngine("a.example*.com", 11111);

        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);
        client.setUseClientMode(true);
        server.setUseClientMode(false);

        /* Enable Endpoint Identification for hostname verification on client.
         * Not setting SNI, since LDAPS hostname verification requires server
         * name to come directly from when connection was made. Peer cert
         * has altName set to "example.com" */
        cliParams = client.getSSLParameters();
        cliParams.setEndpointIdentificationAlgorithm("LDAPS");
        client.setSSLParameters(cliParams);

        ret = tf.testConnection(server, client, null, null, "Test mutual auth");
        if (ret == 0) {
            throw new Exception(
                "Should fail SSLEngine connection, but succeeded");
        }
    }

    private void testX509ExtTrustMgrSSLEngineWildcardSuccessLDAPS()
        throws CertificateException, IOException, Exception {

        int ret;
        SSLContext srvCtx = null;
        SSLContext cliCtx = null;
        KeyStore srvCertStore = null;
        SSLEngine client = null;
        SSLEngine server = null;
        SSLParameters cliParams = null;

        /* Generate new KeyStore with new self-signed cert. CN is set to
         * invalidname.com so we don't match on that. Subject altName is
         * set to '*.example.com' */
        srvCertStore = tf.generateSelfSignedCertJKS(
            "invalidname.com", "*.example.com", true);

        srvCtx = tf.createSSLContext("TLS", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", srvCertStore, provider));

        cliCtx = tf.createSSLContext("TLS", provider,
            tf.createTrustManager("SunX509", srvCertStore, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* --------------------------------------------------------------------
         * LDAPS hostname verification 'test.example.com' should match against
         * '*.example.com' altName in server cert.
         * ------------------------------------------------------------------ */
        server = srvCtx.createSSLEngine();
        client = cliCtx.createSSLEngine("test.example.com", 11111);

        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);
        client.setUseClientMode(true);
        server.setUseClientMode(false);

        /* Enable Endpoint Identification for hostname verification on client.
         * Not setting SNI, since LDAPS hostname verification requires server
         * name to come directly from when connection was made. Peer cert
         * has altName set to "example.com" */
        cliParams = client.getSSLParameters();
        cliParams.setEndpointIdentificationAlgorithm("LDAPS");
        client.setSSLParameters(cliParams);

        ret = tf.testConnection(server, client, null, null, "Test mutual auth");
        if (ret != 0) {
            throw new Exception("Failed SSLEngine connection");
        }
    }

    /* Check if native wolfSSL allows partial-label wildcards (ex:
     * "f*.example.com" matching "foo.example.com") with flags == 0.
     * wolfSSL >= PR #12119 (RFC 9525) rejects partial wildcards by default
     * unless compiled with WOLFSSL_ALLOW_PARTIAL_WILDCARDS. */
    private boolean nativeAllowsPartialWildcards(KeyStore partialStore)
        throws Exception {

        int ret = 0;
        String alias = partialStore.aliases().nextElement();
        X509Certificate cert =
            (X509Certificate)partialStore.getCertificate(alias);
        WolfSSLCertificate wCert = new WolfSSLCertificate(cert.getEncoded());
        try {
            ret = wCert.checkHost("foo.example.com", 0);
            if (ret == WolfSSL.SSL_SUCCESS) {
                return true;
            }
            return false;
        } finally {
            wCert.free();
        }
    }

    /* Detect whether native wolfSSL's WOLFSSL_LEFT_MOST_WILDCARD_ONLY flag
     * currently differentiates non-FQDN case ("LOCALHOST" vs SAN "localhost")
     * from flags == 0. Used only to verify that wolfJSSE propagates the flag
     * on RFC 9525 builds where partial wildcards are rejected for both. */
    private boolean nativeLdapsFlagRejectsNonFqdnCase(KeyStore nonFqdnStore)
        throws Exception {

        int httpsRet;
        int ldapsRet;

        String alias = nonFqdnStore.aliases().nextElement();
        X509Certificate cert =
            (X509Certificate)nonFqdnStore.getCertificate(alias);
        WolfSSLCertificate wCert = new WolfSSLCertificate(cert.getEncoded());
        try {
            httpsRet = wCert.checkHost("LOCALHOST", 0);
            ldapsRet = wCert.checkHost("LOCALHOST",
                WolfSSL.WOLFSSL_LEFT_MOST_WILDCARD_ONLY);

            if ((httpsRet == WolfSSL.SSL_SUCCESS) &&
                (ldapsRet != WolfSSL.SSL_SUCCESS)) {
                return true;
            }

            return false;

        } finally {
            wCert.free();
        }
    }

    /* A basic X509TrustManager leaves hostname checks to wolfJSSE. LDAPS must
     * pass WOLFSSL_LEFT_MOST_WILDCARD_ONLY (rejecting partial left-most
     * wildcards while accepting full left-most wildcards). On RFC 9525 wolfSSL
     * builds where HTTPS also rejects partial wildcards, probe native flag
     * propagation via non-FQDN case behavior if native wolfSSL differentiates
     * the flag that way. */
    @Test
    public void testBasicX509TrustManagerLDAPSLeftMostWildcardOnly()
        throws Exception {

        KeyStore partial = tf.generateSelfSignedCertJKS(
            "invalidname.com", "f*.example.com", true);
        KeyStore full = tf.generateSelfSignedCertJKS(
            "invalidname.com", "*.example.com", true);
        KeyStore nonFqdn = tf.generateSelfSignedCertJKS(
            "invalidname.com", "localhost", true);

        /* Distinct ports so no connection resumes an earlier session */
        if (nativeAllowsPartialWildcards(partial)) {
            assertEquals(0,
                connectWithBasicTrustManager(partial, "HTTPS", 11111));
        } else {
            assertNotEquals(0,
                connectWithBasicTrustManager(partial, "HTTPS", 11111));
            assertEquals(0,
                connectWithBasicTrustManager(full, "HTTPS", 11114));
            /* Probe that wolfJSSE sets WOLFSSL_LEFT_MOST_WILDCARD_ONLY for
             * LDAPS (and not HTTPS) when native wolfSSL's flag rejects
             * non-FQDN case mismatches */
            if (nativeLdapsFlagRejectsNonFqdnCase(nonFqdn)) {
                assertEquals(0, connectWithBasicTrustManager(
                    nonFqdn, "HTTPS", "LOCALHOST", 11115));
                assertNotEquals(0, connectWithBasicTrustManager(
                    nonFqdn, "LDAPS", "LOCALHOST", 11116));
                assertEquals(0, connectWithBasicTrustManager(
                    nonFqdn, "LDAPS", "localhost", 11117));
            }
        }
        assertNotEquals(0,
            connectWithBasicTrustManager(partial, "LDAPS", 11112));
        assertEquals(0, connectWithBasicTrustManager(full, "LDAPS", 11113));
    }

    /* Connect to foo.example.com with a client TrustManager that implements
     * only X509TrustManager. */
    private int connectWithBasicTrustManager(KeyStore srvCertStore,
        String endpointIdAlgo, int port) throws Exception {
        return connectWithBasicTrustManager(
            srvCertStore, endpointIdAlgo, "foo.example.com", port);
    }

    /* Connect to peerHost with a client TrustManager that implements
     * only X509TrustManager. */
    private int connectWithBasicTrustManager(KeyStore srvCertStore,
        String endpointIdAlgo, String peerHost, int port) throws Exception {

        final X509TrustManager realTm = (X509TrustManager)tf.createTrustManager(
            "SunX509", srvCertStore, provider)[0];

        TrustManager[] basicTm = { new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain,
                String authType) throws CertificateException {
                realTm.checkClientTrusted(chain, authType);
            }
            @Override
            public void checkServerTrusted(X509Certificate[] chain,
                String authType) throws CertificateException {
                realTm.checkServerTrusted(chain, authType);
            }
            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return realTm.getAcceptedIssuers();
            }
        }};

        SSLContext srvCtx = tf.createSSLContext("TLS", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", srvCertStore, provider));
        SSLContext cliCtx = tf.createSSLContext("TLS", provider, basicTm, null);

        SSLEngine server = srvCtx.createSSLEngine();
        SSLEngine client = cliCtx.createSSLEngine(peerHost, port);
        server.setUseClientMode(false);
        client.setUseClientMode(true);

        SSLParameters cliParams = client.getSSLParameters();
        cliParams.setEndpointIdentificationAlgorithm(endpointIdAlgo);
        client.setSSLParameters(cliParams);

        return tf.testConnection(server, client, null, null,
            "Test endpoint ID");
    }

    /* Endpoint identification algorithm names are case-insensitive. Apache
     * HttpClient 5 sets "https" in lower case. Each path also checks a
     * hostname mismatch to confirm verification ran and was not skipped. */
    @Test
    public void testEndpointIdAlgorithmCaseInsensitive() throws Exception {

        KeyStore sniCert = tf.generateSelfSignedCertJKS(
            "invalidname.com", "example.com", true);
        KeyStore hostCert = tf.generateSelfSignedCertJKS(
            "invalidname.com", "localhost", true);
        KeyStore otherCert = tf.generateSelfSignedCertJKS(
            "invalidname.com", "bar.example.com", true);
        KeyStore full = tf.generateSelfSignedCertJKS(
            "invalidname.com", "*.example.com", true);

        /* SSLSocket, WolfSSLTrustX509 */
        assertNull(connectSSLSocketEndpointAlgo(
            sniCert, "https", "example.com"));
        assertNull(connectSSLSocketEndpointAlgo(
            sniCert, "Https", "example.com"));
        assertNotNull(connectSSLSocketEndpointAlgo(
            sniCert, "https", "www.invalid.com"));
        assertNull(connectSSLSocketEndpointAlgo(hostCert, "ldaps", null));
        assertNull(connectSSLSocketEndpointAlgo(hostCert, "LdApS", null));
        assertNotNull(connectSSLSocketEndpointAlgo(otherCert, "ldaps", null));

        /* SSLEngine, WolfSSLTrustX509. Distinct ports so no connection
         * resumes an earlier session. */
        assertEquals(0, connectSSLEngineEndpointAlgo(null,
            "https", "wolfSSL auth test", "example.com", 11120));
        assertEquals(0, connectSSLEngineEndpointAlgo(null,
            "hTtPs", "wolfSSL auth test", "example.com", 11121));
        assertNotEquals(0, connectSSLEngineEndpointAlgo(null,
            "https", "wolfSSL auth test", "www.invalid.com", 11122));
        assertEquals(0, connectSSLEngineEndpointAlgo(null,
            "ldaps", "example.com", null, 11123));
        assertEquals(0, connectSSLEngineEndpointAlgo(null,
            "LdApS", "example.com", null, 11124));
        assertNotEquals(0, connectSSLEngineEndpointAlgo(null,
            "ldaps", "www.invalid.com", null, 11125));

        /* Basic X509TrustManager, peer host is foo.example.com */
        assertEquals(0, connectWithBasicTrustManager(full, "https", 11126));
        assertEquals(0, connectWithBasicTrustManager(full, "Https", 11127));
        assertNotEquals(0,
            connectWithBasicTrustManager(otherCert, "https", 11128));
        assertEquals(0, connectWithBasicTrustManager(full, "ldaps", 11129));
        assertEquals(0, connectWithBasicTrustManager(full, "LdApS", 11130));
        assertNotEquals(0,
            connectWithBasicTrustManager(otherCert, "ldaps", 11131));
    }

    /* Lower case "ldaps" must select LDAPS rules, not HTTPS ones. LDAPS
     * ignores SNI and sets WOLFSSL_LEFT_MOST_WILDCARD_ONLY. Under RFC 9525
     * wolfSSL builds where HTTPS also rejects partial wildcards, SNI separates
     * HTTPS from LDAPS on SSLSocket/SSLEngine, and non-FQDN case-sensitivity
     * separates them on the Basic X509TrustManager path. */
    @Test
    public void testEndpointIdAlgorithmLowerCaseLDAPSRules()
        throws Exception {

        KeyStore sniCert = tf.generateSelfSignedCertJKS(
            "invalidname.com", "example.com", true);
        KeyStore partial = tf.generateSelfSignedCertJKS(
            "invalidname.com", "f*.example.com", true);
        KeyStore nonFqdn = tf.generateSelfSignedCertJKS(
            "invalidname.com", "localhost", true);
        boolean allowPartial = nativeAllowsPartialWildcards(partial);

        /* SSLSocket, SNI matches cert but peer host "localhost" does not */
        assertNull(connectSSLSocketEndpointAlgo(
            sniCert, "https", "example.com"));
        assertNotNull(connectSSLSocketEndpointAlgo(
            sniCert, "ldaps", "example.com"));

        /* SSLEngine, SNI matches cert but peer host does not */
        assertEquals(0, connectSSLEngineEndpointAlgo(sniCert,
            "https", "foo.example.com", "example.com", 11138));
        assertNotEquals(0, connectSSLEngineEndpointAlgo(sniCert,
            "ldaps", "foo.example.com", "example.com", 11139));

        /* SSLEngine, partial wildcard against foo.example.com */
        if (allowPartial) {
            assertEquals(0, connectSSLEngineEndpointAlgo(partial,
                "https", "foo.example.com", null, 11140));
        } else {
            assertNotEquals(0, connectSSLEngineEndpointAlgo(partial,
                "https", "foo.example.com", null, 11140));
        }
        assertNotEquals(0, connectSSLEngineEndpointAlgo(partial,
            "ldaps", "foo.example.com", null, 11141));

        /* Basic X509TrustManager */
        if (allowPartial) {
            assertEquals(0,
                connectWithBasicTrustManager(partial, "https", 11142));
        } else {
            assertNotEquals(0,
                connectWithBasicTrustManager(partial, "https", 11142));
            /* Probe that lowercase "ldaps" propagates
             * WOLFSSL_LEFT_MOST_WILDCARD_ONLY (and "https" does not) when
             * native wolfSSL differentiates non-FQDN case under that flag */
            if (nativeLdapsFlagRejectsNonFqdnCase(nonFqdn)) {
                assertEquals(0, connectWithBasicTrustManager(
                    nonFqdn, "https", "LOCALHOST", 11144));
                assertNotEquals(0, connectWithBasicTrustManager(
                    nonFqdn, "ldaps", "LOCALHOST", 11145));
                assertEquals(0, connectWithBasicTrustManager(
                    nonFqdn, "ldaps", "localhost", 11146));
            }
        }
        assertNotEquals(0,
            connectWithBasicTrustManager(partial, "ldaps", 11143));
    }

    /* Unknown algorithm names must fail the handshake even when the hostname
     * matches, rather than skip verification. Case-insensitive matching must
     * not loosen this to near misses. An empty name skips verification. */
    @Test
    public void testEndpointIdAlgorithmUnknownOrEmpty() throws Exception {

        String[] unknown = { "HTTP", "https ", " HTTPS", "HTTPS1", "LDAPS/" };
        KeyStore sniCert = tf.generateSelfSignedCertJKS(
            "invalidname.com", "example.com", true);
        KeyStore hostCert = tf.generateSelfSignedCertJKS(
            "invalidname.com", "localhost", true);
        KeyStore otherCert = tf.generateSelfSignedCertJKS(
            "invalidname.com", "bar.example.com", true);
        KeyStore full = tf.generateSelfSignedCertJKS(
            "invalidname.com", "*.example.com", true);
        int port = 11150;

        /* Each setup below passes under both HTTPS and LDAPS rules, so a
         * failure with an unknown name can only come from rejecting it */
        for (String alg : new String[] { "HTTPS", "LDAPS" }) {
            assertNull(alg, connectSSLSocketEndpointAlgo(hostCert, alg, null));
            assertEquals(alg, 0, connectSSLEngineEndpointAlgo(null,
                alg, "example.com", "example.com", port++));
            assertEquals(alg, 0,
                connectWithBasicTrustManager(full, alg, port++));
        }

        for (String alg : unknown) {
            assertNotNull(alg,
                connectSSLSocketEndpointAlgo(hostCert, alg, null));
            assertNotEquals(alg, 0, connectSSLEngineEndpointAlgo(null,
                alg, "example.com", "example.com", port++));
            assertNotEquals(alg, 0,
                connectWithBasicTrustManager(full, alg, port++));
        }

        /* Empty name, hostname mismatch is not checked */
        assertNull(connectSSLSocketEndpointAlgo(
            sniCert, "", "www.invalid.com"));
        assertEquals(0, connectSSLEngineEndpointAlgo(null,
            "", "wolfSSL auth test", "www.invalid.com", port++));
        assertEquals(0, connectWithBasicTrustManager(otherCert, "", port++));
    }

    /* Connect SSLSocket client to "localhost", with server presenting the
     * cert in srvCertStore. sni may be null. Returns first exception from
     * client or server, or null on success. */
    private Exception connectSSLSocketEndpointAlgo(KeyStore srvCertStore,
        String endpointIdAlgo, String sni) throws Exception {

        Exception cliException = null;

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", srvCertStore, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", srvCertStore, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, true, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        SSLSocket sock = (SSLSocket)cliCtx.getSocketFactory().createSocket();
        try {
            sock.connect(new InetSocketAddress("localhost", ss.getLocalPort()));

            SSLParameters params = sock.getSSLParameters();
            params.setEndpointIdentificationAlgorithm(endpointIdAlgo);
            if (sni != null) {
                List<SNIServerName> sniNames = new ArrayList<>(1);
                sniNames.add(new SNIHostName(sni));
                params.setServerNames(sniNames);
            }
            sock.setSSLParameters(params);

            sock.startHandshake();
            sock.getOutputStream().write('A');
            assertEquals((int)'B', sock.getInputStream().read());

        } catch (Exception e) {
            cliException = e;

        } finally {
            sock.close();
            server.join(1000);
            ss.close();
        }

        if (cliException != null) {
            return cliException;
        }

        return server.getException();
    }

    /* Connect SSLEngine client to server with given endpoint identification
     * algorithm, peer host, and optional SNI. Server presents the cert in
     * srvCertStore, or default server cert if null. Returns 0 on success. */
    private int connectSSLEngineEndpointAlgo(KeyStore srvCertStore,
        String endpointIdAlgo, String host, String sni, int port)
        throws Exception {

        SSLContext srvCtx;
        SSLContext cliCtx;

        if (srvCertStore == null) {
            srvCtx = tf.createSSLContext("TLS", provider);
            cliCtx = srvCtx;
        }
        else {
            srvCtx = tf.createSSLContext("TLS", provider,
                tf.createTrustManager("SunX509", tf.caClientJKS, provider),
                tf.createKeyManager("SunX509", srvCertStore, provider));
            cliCtx = tf.createSSLContext("TLS", provider,
                tf.createTrustManager("SunX509", srvCertStore, provider),
                tf.createKeyManager("SunX509", tf.clientJKS, provider));
        }

        SSLEngine server = srvCtx.createSSLEngine();
        SSLEngine client = cliCtx.createSSLEngine(host, port);

        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);
        client.setUseClientMode(true);
        server.setUseClientMode(false);

        SSLParameters cliParams = client.getSSLParameters();
        cliParams.setEndpointIdentificationAlgorithm(endpointIdAlgo);
        if (sni != null) {
            List<SNIServerName> sniNames = new ArrayList<>(1);
            sniNames.add(new SNIHostName(sni));
            cliParams.setServerNames(sniNames);
        }
        client.setSSLParameters(cliParams);

        return tf.testConnection(server, client, null, null,
            "Test endpoint ID");
    }

    private void testX509ExtTrustMgrSSLEngineLDAPSIgnoresSNIFail()
        throws CertificateException, IOException, Exception {

        int ret;
        SSLEngine client;
        SSLEngine server;

        SSLContext ctx = tf.createSSLContext("TLS", provider);
        server = ctx.createSSLEngine();
        client = ctx.createSSLEngine("wolfSSL auth test", 11111);

        server.setWantClientAuth(true);
        server.setNeedClientAuth(true);
        client.setUseClientMode(true);
        server.setUseClientMode(false);

        SSLParameters cliParams = client.getSSLParameters();

        /* Enable LDAPS Endpoint Identification on client. LDAPS verifies
         * only the peer host, "wolfSSL auth test", which does not match the
         * peer cert, so this should cause a failure. */
        cliParams.setEndpointIdentificationAlgorithm("LDAPS");

        /* Set SNI to "example.com", which matches the peer cert altName.
         * HTTPS would pass using this, but LDAPS ignores SNI. */
        SNIHostName sniName = new SNIHostName("example.com");
        List<SNIServerName> sniNames = new ArrayList<>(1);
        sniNames.add(sniName);
        cliParams.setServerNames(sniNames);

        client.setSSLParameters(cliParams);

        ret = tf.testConnection(server, client, null, null, "Test mutual auth");
        if (ret == 0) {
            throw new Exception("Expected connection to fail, but did not");
        }
    }

    /**
     * Get expected peer certificate from this KeyStore, used to compare
     * cert we get to what we expect.
     *
     * This method mimmics behavior inside our WolfSSLContext when we choose
     * the client/server cert to load into native wolfSSL.
     *
     * @param jks path to Java KeyStore (.jks file) to get peer cert from
     * @param pwd KeyStore password
     * @return peer cert if found, or null if not or keystore is null/empty
     */
    private X509Certificate getPeerCertFromKeyStore(String jks, String pwd) {

        if (jks == null | jks.isEmpty()) {
            return null;
        }

        try {
            String javaVersion = System.getProperty("java.version");

            FileInputStream stream = new FileInputStream(jks);
            KeyStore store = KeyStore.getInstance(tf.keyStoreType);
            store.load(stream, pwd.toCharArray());
            stream.close();

            KeyManagerFactory km = KeyManagerFactory.getInstance("SunX509");
            km.init(store, pwd.toCharArray());

            KeyManager[] kms = km.getKeyManagers();
            if (!(kms[0] instanceof X509KeyManager)) {
                return null;
            }
            X509KeyManager x509km = (X509KeyManager)kms[0];

            ArrayList<String> keyAlgos = new ArrayList<String>();
            if (WolfSSL.EccEnabled() &&
                (!javaVersion.equals("1.7.0_201") &&
                 !javaVersion.equals("1.7.0_171"))) {
                keyAlgos.add("EC");
            }
            if (WolfSSL.RsaEnabled()) {
                keyAlgos.add("RSA");
            }

            String[] keyStrings = new String[keyAlgos.size()];
            keyStrings = keyAlgos.toArray(keyStrings);

            String alias = x509km.chooseClientAlias(keyStrings, null, null);
            X509Certificate[] cert = x509km.getCertificateChain(alias);
            /* this is only set up to handle one cert currently for these
             * test cases */
            if (cert == null || cert.length == 0) {
                return null;
            }

            return cert[0];

        } catch (Exception e) {
            return null;
        }
    }

    private void testX509ExtTrustMgrSSLSocketCertChangeSuccess()
        throws CertificateException, IOException, Exception {

        int serverPort = 0;
        Exception cliException = null;
        Exception srvException = null;
        TestSSLSocketClient client = null;
        TestSSLSocketServer server = null;
        TestArgs serverArgs = null;
        TestArgs clientArgs = null;

        /* Expected server certificates */
        X509Certificate serverCertA = getPeerCertFromKeyStore(tf.serverJKS,
                "wolfSSL test");
        X509Certificate serverCertB = getPeerCertFromKeyStore(tf.clientJKS,
                "wolfSSL test");

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        /* Loading caJKS so client SSLContext can verify server both
         * before and after cert changes */
        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caJKS, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss =
            WolfSSLTestFactory.createServerSocket(srvCtx, serverPort);
        serverPort = ss.getLocalPort();

        serverArgs = new TestArgs(null, null, true, true, true, null);
        server = new TestSSLSocketServer(srvCtx, ss, serverArgs, 2);
        server.start();

        /* FIRST client connection will do a full TLS handshake */
        clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, true, serverCertA);
        client = new TestSSLSocketClient(cliCtx, serverPort, clientArgs);
        client.start();
        try {
            client.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager cert change test failed");
        }

        /* We shouldn't have any exceptions at this point, if so error out */
        cliException = client.getException();
        if (cliException != null) {
            StringWriter sw = new StringWriter();
            PrintWriter pw = new PrintWriter(sw);
            if (cliException != null) {
                cliException.printStackTrace(pw);
            }
            String traceString = sw.toString();
            throw new Exception(traceString);
        }

        /* SECOND client connection will do a TLS resumed handshake. Server
         * should shut down after two client connections. */
        clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, true, serverCertA);
        client = new TestSSLSocketClient(cliCtx, serverPort, clientArgs);
        client.start();
        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager cert change test failed");
        }

        /* We shouldn't have any exceptions at this point, if so error out */
        srvException = server.getException();
        cliException = client.getException();
        if (srvException != null || cliException != null) {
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

        /* Start up server, but with different certificate loaded. Here we just
         * switch to loading the client cert, since we have that available.
         * Also re-create the client SSLContext to make sure the client has the
         * correct root CA loaded to correctly verify the new/updated server
         * cert. */
        ss.close();
        srvCtx = tf.createSSLContext("TLSv1.2", provider,
            tf.createTrustManager("SunX509", tf.caClientJKS, provider),
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* Clear session cache on server side so we don't resume. We just
         * create a new WolfSSLContext here since the native session cache
         * is static and shared between WOLFSSL_CONTEXT objects. */
        com.wolfssl.WolfSSLContext wctx =
            new com.wolfssl.WolfSSLContext(WolfSSL.SSLv23_ServerMethod());
        wctx.flushSessions((int)(Instant.now().getEpochSecond() + 1000));
        wctx.free();

        ss = WolfSSLTestFactory.createServerSocket(srvCtx, serverPort);

        serverArgs = new TestArgs(null, null, true, true, true, null);
        server = new TestSSLSocketServer(srvCtx, ss, serverArgs, 1);
        server.start();

        /* THIRD client connection will try to do a TLS resumed handshake,
         * since we connect to the same host+port, but the server has
         * been restarted and certificate has changed, so server will
         * do a new full TLS session. Client should update the cached peer
         * cert since session is not resumed, and connection + hostname
         * verificaiton + validation should succeed. */
        clientArgs = new TestArgs(
            "HTTPS", "example.com", false, false, true, serverCertB);
        client = new TestSSLSocketClient(cliCtx, serverPort, clientArgs);
        client.start();
        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager cert change test failed");
        }

        /* We shouldn't have any exceptions at this point, if so error out */
        srvException = server.getException();
        cliException = client.getException();
        if (srvException != null || cliException != null) {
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

    @Test
    public void testX509ExtTrustMgrExternal()
        throws CertificateException, IOException, Exception {

        /* Basic SSLSocket success case, SNI matches server cert CN */
        testX509ExtTrustMgrSSLSocketBasicExtSuccess();

        /* Basic SSLSocket fail case, custom X509ExtendedTrustManager that
         * verifies no certificates */
        testX509ExtTrustMgrSSLSocketBasicExtFail();

        /* Basic SSLSocket success case, SNI matches server cert CN,
         * do not call startHandshake(), should still succeed. Custom
         * X509ExtendedTrustManager used that verifies all certs. */
        testX509ExtTrustMgrSSLSocketExtNoStartHandshakeSuccess();
        testX509ExtTrustMgrSSLSocketExtNoClientStartHandshakeSuccess();
        testX509ExtTrustMgrSSLSocketExtNoServerStartHandshakeSuccess();

    }

    /**
     * Verify checkServerTrusted() keeps whatever cert is at certs[0] as the
     * peer/leaf and does not re-select a different leaf from deeper in the
     * chain by BasicConstraints. In a real handshake certs[0] is the peer
     * end-entity cert, delivered first by native wolfSSL and required first
     * by the X509TrustManager contract, so the verified chain starts with it.
     *
     * To confirm no re-selection happens, this test intentionally places a
     * CA cert at certArray[0] and a different end-entity cert (server-int-ecc)
     * deeper in the chain. The verified chain must start with certArray[0] and
     * must not promote the deeper end-entity cert to index 0.
     */
    @Test
    public void testCheckServerTrustedDoesNotReorderLeaf() throws Exception {

        String eccServerCert =
            "examples/certs/intermediate/server-int-ecc-cert.pem";
        String eccInt2CaCert =
            "examples/certs/intermediate/ca-int2-ecc-cert.pem";
        String eccIntCaCert =
            "examples/certs/intermediate/ca-int-ecc-cert.pem";

        FileInputStream fis;
        BufferedInputStream bis;
        X509Certificate[] certArray = new X509Certificate[3];

        if (WolfSSLTestFactory.isAndroid()) {
            eccServerCert = "/data/local/tmp/" + eccServerCert;
            eccInt2CaCert = "/data/local/tmp/" + eccInt2CaCert;
            eccIntCaCert = "/data/local/tmp/" + eccIntCaCert;
        }

        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        /* certArray[0]: intermediate CA, a CA-flagged cert at index 0 */
        fis = new FileInputStream(eccIntCaCert);
        bis = new BufferedInputStream(fis);
        certArray[0] = (X509Certificate)cf.generateCertificate(bis);
        bis.close();
        fis.close();

        /* certArray[1]: a different trusted end-entity leaf, placed deeper */
        fis = new FileInputStream(eccServerCert);
        bis = new BufferedInputStream(fis);
        certArray[1] = (X509Certificate)cf.generateCertificate(bis);
        bis.close();
        fis.close();

        /* certArray[2]: intermediate2 CA */
        fis = new FileInputStream(eccInt2CaCert);
        bis = new BufferedInputStream(fis);
        certArray[2] = (X509Certificate)cf.generateCertificate(bis);
        bis.close();
        fis.close();

        /* Create wolfSSL TrustManager for verification. */
        TrustManager[] baseTm = tf.createTrustManager("SunX509",
            tf.caJKS, provider);
        WolfSSLTrustX509 wolfTm = (WolfSSLTrustX509) baseTm[0];

        /* Chain-returning overload lets us inspect the validated leaf */
        List<X509Certificate> verifiedChain = null;
        try {
            verifiedChain = wolfTm.checkServerTrusted(certArray, "EC",
                (String)null);

        } catch (CertificateException e) {
            e.printStackTrace();
            fail("checkServerTrusted() threw exception: " + e.getMessage());
        }

        if (verifiedChain == null || verifiedChain.size() == 0) {
            fail("Verified chain is null or empty");
        }

        /* Cert at the peer position must be certArray[0] */
        X509Certificate verifiedPeer = verifiedChain.get(0);

        assertEquals("checkServerTrusted() must keep certArray[0] at the " +
            "peer position and not re-select a different leaf from the chain",
            certArray[0], verifiedPeer);

        assertNotEquals("checkServerTrusted() must not promote a different " +
            "end-entity cert from deeper in the chain to the peer position",
            certArray[1], verifiedPeer);
    }

    /**
     * Test Android-specific checkServerTrusted method with OCSP data.
     * OCSP validation requires the cert to be in the OCSP response.
     * We test with both null OCSP data (should succeed) and invalid OCSP
     * data (should either fail or log gracefully if OCSP not compiled in).
     */
    @Test
    public void testCheckServerTrustedWithOCSPData()
        throws CertificateException, IOException, Exception {

        WolfSSLTrustX509 wolfX509tm = null;
        TrustManagerFactory tmf;
        TrustManager[] tm;
        KeyStore caJKS;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> retChain = null;

        String rsaServerCert =
            "examples/certs/intermediate/server-int-cert.pem";
        String intCACert1 =
            "examples/certs/intermediate/ca-int2-cert.pem";
        String intCACert2 =
            "examples/certs/intermediate/ca-int-cert.pem";
        String caJKSPath = "examples/provider/cacerts.jks";

        if (WolfSSLTestFactory.isAndroid()) {
            rsaServerCert = "/data/local/tmp/" + rsaServerCert;
            intCACert1 = "/data/local/tmp/" + intCACert1;
            intCACert2 = "/data/local/tmp/" + intCACert2;
            caJKSPath = "/data/local/tmp/examples/provider/cacerts.bks";
        }

        try {
            X509Certificate serverCert;
            X509Certificate intCert1;
            X509Certificate intCert2;

            /* Load test certificates */
            try (BufferedInputStream bis = new BufferedInputStream(
                    new FileInputStream(rsaServerCert))) {
                serverCert = (X509Certificate)cf.generateCertificate(bis);
            }

            try (BufferedInputStream bis = new BufferedInputStream(
                    new FileInputStream(intCACert1))) {
                intCert1 = (X509Certificate)cf.generateCertificate(bis);
            }

            try (BufferedInputStream bis = new BufferedInputStream(
                    new FileInputStream(intCACert2))) {
                intCert2 = (X509Certificate)cf.generateCertificate(bis);
            }

            X509Certificate[] certArray = new X509Certificate[] {
                serverCert, intCert1, intCert2 };

            /* Load cacerts.jks into KeyStore */
            caJKS = KeyStore.getInstance(tf.keyStoreType);
            try (FileInputStream stream = new FileInputStream(caJKSPath)) {
                caJKS.load(stream, "wolfSSL test".toCharArray());
            }

            /* Get X509TrustManager */
            tmf = TrustManagerFactory.getInstance("X509", "wolfJSSE");
            tmf.init(caJKS);
            tm = tmf.getTrustManagers();
            wolfX509tm = (WolfSSLTrustX509)tm[0];

            /* Test with null OCSP data - should succeed */
            try {
                retChain = wolfX509tm.checkServerTrusted(certArray,
                    null, null, "RSA", "localhost");
                if (retChain == null || retChain.size() == 0) {
                    fail("checkServerTrusted with null OCSP failed");
                }
            } catch (CertificateException e) {
                fail("checkServerTrusted with null OCSP failed: " +
                    e.getMessage());
            }

            /* Test invalid OCSP data */
            byte[] invalidOcspData = new byte[] { 0x01, 0x02, 0x03 };
            try {
                retChain = wolfX509tm.checkServerTrusted(certArray,
                    invalidOcspData, null, "RSA", "localhost");

            } catch (CertificateException e) {
                /* Expected if OCSP is compiled in and invalid data provided */
                String msg = e.getMessage();
                if (msg != null && !msg.contains("OCSP")) {
                    /* Re-throw if it's not an OCSP-related error */
                    throw e;
                }
            }

        } catch (Exception e) {
            fail("checkServerTrusted with OCSP test failed: " +
                e.getMessage());
        }
    }

    /**
     * This test uses valid OCSP response data from wolfSSL test suite
     * to validate the Android-specific checkServerTrusted method with
     * proper OCSP handling.
     *
     * The OCSP response is for a certificate signed by the wolfSSL OCSP
     * root CA. We load both the regular cacerts.jks and add the wolfSSL
     * OCSP root CA so that both the certificate chain verification and
     * OCSP response verification can succeed.
     */
    @Test
    public void testCheckServerTrustedWithValidOCSPData()
        throws Exception {

        String caJKSPath =
            "examples/provider/cacerts.jks";
        String ocspRootCaPath =
            "examples/certs/ocsp-root-ca-cert.pem";
        String intermediate1Path =
            "examples/certs/ocsp-intermediate1-ca-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            caJKSPath = "/data/local/tmp/examples/provider/cacerts.bks";
            ocspRootCaPath = "/data/local/tmp/" + ocspRootCaPath;
            intermediate1Path = "/data/local/tmp/" + intermediate1Path;
        }

        try {
            /* Load basic cacerts trust store */
            KeyStore caJKS = KeyStore.getInstance(tf.keyStoreType);
            try (FileInputStream stream = new FileInputStream(caJKSPath)) {
                caJKS.load(stream, "wolfSSL test".toCharArray());
            }

            /* Add the wolfSSL OCSP root CA to the KeyStore so we can
             * verify the OCSP response signature. The OCSP response is
             * signed by the wolfSSL OCSP Responder which chains to this
             * root CA. */
            X509Certificate ocspRootCa =
                WolfSSLTestFactory.loadX509CertificateFromPem(ocspRootCaPath);
            caJKS.setCertificateEntry("ocsp-root-ca", ocspRootCa);

            /* Set up TrustManager with OCSP support */
            TrustManagerFactory tmf =
                TrustManagerFactory.getInstance("X509", "wolfJSSE");
            tmf.init(caJKS);
            TrustManager[] tm = tmf.getTrustManagers();
            WolfSSLTrustX509 wolfX509tm = (WolfSSLTrustX509)tm[0];

            /* Create certificate chain with intermediate1-ca-cert.pem, which
             * matches the OCSP response (response is for serial 01, which is
             * intermediate1-ca-cert.pem signed by wolfSSL OCSP root CA).
             * Include the issuer (root CA) in the chain so issuerKeyHash
             * can be properly computed for OCSP matching. */
            X509Certificate intermediate1Cert =
                WolfSSLTestFactory.loadX509CertificateFromPem(
                    intermediate1Path);

            X509Certificate[] certArray =
                new X509Certificate[] { intermediate1Cert, ocspRootCa };

            /* Test checkServerTrusted method with valid OCSP data that
             * matches the certificate being validated. */
            List<X509Certificate> retChain = null;
            retChain = wolfX509tm.checkServerTrusted(certArray,
                WolfSSLCertManagerTest.validOcspResponse,
                null, "RSA", "localhost");

            /* Verify return value is valid */
            if (retChain == null || retChain.size() == 0) {
                fail("checkServerTrusted with valid OCSP returned null or " +
                    "empty chain");
            }

            /* Should return at least the certs we passed in */
            if (retChain.size() < certArray.length) {
                fail("checkServerTrusted with valid OCSP returned fewer " +
                    "certs than expected, got: " + retChain.size());
            }

        } catch (Exception e) {
            fail("checkServerTrusted with valid OCSP test failed: " +
                e.getMessage());
        }

    }

    /**
     * Test checkServerTrusted(chain, ocspData, ...) fails when OCSP response
     * doesn't match the certificate chain.
     */
    @Test
    public void testCheckServerTrustedWithMismatchedOCSPData()
        throws Exception {

        KeyStore caJKS = null;
        X509Certificate ocspRootCa = null;
        X509Certificate serverCert = null;
        X509Certificate[] certArray = null;
        TrustManagerFactory tmf = null;
        TrustManager[] tm = null;
        WolfSSLTrustX509 wolfX509tm = null;

        String caJKSPath = "examples/provider/cacerts.jks";
        String ocspRootCaPath = "examples/certs/ocsp-root-ca-cert.pem";
        String serverCertPath = "examples/certs/server-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            caJKSPath = "/data/local/tmp/examples/provider/cacerts.bks";
            ocspRootCaPath = "/data/local/tmp/" + ocspRootCaPath;
            serverCertPath = "/data/local/tmp/" + serverCertPath;
        }

        try {
            /* Load basic cacerts trust store */
            caJKS = KeyStore.getInstance(tf.keyStoreType);
            try (FileInputStream stream = new FileInputStream(caJKSPath)) {
                caJKS.load(stream, "wolfSSL test".toCharArray());
            }

            /* Add wolfSSL OCSP root CA to the KeyStore so we can verify the
             * OCSP response signature. */
            ocspRootCa =
                WolfSSLTestFactory.loadX509CertificateFromPem(ocspRootCaPath);
            caJKS.setCertificateEntry("ocsp-root-ca", ocspRootCa);

            /* Set up TrustManager with OCSP support */
            tmf = TrustManagerFactory.getInstance("X509", "wolfJSSE");
            tmf.init(caJKS);
            tm = tmf.getTrustManagers();
            wolfX509tm = (WolfSSLTrustX509)tm[0];

            /* Create certificate chain with server-cert.pem, which does not
             * match the OCSP response (response is for serial 01 which is
             * intermediate1-ca-cert.pem, not server-cert.pem). */
            serverCert =
                WolfSSLTestFactory.loadX509CertificateFromPem(serverCertPath);

            certArray = new X509Certificate[] { serverCert };

            /* Test checkServerTrusted method with valid OCSP data that does
             * not match the certificate being validated. This should fail
             * because the OCSP response is for a different certificate. */
            try {
                List<X509Certificate> retChain = null;
                retChain = wolfX509tm.checkServerTrusted(certArray,
                    WolfSSLCertManagerTest.validOcspResponse,
                    null, "RSA", "localhost");

                fail("checkServerTrusted should have thrown " +
                    "CertificateException for mismatched OCSP response");

            } catch (CertificateException e) {
                /* Expected */
            }

        } catch (Exception e) {
            /* Check if OCSP is not compiled in */
            Assume.assumeFalse(e.getMessage() != null &&
                e.getMessage().contains("not compiled"));

            fail("checkServerTrusted with mismatched OCSP test failed: " +
                e.getMessage());
        }

    }

    /**
     * Test that Android-specific checkServerTrusted(chain, ocspData, ...)
     * correctly loads intermediate CA certificates from the certificate
     * chain for OCSP response verification.
     *
     * Test setup:
     *   - Trust store contains only the wolfSSL OCSP root CA
     *   - Certificate chain passed to checkServerTrusted includes
     *     [intermediate1-ca-cert, root-ca-cert]
     *   - OCSP response is for intermediate1-ca-cert
     *   - OCSP response is signed by responder chaining to root CA
     */
    @Test
    public void testCheckServerTrustedOCSPWithChainCAs()
        throws Exception {

        String ocspRootCaPath =
            "examples/certs/ocsp-root-ca-cert.pem";
        String intermediate1Path =
            "examples/certs/ocsp-intermediate1-ca-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            ocspRootCaPath = "/data/local/tmp/" + ocspRootCaPath;
            intermediate1Path = "/data/local/tmp/" + intermediate1Path;
        }

        try {
            /* Create a KeyStore with only the OCSP root CA.
             * This simulates a trust store that contains root CAs but
             * not intermediate CAs. */
            KeyStore ks = KeyStore.getInstance(tf.keyStoreType);
            ks.load(null, null);

            X509Certificate ocspRootCa =
                WolfSSLTestFactory.loadX509CertificateFromPem(ocspRootCaPath);
            ks.setCertificateEntry("ocsp-root-ca", ocspRootCa);

            /* Set up TrustManager with minimal trust store */
            TrustManagerFactory tmf =
                TrustManagerFactory.getInstance("X509", "wolfJSSE");
            tmf.init(ks);
            TrustManager[] tm = tmf.getTrustManagers();
            WolfSSLTrustX509 wolfX509tm = (WolfSSLTrustX509)tm[0];

            /* Load intermediate1-ca-cert which matches the OCSP response */
            X509Certificate intermediate1Cert =
                WolfSSLTestFactory.loadX509CertificateFromPem(
                    intermediate1Path);

            /* Create certificate chain with intermediate and root.
             * The key point is that the root CA is in both the trust
             * store and the chain. This validates that loading CAs from
             * the chain works properly for OCSP verification. */
            X509Certificate[] certArray =
                new X509Certificate[] { intermediate1Cert, ocspRootCa };

            /* Test checkServerTrusted with OCSP data.
             * This should succeed because:
             * 1. Chain verification succeeds (root is trusted)
             * 2. OCSP verification succeeds because we load
             *    chain CAs (including root) into the cert manager */
            List<X509Certificate> retChain = null;
            retChain = wolfX509tm.checkServerTrusted(certArray,
                WolfSSLCertManagerTest.validOcspResponse,
                null, "RSA", "localhost");

            /* Verify return value is valid */
            if (retChain == null || retChain.size() == 0) {
                fail("checkServerTrusted with OCSP and chain CAs " +
                    "returned null or empty chain");
            }

            /* Should return at least the certs we passed in */
            if (retChain.size() < certArray.length) {
                fail("checkServerTrusted with OCSP and chain CAs " +
                    "returned fewer certs than expected");
            }

        } catch (CertificateException e) {
            /* Check if OCSP is not compiled in */
            String msg = e.getMessage();
            Assume.assumeFalse(msg != null && msg.contains("not compiled"));
            fail("checkServerTrusted with OCSP and chain CAs failed: " +
                e.getMessage());

        } catch (Exception e) {
            fail("checkServerTrusted with OCSP and chain CAs test " +
                "failed: " + e.getMessage());
        }

    }

    /* TrustManager that trusts all certificates */
    TrustManager[] trustAllCerts = {
        new X509ExtendedTrustManager() {
            public X509Certificate[] getAcceptedIssuers() {
                return null;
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

    /* TrustManager that trusts no certificates */
    TrustManager[] trustNoCerts = {
        new X509ExtendedTrustManager() {
            public X509Certificate[] getAcceptedIssuers() {
                return null;
            }
            public void checkClientTrusted(X509Certificate[] chain,
                String authType) throws CertificateException {
                throw new CertificateException("fail on purpose / bad cert");
            }
            public void checkClientTrusted(X509Certificate[] chain,
                String authType, Socket socket) throws CertificateException {
                throw new CertificateException("fail on purpose / bad cert");
            }
            public void checkClientTrusted(X509Certificate[] chain,
                String authType, SSLEngine engine) throws CertificateException {
                throw new CertificateException("fail on purpose / bad cert");
            }
            public void checkServerTrusted(X509Certificate[] chain,
                String authType) throws CertificateException {
                throw new CertificateException("fail on purpose / bad cert");
            }
            public void checkServerTrusted(X509Certificate[] chain,
                String authType, Socket socket) throws CertificateException {
                throw new CertificateException("fail on purpose / bad cert");
            }
            public void checkServerTrusted(X509Certificate[] chain,
                String authType, SSLEngine engine) throws CertificateException {
                throw new CertificateException("fail on purpose / bad cert");
            }
        }
    };

    private void testX509ExtTrustMgrSSLSocketBasicExtSuccess()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            trustAllCerts,
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            trustAllCerts,
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, true, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, true, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager ext test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();
        Exception cliException = client.getException();
        if (srvException != null || cliException != null) {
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

    private void testX509ExtTrustMgrSSLSocketBasicExtFail()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            trustNoCerts,
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            trustNoCerts,
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, true, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, true, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("X509ExtendedTrustManager basic external test failed");
        }

        Exception srvException = server.getException();
        Exception cliException = client.getException();

        if (srvException == null) {
            throw new Exception("Expecting exception but did not get one");
        }
    }

    private void testX509ExtTrustMgrSSLSocketExtNoStartHandshakeSuccess()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            trustAllCerts,
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            trustAllCerts,
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, false, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, false, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager ext no startHandshake() " +
                 "test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();
        Exception cliException = client.getException();
        if (srvException != null || cliException != null) {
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

    private void testX509ExtTrustMgrSSLSocketExtNoClientStartHandshakeSuccess()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            trustAllCerts,
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            trustAllCerts,
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, true, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, false, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager ext no client startHandshake() " +
                 "test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();
        Exception cliException = client.getException();
        if (srvException != null || cliException != null) {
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

    private void testX509ExtTrustMgrSSLSocketExtNoServerStartHandshakeSuccess()
        throws CertificateException, IOException, Exception {

        SSLContext srvCtx = tf.createSSLContext("TLSv1.2", provider,
            trustAllCerts,
            tf.createKeyManager("SunX509", tf.serverJKS, provider));

        SSLContext cliCtx = tf.createSSLContext("TLSv1.2", provider,
            trustAllCerts,
            tf.createKeyManager("SunX509", tf.clientJKS, provider));

        /* create SSLServerSocket first to get ephemeral port */
        SSLServerSocket ss = WolfSSLTestFactory.createServerSocket(srvCtx, 0);

        TestArgs serverArgs = new TestArgs(null, null, true, true, false, null);
        TestSSLSocketServer server = new TestSSLSocketServer(
            srvCtx, ss, serverArgs, 1);
        server.start();

        TestArgs clientArgs = new TestArgs(
            "HTTPS", "www.wolfssl.com", false, false, true, null);
        TestSSLSocketClient client = new TestSSLSocketClient(
            cliCtx, ss.getLocalPort(), clientArgs);
        client.start();

        try {
            client.join(1000);
            server.join(1000);

        } catch (InterruptedException e) {
            System.out.println("interrupt happened");
            fail("ExtendedX509TrustManager ext no server startHandshake() " +
                 "test failed");
        }

        /* Fail if client or server encountered exception */
        Exception srvException = server.getException();
        Exception cliException = client.getException();
        if (srvException != null || cliException != null) {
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

    /* Test TrustManagerFactory.init(CertPathTrustManagerParameters) */
    @Test
    public void testInitWithCertPathTrustManagerParameters()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException,
               InvalidAlgorithmParameterException {

        /* Load CA certs and create TrustAnchors manually */
        KeyStore caStore = KeyStore.getInstance(
            WolfSSLTestFactory.isAndroid() ? "BKS" : "JKS");
        InputStream stream = new FileInputStream(tf.caJKS);
        caStore.load(stream, WolfSSLTestFactory.jksPass);
        stream.close();

        Set<TrustAnchor> anchors = new HashSet<TrustAnchor>();
        Enumeration<String> aliases = caStore.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            Certificate cert = caStore.getCertificate(alias);
            if (cert instanceof X509Certificate) {
                anchors.add(new TrustAnchor((X509Certificate) cert, null));
            }
        }

        Assume.assumeFalse(anchors.isEmpty());

        PKIXParameters pkixParams = new PKIXParameters(anchors);
        CertPathTrustManagerParameters certPathParams =
            new CertPathTrustManagerParameters(pkixParams);

        TrustManagerFactory tmf =
            TrustManagerFactory.getInstance("SunX509", provider);
        tmf.init(certPathParams);

        TrustManager[] tms = tmf.getTrustManagers();
        if (tms == null || tms.length == 0) {
            fail("TrustManagers null/empty after CertPathParams init");
        }

        X509TrustManager x509tm = (X509TrustManager) tms[0];
        if (x509tm.getAcceptedIssuers() == null ||
            x509tm.getAcceptedIssuers().length == 0) {
            fail("No accepted issuers after CertPathParams init");
        }

    }

    /* Test TrustManagerFactory.init(KeyStoreBuilderParameters) */
    @Test
    public void testInitWithKeyStoreBuilderParameters()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException,
               InvalidAlgorithmParameterException {

        KeyStore.Builder ksBuilder = KeyStore.Builder.newInstance(
            WolfSSLTestFactory.isAndroid() ? "BKS" : "JKS",
            null,
            new File(tf.caJKS),
            new KeyStore.PasswordProtection(WolfSSLTestFactory.jksPass));

        KeyStoreBuilderParameters ksParams =
            new KeyStoreBuilderParameters(ksBuilder);

        TrustManagerFactory tmf =
            TrustManagerFactory.getInstance("SunX509", provider);
        tmf.init(ksParams);

        TrustManager[] tms = tmf.getTrustManagers();
        if (tms == null || tms.length == 0) {
            fail("TrustManagers null/empty after KeyStoreBuilder init");
        }

        X509TrustManager x509tm = (X509TrustManager) tms[0];
        if (x509tm.getAcceptedIssuers() == null ||
            x509tm.getAcceptedIssuers().length == 0) {
            fail("No accepted issuers after KeyStoreBuilder init");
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

        public void setExpectedPeerCert(X509Certificate cert) {
            this.expectedPeerCert = cert;
        }

        public boolean getWantClientAuth() {
            return this.wantClientAuth;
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

        public X509Certificate getExpectedPeerCert() {
            return this.expectedPeerCert;
        }
    }

    protected class TestSSLSocketServer extends Thread
    {
        private SSLContext ctx;
        private int port;
        private int numConnections;
        private Exception exception = null;
        private TestArgs args = null;
        SSLServerSocket ss = null;

        public TestSSLSocketServer(SSLContext ctx, SSLServerSocket ss,
            TestArgs args, int numConnections) {

            this.ctx = ctx;
            this.ss = ss;
            this.args = args;
            this.numConnections = numConnections;
        }

        @Override
        public void run() {

            try {
                for (int i = 0; i < numConnections; i++) {
                    SSLSocket sock = (SSLSocket)ss.accept();
                    sock.setUseClientMode(false);

                    /* Not enabling endpoint identification algo here since
                     * cert does not match client hostname */
                    SSLParameters params = sock.getSSLParameters();

                    /* Enable client auth */
                    params.setWantClientAuth(this.args.getWantClientAuth());
                    params.setNeedClientAuth(this.args.getNeedClientAuth());
                    sock.setSSLParameters(params);

                    if (this.args.getCallStartHandshake()) {
                        sock.startHandshake();
                    }

                    int in = sock.getInputStream().read();
                    assertEquals(in, (int)'A');
                    sock.getOutputStream().write('B');
                    sock.close();
                }

            } catch (Exception e) {
                this.exception = e;
            }
        }

        public Exception getException() {
            return this.exception;
        }
    }

    protected class TestSSLSocketClient extends Thread
    {
        private SSLContext ctx;
        private int srvPort;
        private Exception exception = null;
        private TestArgs args = null;

        public TestSSLSocketClient(SSLContext ctx, int port, TestArgs args) {

            this.ctx = ctx;
            this.srvPort = port;
            this.args = args;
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
                params.setEndpointIdentificationAlgorithm(
                    this.args.getEndpointIdentificationAlg());

                /* Set SNI, used for hostname verification of server cert */
                SNIHostName sniName = new SNIHostName(
                    this.args.getSNIName());
                List<SNIServerName> sniNames = new ArrayList<>(1);
                sniNames.add(sniName);
                params.setServerNames(sniNames);

                sock.setSSLParameters(params);

                if (this.args.getCallStartHandshake()) {
                    sock.startHandshake();
                }

                sock.getOutputStream().write('A');
                int in = sock.getInputStream().read();
                assertEquals(in, (int)'B');

                X509Certificate expectedPeerCert =
                    this.args.getExpectedPeerCert();
                if (expectedPeerCert != null) {
                    SSLSession sess = sock.getSession();
                    if (sess == null) {
                        sock.close();
                        throw new Exception(
                            "SSLSocket.getSession() returned null");
                    }
                    Certificate[] certs = sess.getPeerCertificates();
                    if (certs == null || certs.length == 0) {
                        sock.close();
                        throw new Exception(
                            "SSLSession.getPeerCertificates() was null " +
                            "or empty");
                    }

                    if (!(certs[0] instanceof X509Certificate)) {
                        sock.close();
                        throw new Exception(
                            "Peer cert from SSLSession not of type " +
                            "X509Certificate");
                    }
                    X509Certificate peerCert = (X509Certificate)certs[0];
                    if (!peerCert.equals(expectedPeerCert)) {
                        sock.close();
                        throw new Exception(
                            "Peer cert from SSLSession did not match " +
                            "expected\nExpected:" + expectedPeerCert +
                            "\nGot:" + peerCert);
                    }
               }

                sock.close();

            } catch (Exception e) {
                this.exception = e;
            }
        }

        public Exception getException() {
            return this.exception;
        }
    }

    /**
     * Test alternate certificate chain with unverifiable CA in chain.
     * This simulates a cross-signed certificate scenario where
     * the chain contains an extra CA certificate that cannot be verified
     * but a valid path exists through other certificates.
     *
     * Chain structure being tested:
     *   [0]: server/peer cert (signed by intermediate)
     *   [1]: intermediate CA (signed by root)
     *   [2]: root CA in trust store (cross-signed version - unverifiable)
     *
     * Expected: Should succeed by using the root CA from trust store
     * instead of the unverifiable cross-signed version in the chain.
     */
    @Test
    public void testCheckServerTrustedWithUnverifiableCrossSignedRoot()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        /* Build a chain where the root CA is included but in cross-signed
         * form that cannot verify against our trust store. The trust store
         * contains the self-signed version of the same root CA.
         *
         * Using intermediate chain: server -> int1 -> int2 (acts as root)
         * Trust store contains: ca-cert.pem (acts as int2's issuer)
         *
         * We'll manually construct a scenario where ca-int2-cert.pem cannot
         * be verified but the chain should still validate. */

        String serverCert = "examples/certs/intermediate/server-int-cert.pem";
        String int1Cert = "examples/certs/intermediate/ca-int-cert.pem";
        String int2Cert = "examples/certs/intermediate/ca-int2-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            serverCert = "/data/local/tmp/" + serverCert;
            int1Cert = "/data/local/tmp/" + int1Cert;
            int2Cert = "/data/local/tmp/" + int2Cert;
        }

        /* Create TrustManager with caJKS which contains ca-cert.pem */
        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];

        /* Build certificate chain: [server, int1, int2] */
        certArray = new X509Certificate[3];

        /* certArray[0]: server cert */
        try (FileInputStream fis = new FileInputStream(serverCert);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[0] = (X509Certificate)cert;
        }

        /* certArray[1]: intermediate CA 1 */
        try (FileInputStream fis = new FileInputStream(int1Cert);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[1] = (X509Certificate)cert;
        }

        /* certArray[2]: intermediate CA 2 (acts like cross-signed root) */
        try (FileInputStream fis = new FileInputStream(int2Cert);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[2] = (X509Certificate)cert;
        }

        /* Verify chain. With WOLFSSL_ALT_CERT_CHAINS behavior, this should
         * succeed even if certArray[2] cannot be independently verified,
         * as long as a valid path exists through the trust store. */
        try {
            x509tm.checkServerTrusted(certArray, "RSA");
        } catch (CertificateException e) {
            fail("Failed to verify chain with alternate path: " +
                e.getMessage());
        }

    }

    /**
     * Test that chain with multiple unverifiable CA certificates still
     * succeeds as long as valid path exists.
     *
     * This tests robustness of alternate chain logic when server sends
     * multiple extra/redundant CA certificates at the end of a valid chain.
     */
    @Test
    public void testCheckServerTrustedWithMultipleUnverifiableCAs()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        /* Build valid chain with extra wrong CAs appended at end */

        String serverCert = "examples/certs/intermediate/server-int-cert.pem";
        String int1Cert = "examples/certs/intermediate/ca-int-cert.pem";
        String int2Cert = "examples/certs/intermediate/ca-int2-cert.pem";
        /* Add wrong CA cert from ECC chain that should be skipped */
        String wrongCA = "examples/certs/intermediate/ca-int-ecc-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            serverCert = "/data/local/tmp/" + serverCert;
            int1Cert = "/data/local/tmp/" + int1Cert;
            int2Cert = "/data/local/tmp/" + int2Cert;
            wrongCA = "/data/local/tmp/" + wrongCA;
        }

        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];

        /* Build certificate chain: valid chain + wrong CA at end */
        certArray = new X509Certificate[4];

        /* certArray[0]: RSA server cert */
        try (FileInputStream fis = new FileInputStream(serverCert);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[0] = (X509Certificate)cert;
        }

        /* certArray[1]: RSA intermediate CA 1 */
        try (FileInputStream fis = new FileInputStream(int1Cert);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[1] = (X509Certificate)cert;
        }

        /* certArray[2]: RSA intermediate CA 2 */
        try (FileInputStream fis = new FileInputStream(int2Cert);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[2] = (X509Certificate)cert;
        }

        /* certArray[3]: ECC CA (wrong, should be skipped) */
        try (FileInputStream fis = new FileInputStream(wrongCA);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[3] = (X509Certificate)cert;
        }

        /* Verify chain. Should succeed by skipping wrong CA cert at end
         * and validating the valid RSA chain. */
        try {
            x509tm.checkServerTrusted(certArray, "RSA");
        } catch (CertificateException e) {
            fail("Failed to verify chain with extra wrong CA: " +
                e.getMessage());
        }

    }

    /**
     * Test that non-CA certificates cannot be skipped.
     * This ensures the alternate chain logic only applies to CA certificates.
     */
    @Test
    public void testCheckServerTrustedNonCACannotBeSkipped()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        /* Build invalid chain with unverifiable server cert.
         * This should FAIL because non-CA certs must verify. */

        /* Use ECC server cert with RSA chain - signature won't verify */
        String serverCert =
            "examples/certs/intermediate/server-int-ecc-cert.pem";
        String int1Cert = "examples/certs/intermediate/ca-int-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            serverCert = "/data/local/tmp/" + serverCert;
            int1Cert = "/data/local/tmp/" + int1Cert;
        }

        /* Create TrustManager with RSA CA certs */
        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];

        /* Build certificate chain */
        certArray = new X509Certificate[2];

        /* certArray[0]: ECC server cert (wrong type) */
        try (FileInputStream fis = new FileInputStream(serverCert);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[0] = (X509Certificate)cert;
        }

        /* certArray[1]: RSA intermediate CA */
        try (FileInputStream fis = new FileInputStream(int1Cert);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[1] = (X509Certificate)cert;
        }

        /* Verify chain, should fail as server cert (non-CA) cannot be
         * verified and non-CA certs must always verify. */
        try {
            x509tm.checkServerTrusted(certArray, "ECC");
            fail("Verified invalid server cert, should have failed");
        } catch (CertificateException e) {
            /* Expected - non-CA certificate must verify */
        }

    }

    /**
     * Test that invalid chain still fails properly.
     * This ensures chain logic doesn't accept invalid chains.
     */
    @Test
    public void testCheckServerTrustedInvalidChainFails()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        /* Build invalid chain where no path to trust anchor exists, should
         * fail. Use server cert from one chain with CAs from different
         * chain */
        String serverCert =
            "examples/certs/intermediate/server-int-cert.pem";
        String wrongCA1 = "examples/certs/intermediate/ca-int-ecc-cert.pem";
        String wrongCA2 = "examples/certs/intermediate/ca-int2-ecc-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            serverCert = "/data/local/tmp/" + serverCert;
            wrongCA1 = "/data/local/tmp/" + wrongCA1;
            wrongCA2 = "/data/local/tmp/" + wrongCA2;
        }

        /* Create TrustManager with ECC CAs only */
        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];

        /* Build certificate chain with completely wrong CAs */
        certArray = new X509Certificate[3];

        /* certArray[0]: RSA server cert */
        try (FileInputStream fis = new FileInputStream(serverCert);
            BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[0] = (X509Certificate)cert;
        }

        /* certArray[1]: ECC CA (wrong chain) */
        try (FileInputStream fis = new FileInputStream(wrongCA1);
            BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[1] = (X509Certificate)cert;
        }

        /* certArray[2]: ECC CA 2 (wrong chain) */
        try (FileInputStream fis = new FileInputStream(wrongCA2);
            BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[2] = (X509Certificate)cert;
        }

        /* Verify chain, should fail. No valid path to trust anchor exists */
        try {
            x509tm.checkServerTrusted(certArray, "RSA");
            fail("Verified invalid chain, should have failed");
        } catch (CertificateException e) {
            /* Expected - no valid path to trust anchor */
        }

    }

    /**
     * This tests cross signed root scenario where:
     * - Trust store contains self-signed root CA
     * - Server sends cross-signed root CA signed by removed secondary root
     * - Verification should succeed using self-signed version from trust store
     */
    @Test
    public void testCheckServerTrustedCrossSignedRoot()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        String serverCert = "examples/certs/intermediate/server-int-cert.pem";
        String int1Cert = "examples/certs/intermediate/ca-int-cert.pem";
        String int2Cert = "examples/certs/intermediate/ca-int2-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            serverCert = "/data/local/tmp/" + serverCert;
            int1Cert = "/data/local/tmp/" + int1Cert;
            int2Cert = "/data/local/tmp/" + int2Cert;
        }

        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];

        /* Build chain: [server, intermediate1, intermediate2/root] */
        certArray = new X509Certificate[3];

        try (FileInputStream fis = new FileInputStream(serverCert);
            BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[0] = (X509Certificate)cert;
        }

        try (FileInputStream fis = new FileInputStream(int1Cert);
            BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[1] = (X509Certificate)cert;
        }

        try (FileInputStream fis = new FileInputStream(int2Cert);
            BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[2] = (X509Certificate)cert;
        }

        try {
            x509tm.checkServerTrusted(certArray, "RSA");
        } catch (CertificateException e) {
            fail("Cross-signed root test failed: " +
                 e.getMessage());
        }

    }

    /* Without trusted peer certs, a non-CA KeyStore entry is not a trust
     * anchor and must not become the issuer of another certificate through
     * the issuer-by-signature fallback. */
    @Test
    public void testNonCaKeyStoreEntryNotUsedAsIssuer() throws Exception {

        Assume.assumeFalse(WolfSSL.trustPeerCertEnabled());

        KeyStore.PrivateKeyEntry ca = tf.generateCert("Test CA", true, null);
        KeyStore.PrivateKeyEntry nonCa =
            tf.generateCert("Test non-CA", false, null);
        X509Certificate good = (X509Certificate)tf.generateCert(
            "good.example.com", false, ca).getCertificate();
        X509Certificate bad = (X509Certificate)tf.generateCert(
            "bad.example.com", false, nonCa).getCertificate();

        /* KeyStore holds a real CA, so initial CA load succeeds */
        KeyStore ks = KeyStore.getInstance(tf.keyStoreType);
        ks.load(null, null);
        ks.setCertificateEntry("ca", ca.getCertificate());
        ks.setCertificateEntry("nonca", nonCa.getCertificate());
        X509TrustManager tm = (X509TrustManager)tf.createTrustManager(
            "SunX509", ks, provider)[0];

        tm.checkServerTrusted(new X509Certificate[] { good }, "RSA");
        try {
            tm.checkServerTrusted(new X509Certificate[] { bad }, "RSA");
            fail("Cert issued by a non-CA KeyStore entry was trusted");
        } catch (CertificateException e) {
            /* expected */
        }

        /* Same through a CA intermediate, goodInter confirms a two-level
         * chain verifies when issued by the real CA */
        KeyStore.PrivateKeyEntry goodInter =
            tf.generateCert("Good Inter", true, ca);
        KeyStore.PrivateKeyEntry badInter =
            tf.generateCert("Bad Inter", true, nonCa);
        X509Certificate goodLeaf = (X509Certificate)tf.generateCert(
            "good2.example.com", false, goodInter).getCertificate();
        X509Certificate badLeaf = (X509Certificate)tf.generateCert(
            "bad2.example.com", false, badInter).getCertificate();

        tm.checkServerTrusted(new X509Certificate[] {
            goodLeaf, (X509Certificate)goodInter.getCertificate() }, "RSA");
        try {
            tm.checkServerTrusted(new X509Certificate[] {
                badLeaf, (X509Certificate)badInter.getCertificate() }, "RSA");
            fail("Intermediate issued by a non-CA KeyStore entry was " +
                "trusted");
        } catch (CertificateException e) {
            /* expected */
        }
    }

    @Test
    public void testChainCertMustBeCaToIssue() throws Exception {

        KeyStore.PrivateKeyEntry ca = tf.generateCert("Test CA", true, null);
        KeyStore ks = KeyStore.getInstance(tf.keyStoreType);
        ks.load(null, null);
        ks.setCertificateEntry("ca", ca.getCertificate());
        X509TrustManager tm = (X509TrustManager)tf.createTrustManager(
            "SunX509", ks, provider)[0];

        String[] goodKeyUsage = { null, "keyCertSign,cRLSign" };
        for (String ku : goodKeyUsage) {
            KeyStore.PrivateKeyEntry inter =
                tf.generateCert("Good Inter", true, ca, ku);
            X509Certificate leaf = (X509Certificate)tf.generateCert(
                "good.example.com", false, inter).getCertificate();
            tm.checkServerTrusted(new X509Certificate[] {
                leaf, (X509Certificate)inter.getCertificate() }, "RSA");
        }

        KeyStore.PrivateKeyEntry[] badInters = {
            tf.generateCert("Non-CA Inter", false, ca),
            tf.generateCert("No CertSign Inter", true, ca, "digitalSignature")
        };
        for (KeyStore.PrivateKeyEntry inter : badInters) {
            X509Certificate[] chain = new X509Certificate[] {
                (X509Certificate)tf.generateCert(
                    "bad.example.com", false, inter).getCertificate(),
                (X509Certificate)inter.getCertificate() };
            try {
                tm.checkServerTrusted(chain, "RSA");
                fail("Server chain through non-issuing cert was trusted");
            } catch (CertificateException e) {
                /* expected */
            }
            try {
                tm.checkClientTrusted(chain, "RSA");
                fail("Client chain through non-issuing cert was trusted");
            } catch (CertificateException e) {
                /* expected */
            }
        }
    }

    /* With trusted peer certs, a self-signed non-CA KeyStore entry is
     * trusted even when the peer also sends it as a chain cert */
    @Test
    public void testTrustedNonCaPeerCertSentTwice() throws Exception {

        Assume.assumeTrue(WolfSSL.trustPeerCertEnabled());

        X509Certificate selfSigned = (X509Certificate)tf.generateCert(
            "localhost", false, null).getCertificate();
        KeyStore ks = KeyStore.getInstance(tf.keyStoreType);
        ks.load(null, null);
        ks.setCertificateEntry("peer", selfSigned);
        X509TrustManager tm = (X509TrustManager)tf.createTrustManager(
            "SunX509", ks, provider)[0];

        tm.checkServerTrusted(new X509Certificate[] { selfSigned }, "RSA");
        tm.checkServerTrusted(
            new X509Certificate[] { selfSigned, selfSigned }, "RSA");
    }

    /**
     * Test that when checkServerTrusted() returns the cert chain, it excludes
     * CA certificates that were skipped during verification due to alternate
     * chain logic. This prevents returning certificates that weren't
     * actually part of the trust path.
     */
    @Test
    public void testCheckServerTrustedReturnsChainWithoutSkippedCAs()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException, IOException, CertificateException {

        TrustManager[] tm;
        X509TrustManager x509tm;
        WolfSSLTrustX509 wolfX509tm;
        Certificate cert = null;
        X509Certificate[] certArray = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> retChain = null;

        /* Build valid RSA chain with extra wrong CA appended at end */
        String serverCert =
            "examples/certs/intermediate/server-int-cert.pem";
        String int1Cert = "examples/certs/intermediate/ca-int-cert.pem";
        String int2Cert = "examples/certs/intermediate/ca-int2-cert.pem";
        /* Add wrong CA cert from ECC chain that should be skipped */
        String wrongCA = "examples/certs/intermediate/ca-int-ecc-cert.pem";

        if (WolfSSLTestFactory.isAndroid()) {
            serverCert = "/data/local/tmp/" + serverCert;
            int1Cert = "/data/local/tmp/" + int1Cert;
            int2Cert = "/data/local/tmp/" + int2Cert;
            wrongCA = "/data/local/tmp/" + wrongCA;
        }

        tm = tf.createTrustManager("SunX509", tf.caJKS, provider);
        if (tm == null) {
            fail("failed to create trustmanager");
            return;
        }
        x509tm = (X509TrustManager) tm[0];

        /* checkServerTrusted() that returns List<X509Certificate> is non
         * standard, must call directly from WolfSSLTrustX509. Called by
         * okhttp on Android. */
        wolfX509tm = (WolfSSLTrustX509)x509tm;

        /* Build certificate chain: valid RSA chain + wrong ECC CA at end */
        certArray = new X509Certificate[4];

        /* certArray[0]: RSA server cert */
        try (FileInputStream fis = new FileInputStream(serverCert);
            BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[0] = (X509Certificate)cert;
        }

        /* certArray[1]: RSA intermediate CA 1 */
        try (FileInputStream fis = new FileInputStream(int1Cert);
            BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[1] = (X509Certificate)cert;
        }

        /* certArray[2]: RSA intermediate CA 2 */
        try (FileInputStream fis = new FileInputStream(int2Cert);
            BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[2] = (X509Certificate)cert;
        }

        /* certArray[3]: ECC CA (wrong, should be skipped) */
        X509Certificate skippedCA = null;
        try (FileInputStream fis = new FileInputStream(wrongCA);
            BufferedInputStream bis = new BufferedInputStream(fis)) {
            cert = cf.generateCertificate(bis);
            certArray[3] = (X509Certificate)cert;
            skippedCA = (X509Certificate)cert;
        }

        /* Verify chain and get returned chain. Should succeed by skipping
         * wrong CA cert at end and validating the valid RSA chain. */
        try {
            retChain = wolfX509tm.checkServerTrusted(certArray,
                "RSA", "localhost");
        } catch (CertificateException e) {
            fail("Failed to verify chain with extra wrong CA: " +
                e.getMessage());
        }

        if (retChain == null) {
            fail("checkServerTrusted() did not return expected List of certs");
        }

        /* Returned chain should include peer + 2 intermediates + root = 4.
         * It should not include the skipped ECC CA cert. */
        if (retChain.size() != 4) {
            fail("Expected 4 certs in chain (peer + 2 ints + root), got: " +
                retChain.size());
        }

        /* Verify skipped CA is NOT in returned chain */
        if (retChain.contains(skippedCA)) {
            fail("Returned chain should not contain skipped CA certificate");
        }

        /* Verify returned chain has expected certificates:
         * - Position 0 must be peer cert
         * - Chain must contain both intermediates (int1 and int2)
         * - Chain must not contain the skipped ECC CA */
        if (!retChain.get(0).equals(certArray[0])) {
            fail("Expected peer cert at position 0 in returned chain");
        }

        /* Verify both valid intermediates are present in the chain */
        if (!retChain.contains(certArray[1])) {
            fail("Returned chain missing intermediate 1 (ca-int-cert.pem)");
        }

        if (!retChain.contains(certArray[2])) {
            fail("Returned chain missing intermediate 2 (ca-int2-cert.pem)");
        }

        /* Verify skipped CA is definitely NOT in the chain */
        if (retChain.contains(certArray[3])) {
            fail("Returned chain should NOT contain skipped ECC CA");
        }

    }

    /**
     * Test that TrustManagerFactory can load system cacerts using java.home
     * system property when JAVA_HOME environment variable is not set.
     */
    @Test
    public void testSystemCaCertsLoadingViaJavaHome()
        throws NoSuchProviderException, NoSuchAlgorithmException,
               KeyStoreException {

        /* Verify java.home system property is set (should always be by JVM) */
        String javaHome = System.getProperty("java.home");
        if (javaHome == null || javaHome.isEmpty()) {
            fail("java.home system property not set");
            return;
        }

        /* Check if cacerts file exists at expected location */
        String cacertsPath = javaHome + File.separator + "lib" +
            File.separator + "security" + File.separator + "cacerts";
        File cacertsFile = new File(cacertsPath);

        /* cacerts may not exist on all systems, skip test */
        Assume.assumeTrue(cacertsFile.exists());

        /* Create TrustManagerFactory and init with null KeyStore.
         * This triggers loading of system CA certs from cacerts file. */
        TrustManagerFactory tmf =
            TrustManagerFactory.getInstance("PKIX", provider);
        if (tmf == null) {
            fail("failed to get TrustManagerFactory instance");
            return;
        }

        try {
            tmf.init((KeyStore)null);
        } catch (Exception e) {
            fail("TrustManagerFactory.init(null) failed: " + e.getMessage());
            return;
        }

        /* Verify TrustManagers were created */
        TrustManager[] tms = tmf.getTrustManagers();
        if (tms == null || tms.length == 0) {
            fail("No TrustManagers returned after init with null KeyStore");
            return;
        }

        /* Verify we have an X509TrustManager with accepted issuers,
         * indicating cacerts were successfully loaded */
        boolean foundX509TM = false;
        for (TrustManager tm : tms) {
            if (tm instanceof X509TrustManager) {
                X509TrustManager x509tm = (X509TrustManager)tm;
                X509Certificate[] issuers = x509tm.getAcceptedIssuers();
                if (issuers != null && issuers.length > 0) {
                    foundX509TM = true;
                    break;
                }
            }
        }

        if (!foundX509TM) {
            fail("No X509TrustManager with accepted issuers found, " +
                 "system cacerts may not have been loaded");
            return;
        }
    }

    /**
     * Minimal X509Certificate wrapper that overrides getPublicKey() to test
     * null public key and null ECParameterSpec fail-closed handling while
     * preserving getEncoded() and all other certificate metadata.
     */
    private static class PublicKeyOverrideCert extends X509Certificate {

        private static final long serialVersionUID = 1L;
        private final X509Certificate delegate;
        private final PublicKey overrideKey;

        PublicKeyOverrideCert(X509Certificate delegate,
            PublicKey overrideKey) {
            this.delegate = delegate;
            this.overrideKey = overrideKey;
        }

        @Override
        public PublicKey getPublicKey() {
            return overrideKey;
        }

        @Override
        public byte[] getEncoded() throws CertificateEncodingException {
            return delegate.getEncoded();
        }

        @Override
        public void verify(PublicKey key) throws CertificateException,
            NoSuchAlgorithmException, InvalidKeyException,
            NoSuchProviderException, SignatureException {
            delegate.verify(key);
        }

        @Override
        public void verify(PublicKey key, String sigProvider)
            throws CertificateException, NoSuchAlgorithmException,
            InvalidKeyException, NoSuchProviderException, SignatureException {
            delegate.verify(key, sigProvider);
        }

        @Override
        public String toString() {
            return delegate.toString();
        }

        @Override
        public void checkValidity()
            throws CertificateExpiredException,
            CertificateNotYetValidException {
            delegate.checkValidity();
        }

        @Override
        public void checkValidity(Date date)
            throws CertificateExpiredException,
            CertificateNotYetValidException {
            delegate.checkValidity(date);
        }

        @Override
        public int getVersion() {
            return delegate.getVersion();
        }

        @Override
        public BigInteger getSerialNumber() {
            return delegate.getSerialNumber();
        }

        @Override
        public Principal getIssuerDN() {
            return delegate.getIssuerDN();
        }

        @Override
        public Principal getSubjectDN() {
            return delegate.getSubjectDN();
        }

        @Override
        public Date getNotBefore() {
            return delegate.getNotBefore();
        }

        @Override
        public Date getNotAfter() {
            return delegate.getNotAfter();
        }

        @Override
        public byte[] getTBSCertificate() throws CertificateEncodingException {
            return delegate.getTBSCertificate();
        }

        @Override
        public byte[] getSignature() {
            return delegate.getSignature();
        }

        @Override
        public String getSigAlgName() {
            return delegate.getSigAlgName();
        }

        @Override
        public String getSigAlgOID() {
            return delegate.getSigAlgOID();
        }

        @Override
        public byte[] getSigAlgParams() {
            return delegate.getSigAlgParams();
        }

        @Override
        public boolean[] getIssuerUniqueID() {
            return delegate.getIssuerUniqueID();
        }

        @Override
        public boolean[] getSubjectUniqueID() {
            return delegate.getSubjectUniqueID();
        }

        @Override
        public boolean[] getKeyUsage() {
            return delegate.getKeyUsage();
        }

        @Override
        public int getBasicConstraints() {
            return delegate.getBasicConstraints();
        }

        @Override
        public boolean hasUnsupportedCriticalExtension() {
            return delegate.hasUnsupportedCriticalExtension();
        }

        @Override
        public Set<String> getCriticalExtensionOIDs() {
            return delegate.getCriticalExtensionOIDs();
        }

        @Override
        public Set<String> getNonCriticalExtensionOIDs() {
            return delegate.getNonCriticalExtensionOIDs();
        }

        @Override
        public byte[] getExtensionValue(String oid) {
            return delegate.getExtensionValue(oid);
        }
    }

    /**
     * Verify WolfSSLTrustX509 enforces RSA key size limits from
     * jdk.tls.disabledAlgorithms across 2-arg, SSLEngine, and SSLSocket
     * overloads, intermediate chains, skip-and-continue alternate paths, and
     * KeyStore trust-anchor exemptions.
     */
    @Test
    public void testDisabledAlgorithmsRsaKeySizeEnforcement()
        throws Exception {

        String origProp = null;
        KeyStore.PrivateKeyEntry ca = null;
        KeyStore.PrivateKeyEntry inter2048 = null;
        KeyStore.PrivateKeyEntry inter3072 = null;
        KeyStore.PrivateKeyEntry altCa3072 = null;
        X509Certificate rsaLeaf = null;
        X509Certificate leaf3072 = null;
        X509Certificate directLeaf3072 = null;
        X509Certificate deepLeaf3072 = null;
        X509Certificate altLeaf3072 = null;
        X509Certificate interCert = null;
        X509Certificate inter3072Cert = null;
        KeyStore rsaKs = null;
        KeyStore pinnedInterKs = null;
        KeyStore altKs = null;
        WolfSSLTrustX509 rsaTm = null;
        WolfSSLTrustX509 pinnedInterTm = null;
        WolfSSLTrustX509 altTm = null;
        List<X509Certificate> retChain = null;
        SSLEngine testEngine = null;
        SSLContext engineCtx = null;

        /* RSA 2048-bit root CA + 2048/3072 leaves + 2048/3072 intermediates */
        ca = tf.generateCert("KeySize Test CA", true, null, null, 2048);
        rsaLeaf = (X509Certificate)tf.generateCert(
            "rsa.example.com", false, ca, null, 2048).getCertificate();
        directLeaf3072 = (X509Certificate)tf.generateCert(
            "direct3072.example.com", false, ca, null, 3072).getCertificate();
        inter2048 = tf.generateCert("KeySize Inter 2048", true, ca,
            "keyCertSign,cRLSign", 2048);
        leaf3072 = (X509Certificate)tf.generateCert(
            "leaf3072.example.com", false, inter2048, null, 3072)
            .getCertificate();
        interCert = (X509Certificate)inter2048.getCertificate();
        inter3072 = tf.generateCert("KeySize Inter 3072", true, inter2048,
            "keyCertSign,cRLSign", 3072);
        inter3072Cert = (X509Certificate)inter3072.getCertificate();
        deepLeaf3072 = (X509Certificate)tf.generateCert(
            "deepleaf3072.example.com", false, inter3072, null, 3072)
            .getCertificate();

        /* Alternate 3072-bit trust anchor sharing inter2048's subject DN so
         * { altLeaf3072, interCert } links through interCert in chain sorting,
         * skips interCert for key size, and still verifies via altCa3072 */
        altCa3072 = tf.generateCert("KeySize Inter 2048", true, null, null,
            3072);
        altLeaf3072 = (X509Certificate)tf.generateCert(
            "altleaf3072.example.com", false, altCa3072, null, 3072)
            .getCertificate();

        rsaKs = KeyStore.getInstance(tf.keyStoreType);
        rsaKs.load(null, null);
        rsaKs.setCertificateEntry("ca", ca.getCertificate());
        rsaTm = (WolfSSLTrustX509)tf.createTrustManager(
            "SunX509", rsaKs, provider)[0];

        /* KeyStore that also pins 2048-bit intermediate as a trust anchor */
        pinnedInterKs = KeyStore.getInstance(tf.keyStoreType);
        pinnedInterKs.load(null, null);
        pinnedInterKs.setCertificateEntry("ca", ca.getCertificate());
        pinnedInterKs.setCertificateEntry("inter", interCert);
        pinnedInterTm = (WolfSSLTrustX509)tf.createTrustManager(
            "SunX509", pinnedInterKs, provider)[0];

        altKs = KeyStore.getInstance(tf.keyStoreType);
        altKs.load(null, null);
        altKs.setCertificateEntry("ca", ca.getCertificate());
        altKs.setCertificateEntry("altca", altCa3072.getCertificate());
        altTm = (WolfSSLTrustX509)tf.createTrustManager(
            "SunX509", altKs, provider)[0];

        engineCtx = SSLContext.getInstance("TLS", provider);
        engineCtx.init(null, new TrustManager[] { rsaTm }, null);
        testEngine = engineCtx.createSSLEngine();

        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            origProp = Security.getProperty("jdk.tls.disabledAlgorithms");
            try (Socket testSock = engineCtx.getSocketFactory()
                    .createSocket()) {
                /* 2048-bit RSA leaf passes with < 2048, fails with < 3072
                 * across 2-arg, SSLEngine, and SSLSocket overloads */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 2048");
                rsaTm.checkServerTrusted(
                    new X509Certificate[] { rsaLeaf }, "RSA");
                rsaTm.checkServerTrusted(
                    new X509Certificate[] { rsaLeaf }, "RSA", testEngine);
                rsaTm.checkClientTrusted(
                    new X509Certificate[] { rsaLeaf }, "RSA", testEngine);
                rsaTm.checkServerTrusted(
                    new X509Certificate[] { rsaLeaf }, "RSA", testSock);
                rsaTm.checkClientTrusted(
                    new X509Certificate[] { rsaLeaf }, "RSA", testSock);

                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 3072");
                try {
                    rsaTm.checkServerTrusted(
                        new X509Certificate[] { rsaLeaf }, "RSA");
                    fail("Expected CertificateException for 2048-bit RSA " +
                        "cert with RSA keySize < 3072");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                }
                try {
                    rsaTm.checkServerTrusted(
                        new X509Certificate[] { rsaLeaf }, "RSA", testEngine);
                    fail("Expected CertificateException in SSLEngine " +
                        "checkServerTrusted for 2048-bit RSA cert");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                }
                try {
                    rsaTm.checkClientTrusted(
                        new X509Certificate[] { rsaLeaf }, "RSA", testEngine);
                    fail("Expected CertificateException in SSLEngine " +
                        "checkClientTrusted for 2048-bit RSA cert");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                }
                try {
                    rsaTm.checkServerTrusted(
                        new X509Certificate[] { rsaLeaf }, "RSA", testSock);
                    fail("Expected CertificateException in SSLSocket " +
                        "checkServerTrusted for 2048-bit RSA cert");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                }
                try {
                    rsaTm.checkClientTrusted(
                        new X509Certificate[] { rsaLeaf }, "RSA", testSock);
                    fail("Expected CertificateException in SSLSocket " +
                        "checkClientTrusted for 2048-bit RSA cert");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                }

                /* Trust anchor in KeyStore is exempt (direct, as root issuing
                 * a compliant 3072-bit leaf, and sent in peer chain) */
                rsaTm.checkServerTrusted(
                    new X509Certificate[] {
                        (X509Certificate)ca.getCertificate() }, "RSA");
                rsaTm.checkServerTrusted(
                    new X509Certificate[] { directLeaf3072 }, "RSA");
                retChain = rsaTm.checkServerTrusted(
                    new X509Certificate[] { directLeaf3072,
                        (X509Certificate)ca.getCertificate() }, "RSA",
                    "direct3072.example.com");
                assertEquals(2, retChain.size());
                assertEquals(directLeaf3072, retChain.get(0));
                assertEquals(ca.getCertificate(), retChain.get(1));

                /* Skip-and-continue path: interCert links by issuer DN so the
                 * intermediate loop runs and skips interCert for key size,
                 * while altLeaf3072 still verifies via altCa3072 in altKs */
                retChain = altTm.checkServerTrusted(
                    new X509Certificate[] { altLeaf3072, interCert },
                    "RSA", "altleaf3072.example.com");
                assertEquals(2, retChain.size());
                assertEquals(altLeaf3072, retChain.get(0));
                assertEquals(altCa3072.getCertificate(), retChain.get(1));

                /* 4-level chain (root -> inter2048 -> inter3072 -> leaf3072):
                 * undersized intermediate is two levels above leaf, exercising
                 * the non-direct-issuer note message and cause chaining */
                try {
                    rsaTm.checkServerTrusted(
                        new X509Certificate[] {
                            deepLeaf3072, inter3072Cert, interCert }, "RSA");
                    fail("Expected CertificateException for 4-level chain " +
                        "with 2048-bit upper intermediate");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains(
                        "intermediate CA skipped due to key size"));
                    assertTrue(e.getCause() instanceof CertificateException);
                }

                /* 3-level chain with 2048-bit intermediate passes < 2048 */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 2048");
                rsaTm.checkServerTrusted(
                    new X509Certificate[] { leaf3072, interCert }, "RSA");
                rsaTm.checkClientTrusted(
                    new X509Certificate[] { leaf3072, interCert }, "RSA");
                retChain = rsaTm.checkServerTrusted(
                    new X509Certificate[] { leaf3072, interCert }, "RSA",
                    "leaf3072.example.com");
                assertEquals(3, retChain.size());
                assertEquals(leaf3072, retChain.get(0));
                assertEquals(interCert, retChain.get(1));

                /* Same chain fails with < 3072 because intermediate is 2048 */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 3072");
                try {
                    rsaTm.checkServerTrusted(
                        new X509Certificate[] { leaf3072, interCert }, "RSA");
                    fail("Expected CertificateException for 2048-bit " +
                        "intermediate with RSA keySize < 3072");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                    assertTrue(e.getCause() instanceof CertificateException);
                }
                try {
                    rsaTm.checkClientTrusted(
                        new X509Certificate[] { leaf3072, interCert }, "RSA");
                    fail("Expected CertificateException in " +
                        "checkClientTrusted for 2048-bit intermediate");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                    assertTrue(e.getCause() instanceof CertificateException);
                }

                /* Same chain passes when intermediate is a KeyStore anchor,
                 * and fullChain includes the intermediate (size 3) rather
                 * than skipping it in the intermediate loop */
                retChain = pinnedInterTm.checkServerTrusted(
                    new X509Certificate[] { leaf3072, interCert }, "RSA",
                    "leaf3072.example.com");
                assertEquals(3, retChain.size());
                assertEquals(leaf3072, retChain.get(0));
                assertEquals(interCert, retChain.get(1));
                assertEquals(ca.getCertificate(), retChain.get(2));

                /* EC key size limit must not reject an RSA leaf */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "EC keySize < 384");
                rsaTm.checkServerTrusted(
                    new X509Certificate[] { rsaLeaf }, "RSA");
            } finally {
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    origProp != null ? origProp : "");
            }
        }
    }

    /**
     * Verify WolfSSLTrustX509 enforces EC key size limits from
     * jdk.tls.disabledAlgorithms on leaf and intermediate certs, exempts
     * KeyStore EC trust anchors, and does not apply RSA limits to EC certs.
     */
    @Test
    public void testDisabledAlgorithmsEcKeySizeEnforcement()
        throws Exception {

        String origProp = null;
        KeyStore eccSrvKs = null;
        X509Certificate eccLeaf = null;
        X509TrustManager eccTm = null;
        KeyStore.PrivateKeyEntry ecCa = null;
        KeyStore.PrivateKeyEntry ecInter256 = null;
        X509Certificate ecInterCert = null;
        X509Certificate ecLeaf384 = null;
        X509Certificate ecDirectLeaf384 = null;
        KeyStore ecChainKs = null;
        X509TrustManager ecChainTm = null;
        Enumeration<String> aliases = null;
        String alias = null;
        Certificate[] chain = null;

        Assume.assumeTrue("ECC support required", WolfSSL.EccEnabled());

        eccSrvKs = KeyStore.getInstance(tf.keyStoreType);
        try (InputStream is = new FileInputStream(tf.serverECCJKS)) {
            eccSrvKs.load(is, WolfSSLTestFactory.jksPass);
        }
        aliases = eccSrvKs.aliases();
        while (aliases.hasMoreElements()) {
            alias = aliases.nextElement();
            if (eccSrvKs.isKeyEntry(alias)) {
                chain = eccSrvKs.getCertificateChain(alias);
                if (chain != null && chain.length > 0) {
                    eccLeaf = (X509Certificate)chain[0];
                    break;
                }
            }
        }
        assertNotNull("Expected EC leaf cert in serverECCJKS", eccLeaf);
        eccTm = (X509TrustManager)tf.createTrustManager(
            "SunX509", tf.caServerJKS, provider)[0];

        ecCa = tf.generateCert("KeySize EC CA", true, null, null, "EC", 256);
        ecDirectLeaf384 = (X509Certificate)tf.generateCert(
            "ecdirect384.example.com", false, ecCa, null, "EC", 384)
            .getCertificate();
        ecInter256 = tf.generateCert("KeySize EC Inter 256", true, ecCa,
            "keyCertSign,cRLSign", "EC", 256);
        ecInterCert = (X509Certificate)ecInter256.getCertificate();
        ecLeaf384 = (X509Certificate)tf.generateCert(
            "ecleaf384.example.com", false, ecInter256, null, "EC", 384)
            .getCertificate();
        ecChainKs = KeyStore.getInstance(tf.keyStoreType);
        ecChainKs.load(null, null);
        ecChainKs.setCertificateEntry("ecca", ecCa.getCertificate());
        ecChainTm = (X509TrustManager)tf.createTrustManager(
            "SunX509", ecChainKs, provider)[0];

        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            origProp = Security.getProperty("jdk.tls.disabledAlgorithms");
            try {
                /* RSA key size limit must not reject an EC leaf */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 4096");
                eccTm.checkServerTrusted(
                    new X509Certificate[] { eccLeaf }, "ECDSA");

                /* 256-bit EC leaf passes with < 256, fails with < 384 */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "EC keySize < 256");
                eccTm.checkServerTrusted(
                    new X509Certificate[] { eccLeaf }, "ECDSA");

                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "EC keySize < 384");
                try {
                    eccTm.checkServerTrusted(
                        new X509Certificate[] { eccLeaf }, "ECDSA");
                    fail("Expected CertificateException for 256-bit EC " +
                        "cert with EC keySize < 384");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("EC key size"));
                }

                /* 256-bit EC KeyStore trust anchor is exempt (both direct
                 * and as root issuing a compliant 384-bit EC leaf) */
                ecChainTm.checkServerTrusted(
                    new X509Certificate[] {
                        (X509Certificate)ecCa.getCertificate() }, "ECDSA");
                ecChainTm.checkServerTrusted(
                    new X509Certificate[] { ecDirectLeaf384 }, "ECDSA");

                /* 3-level EC chain: 384-bit leaf with 256-bit intermediate
                 * passes < 256 and fails < 384 due to intermediate */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "EC keySize < 256");
                ecChainTm.checkServerTrusted(
                    new X509Certificate[] { ecLeaf384, ecInterCert },
                    "ECDSA");

                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "EC keySize < 384");
                try {
                    ecChainTm.checkServerTrusted(
                        new X509Certificate[] { ecLeaf384, ecInterCert },
                        "ECDSA");
                    fail("Expected CertificateException for 256-bit EC " +
                        "intermediate with EC keySize < 384");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("EC key size"));
                    assertTrue(e.getCause() instanceof CertificateException);
                }

                /* Both RSA and EC limits active together on a mixed chain:
                 * 2048-bit RSA intermediate issuing 384-bit EC leaf, and
                 * 3072-bit RSA root issuing 256-bit EC leaf */
                KeyStore.PrivateKeyEntry mixedRoot = tf.generateCert(
                    "Mixed KeySize Root", true, null, null, "RSA", 3072);
                KeyStore.PrivateKeyEntry mixedRsaInter = tf.generateCert(
                    "Mixed RSA Inter 2048", true, mixedRoot,
                    "keyCertSign,cRLSign", "RSA", 2048);
                X509Certificate mixedEcLeaf384 = (X509Certificate)
                    tf.generateCert("mixedec384.example.com", false,
                        mixedRsaInter, null, "EC", 384).getCertificate();
                X509Certificate mixedEcLeaf256 = (X509Certificate)
                    tf.generateCert("mixedec256.example.com", false,
                        mixedRoot, null, "EC", 256).getCertificate();
                KeyStore mixedKs = KeyStore.getInstance(tf.keyStoreType);
                mixedKs.load(null, null);
                mixedKs.setCertificateEntry("root",
                    mixedRoot.getCertificate());
                X509TrustManager mixedTm = (X509TrustManager)
                    tf.createTrustManager("SunX509", mixedKs, provider)[0];

                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 3072, EC keySize < 384");
                try {
                    mixedTm.checkServerTrusted(new X509Certificate[] {
                        mixedEcLeaf384,
                        (X509Certificate)mixedRsaInter.getCertificate() },
                        "ECDSA");
                    fail("Expected CertificateException for 2048-bit RSA " +
                        "intermediate under combined RSA+EC limits");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                }
                try {
                    mixedTm.checkServerTrusted(new X509Certificate[] {
                        mixedEcLeaf256 }, "ECDSA");
                    fail("Expected CertificateException for 256-bit EC " +
                        "leaf under combined RSA+EC limits");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("EC key size"));
                }
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 2048, EC keySize < 256");
                mixedTm.checkServerTrusted(new X509Certificate[] {
                    mixedEcLeaf384,
                    (X509Certificate)mixedRsaInter.getCertificate() },
                    "ECDSA");
                mixedTm.checkServerTrusted(new X509Certificate[] {
                    mixedEcLeaf256 }, "ECDSA");
            } finally {
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    origProp != null ? origProp : "");
            }
        }
    }

    /**
     * Create an opaque PublicKey with the given algorithm name and optional
     * DER encoding (does not implement RSAPublicKey or ECPublicKey).
     */
    private static PublicKey makeOpaqueKey(final String alg,
        final byte[] encoded) {
        return new PublicKey() {
            @Override
            public String getAlgorithm() {
                return alg;
            }
            @Override
            public String getFormat() {
                return (encoded != null) ? "X.509" : null;
            }
            @Override
            public byte[] getEncoded() {
                return encoded;
            }
        };
    }

    /**
     * Verify WolfSSLTrustX509 fails closed for null PublicKey, null RSA
     * modulus, null ECParameterSpec, and undecodable opaque RSA/RSASSA-PSS/EC
     * keys (exempting KeyStore trust anchors), decodes encodable opaque keys,
     * skips undecodable intermediates, enforces trustPeerCertEnabled on
     * pinned non-CA leaves, and uses the neutral note message when a same-DN
     * skipped intermediate did not actually sign the peer.
     */
    @Test
    public void testDisabledAlgorithmsNullKeyAndParamsRejection()
        throws Exception {

        String origProp = null;
        KeyStore.PrivateKeyEntry ca = null;
        KeyStore.PrivateKeyEntry inter = null;
        KeyStore.PrivateKeyEntry otherSameDn = null;
        X509Certificate caCert = null;
        X509Certificate interCert = null;
        X509Certificate leaf = null;
        X509Certificate interLeaf = null;
        X509Certificate otherDnLeaf = null;
        X509Certificate nullKeyLeaf = null;
        X509Certificate nullKeyAnchor = null;
        X509Certificate nullKeyInter = null;
        X509Certificate nullModLeaf = null;
        X509Certificate nullModAnchor = null;
        X509Certificate nullEcParamsLeaf = null;
        X509Certificate nullEcParamsAnchor = null;
        RSAPublicKey nullModRsaKey = null;
        ECPublicKey nullParamsEcKey = null;
        KeyStore ks = null;
        X509TrustManager tm = null;

        ca = tf.generateCert("NullKey Test CA", true, null, null, 2048);
        caCert = (X509Certificate)ca.getCertificate();
        leaf = (X509Certificate)tf.generateCert(
            "nullkey.example.com", false, ca, null, 2048).getCertificate();
        inter = tf.generateCert("NullKey Test Inter", true, ca,
            "keyCertSign,cRLSign", 2048);
        interCert = (X509Certificate)inter.getCertificate();
        interLeaf = (X509Certificate)tf.generateCert(
            "nullinterleaf.example.com", false, inter, null, 2048)
            .getCertificate();

        /* Same subject DN as inter, but different key not in KeyStore */
        otherSameDn = tf.generateCert("NullKey Test Inter", true, null, null,
            2048);
        otherDnLeaf = (X509Certificate)tf.generateCert(
            "otherdn.example.com", false, otherSameDn, null, 3072)
            .getCertificate();

        nullModRsaKey = new RSAPublicKey() {
            @Override
            public BigInteger getModulus() {
                return null;
            }
            @Override
            public BigInteger getPublicExponent() {
                return BigInteger.valueOf(65537);
            }
            @Override
            public String getAlgorithm() {
                return "RSA";
            }
            @Override
            public String getFormat() {
                return null;
            }
            @Override
            public byte[] getEncoded() {
                return null;
            }
        };

        nullParamsEcKey = new ECPublicKey() {
            @Override
            public ECPoint getW() {
                return null;
            }
            @Override
            public ECParameterSpec getParams() {
                return null;
            }
            @Override
            public String getAlgorithm() {
                return "EC";
            }
            @Override
            public String getFormat() {
                return null;
            }
            @Override
            public byte[] getEncoded() {
                return null;
            }
        };

        nullKeyLeaf = new PublicKeyOverrideCert(leaf, null);
        nullKeyAnchor = new PublicKeyOverrideCert(caCert, null);
        nullKeyInter = new PublicKeyOverrideCert(interCert, null);
        nullModLeaf = new PublicKeyOverrideCert(leaf, nullModRsaKey);
        nullModAnchor = new PublicKeyOverrideCert(caCert, nullModRsaKey);
        nullEcParamsLeaf = new PublicKeyOverrideCert(leaf, nullParamsEcKey);
        nullEcParamsAnchor = new PublicKeyOverrideCert(caCert,
            nullParamsEcKey);

        ks = KeyStore.getInstance(tf.keyStoreType);
        ks.load(null, null);
        ks.setCertificateEntry("ca", caCert);
        tm = (X509TrustManager)tf.createTrustManager(
            "SunX509", ks, provider)[0];

        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            origProp = Security.getProperty("jdk.tls.disabledAlgorithms");
            try {
                /* Null public key: non-anchor fails closed, anchor passes */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 2048");
                try {
                    tm.checkServerTrusted(
                        new X509Certificate[] { nullKeyLeaf }, "RSA");
                    fail("Expected CertificateException for null public key");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("public key"));
                }
                tm.checkServerTrusted(
                    new X509Certificate[] { nullKeyAnchor }, "RSA");

                /* Null public key on intermediate: skipped in loop, peer
                 * fails with neutral note since nullKeyInter has null key */
                try {
                    tm.checkServerTrusted(
                        new X509Certificate[] { interLeaf, nullKeyInter },
                        "RSA");
                    fail("Expected CertificateException for null-key inter");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains(
                        "intermediate CA skipped due to key size"));
                    assertTrue(e.getCause() instanceof CertificateException);
                }

                /* Null RSA modulus: non-anchor fails closed, anchor passes */
                try {
                    tm.checkServerTrusted(
                        new X509Certificate[] { nullModLeaf }, "RSA");
                    fail("Expected CertificateException for null RSA modulus");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                }
                tm.checkServerTrusted(
                    new X509Certificate[] { nullModAnchor }, "RSA");

                /* Same-DN skipped intermediate that did NOT sign the peer:
                 * must report neutral note message, not direct-issuer cause */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 3072");
                try {
                    tm.checkServerTrusted(
                        new X509Certificate[] { otherDnLeaf, interCert },
                        "RSA");
                    fail("Expected CertificateException for non-signing inter");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains(
                        "intermediate CA skipped due to key size"));
                    assertTrue(e.getCause() instanceof CertificateException);
                }

                /* Null ECParameterSpec: non-anchor fails closed, anchor ok */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "EC keySize < 256");
                try {
                    tm.checkServerTrusted(
                        new X509Certificate[] { nullEcParamsLeaf }, "ECDSA");
                    fail("Expected CertificateException for null EC params");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("EC key size"));
                }
                tm.checkServerTrusted(
                    new X509Certificate[] { nullEcParamsAnchor }, "ECDSA");

                /* Opaque RSA PublicKey: undecodable fails closed / anchor ok,
                 * decodable enforces real 2048-bit size */
                PublicKey opaqueRsaNull = makeOpaqueKey("RSA", null);
                PublicKey opaqueRsaEnc = makeOpaqueKey("RSA",
                    leaf.getPublicKey().getEncoded());
                X509Certificate opaqueLeaf =
                    new PublicKeyOverrideCert(leaf, opaqueRsaNull);
                X509Certificate opaqueAnchor =
                    new PublicKeyOverrideCert(caCert, opaqueRsaNull);
                X509Certificate opaqueDecodable =
                    new PublicKeyOverrideCert(leaf, opaqueRsaEnc);

                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 2048");
                try {
                    tm.checkServerTrusted(
                        new X509Certificate[] { opaqueLeaf }, "RSA");
                    fail("Expected CertificateException for opaque RSA key");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                }
                tm.checkServerTrusted(
                    new X509Certificate[] { opaqueAnchor }, "RSA");
                tm.checkServerTrusted(
                    new X509Certificate[] { opaqueDecodable }, "RSA");

                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 3072");
                try {
                    tm.checkServerTrusted(
                        new X509Certificate[] { opaqueDecodable }, "RSA");
                    fail("Expected CertificateException for decoded 2048-bit " +
                        "opaque RSA key under < 3072");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                }

                /* Opaque RSASSA-PSS key (tests checkCertKeySize branch without
                 * needing native RSA-PSS support) */
                PublicKey opaquePss = makeOpaqueKey("RSASSA-PSS", null);
                X509Certificate opaquePssLeaf =
                    new PublicKeyOverrideCert(leaf, opaquePss);
                X509Certificate opaquePssAnchor =
                    new PublicKeyOverrideCert(caCert, opaquePss);
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 2048");
                try {
                    tm.checkServerTrusted(
                        new X509Certificate[] { opaquePssLeaf }, "RSA");
                    fail("Expected CertificateException for opaque PSS");
                } catch (CertificateException e) {
                    assertTrue(e.getMessage().contains("RSA key size"));
                }
                tm.checkServerTrusted(
                    new X509Certificate[] { opaquePssAnchor }, "RSA");

                /* Non-CA self-signed 2048-bit leaf pinned in KeyStore:
                 * exempt only when WolfSSL.trustPeerCertEnabled() is true */
                X509Certificate nonCaLeaf = (X509Certificate)tf.generateCert(
                    "pinned-nonca.example.com", false, null, null, 2048)
                    .getCertificate();
                KeyStore nonCaKs = KeyStore.getInstance(tf.keyStoreType);
                nonCaKs.load(null, null);
                /* Include a real CA so initial CertManagerLoadCAKeyStore
                 * succeeds when trustPeerCertEnabled() is false */
                nonCaKs.setCertificateEntry("ca", caCert);
                nonCaKs.setCertificateEntry("nonca", nonCaLeaf);
                X509TrustManager nonCaTm = (X509TrustManager)
                    tf.createTrustManager("SunX509", nonCaKs, provider)[0];

                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 3072");
                if (WolfSSL.trustPeerCertEnabled()) {
                    nonCaTm.checkServerTrusted(
                        new X509Certificate[] { nonCaLeaf }, "RSA");
                } else {
                    try {
                        nonCaTm.checkServerTrusted(
                            new X509Certificate[] { nonCaLeaf }, "RSA");
                        fail("Expected CertificateException for pinned " +
                            "non-CA leaf without WOLFSSL_TRUST_PEER_CERT");
                    } catch (CertificateException e) {
                        assertTrue(e.getMessage().contains("RSA key size"));
                    }
                }

                /* Opaque EC PublicKey: decodable enforces 256-bit size,
                 * undecodable fails closed for non-anchor and passes anchor */
                if (WolfSSL.EccEnabled()) {
                    KeyStore.PrivateKeyEntry ecCa = tf.generateCert(
                        "Opaque EC CA", true, null, null, "EC", 256);
                    X509Certificate ecCaCert =
                        (X509Certificate)ecCa.getCertificate();
                    X509Certificate ecLeaf = (X509Certificate)tf.generateCert(
                        "opaqueec.example.com", false, ecCa, null, "EC", 256)
                        .getCertificate();
                    KeyStore ecKs = KeyStore.getInstance(tf.keyStoreType);
                    ecKs.load(null, null);
                    ecKs.setCertificateEntry("ecca", ecCaCert);
                    X509TrustManager ecTm = (X509TrustManager)
                        tf.createTrustManager("SunX509", ecKs, provider)[0];

                    PublicKey opaqueEcNull = makeOpaqueKey("EC", null);
                    PublicKey opaqueEcEnc = makeOpaqueKey("EC",
                        ecLeaf.getPublicKey().getEncoded());
                    X509Certificate opaqueEcNullLeaf =
                        new PublicKeyOverrideCert(ecLeaf, opaqueEcNull);
                    X509Certificate opaqueEcNullAnchor =
                        new PublicKeyOverrideCert(ecCaCert, opaqueEcNull);
                    X509Certificate opaqueEcDecodable =
                        new PublicKeyOverrideCert(ecLeaf, opaqueEcEnc);

                    Security.setProperty("jdk.tls.disabledAlgorithms",
                        "EC keySize < 256");
                    try {
                        ecTm.checkServerTrusted(
                            new X509Certificate[] { opaqueEcNullLeaf },
                            "ECDSA");
                        fail("Expected CertificateException for opaque EC key");
                    } catch (CertificateException e) {
                        assertTrue(e.getMessage().contains("EC key size"));
                    }
                    ecTm.checkServerTrusted(
                        new X509Certificate[] { opaqueEcNullAnchor }, "ECDSA");
                    ecTm.checkServerTrusted(
                        new X509Certificate[] { opaqueEcDecodable }, "ECDSA");

                    Security.setProperty("jdk.tls.disabledAlgorithms",
                        "EC keySize < 384");
                    try {
                        ecTm.checkServerTrusted(
                            new X509Certificate[] { opaqueEcDecodable },
                            "ECDSA");
                        fail("Expected CertificateException for decoded " +
                            "256-bit opaque EC key under < 384");
                    } catch (CertificateException e) {
                        assertTrue(e.getMessage().contains("EC key size"));
                    }
                }

                /* Malformed/overflowing key size limit fails closed */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 99999999999");
                try {
                    tm.checkServerTrusted(
                        new X509Certificate[] { leaf }, "RSA");
                    fail("Expected CertificateException for overflowing limit");
                } catch (CertificateException e) {
                    assertTrue(e.getCause() instanceof NumberFormatException);
                }
            } finally {
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    origProp != null ? origProp : "");
            }
        }
    }

    /**
     * Verify end-to-end TLS handshakes with WolfSSLTrustX509:
     * - 2048-bit RSA leaf and intermediate pass < 2048 and reject < 3072
     * - 2048-bit RSA KeyStore trust anchor signing a 3072-bit leaf passes
     *   under RSA keySize < 3072 via TrustManager anchor exemption
     * - 256-bit EC leaf passes < 256 and rejects < 384 (when ECC is enabled)
     */
    @Test
    public void testTlsHandshakeEnforcesPeerKeySizeLimits() throws Exception {

        String origProp = null;
        KeyStore.PrivateKeyEntry ca = null;
        KeyStore.PrivateKeyEntry ca2048 = null;
        KeyStore.PrivateKeyEntry serverEntry = null;
        KeyStore.PrivateKeyEntry hsInter2048 = null;
        KeyStore.PrivateKeyEntry hsLeaf3072 = null;
        KeyStore.PrivateKeyEntry anchorLeaf3072 = null;
        KeyStore.PrivateKeyEntry ecCa384 = null;
        KeyStore.PrivateKeyEntry ecServer256 = null;
        KeyStore serverKs = null;
        KeyStore interServerKs = null;
        KeyStore anchorServerKs = null;
        KeyStore ecServerKs = null;
        KeyStore clientKs = null;
        KeyStore ecClientKs = null;
        KeyManagerFactory kmf = null;
        TrustManagerFactory tmf = null;
        SSLContext serverCtx = null;
        SSLContext interServerCtx = null;
        SSLContext anchorServerCtx = null;
        SSLContext ecServerCtx = null;
        SSLContext clientCtx = null;

        ca = tf.generateCert("Handshake KeySize CA", true, null, null, 3072);
        ca2048 = tf.generateCert("Handshake Anchor CA 2048", true, null, null,
            2048);
        serverEntry = tf.generateCert("localhost", false, ca, null, 2048);
        hsInter2048 = tf.generateCert("Handshake Inter 2048", true, ca,
            "keyCertSign,cRLSign", 2048);
        hsLeaf3072 = tf.generateCert("localhost", false, hsInter2048, null,
            3072);
        anchorLeaf3072 = tf.generateCert("localhost", false, ca2048, null,
            3072);

        serverKs = KeyStore.getInstance(tf.keyStoreType);
        serverKs.load(null, null);
        serverKs.setKeyEntry("server", serverEntry.getPrivateKey(),
            WolfSSLTestFactory.jksPass,
            new Certificate[] { serverEntry.getCertificate() });

        interServerKs = KeyStore.getInstance(tf.keyStoreType);
        interServerKs.load(null, null);
        interServerKs.setKeyEntry("server", hsLeaf3072.getPrivateKey(),
            WolfSSLTestFactory.jksPass, new Certificate[] {
                hsLeaf3072.getCertificate(), hsInter2048.getCertificate() });

        anchorServerKs = KeyStore.getInstance(tf.keyStoreType);
        anchorServerKs.load(null, null);
        anchorServerKs.setKeyEntry("server", anchorLeaf3072.getPrivateKey(),
            WolfSSLTestFactory.jksPass,
            new Certificate[] { anchorLeaf3072.getCertificate() });

        clientKs = KeyStore.getInstance(tf.keyStoreType);
        clientKs.load(null, null);
        clientKs.setCertificateEntry("ca", ca.getCertificate());
        clientKs.setCertificateEntry("ca2048", ca2048.getCertificate());

        if (WolfSSL.EccEnabled()) {
            ecCa384 = tf.generateCert("Handshake EC CA 384", true, null, null,
                "EC", 384);
            ecServer256 = tf.generateCert("localhost", false, ecCa384, null,
                "EC", 256);

            ecServerKs = KeyStore.getInstance(tf.keyStoreType);
            ecServerKs.load(null, null);
            ecServerKs.setKeyEntry("server", ecServer256.getPrivateKey(),
                WolfSSLTestFactory.jksPass,
                new Certificate[] { ecServer256.getCertificate() });

            ecClientKs = KeyStore.getInstance(tf.keyStoreType);
            ecClientKs.load(null, null);
            ecClientKs.setCertificateEntry("ecca", ecCa384.getCertificate());
        }

        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            origProp = Security.getProperty("jdk.tls.disabledAlgorithms");
            try {
                /* Initialize servers without key size limits */
                Security.setProperty("jdk.tls.disabledAlgorithms", "");
                kmf = KeyManagerFactory.getInstance("SunX509", provider);
                kmf.init(serverKs, WolfSSLTestFactory.jksPass);
                serverCtx = SSLContext.getInstance("TLS", provider);
                serverCtx.init(kmf.getKeyManagers(), null, null);

                kmf = KeyManagerFactory.getInstance("SunX509", provider);
                kmf.init(interServerKs, WolfSSLTestFactory.jksPass);
                interServerCtx = SSLContext.getInstance("TLS", provider);
                interServerCtx.init(kmf.getKeyManagers(), null, null);

                kmf = KeyManagerFactory.getInstance("SunX509", provider);
                kmf.init(anchorServerKs, WolfSSLTestFactory.jksPass);
                anchorServerCtx = SSLContext.getInstance("TLS", provider);
                anchorServerCtx.init(kmf.getKeyManagers(), null, null);

                /* Positive control: RSA keySize < 2048 allows 2048-bit peer
                 * and 2048-bit intermediate */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 2048");
                tmf = TrustManagerFactory.getInstance("PKIX", provider);
                tmf.init(clientKs);
                clientCtx = SSLContext.getInstance("TLS", provider);
                clientCtx.init(null, tmf.getTrustManagers(), null);
                runSingleHandshake(serverCtx, clientCtx, null);
                runSingleHandshake(interServerCtx, clientCtx, null);

                /* Regression check: RSA keySize < 3072 rejects 2048-bit peer
                 * and 2048-bit intermediate, while 2048-bit KeyStore anchor
                 * issuing a 3072-bit leaf succeeds via anchor exemption */
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    "RSA keySize < 3072");
                tmf = TrustManagerFactory.getInstance("PKIX", provider);
                tmf.init(clientKs);
                clientCtx = SSLContext.getInstance("TLS", provider);
                clientCtx.init(null, tmf.getTrustManagers(), null);
                runSingleHandshake(serverCtx, clientCtx, "RSA key size");
                runSingleHandshake(interServerCtx, clientCtx, "RSA key size");
                runSingleHandshake(anchorServerCtx, clientCtx, null);

                if (WolfSSL.EccEnabled()) {
                    Security.setProperty("jdk.tls.disabledAlgorithms", "");
                    kmf = KeyManagerFactory.getInstance("SunX509", provider);
                    kmf.init(ecServerKs, WolfSSLTestFactory.jksPass);
                    ecServerCtx = SSLContext.getInstance("TLS", provider);
                    ecServerCtx.init(kmf.getKeyManagers(), null, null);

                    /* EC keySize < 256 allows 256-bit EC peer */
                    Security.setProperty("jdk.tls.disabledAlgorithms",
                        "EC keySize < 256");
                    tmf = TrustManagerFactory.getInstance("PKIX", provider);
                    tmf.init(ecClientKs);
                    clientCtx = SSLContext.getInstance("TLS", provider);
                    clientCtx.init(null, tmf.getTrustManagers(), null);
                    runSingleHandshake(ecServerCtx, clientCtx, null);

                    /* EC keySize < 384 rejects 256-bit EC peer */
                    Security.setProperty("jdk.tls.disabledAlgorithms",
                        "EC keySize < 384");
                    tmf = TrustManagerFactory.getInstance("PKIX", provider);
                    tmf.init(ecClientKs);
                    clientCtx = SSLContext.getInstance("TLS", provider);
                    clientCtx.init(null, tmf.getTrustManagers(), null);
                    runSingleHandshake(ecServerCtx, clientCtx, "EC key size");
                }
            } finally {
                Security.setProperty("jdk.tls.disabledAlgorithms",
                    origProp != null ? origProp : "");
            }
        }
    }

    /* Security properties that disable cert signature algorithms */
    private static final String CERTPATH_DISABLED =
        "jdk.certpath.disabledAlgorithms";
    private static final String TLS_DISABLED = "jdk.tls.disabledAlgorithms";

    /* CA cert with a duplicate extension. Native wolfSSL can read, not Java */
    private static final String DUPLICATE_EXT_CERT =
        "MIIBQTCB6KADAgECAgEBMAoGCCqGSM49BAMCMA4xDDAKBgNVBAMMA0R1cDAgFw0y" +
        "NjAxMDEwNzAwMDBaGA8yMTI2MDEwMTA3MDAwMFowDjEMMAoGA1UEAwwDRHVwMFkw" +
        "EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEjNImgFvVALDeZnfpz6eIxbmb31xqlrpi" +
        "SbhhlA8MAiFiHHR4B4tiO4229T1zw6YahChDIdIumHoaYtDeCJody6M1MDMwDwYD" +
        "VR0TAQH/BAUwAwEB/zAPBgkrBgEEAYaNHwEEAgUAMA8GCSsGAQQBho0fAQQCBQAw" +
        "CgYIKoZIzj0EAwIDSAAwRQIhAIghuSbHUtsECzqApXmRryOKp5U640TsDlUXKcQ5" +
        "EG69AiBZkpI2VKciiXSp5sqnPsycEZr82MX7x6I0+WLQdDPGXg==";

    /* Certs named by signature digest. Tests disable SHA256 and allow SHA384,
     * since native wolfSSL may lack SHA1 and MD5 in some builds. */
    private static class SigAlgCerts {
        KeyStore.PrivateKeyEntry ca256;
        KeyStore.PrivateKeyEntry leaf256;
        KeyStore.PrivateKeyEntry leaf384;
        /* One CA name and key. ca256 signed the first two and an untrusted CA
         * the third. The last is self-signed. */
        KeyStore.PrivateKeyEntry inter256;
        KeyStore.PrivateKeyEntry inter384;
        KeyStore.PrivateKeyEntry interUntrusted384;
        KeyStore.PrivateKeyEntry interRoot384;
        /* Same CA name, different key */
        KeyStore.PrivateKeyEntry interRekeyed384;
        /* Leaf signed with the shared intermediate key */
        KeyStore.PrivateKeyEntry interLeaf384;
        /* inter256 signed sub384, which signed subLeaf384 */
        KeyStore.PrivateKeyEntry sub384;
        KeyStore.PrivateKeyEntry subLeaf384;
        /* CA that signed none of the others */
        KeyStore.PrivateKeyEntry stray256;

        SigAlgCerts() throws Exception {
            Assume.assumeTrue(WolfSSL.RsaEnabled() &&
                WolfSSL.Sha256Enabled() && WolfSSL.Sha384Enabled());

            String usage = "keyCertSign,cRLSign";
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair leafKey = kpg.generateKeyPair();
            KeyPair interKey = kpg.generateKeyPair();

            ca256 = tf.generateCert("SigAlg CA", true, null, usage,
                kpg.generateKeyPair(), "SHA256");
            leaf256 = tf.generateCert("localhost", false, ca256, null,
                leafKey, "SHA256");
            leaf384 = tf.generateCert("localhost", false, ca256, null,
                leafKey, "SHA384");
            inter256 = tf.generateCert("SigAlg Inter", true, ca256, usage,
                interKey, "SHA256");
            inter384 = tf.generateCert("SigAlg Inter", true, ca256, usage,
                interKey, "SHA384");
            interUntrusted384 = tf.generateCert("SigAlg Inter", true,
                tf.generateCert("Untrusted CA", true, null, usage,
                    kpg.generateKeyPair(), "SHA384"),
                usage, interKey, "SHA384");
            interRekeyed384 = tf.generateCert("SigAlg Inter", true, ca256,
                usage, kpg.generateKeyPair(), "SHA384");
            interRoot384 = tf.generateCert("SigAlg Inter", true, null, usage,
                interKey, "SHA384");
            interLeaf384 = tf.generateCert("localhost", false, inter256, null,
                leafKey, "SHA384");
            sub384 = tf.generateCert("SigAlg Sub", true, inter256, usage,
                kpg.generateKeyPair(), "SHA384");
            subLeaf384 = tf.generateCert("localhost", false, sub384, null,
                leafKey, "SHA384");
            stray256 = tf.generateCert("Stray CA", true, null, usage,
                kpg.generateKeyPair(), "SHA256");
        }
    }

    /* Return the entries' certificates in order */
    private static X509Certificate[] chainOf(
        KeyStore.PrivateKeyEntry... entries) {

        X509Certificate[] chain = new X509Certificate[entries.length];
        for (int i = 0; i < entries.length; i++) {
            chain[i] = (X509Certificate)entries[i].getCertificate();
        }
        return chain;
    }

    /* Create a TrustManager that trusts the given entries */
    private WolfSSLTrustX509 trustManagerFor(
        KeyStore.PrivateKeyEntry... entries) throws Exception {

        KeyStore ks = KeyStore.getInstance(tf.keyStoreType);
        ks.load(null, null);
        for (int i = 0; i < entries.length; i++) {
            ks.setCertificateEntry("ca" + i, entries[i].getCertificate());
        }
        return (WolfSSLTrustX509)tf.createTrustManager(
            "SunX509", ks, provider)[0];
    }

    /* Set both properties */
    private static void setDisabled(String certpath, String tls) {
        Security.setProperty(CERTPATH_DISABLED, certpath);
        Security.setProperty(TLS_DISABLED, tls);
    }

    private interface TestBody {
        void run() throws Exception;
    }

    /* Run a test that sets the properties, then restore them */
    private static void restoringDisabled(TestBody body) throws Exception {

        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            String certpath = Security.getProperty(CERTPATH_DISABLED);
            String tls = Security.getProperty(TLS_DISABLED);
            try {
                body.run();
            } finally {
                setDisabled(certpath != null ? certpath : "",
                    tls != null ? tls : "");
            }
        }
    }

    /* Assert that tm rejects the chain for a disabled signature algorithm */
    private static void assertSigAlgRejected(WolfSSLTrustX509 tm,
        String expected, X509Certificate... chain) {

        for (boolean isServer : new boolean[] { true, false }) {
            try {
                if (isServer) {
                    tm.checkServerTrusted(chain, "RSA");
                } else {
                    tm.checkClientTrusted(chain, "RSA");
                }
                fail("Accepted disabled algorithm: " + expected);
            } catch (CertificateException e) {
                assertTrue("Unexpected message: " + e.getMessage(),
                    e.getMessage().contains("signature algorithm disabled") &&
                    e.getMessage().contains(expected));
            }
        }
    }

    /**
     * Verify that WolfSSLTrustX509 rejects leaf and intermediate certs signed
     * with an algorithm disabled by jdk.certpath.disabledAlgorithms or
     * jdk.tls.disabledAlgorithms, but exempts trust anchors and ignores certs
     * outside the path.
     */
    @Test
    public void testDisabledSignatureAlgorithms() throws Exception {

        SigAlgCerts c = new SigAlgCerts();
        WolfSSLTrustX509 tm = trustManagerFor(c.ca256);

        restoringDisabled(() -> {
            /* Digest, full name, and alternate spellings in either
             * property */
            for (String name : new String[] { "SHA256", "SHA-256",
                "sha256", "SHA256withRSA", "MD5, SHA256 , DSA",
                "\"MD5, SHA256\"" }) {
                setDisabled(name, "");
                assertSigAlgRejected(tm, "SHA256", chainOf(c.leaf256));
                setDisabled("", name);
                assertSigAlgRejected(tm, "SHA256", chainOf(c.leaf256));
            }
            setDisabled("RSA", "");
            assertSigAlgRejected(tm, "RSA", chainOf(c.leaf384));

            /* Allowed: other algorithms, partial matches, and entries
             * with conditions */
            for (String name : new String[] { "", "SHA384", "SHA2",
                "SHA256withECDSA", "SHA256 jdkCA & usage TLSServer",
                "SHA256 denyAfter 2019-01-01", "RSA keySize < 1024",
                "include jdk.disabled.namedCurves" }) {
                setDisabled(name, name);
                tm.checkServerTrusted(chainOf(c.leaf256), "RSA");
                tm.checkClientTrusted(chainOf(c.leaf256), "RSA");
            }
            tm.checkServerTrusted(
                chainOf(c.subLeaf384, c.sub384, c.inter256), "RSA");

            setDisabled("SHA256", "");

            /* SHA256 trust anchor is exempt, even if the peer sends it */
            tm.checkServerTrusted(chainOf(c.ca256), "RSA");
            tm.checkServerTrusted(chainOf(c.leaf384), "RSA");
            tm.checkServerTrusted(chainOf(c.leaf384, c.ca256), "RSA");

            /* SHA256 intermediate, outside the path of the first chain */
            tm.checkServerTrusted(chainOf(c.leaf384, c.inter256), "RSA");
            assertSigAlgRejected(tm, "SHA256",
                chainOf(c.interLeaf384, c.inter256));
            assertSigAlgRejected(tm, "SHA256",
                chainOf(c.interLeaf384, c.inter256, c.ca256));

            /* SHA256 intermediate above the one that signed the leaf */
            assertSigAlgRejected(tm,
                "intermediate CA skipped due to signature algorithm",
                chainOf(c.subLeaf384, c.sub384, c.inter256));

            /* Message names the leaf's issuer, though stray256 comes first */
            assertSigAlgRejected(tm, "SigAlg Inter",
                chainOf(c.interLeaf384, c.stray256, c.inter256));

            /* Peer also sends a SHA384 cert for the intermediate */
            List<X509Certificate> ret = tm.checkServerTrusted(
                chainOf(c.interLeaf384, c.inter256, c.inter384), "RSA",
                "localhost");
            assertEquals(Arrays.asList(
                chainOf(c.interLeaf384, c.inter384, c.ca256)), ret);

            /* Two wrong certs for the intermediate come first. The first
             * leads to no trust anchor, and the second has another key. */
            ret = tm.checkServerTrusted(chainOf(c.interLeaf384,
                c.interUntrusted384, c.interRekeyed384, c.inter384),
                "RSA", "localhost");
            assertEquals(Arrays.asList(
                chainOf(c.interLeaf384, c.inter384, c.ca256)), ret);

            /* WolfSSLX509 names some algorithms differently */
            WolfSSLX509 wolfCert = new WolfSSLX509(
                c.leaf256.getCertificate().getEncoded());
            assertSigAlgRejected(tm, "SHA256", wolfCert);
            wolfCert.free();
            wolfCert = new WolfSSLX509(
                c.leaf384.getCertificate().getEncoded());
            tm.checkServerTrusted(new X509Certificate[] { wolfCert }, "RSA");

            /* Freed, so it has no encoding */
            wolfCert.free();
            try {
                tm.checkServerTrusted(new X509Certificate[] { wolfCert },
                    "RSA");
                fail("checkServerTrusted() accepted a freed cert");
            } catch (CertificateException e) {
                /* expected */
            }

            /* KeyStore has the intermediate, or a CA with its key. An extra
             * cert does not shorten the returned chain. */
            ret = trustManagerFor(c.ca256, c.inter256).checkServerTrusted(
                chainOf(c.interLeaf384, c.inter256, c.ca256, c.interRekeyed384),
                "RSA", "localhost");
            assertEquals(Arrays.asList(
                chainOf(c.interLeaf384, c.inter256, c.ca256)), ret);
            ret = trustManagerFor(c.ca256, c.interRoot384)
                .checkServerTrusted(chainOf(c.interLeaf384, c.inter256),
                    "RSA", "localhost");
            assertEquals(Arrays.asList(
                chainOf(c.interLeaf384, c.interRoot384)), ret);
        });
    }

    /**
     * Verify that an expired CA cert, or one without keyCertSign, does not
     * hide a usable cert for the same CA name and key.
     */
    @Test
    public void testUnusableCaCertDoesNotHideUsableOne() throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled() && WolfSSL.Sha256Enabled());

        String usage = "keyCertSign,cRLSign";
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair key = kpg.generateKeyPair();

        KeyStore.PrivateKeyEntry ca = tf.generateCert("Path CA", true, null,
            usage);
        KeyStore.PrivateKeyEntry good = tf.generateCert("Path Inter", true, ca,
            usage, key, "SHA256");
        KeyStore.PrivateKeyEntry expired = tf.generateCert("Path Inter", true,
            ca, usage, key, "SHA256", Instant.now().minus(Duration.ofHours(1)));
        KeyStore.PrivateKeyEntry noSign = tf.generateCert("Path Inter", true,
            ca, "digitalSignature", key, "SHA256");
        KeyStore.PrivateKeyEntry leaf = tf.generateCert("localhost", false,
            good);
        WolfSSLTrustX509 tm = trustManagerFor(ca);

        for (X509Certificate[] chain : new X509Certificate[][] {
            chainOf(leaf, good, expired), chainOf(leaf, expired, good),
            chainOf(leaf, good, noSign), chainOf(leaf, noSign, good),
            chainOf(leaf, expired, noSign, good) }) {

            assertEquals(Arrays.asList(chainOf(leaf, good, ca)),
                tm.checkServerTrusted(chain, "RSA", "localhost"));
            tm.checkClientTrusted(chain, "RSA");
        }

        for (X509Certificate[] chain : new X509Certificate[][] {
            chainOf(leaf, expired), chainOf(leaf, noSign),
            chainOf(leaf, expired, noSign), chainOf(leaf, noSign, expired) }) {

            try {
                tm.checkServerTrusted(chain, "RSA");
                fail("Accepted chain without a usable CA cert");
            } catch (CertificateException e) {
                /* expected */
            }
        }

        runSingleHandshake(serverContextFor(leaf, expired, good),
            tf.createSSLContextNoDefaults("TLS", provider,
                new TrustManager[] { tm }, null), null);
    }

    /**
     * Verify that an expired KeyStore CA does not hide a usable one, whether
     * another CA or a renewed cert for the same CA.
     */
    @Test
    public void testExpiredTrustAnchorDoesNotHideUsableOne() throws Exception {

        Assume.assumeTrue(WolfSSL.RsaEnabled() && WolfSSL.Sha256Enabled());

        String usage = "keyCertSign,cRLSign";
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair oldKey = kpg.generateKeyPair();
        KeyPair interKey = kpg.generateKeyPair();

        KeyStore.PrivateKeyEntry expired = tf.generateCert("Old Root", true,
            null, usage, oldKey, "SHA256",
            Instant.now().minus(Duration.ofHours(1)));
        KeyStore.PrivateKeyEntry renewed = tf.generateCert("Old Root", true,
            null, usage, oldKey, "SHA256");
        KeyStore.PrivateKeyEntry other = tf.generateCert("New Root", true,
            null, usage);
        KeyStore.PrivateKeyEntry oldInter = tf.generateCert("Path Inter", true,
            expired, usage, interKey, "SHA256");
        KeyStore.PrivateKeyEntry newInter = tf.generateCert("Path Inter", true,
            other, usage, interKey, "SHA256");
        KeyStore.PrivateKeyEntry leaf = tf.generateCert("localhost", false,
            newInter);

        assertEquals(Arrays.asList(chainOf(leaf, newInter, other)),
            trustManagerFor(expired, other).checkServerTrusted(
                chainOf(leaf, oldInter, newInter), "RSA", "localhost"));

        /* Only oldInter leads to a trusted CA. KeyStore order must not
         * matter. */
        X509Certificate[] chain = chainOf(leaf, newInter, oldInter);
        for (WolfSSLTrustX509 tm : new WolfSSLTrustX509[] {
            trustManagerFor(expired, renewed),
            trustManagerFor(renewed, expired) }) {

            assertEquals(Arrays.asList(chainOf(leaf, oldInter, renewed)),
                tm.checkServerTrusted(chain, "RSA", "localhost"));
            tm.checkServerTrusted(chain, "RSA");
        }
    }

    /**
     * Verify that path building asks native wolfSSL to check signatures when
     * Java lacks the algorithm.
     */
    @Test
    public void testPeerPathWithoutJavaSignatureAlgorithm() throws Exception {

        SigAlgCerts c = new SigAlgCerts();

        /* Only the last intermediate leads to the trusted CA. The first has
         * another issuer, and the second another key. */
        X509Certificate[] chain = chainOf(c.interLeaf384, c.interUntrusted384,
            c.interRekeyed384, c.inter384);

        for (int i = 0; i < chain.length; i++) {
            chain[i] = new PublicKeyOverrideCert(chain[i],
                chain[i].getPublicKey()) {

                private static final long serialVersionUID = 1L;

                @Override
                public void verify(PublicKey key)
                    throws NoSuchAlgorithmException {
                    throw new NoSuchAlgorithmException("Test");
                }
            };
        }

        assertEquals(Arrays.asList(
            chainOf(c.interLeaf384, c.inter384, c.ca256)),
            trustManagerFor(c.ca256)
                .checkServerTrusted(chain, "RSA", "localhost"));
    }

    /**
     * Verify that an entry can disable an algorithm by its full name, a part
     * of that name, its key algorithm, or its OID.
     */
    @Test
    public void testDisabledSignatureAlgorithmsKeyNames() throws Exception {

        SigAlgCerts c = new SigAlgCerts();
        WolfSSLTrustX509 tm = trustManagerFor(c.ca256);

        restoringDisabled(() -> {
            for (String[] alg : new String[][] {
                { "Ed25519", "EdDSA" }, { "Ed448", "EdDSA" },
                { "ML-DSA-65", "ML-DSA" }, { "SHA1withDSA", "DSA" },
                { "SHAwithDSA", "SHA1withDSA", "SHA1" },
                { "SHA3-256withDSA", "SHA3-256", "1.2.3" } }) {

                X509Certificate cert = sigAlgCert(c.leaf384, alg[0],
                    "1.2.3", null);
                setDisabled("RSA, EC, SHA, 1.2", "");
                tm.checkServerTrusted(new X509Certificate[] { cert },
                    "RSA");
                for (String name : alg) {
                    /* wolfJSSE reports "SHA" as "SHA1" */
                    name = name.replace("SHAwith", "SHA1with");
                    setDisabled(name, "");
                    assertSigAlgRejected(tm, name, cert);
                }
            }
        });
    }

    /**
     * Verify that native wolfSSL names an algorithm for which Java returns only
     * an OID, as Java before 16 does for SHA-3 signatures.
     */
    @Test
    public void testDisabledSignatureAlgorithmsOidOnly() throws Exception {

        final String oid = "2.16.840.1.101.3.4.3.14";
        KeyStore.PrivateKeyEntry leaf = null;
        SigAlgCerts c = new SigAlgCerts();
        WolfSSLTrustX509 tm = trustManagerFor(c.ca256);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");

        kpg.initialize(2048);
        try {
            leaf = tf.generateCert("localhost", false, c.ca256, null,
                kpg.generateKeyPair(), "SHA3-256");
        } catch (WolfSSLException e) {
            Assume.assumeNoException("SHA3-256 not compiled in", e);
        }
        X509Certificate cert = sigAlgCert(leaf, oid, oid, null);

        restoringDisabled(() -> {
            setDisabled("SHA256, EC", "");
            tm.checkServerTrusted(new X509Certificate[] { cert }, "RSA");
            for (String name : new String[] { "SHA3-256", "RSA",
                "SHA3-256withRSA", oid }) {
                setDisabled(name, "");
                assertSigAlgRejected(tm, name, cert);
            }
        });
    }

    /**
     * Verify that "EC" and "ECDSA" each disable ECDSA signatures.
     */
    @Test
    public void testDisabledSignatureAlgorithmsEc() throws Exception {

        Assume.assumeTrue(WolfSSL.EccEnabled() && WolfSSL.Sha256Enabled());

        KeyStore.PrivateKeyEntry ca = tf.generateCert("SigAlg EC CA", true,
            null, "keyCertSign,cRLSign", "EC", 256);
        KeyStore.PrivateKeyEntry leaf = tf.generateCert("localhost", false,
            ca, null, "EC", 256);
        WolfSSLTrustX509 tm = trustManagerFor(ca);

        restoringDisabled(() -> {
            /* Java cannot parse this cert, but wolfSSL can */
            WolfSSLX509 wolfCert = new WolfSSLX509(
                Base64.getDecoder().decode(DUPLICATE_EXT_CERT));

            setDisabled("RSA", "EC keySize < 224");
            tm.checkServerTrusted(chainOf(leaf), "ECDSA");
            for (String name : new String[] { "EC", "ECDSA" }) {
                setDisabled(name, "");
                assertSigAlgRejected(tm, name, chainOf(leaf));
                assertSigAlgRejected(tm, name, wolfCert);
            }
            wolfCert.free();
        });
    }

    /**
     * Verify that WolfSSLTrustX509 checks the digests in RSASSA-PSS
     * parameters, which the algorithm name omits.
     */
    @Test
    public void testDisabledSignatureAlgorithmsPss() throws Exception {

        final String pssOid = "1.2.840.113549.1.1.10";
        AlgorithmParameters params = null;
        SigAlgCerts c = new SigAlgCerts();
        WolfSSLTrustX509 tm = trustManagerFor(c.ca256);

        try {
            params = AlgorithmParameters.getInstance(pssOid);
        } catch (NoSuchAlgorithmException e) {
            Assume.assumeNoException("JDK lacks RSASSA-PSS parameters", e);
        }
        params.init(new PSSParameterSpec("SHA-384", "MGF1",
            MGF1ParameterSpec.SHA256, 48, 1));
        final byte[] encodedParams = params.getEncoded();

        restoringDisabled(() -> {
            X509Certificate cert = pssCert(c.leaf384, pssOid, encodedParams);

            setDisabled("SHA1", "");
            tm.checkServerTrusted(new X509Certificate[] { cert }, "RSA");

            /* Signature digest, MGF1 digest, and algorithm names */
            setDisabled("SHA384", "");
            assertSigAlgRejected(tm, "SHA-384", cert);
            setDisabled("SHA256", "");
            assertSigAlgRejected(tm, "SHA-256", cert);
            setDisabled("RSASSA-PSS", "");
            assertSigAlgRejected(tm, "RSASSA-PSS", cert);
            setDisabled("RSA", "");
            assertSigAlgRejected(tm, "RSA", cert);
            setDisabled("SHA384withRSAandMGF1", "");
            assertSigAlgRejected(tm, "SHA-384withRSAandMGF1", cert);

            /* Absent or NULL parameters mean SHA-1 */
            for (byte[] p : new byte[][] { null, { 0x05, 0x00 } }) {
                cert = pssCert(c.leaf384, pssOid, p);
                setDisabled("SHA256", "");
                tm.checkServerTrusted(new X509Certificate[] { cert },
                    "RSA");
                setDisabled("SHA1", "");
                assertSigAlgRejected(tm, "SHA1", cert);
            }

            /* Reject unreadable parameters only if they may name a
             * disabled digest */
            cert = pssCert(c.leaf384, pssOid, new byte[] { 0x01 });
            setDisabled("MD2, MD5", "");
            tm.checkServerTrusted(new X509Certificate[] { cert }, "RSA");
            for (String name : new String[] { "SHA1",
                "SHA256withRSAandMGF1", "SHA-512/256",
                "SHA512/256withRSAandMGF1", "SHA3-256",
                "SHA3-256withRSAandMGF1" }) {
                setDisabled(name, "");
                assertSigAlgRejected(tm, "unknown digest", cert);
            }
        });
    }

    /* Wrap a certificate so that it reports an RSASSA-PSS signature */
    private static X509Certificate pssCert(KeyStore.PrivateKeyEntry entry,
        String oid, byte[] params) {
        return sigAlgCert(entry, "RSASSA-PSS", oid, params);
    }

    /* Wrap a certificate so that it reports another signature algorithm */
    private static X509Certificate sigAlgCert(KeyStore.PrivateKeyEntry entry,
        final String name, final String oid, final byte[] params) {

        X509Certificate cert = (X509Certificate)entry.getCertificate();

        return new PublicKeyOverrideCert(cert, cert.getPublicKey()) {
            private static final long serialVersionUID = 1L;

            @Override
            public String getSigAlgName() {
                return name;
            }

            @Override
            public String getSigAlgOID() {
                return oid;
            }

            @Override
            public byte[] getSigAlgParams() {
                return params;
            }
        };
    }

    /**
     * Verify that TLS handshakes with SSLSocket and SSLEngine reject disabled
     * signature algorithms, even though native verification passes.
     */
    @Test
    public void testTlsHandshakeEnforcesDisabledSignatureAlgorithms()
        throws Exception {

        SigAlgCerts c = new SigAlgCerts();
        List<String> protocols = new ArrayList<String>();

        if (WolfSSL.TLSv12Enabled()) {
            protocols.add("TLSv1.2");
        }
        if (WolfSSL.TLSv13Enabled()) {
            protocols.add("TLSv1.3");
        }

        restoringDisabled(() -> {
            setDisabled("", "");
            SSLContext leaf256Ctx = serverContextFor(c.leaf256);
            SSLContext leaf384Ctx = serverContextFor(c.leaf384);
            SSLContext inter256Ctx = serverContextFor(c.interLeaf384,
                c.inter256);
            SSLContext bothInterCtx = serverContextFor(c.interLeaf384,
                c.inter256, c.inter384);

            /* Use a new client context each time, so that none has seen a
             * disabled algorithm */
            runSingleHandshake(leaf256Ctx, clientContextFor(c), null);
            runSingleHandshake(inter256Ctx, clientContextFor(c), null);

            for (String[] props : new String[][] {
                { "SHA256", "" }, { "", "SHA256withRSA" } }) {

                setDisabled(props[0], props[1]);
                for (String protocol : protocols) {
                    runSingleHandshake(leaf256Ctx,
                        clientContextFor(c, protocol), "SHA256");
                    runSingleHandshake(inter256Ctx,
                        clientContextFor(c, protocol), "SHA256");
                    runSingleHandshake(leaf384Ctx,
                        clientContextFor(c, protocol), null);
                    runSingleHandshake(bothInterCtx,
                        clientContextFor(c, protocol), null);

                    assertEquals(-1, runEngineHandshake(leaf256Ctx,
                        clientContextFor(c, protocol)));
                    assertEquals(-1, runEngineHandshake(inter256Ctx,
                        clientContextFor(c, protocol)));
                    assertEquals(0, runEngineHandshake(leaf384Ctx,
                        clientContextFor(c, protocol)));
                }
            }
        });
    }

    /**
     * Verify that a CA cert signed with a disabled algorithm cannot complete
     * a later chain. Native wolfSSL caches peer CA certs in the SSLContext,
     * including those that a chain does not need and those disabled later.
     */
    @Test
    public void testTlsHandshakeIgnoresCachedDisabledCa() throws Exception {

        SigAlgCerts c = new SigAlgCerts();

        restoringDisabled(() -> {
            setDisabled("", "");
            SSLContext unusedInterCtx = serverContextFor(c.leaf384,
                c.inter256);
            SSLContext inter256Ctx = serverContextFor(c.interLeaf384,
                c.inter256);
            SSLContext noInterCtx = serverContextFor(c.interLeaf384);
            SSLContext sameNameCtx = serverContextFor(c.interLeaf384,
                c.interUntrusted384, c.interRekeyed384, c.inter384);

            /* Property tightened after native wolfSSL cached the CA */
            SSLContext clientCtx = clientContextFor(c);
            runSingleHandshake(inter256Ctx, clientCtx, null);
            setDisabled("SHA256", "");
            runSingleHandshake(noInterCtx, clientCtx, "Failed to verify");

            /* Native wolfSSL caches no CA from a rejected chain, unless it
             * skips the verify callback for CA certs */
            WolfSSLTrustX509 tm = trustManagerFor(c.ca256);
            clientCtx = tf.createSSLContextNoDefaults("TLS", provider,
                new TrustManager[] { tm }, null);
            runSingleHandshake(inter256Ctx, clientCtx, "SHA256");
            assertEquals(!WolfSSL.verifyCbAllCertsEnabled(),
                isDisabledCaCached(tm));
            runSingleHandshake(noInterCtx, clientCtx, "Failed to verify");

            /* CA sent in a chain valid without it */
            runSingleHandshake(unusedInterCtx, clientCtx, null);
            assertTrue(isDisabledCaCached(tm));
            runSingleHandshake(noInterCtx, clientCtx, "Failed to verify");

            /* Same context still accepts a valid chain that has several
             * certs with one CA name */
            runSingleHandshake(sameNameCtx, clientCtx, null);

            /* The cached CA matters only while an algorithm is disabled */
            setDisabled("", "");
            assertFalse(mayUseDisabledSigAlg(tm, chainOf(c.interLeaf384)));
            setDisabled("SHA256", "");
            assertTrue(mayUseDisabledSigAlg(tm, chainOf(c.interLeaf384)));
        });
    }

    /**
     * Verify that a client still checks the hostname when the TrustManager,
     * not native wolfSSL alone, verifies the chain.
     */
    @Test
    public void testTlsHandshakeChecksHostnameWithDisabledCa()
        throws Exception {

        SigAlgCerts c = new SigAlgCerts();
        KeyStore.PrivateKeyEntry leaf = tf.generateCert("example.com", false,
            c.ca256, null, new KeyPair(c.leaf384.getCertificate()
                .getPublicKey(), c.leaf384.getPrivateKey()), "SHA384");

        restoringDisabled(() -> {
            setDisabled("SHA256", "");

            /* Valid without inter256, which has a disabled algorithm */
            SSLContext serverCtx = serverContextFor(leaf, c.inter256);

            runSingleHandshake(serverCtx, clientContextFor(c),
                "example.com", null);
            runSingleHandshake(serverCtx, clientContextFor(c),
                "www.invalid.com", "Hostname");

            assertEquals(0, runEngineHandshake(serverCtx,
                clientContextFor(c), "example.com"));
            assertEquals(-1, runEngineHandshake(serverCtx,
                clientContextFor(c), "www.invalid.com"));
            assertTrue("Unexpected exception: " + tf.lastConnectionException,
                tf.lastConnectionException.getCause()
                    instanceof CertificateException);
        });
    }

    /**
     * Verify that a server with wantClientAuth set rejects a client chain that
     * it cannot read, and caches no CA cert from it. Such a server accepts a
     * client that sends no cert, but must not treat an unreadable chain as
     * none. SunJSSE is the client, since it sends any chain unchecked.
     */
    @Test
    public void testWantClientAuthRejectsUnreadableChain() throws Exception {

        Assume.assumeTrue(Security.getProvider("SunJSSE") != null);
        Assume.assumeTrue(WolfSSL.TLSv12Enabled());

        SigAlgCerts c = new SigAlgCerts();
        PrivateKey key = c.leaf384.getPrivateKey();
        WolfSSLTrustX509 tm = trustManagerFor(c.ca256);
        X509Certificate[] untrusted = chainOf(c.interLeaf384, c.inter384);
        X509Certificate[] corrupt = chainOf(c.leaf384, c.inter384,
            c.inter256);

        /* Java cannot read the first chain, which leads to no trusted CA.
         * Native wolfSSL cannot read the second. */
        untrusted[1] = encodedAs(untrusted[1],
            Base64.getDecoder().decode(DUPLICATE_EXT_CERT));
        corrupt[1] = encodedAs(corrupt[1],
            new byte[] { 0x30, 0x03, 0x01, 0x02, 0x03 });

        restoringDisabled(() -> {
            /* SunJSSE reads the properties once, so create clients first */
            SSLContext noCertClient = sunClientContextFor(null, null);
            SSLContext untrustedClient = sunClientContextFor(key, untrusted);
            SSLContext corruptClient = sunClientContextFor(key, corrupt);
            SSLContext noInterClient = sunClientContextFor(key,
                chainOf(c.interLeaf384));
            SSLContext sha256Client = sunClientContextFor(key,
                chainOf(c.interLeaf384, c.inter256));
            SSLContext goodClient = sunClientContextFor(key,
                chainOf(c.interLeaf384, c.inter384));

            setDisabled("SHA256", "");
            SSLContext serverCtx = serverContextFor(
                new TrustManager[] { tm }, c.leaf384);

            assertNull(runWantClientAuth(serverCtx, noCertClient));
            assertClientRejected(serverCtx, untrustedClient, "unreadable");
            if (WolfSSL.verifyCbAllCertsEnabled()) {
                assertClientRejected(serverCtx, corruptClient, "unreadable");
            } else {
                /* Native wolfSSL fails before it calls the callback */
                assertNotNull(runWantClientAuth(serverCtx, corruptClient));
            }
            assertClientRejected(serverCtx, sha256Client, "SHA256");
            assertEquals(!WolfSSL.verifyCbAllCertsEnabled(),
                isDisabledCaCached(tm));

            /* Would succeed only if the server had cached the CA */
            assertClientRejected(serverCtx, noInterClient,
                "Failed to verify");

            assertNull(runWantClientAuth(serverCtx, goodClient));
        });
    }

    /* Wrap a certificate so that it returns another encoding */
    private static X509Certificate encodedAs(X509Certificate cert,
        final byte[] der) {

        return new PublicKeyOverrideCert(cert, cert.getPublicKey()) {
            private static final long serialVersionUID = 1L;

            @Override
            public byte[] getEncoded() {
                return der.clone();
            }
        };
    }

    /* Return true if tm assumes native wolfSSL cached a disabled CA cert */
    private static boolean isDisabledCaCached(WolfSSLTrustX509 tm)
        throws Exception {

        Field field = WolfSSLTrustX509.class.getDeclaredField(
            "disabledCaCached");
        field.setAccessible(true);

        return field.getBoolean(tm);
    }

    /* Return true if tm must verify the chain, even if native wolfSSL
     * accepts it */
    private static boolean mayUseDisabledSigAlg(WolfSSLTrustX509 tm,
        X509Certificate[] chain) throws Exception {

        Method method = WolfSSLTrustX509.class.getDeclaredMethod(
            "mayUseDisabledSigAlg", X509Certificate[].class);
        method.setAccessible(true);

        return (Boolean)method.invoke(tm, (Object)chain);
    }

    /* Create a SunJSSE TLS 1.2 client that sends the given chain, or none if
     * null, and trusts any server. trustAllCerts is an extended TrustManager,
     * so SunJSSE adds no checks that would read and keep the properties. */
    private SSLContext sunClientContextFor(PrivateKey key,
        X509Certificate[] chain) {

        KeyManager[] kms = (chain == null) ? null : new KeyManager[] {
            new WolfSSLPQCTestUtil.SinglePemKeyManager("client", chain, key)
        };

        return tf.createSSLContextNoDefaults("TLSv1.2", "SunJSSE",
            trustAllCerts, kms);
    }

    /* Run one handshake with wantClientAuth set. Return the server's
     * exception, or null if it accepted the client. */
    private static Exception runWantClientAuth(SSLContext serverCtx,
        SSLContext clientCtx) throws Exception {

        final SSLServerSocket serverSock =
            WolfSSLTestFactory.createServerSocket(serverCtx, 0);
        final SSLSocket client = (SSLSocket)clientCtx.getSocketFactory()
            .createSocket();
        Exception serverErr = null;

        serverSock.setSoTimeout(5000);
        serverSock.setWantClientAuth(true);

        Thread clientThread = new Thread(() -> {
            try {
                client.connect(new InetSocketAddress("127.0.0.1",
                    serverSock.getLocalPort()), 5000);
                client.setSoTimeout(5000);
                client.startHandshake();
            } catch (Exception e) {
                /* Expected if the server rejects the client */
            }
        });
        clientThread.start();

        try (SSLSocket s = (SSLSocket)serverSock.accept()) {
            s.setSoTimeout(5000);
            try {
                s.startHandshake();
            } catch (SSLHandshakeException e) {
                serverErr = e;
            }
        } finally {
            clientThread.join(6000);
            client.close();
            serverSock.close();
        }

        assertFalse("Client thread did not exit", clientThread.isAlive());

        return serverErr;
    }

    /* Assert that a wantClientAuth server rejects the client with a
     * CertificateException whose message contains expected */
    private static void assertClientRejected(SSLContext serverCtx,
        SSLContext clientCtx, String expected) throws Exception {

        Exception err = runWantClientAuth(serverCtx, clientCtx);

        assertNotNull("Server accepted client, expected: " + expected, err);
        assertTrue("Unexpected cause: " + err.getCause(),
            err.getCause() instanceof CertificateException);
        assertTrue("Unexpected message: " + err.getCause(),
            err.getCause().getMessage().contains(expected));
    }

    /* Create a client SSLContext that trusts ca256 */
    private SSLContext clientContextFor(SigAlgCerts c) throws Exception {
        return clientContextFor(c, "TLS");
    }

    /* Create a client SSLContext that trusts ca256 and uses one protocol */
    private SSLContext clientContextFor(SigAlgCerts c, String protocol)
        throws Exception {

        return tf.createSSLContextNoDefaults(protocol, provider,
            new TrustManager[] { trustManagerFor(c.ca256) }, null);
    }

    /* Enable HTTPS hostname verification. Send the hostname as SNI. */
    private static SSLParameters withHttpsHost(SSLParameters params,
        String host) {

        List<SNIServerName> names = new ArrayList<>(1);
        names.add(new SNIHostName(host));
        params.setServerNames(names);
        params.setEndpointIdentificationAlgorithm("HTTPS");

        return params;
    }

    /* Run one SSLEngine handshake. Return 0 on success, -1 on failure. */
    private static int runEngineHandshake(SSLContext serverCtx,
        SSLContext clientCtx) {
        return runEngineHandshake(serverCtx, clientCtx, null);
    }

    /* Run one SSLEngine handshake. If httpsHost is not null, the client
     * verifies it. */
    private static int runEngineHandshake(SSLContext serverCtx,
        SSLContext clientCtx, String httpsHost) {

        SSLEngine server = serverCtx.createSSLEngine();
        SSLEngine client = clientCtx.createSSLEngine("localhost", 11111);

        server.setUseClientMode(false);
        client.setUseClientMode(true);
        if (httpsHost != null) {
            client.setSSLParameters(
                withHttpsHost(client.getSSLParameters(), httpsHost));
        }

        return tf.testConnection(server, client, null, null, "test");
    }

    /* Create a server SSLContext from the first entry's key and all entries'
     * certificates */
    private SSLContext serverContextFor(KeyStore.PrivateKeyEntry... entries)
        throws Exception {
        return serverContextFor(null, entries);
    }

    /* Create a server SSLContext that verifies clients with tms */
    private SSLContext serverContextFor(TrustManager[] tms,
        KeyStore.PrivateKeyEntry... entries) throws Exception {

        KeyStore ks = KeyStore.getInstance(tf.keyStoreType);
        ks.load(null, null);
        ks.setKeyEntry("server", entries[0].getPrivateKey(),
            WolfSSLTestFactory.jksPass, chainOf(entries));

        return tf.createSSLContextNoDefaults("TLS", provider, tms,
            tf.createKeyManager("SunX509", ks, provider));
    }

    /**
     * Run a single loopback TLS handshake and assert either success
     * (expectedErrSubstr == null) or a handshake failure caused by a
     * CertificateException containing expectedErrSubstr.
     */
    private void runSingleHandshake(SSLContext serverCtx,
        SSLContext clientCtx, String expectedErrSubstr) throws Exception {
        runSingleHandshake(serverCtx, clientCtx, null, expectedErrSubstr);
    }

    /**
     * Run a single loopback TLS handshake, as above. If httpsHost is not null,
     * the client verifies it.
     */
    private void runSingleHandshake(SSLContext serverCtx,
        SSLContext clientCtx, String httpsHost, String expectedErrSubstr)
        throws Exception {

        SSLServerSocket serverSock = null;
        SSLSocket clientSock = null;
        Thread serverThread = null;
        final SSLServerSocket srvRef;
        final AtomicReference<Throwable> serverErr = new AtomicReference<>();
        String msg = null;

        serverSock = WolfSSLTestFactory.createServerSocket(serverCtx, 0);
        serverSock.setSoTimeout(5000);
        srvRef = serverSock;

        serverThread = new Thread(() -> {
            try (SSLSocket s = (SSLSocket)srvRef.accept()) {
                s.setSoTimeout(5000);
                s.startHandshake();
            } catch (Throwable t) {
                serverErr.set(t);
            }
        });
        serverThread.start();

        try {
            clientSock = (SSLSocket)clientCtx.getSocketFactory()
                .createSocket("127.0.0.1", serverSock.getLocalPort());
            clientSock.setSoTimeout(5000);
            if (httpsHost != null) {
                clientSock.setSSLParameters(
                    withHttpsHost(clientSock.getSSLParameters(), httpsHost));
            }
            if (expectedErrSubstr != null) {
                try {
                    clientSock.startHandshake();
                    fail("Expected SSLHandshakeException for peer " +
                        "certificate (" + expectedErrSubstr + ")");
                } catch (SSLHandshakeException e) {
                    assertTrue("Expected CertificateException cause, got: " +
                        e.getCause(),
                        e.getCause() instanceof CertificateException);
                    msg = e.getCause().getMessage();
                    assertTrue("Expected '" + expectedErrSubstr +
                        "' in message, got: " + msg,
                        msg != null && msg.contains(expectedErrSubstr));
                }
            } else {
                clientSock.startHandshake();
                /* Wait for server handshake to complete before closing client
                 * socket (in TLS 1.3 client finishes before server reads
                 * client Finished) */
                serverThread.join(5000);
            }
        } finally {
            if (clientSock != null) {
                clientSock.close();
            }
            serverSock.close();
            serverThread.join(5000);
        }

        assertFalse("Server handshake thread did not exit",
            serverThread.isAlive());
        if (expectedErrSubstr == null && serverErr.get() != null) {
            fail("Unexpected server handshake error: " + serverErr.get());
        }
    }
}
