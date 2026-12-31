/* WolfSSLCADistrustPolicyTest.java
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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.Socket;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStoreSpi;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.GregorianCalendar;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;

import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TestRule;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLCertificate;
import com.wolfssl.WolfSSLX509Name;
import com.wolfssl.provider.jsse.WolfSSLProvider;
import com.wolfssl.provider.jsse.WolfSSLTrustX509;
import com.wolfssl.test.TimedTestWatcher;

/**
 * Tests for jdk.security.caDistrustPolicies enforcement in
 * WolfSSLCADistrustPolicy, WolfSSLTrustX509, and WolfSSLInternalVerifyCb.
 */
public class WolfSSLCADistrustPolicyTest {

    private static final String PROP_NAME = "jdk.security.caDistrustPolicies";
    private static final String POLICY_CLASS_NAME =
        "com.wolfssl.provider.jsse.WolfSSLCADistrustPolicy";
    private static final String INNER_POLICY_CLASS_NAME =
        "com.wolfssl.provider.jsse.WolfSSLCADistrustPolicy$Policy";

    private static WolfSSLTestFactory tf;

    @Rule
    public TestRule testWatcher = TimedTestWatcher.create();

    @BeforeClass
    public static void setup() throws Exception {
        System.out.println("WolfSSLCADistrustPolicy Class");
        Security.insertProviderAt(new WolfSSLProvider(), 1);
        tf = new WolfSSLTestFactory();
    }

    /**
     * Minimal X509Certificate stub for deterministic unit testing of
     * notBefore dates, encoded bytes, and encoding failures.
     */
    @SuppressWarnings("deprecation")
    private static final class StubX509Cert extends X509Certificate {

        private static final long serialVersionUID = 1L;

        private final byte[] encoded;
        private final Date notBefore;
        private final X500Principal subject;
        private final boolean throwOnEncode;
        private final int basicConstraints;

        StubX509Cert(byte[] encoded, Date notBefore, String dn,
            boolean throwOnEncode) {
            this(encoded, notBefore, dn, throwOnEncode, -1);
        }

        StubX509Cert(byte[] encoded, Date notBefore, String dn,
            boolean throwOnEncode, int basicConstraints) {
            this.encoded = encoded;
            this.notBefore = notBefore;
            this.subject = new X500Principal(dn);
            this.throwOnEncode = throwOnEncode;
            this.basicConstraints = basicConstraints;
        }

        @Override
        public byte[] getEncoded() throws CertificateEncodingException {
            if (this.throwOnEncode) {
                throw new CertificateEncodingException("Forced encode error");
            }
            return this.encoded;
        }

        @Override
        public Date getNotBefore() {
            return this.notBefore;
        }

        @Override
        public X500Principal getSubjectX500Principal() {
            return this.subject;
        }

        @Override public void checkValidity() { }
        @Override public void checkValidity(Date date) { }
        @Override public int getVersion() { return 3; }
        @Override public BigInteger getSerialNumber() {
            return BigInteger.ONE;
        }
        @Override public Principal getIssuerDN() { return this.subject; }
        @Override public Principal getSubjectDN() { return this.subject; }
        @Override public Date getNotAfter() { return null; }
        @Override public byte[] getTBSCertificate() { return null; }
        @Override public byte[] getSignature() { return null; }
        @Override public String getSigAlgName() { return "SHA256withRSA"; }
        @Override public String getSigAlgOID() {
            return "1.2.840.113549.1.1.11";
        }
        @Override public byte[] getSigAlgParams() { return null; }
        @Override public boolean[] getIssuerUniqueID() { return null; }
        @Override public boolean[] getSubjectUniqueID() { return null; }
        @Override public boolean[] getKeyUsage() { return null; }
        @Override public int getBasicConstraints() {
            return this.basicConstraints;
        }
        @Override public void verify(PublicKey key) { }
        @Override public void verify(PublicKey key, String sigProvider) { }
        @Override public String toString() { return this.subject.getName(); }
        @Override public PublicKey getPublicKey() { return null; }
        @Override public boolean hasUnsupportedCriticalExtension() {
            return false;
        }
        @Override public Set<String> getCriticalExtensionOIDs() {
            return Collections.<String>emptySet();
        }
        @Override public Set<String> getNonCriticalExtensionOIDs() {
            return Collections.<String>emptySet();
        }
        @Override public byte[] getExtensionValue(String oid) {
            return null;
        }
    }

    private static Date utcDate(int year, int month, int day,
        int hour, int min, int sec, int ms) {

        GregorianCalendar cal = new GregorianCalendar(
            TimeZone.getTimeZone("UTC"), Locale.ROOT);
        cal.setGregorianChange(new Date(Long.MIN_VALUE));
        cal.clear();
        cal.set(year, month - 1, day, hour, min, sec);
        cal.set(Calendar.MILLISECOND, ms);
        return cal.getTime();
    }

    private static long utcMidnight(int year, int month, int day) {
        return utcDate(year, month, day, 0, 0, 0, 0).getTime();
    }

    private static String fingerprint(X509Certificate cert) throws Exception {
        Class<?> cls = Class.forName(POLICY_CLASS_NAME);
        Method m = cls.getDeclaredMethod("fingerprintSha256",
            X509Certificate.class);
        m.setAccessible(true);
        return (String) m.invoke(null, cert);
    }

    private static Object getDefaultPolicyEngine() throws Exception {
        Class<?> cls = Class.forName(POLICY_CLASS_NAME);
        Field f = cls.getDeclaredField("DEFAULT");
        f.setAccessible(true);
        return f.get(null);
    }

    private static Object newPolicy(String name, Set<String> roots,
        long rejectFromMillis, String cutoffStr, Set<String> exemptSubCAs,
        long exemptRejectFromMillis, String exemptCutoffStr) throws Exception {

        Class<?> inner = Class.forName(INNER_POLICY_CLASS_NAME);
        Constructor<?> ctor = inner.getDeclaredConstructor(
            String.class, Set.class, long.class, String.class,
            Set.class, long.class, String.class);
        ctor.setAccessible(true);
        return ctor.newInstance(name, roots, rejectFromMillis, cutoffStr,
            exemptSubCAs, exemptRejectFromMillis, exemptCutoffStr);
    }

    private static Object newPolicyEngine(String name, Object policy)
        throws Exception {

        Class<?> cls = Class.forName(POLICY_CLASS_NAME);
        Constructor<?> ctor = cls.getDeclaredConstructor(Map.class);
        ctor.setAccessible(true);
        Map<String, Object> map = new HashMap<String, Object>();
        map.put(name, policy);
        return ctor.newInstance(map);
    }

    private static WolfSSLTrustX509 newTrustManager(KeyStore ks,
        Object policyEngine) throws Exception {

        Class<?> policyCls = Class.forName(POLICY_CLASS_NAME);
        Constructor<WolfSSLTrustX509> ctor =
            WolfSSLTrustX509.class.getDeclaredConstructor(
                KeyStore.class, policyCls);
        ctor.setAccessible(true);
        return ctor.newInstance(ks, policyEngine);
    }

    private static List<?> invokeGetActivePolicies(Object policyEngine)
        throws Exception {

        Class<?> cls = Class.forName(POLICY_CLASS_NAME);
        Method m = cls.getDeclaredMethod("getActivePolicies");
        m.setAccessible(true);
        return (List<?>) m.invoke(policyEngine);
    }

    private static void invokeCheckDistrust(Object policyEngine,
        X509Certificate[] chain) throws Exception {

        Class<?> cls = Class.forName(POLICY_CLASS_NAME);
        List<?> active = invokeGetActivePolicies(policyEngine);
        Method m = cls.getDeclaredMethod("checkDistrustWithAnchorFp",
            X509Certificate[].class, String.class, List.class);
        m.setAccessible(true);
        try {
            m.invoke(null, chain, fingerprint(chain[chain.length - 1]),
                active);
        } catch (InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            if (cause instanceof Exception) {
                throw (Exception) cause;
            }
            throw ite;
        }
    }

    private static void invokeCheckServerCADistrust(WolfSSLTrustX509 tm,
        X509Certificate[] chain) throws Exception {

        Method m = WolfSSLTrustX509.class.getDeclaredMethod(
            "checkServerCADistrust", X509Certificate[].class,
            X509Certificate[].class);
        m.setAccessible(true);
        try {
            m.invoke(tm, chain, null);
        } catch (InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            if (cause instanceof Exception) {
                throw (Exception) cause;
            }
            throw ite;
        }
    }

    private static KeyStore loadJKS(String path) throws Exception {
        KeyStore ks = KeyStore.getInstance(tf.keyStoreType);
        try (FileInputStream fis = new FileInputStream(path)) {
            ks.load(fis, WolfSSLTestFactory.jksPass);
        }
        return ks;
    }

    private static X509Certificate findIssuerInKeyStore(
        X509Certificate cert, KeyStore ks) throws Exception {

        X500Principal issuerDN = cert.getIssuerX500Principal();
        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            Certificate c = ks.getCertificate(alias);
            if (!(c instanceof X509Certificate)) {
                continue;
            }
            X509Certificate candidate = (X509Certificate) c;
            if (!candidate.getSubjectX500Principal().equals(issuerDN)) {
                continue;
            }
            try {
                cert.verify(candidate.getPublicKey());
                return candidate;
            } catch (Exception e) {
                /* Try next matching candidate */
            }
        }
        return null;
    }

    private static X509Certificate[] firstChainInKeyStore(KeyStore ks)
        throws Exception {

        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (ks.isKeyEntry(alias)) {
                Certificate[] raw = ks.getCertificateChain(alias);
                X509Certificate[] out = new X509Certificate[raw.length];
                for (int i = 0; i < raw.length; i++) {
                    out[i] = (X509Certificate) raw[i];
                }
                return out;
            }
        }
        return null;
    }

    private static boolean hasCertificateExceptionWithMessage(Throwable t,
        String expectedSubstr) {

        Throwable cur = t;
        while (cur != null) {
            if (cur instanceof CertificateException) {
                String msg = cur.getMessage();
                if (expectedSubstr == null) {
                    return true;
                }
                if (msg != null && msg.contains(expectedSubstr)) {
                    return true;
                }
            }
            cur = cur.getCause();
        }
        return false;
    }

    private static X509Certificate mintCert(String subjectCN,
        PublicKey subjectPub, String issuerCN, PrivateKey issuerPriv,
        boolean isCA, String keyUsage, Date notBefore, Date notAfter,
        long serial) throws Exception {

        WolfSSLCertificate x509 = null;
        WolfSSLX509Name subjectName = null;
        WolfSSLX509Name issuerName = null;

        try {
            x509 = new WolfSSLCertificate();
            x509.setNotBefore(notBefore);
            x509.setNotAfter(notAfter);
            x509.setSerialNumber(BigInteger.valueOf(serial));

            subjectName = new WolfSSLX509Name();
            subjectName.setCountryName("US");
            subjectName.setOrganizationName("wolfSSL Test");
            subjectName.setCommonName(subjectCN);
            x509.setSubjectName(subjectName);

            if (issuerCN != null) {
                issuerName = new WolfSSLX509Name();
                issuerName.setCountryName("US");
                issuerName.setOrganizationName("wolfSSL Test");
                issuerName.setCommonName(issuerCN);
                x509.setIssuerName(issuerName);
            }

            x509.setPublicKey(subjectPub);
            x509.addExtension(WolfSSL.NID_basic_constraints, isCA, true);
            if (keyUsage != null) {
                x509.addExtension(WolfSSL.NID_key_usage, keyUsage, true);
            }
            x509.signCert(issuerPriv, "SHA256");
            return x509.getX509Certificate();
        } finally {
            if (issuerName != null) {
                issuerName.free();
            }
            if (subjectName != null) {
                subjectName.free();
            }
            if (x509 != null) {
                x509.free();
            }
        }
    }

    /** Encode parts as one DER element */
    private static byte[] der(int tag, byte[]... parts) throws Exception {

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        for (byte[] part : parts) {
            body.write(part);
        }

        out.write(tag);
        if (body.size() > 127) {
            /* Two length bytes suffice for these certs */
            out.write(0x82);
            out.write(body.size() >> 8);
        }
        out.write(body.size());
        body.writeTo(out);

        return out.toByteArray();
    }

    /** Encode a critical X.509v3 extension with OID 2.5.29.id */
    private static byte[] derExtension(int id, byte[] value)
        throws Exception {

        return der(0x30, der(0x06, new byte[] { 0x55, 0x1d, (byte) id }),
            der(0x01, new byte[] { (byte) 0xff }), der(0x04, value));
    }

    /**
     * Create a CA cert with a path length or name constraint.
     * WolfSSLCertificate can set neither.
     *
     * @param pathLen path length limit, or -1 for none
     * @param permittedDns sole DNS name permitted, or null to permit all
     */
    private static X509Certificate mintLimitedCA(X500Principal subject,
        PublicKey subjectPub, X509Certificate issuer, PrivateKey issuerKey,
        int pathLen, String permittedDns) throws Exception {

        /* sha256WithRSAEncryption, 1.2.840.113549.1.1.11 */
        byte[] sigAlg = der(0x30, der(0x06, new byte[] { 0x2a, (byte) 0x86,
            0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x0b }),
            der(0x05));
        byte[] isCA = der(0x01, new byte[] { (byte) 0xff });
        byte[] basicConstraints = (pathLen < 0) ? der(0x30, isCA) :
            der(0x30, isCA, der(0x02, new byte[] { (byte) pathLen }));
        byte[] keyCertSign = der(0x03, new byte[] { 2, 0x04 });
        byte[] nameConstraints = new byte[0];
        SimpleDateFormat utcTime =
            new SimpleDateFormat("yyMMddHHmmss'Z'", Locale.ROOT);
        utcTime.setTimeZone(TimeZone.getTimeZone("UTC"));

        if (permittedDns != null) {
            nameConstraints = derExtension(30, der(0x30, der(0xa0,
                der(0x30, der(0x82, permittedDns.getBytes("US-ASCII"))))));
        }

        byte[] tbs = der(0x30,
            der(0xa0, der(0x02, new byte[] { 2 })),
            der(0x02, new byte[] { 0x51 }),
            sigAlg,
            issuer.getSubjectX500Principal().getEncoded(),
            der(0x30,
                der(0x17, utcTime.format(issuer.getNotBefore())
                    .getBytes("US-ASCII")),
                der(0x17, utcTime.format(issuer.getNotAfter())
                    .getBytes("US-ASCII"))),
            subject.getEncoded(),
            subjectPub.getEncoded(),
            der(0xa3, der(0x30, derExtension(19, basicConstraints),
                derExtension(15, keyCertSign), nameConstraints)));

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(issuerKey);
        signer.update(tbs);

        return (X509Certificate) CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(der(0x30, tbs,
                sigAlg, der(0x03, new byte[] { 0 }, signer.sign()))));
    }

    private static void closeQuietly(SSLEngine engine) {
        if (engine != null) {
            try {
                engine.closeOutbound();
            } catch (Exception e) {
                /* ignore */
            }
        }
    }

    private static void assertBothPathsVerdict(WolfSSLTrustX509 tm,
        X509Certificate[] chain, boolean expectAccept,
        String expectedPolicyName) throws Exception {

        if (expectAccept) {
            tm.checkServerTrusted(chain, "RSA");
            invokeCheckServerCADistrust(tm, chain);
        } else {
            try {
                tm.checkServerTrusted(chain, "RSA");
                fail("Expected checkServerTrusted() to reject");
            } catch (CertificateException expected) {
                assertTrue("Unexpected message: " + expected.getMessage(),
                    expected.getMessage().contains(expectedPolicyName));
            }
            try {
                invokeCheckServerCADistrust(tm, chain);
                fail("Expected checkServerCADistrust() fast path to reject");
            } catch (CertificateException expected) {
                assertTrue("Unexpected message: " + expected.getMessage(),
                    expected.getMessage().contains(expectedPolicyName));
            }
        }
    }

    @Test
    public void testPropertyParsing() throws Exception {

        Object engine = getDefaultPolicyEngine();

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "");
                assertEquals(0, invokeGetActivePolicies(engine).size());

                Security.setProperty(PROP_NAME, "   ,  ,  ");
                assertEquals(0, invokeGetActivePolicies(engine).size());

                /* Case-sensitive matching: lowercase ignored */
                Security.setProperty(PROP_NAME,
                    "symantec_tls, entrust_tls, UNKNOWN_POLICY");
                assertEquals(0, invokeGetActivePolicies(engine).size());

                /* Single policy */
                Security.setProperty(PROP_NAME, "SYMANTEC_TLS");
                assertEquals(1, invokeGetActivePolicies(engine).size());
                /* Property is re-read on each call */
                assertEquals(1, invokeGetActivePolicies(engine).size());

                /* All 4 policies with whitespace, unknown, and duplicates */
                Security.setProperty(PROP_NAME,
                    " SYMANTEC_TLS , UNKNOWN , ENTRUST_TLS , " +
                    "CAMERFIRMA_TLS , CHUNGHWA_TLS , ENTRUST_TLS ");
                assertEquals(4, invokeGetActivePolicies(engine).size());
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    private static void restoreSecurityProperty(String orig) {
        if (orig != null) {
            Security.setProperty(PROP_NAME, orig);
        } else {
            Security.setProperty(PROP_NAME, "");
        }
    }

    private static long getStaticLongField(Class<?> cls, String name)
        throws Exception {

        Field f = cls.getDeclaredField(name);
        f.setAccessible(true);
        return f.getLong(null);
    }

    @Test
    public void testCutoffConstants() throws Exception {

        Class<?> cls = Class.forName(POLICY_CLASS_NAME);
        long sym = getStaticLongField(cls, "SYMANTEC_REJECT_FROM_MILLIS");
        long symEx = getStaticLongField(cls,
            "SYMANTEC_EXEMPT_REJECT_FROM_MILLIS");
        long ent = getStaticLongField(cls, "ENTRUST_REJECT_FROM_MILLIS");
        long cam = getStaticLongField(cls, "CAMERFIRMA_REJECT_FROM_MILLIS");
        long chu = getStaticLongField(cls, "CHUNGHWA_REJECT_FROM_MILLIS");

        assertEquals("Symantec cutoff", utcMidnight(2019, 4, 17), sym);
        assertEquals("Symantec exempt cutoff",
            utcMidnight(2020, 1, 1), symEx);
        assertEquals("Entrust cutoff", utcMidnight(2024, 11, 12), ent);
        assertEquals("Camerfirma cutoff", utcMidnight(2025, 4, 16), cam);
        assertEquals("Chunghwa cutoff", utcMidnight(2026, 3, 18), chu);
    }

    @Test
    public void testDefaultPolicyDefinitions() throws Exception {

        Object engine = getDefaultPolicyEngine();
        Class<?> cls = Class.forName(POLICY_CLASS_NAME);
        Field policiesField = cls.getDeclaredField("policies");
        policiesField.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Object> map =
            (Map<String, Object>) policiesField.get(engine);

        assertEquals(4, map.size());
        assertTrue(map.containsKey("SYMANTEC_TLS"));
        assertTrue(map.containsKey("ENTRUST_TLS"));
        assertTrue(map.containsKey("CAMERFIRMA_TLS"));
        assertTrue(map.containsKey("CHUNGHWA_TLS"));

        Class<?> inner = Class.forName(INNER_POLICY_CLASS_NAME);
        Field rootsField = inner.getDeclaredField("roots");
        Field exemptField = inner.getDeclaredField("exemptSubCAs");
        rootsField.setAccessible(true);
        exemptField.setAccessible(true);

        assertEquals(16, ((Set<?>) rootsField.get(
            map.get("SYMANTEC_TLS"))).size());
        assertEquals(2, ((Set<?>) exemptField.get(
            map.get("SYMANTEC_TLS"))).size());
        assertEquals(9, ((Set<?>) rootsField.get(
            map.get("ENTRUST_TLS"))).size());
        assertEquals(3, ((Set<?>) rootsField.get(
            map.get("CAMERFIRMA_TLS"))).size());
        assertEquals(1, ((Set<?>) rootsField.get(
            map.get("CHUNGHWA_TLS"))).size());

        /* Verify each policy uses its own cutoff date */
        Field rejectField = inner.getDeclaredField("rejectFromMillis");
        Field exemptRejectField =
            inner.getDeclaredField("exemptRejectFromMillis");
        rejectField.setAccessible(true);
        exemptRejectField.setAccessible(true);

        assertEquals(utcMidnight(2019, 4, 17),
            rejectField.getLong(map.get("SYMANTEC_TLS")));
        assertEquals(utcMidnight(2020, 1, 1),
            exemptRejectField.getLong(map.get("SYMANTEC_TLS")));
        assertEquals(utcMidnight(2024, 11, 12),
            rejectField.getLong(map.get("ENTRUST_TLS")));
        assertEquals(utcMidnight(2025, 4, 16),
            rejectField.getLong(map.get("CAMERFIRMA_TLS")));
        assertEquals(utcMidnight(2026, 3, 18),
            rejectField.getLong(map.get("CHUNGHWA_TLS")));

        /* Verify every fingerprint is 64 uppercase hex characters */
        for (Object p : map.values()) {
            @SuppressWarnings("unchecked")
            Set<String> roots = (Set<String>) rootsField.get(p);
            for (String fp : roots) {
                assertTrue("Invalid root fingerprint: " + fp,
                    fp.matches("[0-9A-F]{64}"));
            }
            @SuppressWarnings("unchecked")
            Set<String> exempts = (Set<String>) exemptField.get(p);
            for (String fp : exempts) {
                assertTrue("Invalid exempt fingerprint: " + fp,
                    fp.matches("[0-9A-F]{64}"));
            }
        }
    }

    @Test
    public void testCutoffDateBoundaries() throws Exception {

        StubX509Cert root = new StubX509Cert(
            "test-root-bytes".getBytes("UTF-8"),
            utcDate(2015, 1, 1, 0, 0, 0, 0),
            "CN=Test Distrust Root", false);
        String rootFp = fingerprint(root);

        Object policy = newPolicy(
            "TEST_POLICY",
            Collections.singleton(rootFp),
            utcMidnight(2024, 11, 12),
            "2024-11-11",
            null, 0L, null);
        Object engine = newPolicyEngine("TEST_POLICY", policy);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_POLICY");

                /* Issued on cutoff date (23:59:59.000 UTC), allowed */
                StubX509Cert onCutoffSec = new StubX509Cert(
                    "leaf1".getBytes("UTF-8"),
                    utcDate(2024, 11, 11, 23, 59, 59, 0),
                    "CN=leaf1", false);
                invokeCheckDistrust(engine,
                    new X509Certificate[] { onCutoffSec, root });

                /* Issued on cutoff date (23:59:59.999 UTC), allowed */
                StubX509Cert onCutoffMs = new StubX509Cert(
                    "leaf2".getBytes("UTF-8"),
                    utcDate(2024, 11, 11, 23, 59, 59, 999),
                    "CN=leaf2", false);
                invokeCheckDistrust(engine,
                    new X509Certificate[] { onCutoffMs, root });

                /* Issued after cutoff date (next day 00:00:00 UTC), rejected */
                StubX509Cert afterCutoff = new StubX509Cert(
                    "leaf3".getBytes("UTF-8"),
                    utcDate(2024, 11, 12, 0, 0, 0, 0),
                    "CN=leaf3", false);
                try {
                    invokeCheckDistrust(engine,
                        new X509Certificate[] { afterCutoff, root });
                    fail("Expected CertificateException after cutoff date");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains("2024-11-11"));
                    assertTrue(expected.getMessage().contains(
                        "distrusted legacy TEST_POLICY"));
                }

                /* Null notBefore date should be rejected */
                StubX509Cert nullDate = new StubX509Cert(
                    "leaf4".getBytes("UTF-8"), null, "CN=leaf4", false);
                try {
                    invokeCheckDistrust(engine,
                        new X509Certificate[] { nullDate, root });
                    fail("Expected CertificateException for null notBefore");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains("TEST_POLICY"));
                }

                /* Non-distrusted root should be allowed even after cutoff */
                StubX509Cert otherRoot = new StubX509Cert(
                    "other-root-bytes".getBytes("UTF-8"),
                    utcDate(2015, 1, 1, 0, 0, 0, 0),
                    "CN=Trusted Root", false);
                invokeCheckDistrust(engine,
                    new X509Certificate[] { afterCutoff, otherRoot });
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testExemptSubCAHandling() throws Exception {

        StubX509Cert root = new StubX509Cert(
            "sym-root".getBytes("UTF-8"),
            utcDate(2010, 1, 1, 0, 0, 0, 0),
            "CN=Symantec Test Root", false);
        StubX509Cert exemptSub = new StubX509Cert(
            "apple-sub".getBytes("UTF-8"),
            utcDate(2015, 1, 1, 0, 0, 0, 0),
            "CN=Apple IST SubCA", false);
        StubX509Cert normalSub = new StubX509Cert(
            "normal-sub".getBytes("UTF-8"),
            utcDate(2015, 1, 1, 0, 0, 0, 0),
            "CN=Normal SubCA", false);

        Object policy = newPolicy(
            "TEST_SYMANTEC",
            Collections.singleton(fingerprint(root)),
            utcMidnight(2019, 4, 17),
            "2019-04-16",
            Collections.singleton(fingerprint(exemptSub)),
            utcMidnight(2020, 1, 1),
            "2019-12-31");
        Object engine = newPolicyEngine("TEST_SYMANTEC", policy);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_SYMANTEC");

                /* Issued 2019-06-01: after root cutoff, before exempt cutoff */
                StubX509Cert midLeaf = new StubX509Cert(
                    "mid-leaf".getBytes("UTF-8"),
                    utcDate(2019, 6, 1, 0, 0, 0, 0),
                    "CN=mid-leaf", false);

                /* Exempt SubCA in 3-cert chain is allowed */
                invokeCheckDistrust(engine,
                    new X509Certificate[] { midLeaf, exemptSub, root });

                /* Exempt SubCA at chain[length - 2] in 4-cert chain allowed */
                invokeCheckDistrust(engine, new X509Certificate[] {
                    midLeaf, normalSub, exemptSub, root });

                /* Non-exempt SubCA in 3-cert chain is rejected */
                try {
                    invokeCheckDistrust(engine,
                        new X509Certificate[] { midLeaf, normalSub, root });
                    fail("Expected rejection for non-exempt SubCA");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains("2019-04-16"));
                }

                /* 2-cert chain with leaf matching exempt FP is not exempt */
                StubX509Cert spoofLeaf = new StubX509Cert(
                    "apple-sub".getBytes("UTF-8"),
                    utcDate(2019, 6, 1, 0, 0, 0, 0),
                    "CN=spoof-leaf", false);
                try {
                    invokeCheckDistrust(engine,
                        new X509Certificate[] { spoofLeaf, root });
                    fail("Expected rejection on 2-cert chain (length <= 2)");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains("2019-04-16"));
                }

                /* Exempt SubCA on 2019-12-31 23:59:59 UTC is allowed */
                StubX509Cert exemptCutoffLeaf = new StubX509Cert(
                    "ec-leaf".getBytes("UTF-8"),
                    utcDate(2019, 12, 31, 23, 59, 59, 0),
                    "CN=ec-leaf", false);
                invokeCheckDistrust(engine, new X509Certificate[] {
                    exemptCutoffLeaf, exemptSub, root });

                /* Exempt SubCA on 2020-01-01 00:00:00 UTC is rejected */
                StubX509Cert afterExemptLeaf = new StubX509Cert(
                    "ae-leaf".getBytes("UTF-8"),
                    utcDate(2020, 1, 1, 0, 0, 0, 0),
                    "CN=ae-leaf", false);
                try {
                    invokeCheckDistrust(engine,
                        new X509Certificate[] {
                            afterExemptLeaf, exemptSub, root });
                    fail("Expected rejection after exempt SubCA cutoff");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains("2019-12-31"));
                }
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testFailClosedErrorCasesAndNullStore() throws Exception {

        StubX509Cert root = new StubX509Cert(
            "fc-root".getBytes("UTF-8"),
            utcDate(2010, 1, 1, 0, 0, 0, 0),
            "CN=FC Root", false);
        StubX509Cert badCert = new StubX509Cert(
            null, utcDate(2018, 1, 1, 0, 0, 0, 0), "CN=Bad", true);
        StubX509Cert leaf = new StubX509Cert(
            "fc-leaf".getBytes("UTF-8"),
            utcDate(2018, 1, 1, 0, 0, 0, 0),
            "CN=FC Leaf", false);

        String exemptFp =
            "AC2B922ECFD5E01711772FEA8ED372DE" +
            "9D1E2245FCE3F57A9CDBEC77296A424B";
        Object policy = newPolicy(
            "FC_POLICY",
            Collections.singleton(fingerprint(root)),
            utcMidnight(2019, 4, 17),
            "2019-04-16",
            Collections.singleton(exemptFp),
            utcMidnight(2020, 1, 1),
            "2019-12-31");
        Object engine = newPolicyEngine("FC_POLICY", policy);
        WolfSSLTrustX509 nullStoreTm = newTrustManager(null, engine);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "FC_POLICY");

                /* Intermediate CA that fails to encode should be rejected */
                try {
                    invokeCheckDistrust(engine,
                        new X509Certificate[] { leaf, badCert, root });
                    fail("Expected CertificateException for bad SubCA");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains(
                        "Cannot generate fingerprint for intermediate CA"));
                }

                /* Null leaf certificate should be rejected */
                try {
                    invokeCheckDistrust(engine,
                        new X509Certificate[] { null, root });
                    fail("Expected CertificateException for null leaf");
                } catch (CertificateException expected) {
                    /* expected */
                }

                /* Null KeyStore should be rejected with property name */
                try {
                    invokeCheckServerCADistrust(nullStoreTm,
                        new X509Certificate[] { leaf, root });
                    fail("Expected CertificateException for null KeyStore");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains(PROP_NAME));
                }

                /* Unreadable KeyStore should be rejected, though
                 * getAcceptedIssuers() returns an empty array */
                WolfSSLTrustX509 unreadableTm = newTrustManager(
                    KeyStore.getInstance(tf.keyStoreType), engine);
                StubX509Cert lateLeaf = new StubX509Cert(
                    "fc-late-leaf".getBytes("UTF-8"),
                    utcDate(2021, 1, 1, 0, 0, 0, 0),
                    "CN=FC Late Leaf", false);
                assertEquals(0, unreadableTm.getAcceptedIssuers().length);
                try {
                    invokeCheckServerCADistrust(unreadableTm,
                        new X509Certificate[] { lateLeaf });
                    fail("Expected CertificateException for unreadable " +
                        "KeyStore");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains(PROP_NAME));
                }
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testRealCacertsDistrustedRootsIfPresent() throws Exception {

        Object engine = getDefaultPolicyEngine();
        Class<?> cls = Class.forName(POLICY_CLASS_NAME);
        Field policiesField = cls.getDeclaredField("policies");
        policiesField.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Object> map =
            (Map<String, Object>) policiesField.get(engine);

        Class<?> inner = Class.forName(INNER_POLICY_CLASS_NAME);
        Field rootsField = inner.getDeclaredField("roots");
        Field rejectFromField = inner.getDeclaredField("rejectFromMillis");
        rootsField.setAccessible(true);
        rejectFromField.setAccessible(true);

        /* Load system cacerts via default TrustManagerFactory */
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(
            TrustManagerFactory.getDefaultAlgorithm());
        tmf.init((KeyStore) null);
        X509Certificate[] issuers = null;
        for (TrustManager tm : tmf.getTrustManagers()) {
            if (tm instanceof X509TrustManager) {
                issuers = ((X509TrustManager) tm).getAcceptedIssuers();
                break;
            }
        }
        Assume.assumeTrue("No trusted issuers in default TrustManager",
            issuers != null && issuers.length > 0);

        int matched = 0;
        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME,
                    "SYMANTEC_TLS,ENTRUST_TLS,CAMERFIRMA_TLS,CHUNGHWA_TLS");

                for (X509Certificate issuer : issuers) {
                    String fp = fingerprint(issuer);
                    for (Map.Entry<String, Object> entry : map.entrySet()) {
                        @SuppressWarnings("unchecked")
                        Set<String> roots =
                            (Set<String>) rootsField.get(entry.getValue());
                        if (!roots.contains(fp)) {
                            continue;
                        }
                        matched++;
                        long rejectFrom =
                            (Long) rejectFromField.get(entry.getValue());

                        /* Issued 1 second before rejection boundary, allowed */
                        StubX509Cert beforeLeaf = new StubX509Cert(
                            "before".getBytes("UTF-8"),
                            new Date(rejectFrom - 1000L),
                            "CN=before", false);
                        invokeCheckDistrust(engine,
                            new X509Certificate[] { beforeLeaf, issuer });

                        /* Issued at exact rejection boundary, rejected */
                        StubX509Cert afterLeaf = new StubX509Cert(
                            "after".getBytes("UTF-8"),
                            new Date(rejectFrom),
                            "CN=after", false);
                        try {
                            invokeCheckDistrust(engine,
                                new X509Certificate[] { afterLeaf, issuer });
                            fail("Expected rejection for real cacerts root " +
                                entry.getKey() + ": " +
                                issuer.getSubjectX500Principal());
                        } catch (CertificateException expected) {
                            assertTrue(expected.getMessage().contains(
                                entry.getKey()));
                        }
                    }
                }
            } finally {
                restoreSecurityProperty(orig);
            }
        }
        /* Skip if this JDK's cacerts has none of the distrusted roots */
        Assume.assumeTrue("No matching cacerts roots found", matched > 0);
    }

    @Test
    public void testTrustManagerCheckServerAndClientTrusted() throws Exception {

        KeyStore caServerKs = loadJKS(tf.caServerJKS);
        KeyStore serverKs = loadJKS(tf.serverRSAJKS);
        X509Certificate[] serverChain = firstChainInKeyStore(serverKs);
        assertNotNull(serverChain);
        X509Certificate caCert =
            findIssuerInKeyStore(serverChain[0], caServerKs);
        assertNotNull(caCert);

        long leafNotBeforeMs = serverChain[0].getNotBefore().getTime();
        String caFp = fingerprint(caCert);

        /* Cutoff before server cert notBefore should reject server auth */
        Object rejectPolicy = newPolicy(
            "TEST_TRUST_POLICY",
            Collections.singleton(caFp),
            leafNotBeforeMs,
            "2000-01-01",
            null, 0L, null);
        WolfSSLTrustX509 rejectTm = newTrustManager(
            caServerKs, newPolicyEngine("TEST_TRUST_POLICY", rejectPolicy));

        /* Cutoff after server cert notBefore should allow server auth */
        Object allowPolicy = newPolicy(
            "TEST_TRUST_POLICY",
            Collections.singleton(caFp),
            leafNotBeforeMs + 86400000L,
            "2099-12-31",
            null, 0L, null);
        WolfSSLTrustX509 allowTm = newTrustManager(
            caServerKs, newPolicyEngine("TEST_TRUST_POLICY", allowPolicy));

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_TRUST_POLICY");

                /* checkServerTrusted(certs, type) must reject */
                try {
                    rejectTm.checkServerTrusted(serverChain, "RSA");
                    fail("Expected checkServerTrusted() to reject");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains(
                        "TEST_TRUST_POLICY"));
                }

                /* checkServerTrusted(certs, type, Socket) must reject */
                try {
                    rejectTm.checkServerTrusted(
                        serverChain, "RSA", (Socket) null);
                    fail("Expected checkServerTrusted(Socket) to reject");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains(
                        "TEST_TRUST_POLICY"));
                }

                /* checkServerTrusted(certs, type, SSLEngine) must reject */
                try {
                    rejectTm.checkServerTrusted(
                        serverChain, "RSA", (SSLEngine) null);
                    fail("Expected checkServerTrusted(SSLEngine) to reject");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains(
                        "TEST_TRUST_POLICY"));
                }

                /* Android checkServerTrusted(certs, type, host) must reject */
                try {
                    rejectTm.checkServerTrusted(
                        serverChain, "RSA", "localhost");
                    fail("Expected Android checkServerTrusted() to reject");
                } catch (CertificateException expected) {
                    assertTrue(expected.getMessage().contains(
                        "TEST_TRUST_POLICY"));
                }

                /* checkClientTrusted() must NOT enforce CA distrust */
                rejectTm.checkClientTrusted(serverChain, "RSA");

                /* Server cert issued on/before cutoff must pass */
                allowTm.checkServerTrusted(serverChain, "RSA");
                List<X509Certificate> verified =
                    allowTm.checkServerTrusted(serverChain, "RSA", "localhost");
                assertNotNull(verified);
                assertTrue(verified.size() >= 2);

                /* Policy disabled, rejectTm should allow server auth */
                Security.setProperty(PROP_NAME, "");
                rejectTm.checkServerTrusted(serverChain, "RSA");
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testTlsHandshakeEnforcesCADistrustOnFastPath()
        throws Exception {

        KeyStore caServerKs = loadJKS(tf.caServerJKS);
        KeyStore serverKs = loadJKS(tf.serverRSAJKS);
        X509Certificate[] serverChain = firstChainInKeyStore(serverKs);
        assertNotNull(serverChain);
        X509Certificate caCert =
            findIssuerInKeyStore(serverChain[0], caServerKs);
        assertNotNull(caCert);

        long leafNotBeforeMs = serverChain[0].getNotBefore().getTime();
        String caFp = fingerprint(caCert);

        KeyManagerFactory serverKmf = KeyManagerFactory.getInstance(
            "SunX509", "wolfJSSE");
        serverKmf.init(serverKs, WolfSSLTestFactory.jksPass);
        SSLContext serverCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        serverCtx.init(serverKmf.getKeyManagers(), null, null);

        Object rejectPolicy = newPolicy(
            "TEST_TLS_POLICY",
            Collections.singleton(caFp),
            leafNotBeforeMs,
            "2000-01-01",
            null, 0L, null);
        WolfSSLTrustX509 rejectTm = newTrustManager(
            caServerKs, newPolicyEngine("TEST_TLS_POLICY", rejectPolicy));
        SSLContext rejectClientCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        rejectClientCtx.init(null, new TrustManager[] { rejectTm }, null);

        Object allowPolicy = newPolicy(
            "TEST_TLS_POLICY",
            Collections.singleton(caFp),
            leafNotBeforeMs + 86400000L,
            "2099-12-31",
            null, 0L, null);
        WolfSSLTrustX509 allowTm = newTrustManager(
            caServerKs, newPolicyEngine("TEST_TLS_POLICY", allowPolicy));
        SSLContext allowClientCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        allowClientCtx.init(null, new TrustManager[] { allowTm }, null);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_TLS_POLICY");

                /* 1. Distrusted server cert should fail handshake via
                 * WolfSSLInternalVerifyCb with CertificateException naming
                 * TEST_TLS_POLICY */
                SSLEngine server = serverCtx.createSSLEngine();
                server.setUseClientMode(false);
                SSLEngine client = rejectClientCtx.createSSLEngine();
                client.setUseClientMode(true);

                int ret = tf.testConnection(
                    server, client, null, null, "Test message");
                closeQuietly(server);
                closeQuietly(client);
                assertFalse("Expected TLS handshake failure for distrusted CA",
                    ret == 0);
                assertNotNull("Expected SSLException from failed handshake",
                    tf.lastConnectionException);
                assertTrue("Expected CertificateException naming " +
                    "TEST_TLS_POLICY in cause chain, got: " +
                    tf.lastConnectionException,
                    hasCertificateExceptionWithMessage(
                        tf.lastConnectionException, "TEST_TLS_POLICY"));

                /* 2. Server cert on/before cutoff should succeed */
                server = serverCtx.createSSLEngine();
                server.setUseClientMode(false);
                client = allowClientCtx.createSSLEngine();
                client.setUseClientMode(true);

                ret = tf.testConnection(
                    server, client, null, null, "Test message");
                assertEquals("Expected TLS handshake to succeed before cutoff",
                    0, ret);
                tf.CloseConnection(server, client, false);

                /* 3. Policy disabled, handshake with rejectTm succeeds */
                Security.setProperty(PROP_NAME, "");
                server = serverCtx.createSSLEngine();
                server.setUseClientMode(false);
                client = rejectClientCtx.createSSLEngine();
                client.setUseClientMode(true);

                ret = tf.testConnection(
                    server, client, null, null, "Test message");
                assertEquals("Expected TLS handshake to succeed when policy " +
                    "disabled", 0, ret);
                tf.CloseConnection(server, client, false);
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testSslSocketHandshakeEnforcesCADistrust() throws Exception {

        KeyStore caServerKs = loadJKS(tf.caServerJKS);
        KeyStore serverKs = loadJKS(tf.serverRSAJKS);
        X509Certificate[] serverChain = firstChainInKeyStore(serverKs);
        assertNotNull(serverChain);
        X509Certificate caCert =
            findIssuerInKeyStore(serverChain[0], caServerKs);
        assertNotNull(caCert);

        long leafNotBeforeMs = serverChain[0].getNotBefore().getTime();
        String caFp = fingerprint(caCert);

        KeyManagerFactory serverKmf = KeyManagerFactory.getInstance(
            "SunX509", "wolfJSSE");
        serverKmf.init(serverKs, WolfSSLTestFactory.jksPass);
        SSLContext serverCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        serverCtx.init(serverKmf.getKeyManagers(), null, null);

        Object rejectPolicy = newPolicy(
            "TEST_SOCKET_POLICY",
            Collections.singleton(caFp),
            leafNotBeforeMs,
            "2000-01-01",
            null, 0L, null);
        WolfSSLTrustX509 rejectTm = newTrustManager(
            caServerKs, newPolicyEngine("TEST_SOCKET_POLICY", rejectPolicy));
        SSLContext rejectClientCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        rejectClientCtx.init(null, new TrustManager[] { rejectTm }, null);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_SOCKET_POLICY");

                InetAddress loopback = InetAddress.getLoopbackAddress();
                try (SSLServerSocket ss = (SSLServerSocket)
                    serverCtx.getServerSocketFactory().createServerSocket(
                        0, 5, loopback)) {
                    ss.setSoTimeout(10000);
                    final int port = ss.getLocalPort();
                    final AtomicReference<Throwable> srvErr =
                        new AtomicReference<Throwable>();

                    Thread serverThread = new Thread(new Runnable() {
                        @Override
                        public void run() {
                            try (SSLSocket s = (SSLSocket) ss.accept()) {
                                s.setSoTimeout(10000);
                                s.startHandshake();
                            } catch (Throwable t) {
                                srvErr.set(t);
                            }
                        }
                    });
                    serverThread.start();

                    try (SSLSocket cli = (SSLSocket)
                        rejectClientCtx.getSocketFactory().createSocket(
                            loopback, port)) {
                        cli.setSoTimeout(10000);
                        cli.startHandshake();
                        fail("Expected SSLSocket handshake failure for " +
                            "distrusted CA");
                    } catch (Exception expected) {
                        serverThread.join(10000);
                        assertTrue("Expected CertificateException naming " +
                            "TEST_SOCKET_POLICY, got: " + expected +
                            ", server: " + srvErr.get(),
                            hasCertificateExceptionWithMessage(
                                expected, "TEST_SOCKET_POLICY"));
                    } finally {
                        serverThread.join(10000);
                    }
                    assertFalse("Server thread still alive",
                        serverThread.isAlive());
                }
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testMtlsClientAuthNotBlockedByCADistrust() throws Exception {

        KeyStore caServerKs = loadJKS(tf.caServerJKS);
        KeyStore serverKs = loadJKS(tf.serverRSAJKS);
        KeyStore caClientKs = loadJKS(tf.caClientJKS);
        KeyStore clientKs = loadJKS(tf.clientRSAJKS);

        X509Certificate[] clientChain = firstChainInKeyStore(clientKs);
        assertNotNull(clientChain);
        X509Certificate clientCaCert =
            findIssuerInKeyStore(clientChain[0], caClientKs);
        assertNotNull(clientCaCert);

        /* Distrust the client CA with cutoff before client cert notBefore */
        Object clientCaDistrust = newPolicy(
            "TEST_MTLS_POLICY",
            Collections.singleton(fingerprint(clientCaCert)),
            clientChain[0].getNotBefore().getTime(),
            "2000-01-01",
            null, 0L, null);
        WolfSSLTrustX509 serverTm = newTrustManager(
            caClientKs, newPolicyEngine("TEST_MTLS_POLICY", clientCaDistrust));

        KeyManagerFactory serverKmf = KeyManagerFactory.getInstance(
            "SunX509", "wolfJSSE");
        serverKmf.init(serverKs, WolfSSLTestFactory.jksPass);
        SSLContext serverCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        serverCtx.init(serverKmf.getKeyManagers(),
            new TrustManager[] { serverTm }, null);

        KeyManagerFactory clientKmf = KeyManagerFactory.getInstance(
            "SunX509", "wolfJSSE");
        clientKmf.init(clientKs, WolfSSLTestFactory.jksPass);
        WolfSSLTrustX509 clientTm = new WolfSSLTrustX509(caServerKs);
        SSLContext clientCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        clientCtx.init(clientKmf.getKeyManagers(),
            new TrustManager[] { clientTm }, null);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_MTLS_POLICY");

                SSLEngine server = serverCtx.createSSLEngine();
                server.setUseClientMode(false);
                server.setNeedClientAuth(true);
                SSLEngine client = clientCtx.createSSLEngine();
                client.setUseClientMode(true);

                int ret = tf.testConnection(
                    server, client, null, null, "mTLS test");
                assertEquals("CA distrust policies must not block mTLS " +
                    "client auth", 0, ret);
                tf.CloseConnection(server, client, false);
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testThreeCertChainAndExemptSubCAEndToEnd() throws Exception {

        KeyStore.PrivateKeyEntry rootEntry = tf.generateCert(
            "Test Distrust Root CA", true, null, "keyCertSign,cRLSign");
        KeyStore.PrivateKeyEntry interEntry = tf.generateCert(
            "Test Exempt SubCA", true, rootEntry, "keyCertSign,cRLSign");
        KeyStore.PrivateKeyEntry leafEntry = tf.generateCert(
            "localhost", false, interEntry,
            "digitalSignature,keyEncipherment");

        X509Certificate rootCert =
            (X509Certificate) rootEntry.getCertificate();
        X509Certificate interCert =
            (X509Certificate) interEntry.getCertificate();
        X509Certificate leafCert =
            (X509Certificate) leafEntry.getCertificate();
        long leafNotBeforeMs = leafCert.getNotBefore().getTime();

        KeyStore trustKs = KeyStore.getInstance(tf.keyStoreType);
        trustKs.load(null, WolfSSLTestFactory.jksPass);
        trustKs.setCertificateEntry("root", rootCert);

        KeyStore serverKs = KeyStore.getInstance(tf.keyStoreType);
        serverKs.load(null, WolfSSLTestFactory.jksPass);
        serverKs.setKeyEntry("server", leafEntry.getPrivateKey(),
            WolfSSLTestFactory.jksPass,
            new Certificate[] { leafCert, interCert });

        String rootFp = fingerprint(rootCert);
        String interFp = fingerprint(interCert);

        /* Policy 1: root distrusted, no exempt SubCAs (should reject) */
        Object noExemptPolicy = newPolicy(
            "TEST_3CERT_POLICY",
            Collections.singleton(rootFp),
            leafNotBeforeMs,
            "2024-01-01",
            null, 0L, null);
        WolfSSLTrustX509 noExemptTm = newTrustManager(
            trustKs, newPolicyEngine("TEST_3CERT_POLICY", noExemptPolicy));

        /* Policy 2: root distrusted, intermediate exempt past leaf notBefore */
        Object exemptAllowPolicy = newPolicy(
            "TEST_3CERT_POLICY",
            Collections.singleton(rootFp),
            leafNotBeforeMs,
            "2024-01-01",
            Collections.singleton(interFp),
            leafNotBeforeMs + 86400000L,
            "2099-12-31");
        WolfSSLTrustX509 exemptAllowTm = newTrustManager(
            trustKs, newPolicyEngine("TEST_3CERT_POLICY", exemptAllowPolicy));

        /* Policy 3: root distrusted, intermediate exempt cutoff already past */
        Object exemptRejectPolicy = newPolicy(
            "TEST_3CERT_POLICY",
            Collections.singleton(rootFp),
            leafNotBeforeMs - 86400000L,
            "2024-01-01",
            Collections.singleton(interFp),
            leafNotBeforeMs,
            "2024-05-31");
        WolfSSLTrustX509 exemptRejectTm = newTrustManager(
            trustKs, newPolicyEngine("TEST_3CERT_POLICY", exemptRejectPolicy));

        KeyManagerFactory serverKmf = KeyManagerFactory.getInstance(
            "SunX509", "wolfJSSE");
        serverKmf.init(serverKs, WolfSSLTestFactory.jksPass);
        SSLContext serverCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        serverCtx.init(serverKmf.getKeyManagers(), null, null);

        X509Certificate[] peerChain =
            new X509Certificate[] { leafCert, interCert };

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_3CERT_POLICY");

                /* Direct TrustManager checks */
                assertBothPathsVerdict(noExemptTm, peerChain, false,
                    "2024-01-01");
                assertBothPathsVerdict(exemptAllowTm, peerChain, true, null);
                assertBothPathsVerdict(exemptRejectTm, peerChain, false,
                    "2024-05-31");

                /* Full TLS handshake without exempt SubCA should reject */
                SSLContext c1 = SSLContext.getInstance("TLS", "wolfJSSE");
                c1.init(null, new TrustManager[] { noExemptTm }, null);
                SSLEngine srv = serverCtx.createSSLEngine();
                srv.setUseClientMode(false);
                SSLEngine cli = c1.createSSLEngine();
                cli.setUseClientMode(true);
                int ret = tf.testConnection(srv, cli, null, null, "3cert");
                closeQuietly(srv);
                closeQuietly(cli);
                assertFalse("Expected handshake rejection without exempt " +
                    "SubCA", ret == 0);
                assertTrue("Expected TEST_3CERT_POLICY in failure cause",
                    hasCertificateExceptionWithMessage(
                        tf.lastConnectionException, "TEST_3CERT_POLICY"));

                /* Full TLS handshake with exempt SubCA should succeed */
                SSLContext c2 = SSLContext.getInstance("TLS", "wolfJSSE");
                c2.init(null, new TrustManager[] { exemptAllowTm }, null);
                srv = serverCtx.createSSLEngine();
                srv.setUseClientMode(false);
                cli = c2.createSSLEngine();
                cli.setUseClientMode(true);
                ret = tf.testConnection(srv, cli, null, null, "3cert");
                assertEquals("Expected handshake success with exempt SubCA",
                    0, ret);
                tf.CloseConnection(srv, cli, false);

                /* Full TLS handshake past exempt cutoff should reject */
                SSLContext c3 = SSLContext.getInstance("TLS", "wolfJSSE");
                c3.init(null, new TrustManager[] { exemptRejectTm }, null);
                srv = serverCtx.createSSLEngine();
                srv.setUseClientMode(false);
                cli = c3.createSSLEngine();
                cli.setUseClientMode(true);
                ret = tf.testConnection(srv, cli, null, null, "3cert");
                closeQuietly(srv);
                closeQuietly(cli);
                assertFalse("Expected handshake rejection past exempt cutoff",
                    ret == 0);
                assertTrue("Expected TEST_3CERT_POLICY in failure cause",
                    hasCertificateExceptionWithMessage(
                        tf.lastConnectionException, "TEST_3CERT_POLICY"));
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testTrustAnchorSelectionAndCrossSigning() throws Exception {

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair rdKp = kpg.generateKeyPair();
        KeyPair trustedKp = kpg.generateKeyPair();
        KeyPair interKp = kpg.generateKeyPair();
        KeyPair leafKp = kpg.generateKeyPair();

        Date nowMinusDay = new Date(System.currentTimeMillis() - 86400000L);
        Date nowPlusYear = new Date(
            System.currentTimeMillis() + 365L * 86400000L);
        Date pastStart = utcDate(2019, 1, 1, 0, 0, 0, 0);
        Date pastEnd = utcDate(2020, 1, 1, 0, 0, 0, 0);

        /* Distrusted root and a separate trusted root */
        X509Certificate rdRoot = mintCert("Distrusted Root Rd",
            rdKp.getPublic(), "Distrusted Root Rd", rdKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 2001L);
        X509Certificate trustedRoot = mintCert("Trusted Root T",
            trustedKp.getPublic(), "Trusted Root T", trustedKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 2002L);

        /* Intermediate signed by distrusted root, and leaf signed by it */
        X509Certificate interByRd = mintCert("Inter I",
            interKp.getPublic(), "Distrusted Root Rd", rdKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 2003L);
        X509Certificate leaf = mintCert("leaf.example.com",
            leafKp.getPublic(), "Inter I", interKp.getPrivate(),
            false, "digitalSignature,keyEncipherment",
            nowMinusDay, nowPlusYear, 2004L);

        /* Duplicate cert with same DN and key as distrusted root */
        X509Certificate xSignedByRd = mintCert("Distrusted Root Rd",
            rdKp.getPublic(), "Distrusted Root Rd", rdKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 2005L);

        /* Cross-signed cert with distrusted root DN/key from trusted root */
        X509Certificate rdCrossByT = mintCert("Distrusted Root Rd",
            rdKp.getPublic(), "Trusted Root T", trustedKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 2006L);

        /* Intermediate signed by trusted root, plus cross-cert from
         * distrusted root */
        X509Certificate interByT = mintCert("Inter IT",
            interKp.getPublic(), "Trusted Root T", trustedKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 2007L);
        X509Certificate leafByT = mintCert("leaf-t.example.com",
            leafKp.getPublic(), "Inter IT", interKp.getPrivate(),
            false, "digitalSignature,keyEncipherment",
            nowMinusDay, nowPlusYear, 2008L);
        X509Certificate tCrossByRd = mintCert("Trusted Root T",
            trustedKp.getPublic(), "Distrusted Root Rd", rdKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 2009L);

        /* Expired cross-cert for the intermediate, issued by trusted root */
        X509Certificate expiredInterByT = mintCert("Inter I",
            interKp.getPublic(), "Trusted Root T", trustedKp.getPrivate(),
            true, "keyCertSign,cRLSign", pastStart, pastEnd, 2010L);

        long rejectFrom = leaf.getNotBefore().getTime();
        Object policy = newPolicy(
            "TEST_PARITY_POLICY",
            Collections.singleton(fingerprint(rdRoot)),
            rejectFrom,
            "2020-01-01",
            null, 0L, null);
        Object engine = newPolicyEngine("TEST_PARITY_POLICY", policy);

        /* Truststore with both distrusted root and trusted root */
        KeyStore ksRdAndT = KeyStore.getInstance(tf.keyStoreType);
        ksRdAndT.load(null, WolfSSLTestFactory.jksPass);
        ksRdAndT.setCertificateEntry("rd", rdRoot);
        ksRdAndT.setCertificateEntry("trusted", trustedRoot);
        WolfSSLTrustX509 tmRdAndT = newTrustManager(ksRdAndT, engine);

        /* Truststore with distrusted root and directly trusted intermediate */
        KeyStore ksWithInter = KeyStore.getInstance(tf.keyStoreType);
        ksWithInter.load(null, WolfSSLTestFactory.jksPass);
        ksWithInter.setCertificateEntry("rd", rdRoot);
        ksWithInter.setCertificateEntry("inter", interByRd);
        WolfSSLTrustX509 tmWithInter = newTrustManager(ksWithInter, engine);

        /* Truststore with distrusted root and directly trusted leaf */
        KeyStore ksWithLeaf = KeyStore.getInstance(tf.keyStoreType);
        ksWithLeaf.load(null, WolfSSLTestFactory.jksPass);
        ksWithLeaf.setCertificateEntry("rd", rdRoot);
        ksWithLeaf.setCertificateEntry("leaf", leaf);
        WolfSSLTrustX509 tmWithLeaf = newTrustManager(ksWithLeaf, engine);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_PARITY_POLICY");

                /* 1. Extra cert after distrusted root should still anchor at
                 * distrusted root and reject */
                assertBothPathsVerdict(tmRdAndT,
                    new X509Certificate[] {
                        leaf, interByRd, rdRoot, xSignedByRd },
                    false, "TEST_PARITY_POLICY");

                /* 2. Cross-signed distrusted root should still anchor at
                 * distrusted root in truststore and reject */
                assertBothPathsVerdict(tmRdAndT,
                    new X509Certificate[] { leaf, interByRd, rdCrossByT },
                    false, "TEST_PARITY_POLICY");

                /* 3. Chain ending in cross-cert from trusted root should
                 * anchor at trusted root and accept */
                assertBothPathsVerdict(tmRdAndT,
                    new X509Certificate[] { leafByT, interByT, tCrossByRd },
                    true, null);

                /* 4. Intermediate directly in truststore should anchor there
                 * and accept */
                assertBothPathsVerdict(tmWithInter,
                    new X509Certificate[] { leaf, interByRd },
                    true, null);

                /* 5. Non-CA leaf in truststore is only an anchor when
                 * trustPeerCert is enabled. Otherwise the chain still anchors
                 * at the distrusted root and rejects. */
                if (WolfSSL.trustPeerCertEnabled()) {
                    assertBothPathsVerdict(tmWithLeaf,
                        new X509Certificate[] { leaf, interByRd },
                        true, null);
                } else {
                    assertBothPathsVerdict(tmWithLeaf,
                        new X509Certificate[] { leaf, interByRd },
                        false, "TEST_PARITY_POLICY");
                }

                /* 6. Expired cross-cert from trusted root should be skipped
                 * so the chain still anchors at distrusted root and rejects */
                X509Certificate[] expiredCrossChain = new X509Certificate[] {
                    leaf, expiredInterByT, interByRd };
                try {
                    tmRdAndT.checkServerTrusted(expiredCrossChain, "RSA");
                    fail("Expected checkServerTrusted() to reject");
                } catch (CertificateException expected) {
                    /* Rejected either by chain verify or distrust policy */
                }
                try {
                    invokeCheckServerCADistrust(tmRdAndT, expiredCrossChain);
                    fail("Expected fast path to skip expired cross-cert and " +
                        "reject under TEST_PARITY_POLICY");
                } catch (CertificateException expected) {
                    assertTrue("Unexpected message: " + expected.getMessage(),
                        expected.getMessage().contains("TEST_PARITY_POLICY"));
                }
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    /**
     * Verify that the order of cross-signed intermediates does not change the
     * verdict or the returned chain, that a cross-signed copy of a distrusted
     * root cannot hide the root, and that an expired leaf is reported as
     * expired.
     */
    @Test
    public void testCrossSignedIntermediateOrder() throws Exception {

        final String caUsage = "keyCertSign,cRLSign";
        final String leafUsage = "digitalSignature,keyEncipherment";
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair goodKp = kpg.generateKeyPair();
        KeyPair badKp = kpg.generateKeyPair();
        KeyPair interKp = kpg.generateKeyPair();
        KeyPair leafKp = kpg.generateKeyPair();

        Date start = new Date(System.currentTimeMillis() - 86400000L);
        Date end = new Date(System.currentTimeMillis() + 365L * 86400000L);
        Date pastStart = utcDate(2019, 1, 1, 0, 0, 0, 0);
        Date pastEnd = utcDate(2020, 1, 1, 0, 0, 0, 0);

        X509Certificate good = mintCert("Order Good Root",
            goodKp.getPublic(), "Order Good Root", goodKp.getPrivate(),
            true, caUsage, start, end, 3001L);
        X509Certificate bad = mintCert("Order Bad Root",
            badKp.getPublic(), "Order Bad Root", badKp.getPrivate(),
            true, caUsage, start, end, 3002L);
        X509Certificate expiredBad = mintCert("Order Bad Root",
            badKp.getPublic(), "Order Bad Root", badKp.getPrivate(),
            true, caUsage, pastStart, pastEnd, 3003L);
        X509Certificate badByGood = mintCert("Order Bad Root",
            badKp.getPublic(), "Order Good Root", goodKp.getPrivate(),
            true, caUsage, start, end, 3004L);
        X509Certificate interByGood = mintCert("Order Inter",
            interKp.getPublic(), "Order Good Root", goodKp.getPrivate(),
            true, caUsage, start, end, 3005L);
        X509Certificate interByBad = mintCert("Order Inter",
            interKp.getPublic(), "Order Bad Root", badKp.getPrivate(),
            true, caUsage, start, end, 3006L);
        X509Certificate leaf = mintCert("localhost",
            leafKp.getPublic(), "Order Inter", interKp.getPrivate(),
            false, leafUsage, start, end, 3007L);
        X509Certificate expiredLeaf = mintCert("localhost",
            leafKp.getPublic(), "Order Inter", interKp.getPrivate(),
            false, leafUsage, pastStart, pastEnd, 3008L);

        X509Certificate[][] accepted = {
            { leaf, interByGood },
            { leaf, interByGood, interByBad },
            { leaf, interByBad, interByGood }
        };
        X509Certificate[] badChain = { leaf, interByBad };
        X509Certificate[] badCrossChain = { leaf, interByBad, badByGood };
        WolfSSLTrustX509 tm = newOrderTrustManager(good, bad);
        WolfSSLTrustX509 tmExpired = newOrderTrustManager(good, expiredBad);
        /* Native refuses to load this copy of the distrusted root */
        WolfSSLTrustX509 tmRefused = newOrderTrustManager(good,
            new StubX509Cert(new byte[] { 0x30, 0x00 }, start,
                bad.getSubjectX500Principal().getName(), false, 0));
        SSLContext ctx = SSLContext.getInstance("TLS", "wolfJSSE");
        ctx.init(null, new TrustManager[] { tm }, null);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_ORDER_POLICY");

                for (X509Certificate[] chain : accepted) {
                    assertBothPathsVerdict(tm, chain, true, null);
                    assertEquals(Arrays.asList(leaf, interByGood, good),
                        tm.checkServerTrusted(chain, "RSA", "localhost"));
                    assertHandshakeAccepted(ctx, leafKp.getPrivate(), chain);
                }

                assertBothPathsVerdict(
                    tm, badChain, false, "TEST_ORDER_POLICY");
                assertHandshakeRejected(tm, leafKp.getPrivate(), badChain,
                    "TEST_ORDER_POLICY");

                for (WolfSSLTrustX509 t :
                     new WolfSSLTrustX509[] { tm, tmExpired }) {
                    assertBothPathsVerdict(
                        t, badCrossChain, false, "TEST_ORDER_POLICY");
                    assertHandshakeRejected(t, leafKp.getPrivate(),
                        badCrossChain, "TEST_ORDER_POLICY");
                }
                assertHandshakeRejected(tmRefused, leafKp.getPrivate(),
                    badCrossChain, "TEST_ORDER_POLICY");

                /* Policy check must not hide the native error */
                assertFalse("Expected handshake failure",
                    handshake(ctx, leafKp.getPrivate(), new X509Certificate[] {
                        expiredLeaf, interByGood }) == 0);
                assertFalse("Unexpected policy failure: " +
                    tf.lastConnectionException,
                    hasCertificateExceptionWithMessage(
                        tf.lastConnectionException, PROP_NAME));
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    /**
     * Verify that a path must meet both the jdk.tls.disabledAlgorithms key
     * size limits and the CA distrust policies, and that trusted roots stay
     * exempt from the limits.
     */
    @Test
    public void testPathMustMeetKeySizeLimitAndPolicy() throws Exception {

        final String caUsage = "keyCertSign,cRLSign";
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(3072);
        KeyPair goodKp = kpg.generateKeyPair();
        KeyPair badKp = kpg.generateKeyPair();
        KeyPair interKp = kpg.generateKeyPair();
        KeyPair leafKp = kpg.generateKeyPair();
        kpg.initialize(2048);
        KeyPair weakKp = kpg.generateKeyPair();

        Date start = new Date(System.currentTimeMillis() - 86400000L);
        Date end = new Date(System.currentTimeMillis() + 365L * 86400000L);

        X509Certificate good = mintCert("Size Good Root",
            goodKp.getPublic(), "Size Good Root", goodKp.getPrivate(),
            true, caUsage, start, end, 3101L);
        X509Certificate bad = mintCert("Size Bad Root",
            badKp.getPublic(), "Size Bad Root", badKp.getPrivate(),
            true, caUsage, start, end, 3102L);
        X509Certificate weakRoot = mintCert("Size Weak",
            weakKp.getPublic(), "Size Weak", weakKp.getPrivate(),
            true, caUsage, start, end, 3107L);
        X509Certificate weakByGood = mintCert("Size Weak",
            weakKp.getPublic(), "Size Good Root", goodKp.getPrivate(),
            true, caUsage, start, end, 3103L);
        X509Certificate interByWeak = mintCert("Size Inter",
            interKp.getPublic(), "Size Weak", weakKp.getPrivate(),
            true, caUsage, start, end, 3104L);
        X509Certificate interByBad = mintCert("Size Inter",
            interKp.getPublic(), "Size Bad Root", badKp.getPrivate(),
            true, caUsage, start, end, 3105L);
        X509Certificate leaf = mintCert("localhost",
            leafKp.getPublic(), "Size Inter", interKp.getPrivate(),
            false, "digitalSignature,keyEncipherment", start, end, 3106L);

        X509Certificate[][] chains = {
            { leaf, interByBad, interByWeak, weakByGood },
            { leaf, interByWeak, weakByGood, interByBad }
        };
        X509Certificate[] weakRootChain = { leaf, interByWeak };
        WolfSSLTrustX509 tm = newOrderTrustManager(good, bad);
        WolfSSLTrustX509 tmWeakRoot = newOrderTrustManager(weakRoot, bad);

        synchronized (WolfSSLTestFactory.jdkTlsDisabledAlgorithmsLock) {
            synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
                String origAlgs =
                    Security.getProperty("jdk.tls.disabledAlgorithms");
                String orig = Security.getProperty(PROP_NAME);
                try {
                    Security.setProperty(PROP_NAME, "TEST_ORDER_POLICY");

                    for (X509Certificate[] chain : chains) {
                        Security.setProperty("jdk.tls.disabledAlgorithms", "");
                        assertBothPathsVerdict(tm, chain, true, null);

                        Security.setProperty("jdk.tls.disabledAlgorithms",
                            "RSA keySize < 3072");
                        assertBothPathsVerdict(tm, chain, false, "");
                        assertHandshakeRejected(
                            tm, leafKp.getPrivate(), chain, null);
                    }

                    assertBothPathsVerdict(
                        tmWeakRoot, weakRootChain, true, null);
                    SSLContext ctx = SSLContext.getInstance("TLS", "wolfJSSE");
                    ctx.init(null, new TrustManager[] { tmWeakRoot }, null);
                    int ret = handshake(
                        ctx, leafKp.getPrivate(), weakRootChain);
                    assertEquals("Expected success, got: " +
                        tf.lastConnectionException, 0, ret);
                } finally {
                    Security.setProperty("jdk.tls.disabledAlgorithms",
                        (origAlgs != null) ? origAlgs : "");
                    restoreSecurityProperty(orig);
                }
            }
        }
    }

    /** Create a TrustManager with both roots and a policy against bad */
    private static WolfSSLTrustX509 newOrderTrustManager(X509Certificate good,
        X509Certificate bad) throws Exception {

        Map<String, Certificate> entries =
            new LinkedHashMap<String, Certificate>();
        entries.put("good", good);
        entries.put("bad", bad);

        return newTrustManager(newKeyStore(entries),
            newPolicyEngine("TEST_ORDER_POLICY",
                newPolicy("TEST_ORDER_POLICY",
                    Collections.singleton(fingerprint(bad)),
                    0L, "1970-01-01", null, 0L, null)));
    }

    /**
     * Verify that an invalid path to a trusted root cannot hide a distrusted
     * root.
     */
    @Test
    public void testInvalidPathDoesNotHideDistrustedRoot() throws Exception {

        final String caUsage = "keyCertSign,cRLSign";
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair upperKp = kpg.generateKeyPair();
        KeyPair lowerKp = kpg.generateKeyPair();
        X500Principal upperDN = new X500Principal("CN=Invalid Path Upper");
        X500Principal lowerDN = new X500Principal("CN=Invalid Path Lower");

        KeyStore.PrivateKeyEntry goodRoot = tf.generateCert(
            "Invalid Path Good Root", true, null, caUsage);
        KeyStore.PrivateKeyEntry badRoot = tf.generateCert(
            "Invalid Path Bad Root", true, null, caUsage);
        KeyStore.PrivateKeyEntry inter = tf.generateCert(
            "Invalid Path Inter", true, badRoot, caUsage);
        KeyStore.PrivateKeyEntry leafEntry = tf.generateCert(
            "localhost", false, inter, "digitalSignature,keyEncipherment");

        X509Certificate good = (X509Certificate) goodRoot.getCertificate();
        X509Certificate bad = (X509Certificate) badRoot.getCertificate();
        X509Certificate interByBad = (X509Certificate) inter.getCertificate();
        X509Certificate leaf = (X509Certificate) leafEntry.getCertificate();
        X500Principal interDN = interByBad.getSubjectX500Principal();
        PublicKey interPub = interByBad.getPublicKey();

        /* good -> upper (permits only "other.example") -> inter -> leaf */
        X509Certificate dnsUpper = mintLimitedCA(upperDN, upperKp.getPublic(),
            good, goodRoot.getPrivateKey(), -1, "other.example");
        X509Certificate[] dnsPath = new X509Certificate[] {
            leaf,
            mintLimitedCA(interDN, interPub, dnsUpper, upperKp.getPrivate(),
                -1, null),
            dnsUpper
        };

        /* good -> upper (permits one CA below it) -> lower -> inter -> leaf */
        X509Certificate lenUpper = mintLimitedCA(upperDN, upperKp.getPublic(),
            good, goodRoot.getPrivateKey(), 1, null);
        X509Certificate lenLower = mintLimitedCA(lowerDN, lowerKp.getPublic(),
            lenUpper, upperKp.getPrivate(), -1, null);
        X509Certificate[] lenPath = new X509Certificate[] {
            leaf,
            mintLimitedCA(interDN, interPub, lenLower, lowerKp.getPrivate(),
                -1, null),
            lenLower,
            lenUpper
        };

        KeyStore trustKs = KeyStore.getInstance(tf.keyStoreType);
        trustKs.load(null, WolfSSLTestFactory.jksPass);
        trustKs.setCertificateEntry("good", good);
        trustKs.setCertificateEntry("bad", bad);
        Object policy = newPolicy("TEST_PATH_POLICY",
            Collections.singleton(fingerprint(bad)),
            leaf.getNotBefore().getTime(), "2020-01-01", null, 0L, null);
        WolfSSLTrustX509 tm = newTrustManager(
            trustKs, newPolicyEngine("TEST_PATH_POLICY", policy));

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            int tested = 0;
            try {
                for (X509Certificate[] path :
                     new X509Certificate[][] { dnsPath, lenPath }) {

                    /* Skip a limit that this wolfSSL version ignores */
                    Security.setProperty(PROP_NAME, "");
                    try {
                        tm.checkServerTrusted(path, "RSA");
                        continue;
                    } catch (CertificateException expected) {
                        tested++;
                    }

                    Security.setProperty(PROP_NAME, "TEST_PATH_POLICY");
                    try {
                        invokeCheckServerCADistrust(tm, path);
                        fail("Expected rejection of invalid path");
                    } catch (CertificateException expected) {
                        assertTrue(expected.getMessage(),
                            expected.getMessage().contains("incomplete"));
                    }

                    /* Add the only valid path, through the distrusted root */
                    X509Certificate[] chain =
                        Arrays.copyOf(path, path.length + 1);
                    chain[path.length] = interByBad;
                    try {
                        invokeCheckServerCADistrust(tm, chain);
                        fail("Expected TEST_PATH_POLICY rejection");
                    } catch (CertificateException expected) {
                        assertTrue(expected.getMessage(),
                            expected.getMessage().contains(
                                "TEST_PATH_POLICY"));
                    }
                    /* Ordinary verification may refuse chain first */
                    assertHandshakeRejected(tm, leafEntry.getPrivateKey(),
                        chain, null);
                }
            } finally {
                restoreSecurityProperty(orig);
            }
            Assume.assumeTrue("wolfSSL applies neither limit", tested > 0);
        }
    }

    /**
     * Verify that a CA first reached through a path that is too long can still
     * serve a shorter one.
     */
    @Test
    public void testLongPathDoesNotHideShortPath() throws Exception {

        final String caUsage = "keyCertSign,cRLSign";
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair rootKp = kpg.generateKeyPair();
        KeyPair badKp = kpg.generateKeyPair();
        KeyPair upperKp = kpg.generateKeyPair();
        KeyPair extraKp = kpg.generateKeyPair();
        KeyPair interKp = kpg.generateKeyPair();
        KeyPair leafKp = kpg.generateKeyPair();

        Date start = new Date(System.currentTimeMillis() - 86400000L);
        Date end = new Date(System.currentTimeMillis() + 365L * 86400000L);

        X509Certificate bad = mintCert("Long Bad Root",
            badKp.getPublic(), "Long Bad Root", badKp.getPrivate(),
            true, caUsage, start, end, 3201L);
        X509Certificate anyRoot = mintCert("Long Root",
            rootKp.getPublic(), "Long Root", rootKp.getPrivate(),
            true, caUsage, start, end, 3202L);
        /* Permits two CAs below it */
        X509Certificate root = mintLimitedCA(anyRoot.getSubjectX500Principal(),
            rootKp.getPublic(), anyRoot, rootKp.getPrivate(), 2, null);
        X509Certificate upper = mintCert("Long Upper",
            upperKp.getPublic(), "Long Root", rootKp.getPrivate(),
            true, caUsage, start, end, 3203L);
        X509Certificate extra = mintCert("Long Extra",
            extraKp.getPublic(), "Long Upper", upperKp.getPrivate(),
            true, caUsage, start, end, 3204L);
        X509Certificate interByUpper = mintCert("Long Inter",
            interKp.getPublic(), "Long Upper", upperKp.getPrivate(),
            true, caUsage, start, end, 3205L);
        X509Certificate interByExtra = mintCert("Long Inter",
            interKp.getPublic(), "Long Extra", extraKp.getPrivate(),
            true, caUsage, start, end, 3206L);
        X509Certificate leaf = mintCert("localhost",
            leafKp.getPublic(), "Long Inter", interKp.getPrivate(),
            false, "digitalSignature,keyEncipherment", start, end, 3207L);

        X509Certificate[][] chains = {
            { leaf, interByUpper, interByExtra, upper, extra },
            { leaf, interByExtra, interByUpper, upper, extra }
        };
        WolfSSLTrustX509 tm = newOrderTrustManager(root, bad);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_ORDER_POLICY");

                for (X509Certificate[] chain : chains) {
                    invokeCheckServerCADistrust(tm, chain);
                    /* Use a new context, since native caches peer CAs in it */
                    SSLContext ctx = SSLContext.getInstance("TLS", "wolfJSSE");
                    ctx.init(null, new TrustManager[] { tm }, null);
                    assertHandshakeAccepted(ctx, leafKp.getPrivate(), chain);
                }
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    /**
     * Assert that a client using tm refuses chain in a handshake, with a
     * CertificateException that contains expected, or any if null.
     */
    private static void assertHandshakeRejected(WolfSSLTrustX509 tm,
        PrivateKey key, X509Certificate[] chain, String expected)
        throws Exception {

        SSLContext clientCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        clientCtx.init(null, new TrustManager[] { tm }, null);

        assertFalse("Expected handshake failure",
            handshake(clientCtx, key, chain) == 0);
        assertTrue("Expected CertificateException with " + expected +
            ", got: " + tf.lastConnectionException,
            hasCertificateExceptionWithMessage(
                tf.lastConnectionException, expected));
    }

    /** Assert that clientCtx accepts a server that sends chain */
    private static void assertHandshakeAccepted(SSLContext clientCtx,
        PrivateKey key, Certificate... chain) throws Exception {

        int ret = handshake(clientCtx, key, chain);
        assertEquals("Expected success, got: " + tf.lastConnectionException,
            0, ret);
    }

    /** Connect clientCtx to a server that sends chain, return 0 on success */
    private static int handshake(SSLContext clientCtx, PrivateKey key,
        Certificate[] chain) throws Exception {

        KeyStore serverKs = KeyStore.getInstance(tf.keyStoreType);
        serverKs.load(null, WolfSSLTestFactory.jksPass);
        serverKs.setKeyEntry("server", key, WolfSSLTestFactory.jksPass, chain);
        KeyManagerFactory kmf =
            KeyManagerFactory.getInstance("SunX509", "wolfJSSE");
        kmf.init(serverKs, WolfSSLTestFactory.jksPass);
        SSLContext serverCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        serverCtx.init(kmf.getKeyManagers(), null, null);

        SSLEngine server = serverCtx.createSSLEngine();
        server.setUseClientMode(false);
        SSLEngine client = clientCtx.createSSLEngine();
        client.setUseClientMode(true);
        int ret = tf.testConnection(server, client, null, null, "Test");
        closeQuietly(server);
        closeQuietly(client);

        return ret;
    }

    /**
     * Verify that a client still trusts and distrusts the same servers after
     * entries are deleted from its KeyStore, and trusts servers under a root
     * added after SSLContext.init().
     */
    @Test
    public void testKeyStoreChangeAfterContextInit() throws Exception {

        final String caUsage = "keyCertSign,cRLSign";
        KeyStore.PrivateKeyEntry goodRoot = tf.generateCert(
            "Init Good Root", true, null, caUsage);
        KeyStore.PrivateKeyEntry badRoot = tf.generateCert(
            "Init Bad Root", true, null, caUsage);
        KeyStore.PrivateKeyEntry goodLeaf = tf.generateCert(
            "localhost", false, goodRoot, "digitalSignature,keyEncipherment");
        KeyStore.PrivateKeyEntry badLeaf = tf.generateCert(
            "localhost", false, badRoot, "digitalSignature,keyEncipherment");
        KeyStore.PrivateKeyEntry addedRoot = tf.generateCert(
            "Init Added Root", true, null, caUsage);
        KeyStore.PrivateKeyEntry addedInter = tf.generateCert(
            "Init Added Inter", true, addedRoot, caUsage);
        KeyStore.PrivateKeyEntry rootLeaf = tf.generateCert(
            "localhost", false, addedRoot, "digitalSignature,keyEncipherment");
        KeyStore.PrivateKeyEntry interLeaf = tf.generateCert(
            "localhost", false, addedInter, "digitalSignature,keyEncipherment");

        KeyStore trustKs = KeyStore.getInstance(tf.keyStoreType);
        trustKs.load(null, WolfSSLTestFactory.jksPass);
        trustKs.setCertificateEntry("good", goodRoot.getCertificate());
        trustKs.setCertificateEntry("bad", badRoot.getCertificate());
        Object policy = newPolicy("TEST_INIT_POLICY",
            Collections.singleton(
                fingerprint((X509Certificate) badRoot.getCertificate())),
            0L, "1970-01-01", null, 0L, null);
        SSLContext clientCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        clientCtx.init(null, new TrustManager[] { newTrustManager(trustKs,
            newPolicyEngine("TEST_INIT_POLICY", policy)) }, null);
        trustKs.setCertificateEntry("added", addedRoot.getCertificate());

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_INIT_POLICY");

                for (String deleted : new String[] { null, "good", "bad" }) {
                    if (deleted != null) {
                        trustKs.deleteEntry(deleted);
                    }
                    assertHandshakeAccepted(clientCtx, goodLeaf.getPrivateKey(),
                        goodLeaf.getCertificate());
                    assertHandshakeAccepted(clientCtx, rootLeaf.getPrivateKey(),
                        rootLeaf.getCertificate());
                    assertHandshakeAccepted(clientCtx,
                        interLeaf.getPrivateKey(), interLeaf.getCertificate(),
                        addedInter.getCertificate());
                    assertFalse("Bad server accepted, deleted: " + deleted,
                        handshake(clientCtx, badLeaf.getPrivateKey(),
                            badLeaf.getCertificateChain()) == 0);
                    assertTrue("Expected TEST_INIT_POLICY, got: " +
                        tf.lastConnectionException,
                        hasCertificateExceptionWithMessage(
                            tf.lastConnectionException, "TEST_INIT_POLICY"));
                }
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testBacktrackingDoSBoundedTime() throws Exception {

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair rdKp = kpg.generateKeyPair();
        KeyPair cliqueKp = kpg.generateKeyPair();
        KeyPair interKp = kpg.generateKeyPair();
        KeyPair leafKp = kpg.generateKeyPair();

        Date nowMinusDay = new Date(System.currentTimeMillis() - 86400000L);
        Date nowPlusYear = new Date(
            System.currentTimeMillis() + 365L * 86400000L);

        X509Certificate rdRoot = mintCert("DoS Distrust Root",
            rdKp.getPublic(), "DoS Distrust Root", rdKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 3001L);

        /* Valid intermediate signed by the distrusted root */
        X509Certificate realInter = mintCert("DoS Inter",
            interKp.getPublic(), "DoS Distrust Root", rdKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 3002L);

        /* Decoy intermediate with same DN and key leading to dead-end loop */
        X509Certificate decoyInter = mintCert("DoS Inter",
            interKp.getPublic(), "Clique CA", cliqueKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 3003L);

        X509Certificate leaf = mintCert("dos.example.com",
            leafKp.getPublic(), "DoS Inter", interKp.getPrivate(),
            false, "digitalSignature,keyEncipherment",
            nowMinusDay, nowPlusYear, 3004L);

        /* 8 self-signed CA certs sharing the same DN and key */
        int cliqueSize = 8;
        X509Certificate[] chain = new X509Certificate[cliqueSize + 3];
        chain[0] = leaf;
        chain[1] = decoyInter;
        for (int i = 0; i < cliqueSize; i++) {
            chain[2 + i] = mintCert("Clique CA",
                cliqueKp.getPublic(), "Clique CA", cliqueKp.getPrivate(),
                true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear,
                3100L + i);
        }
        chain[cliqueSize + 2] = realInter;

        KeyStore trustKs = KeyStore.getInstance(tf.keyStoreType);
        trustKs.load(null, WolfSSLTestFactory.jksPass);
        trustKs.setCertificateEntry("rd", rdRoot);

        Object policy = newPolicy(
            "TEST_DOS_POLICY",
            Collections.singleton(fingerprint(rdRoot)),
            leaf.getNotBefore().getTime(),
            "2020-01-01",
            null, 0L, null);
        WolfSSLTrustX509 tm = newTrustManager(
            trustKs, newPolicyEngine("TEST_DOS_POLICY", policy));

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_DOS_POLICY");

                long startMs = System.currentTimeMillis();
                try {
                    invokeCheckServerCADistrust(tm, chain);
                    fail("Expected rejection via realInter -> rdRoot");
                } catch (CertificateException expected) {
                    assertTrue("Unexpected message: " + expected.getMessage(),
                        expected.getMessage().contains("TEST_DOS_POLICY"));
                }
                long elapsedMs = System.currentTimeMillis() - startMs;
                assertTrue("Chain resolution took too long (" + elapsedMs +
                    "ms), possible exponential backtracking",
                    elapsedMs < 5000L);
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testCachedIntermediateCannotBypassCADistrust()
        throws Exception {

        KeyStore.PrivateKeyEntry rootEntry = tf.generateCert(
            "Cached Inter Root CA", true, null, "keyCertSign,cRLSign");
        KeyStore.PrivateKeyEntry interEntry = tf.generateCert(
            "Cached Inter SubCA", true, rootEntry, "keyCertSign,cRLSign");
        KeyStore.PrivateKeyEntry leafEntry = tf.generateCert(
            "localhost", false, interEntry,
            "digitalSignature,keyEncipherment");

        X509Certificate rootCert =
            (X509Certificate) rootEntry.getCertificate();
        X509Certificate interCert =
            (X509Certificate) interEntry.getCertificate();
        X509Certificate leafCert =
            (X509Certificate) leafEntry.getCertificate();

        KeyStore trustKs = KeyStore.getInstance(tf.keyStoreType);
        trustKs.load(null, WolfSSLTestFactory.jksPass);
        trustKs.setCertificateEntry("root", rootCert);

        /* Server 1 sends full chain [leaf, inter] */
        KeyStore serverFullKs = KeyStore.getInstance(tf.keyStoreType);
        serverFullKs.load(null, WolfSSLTestFactory.jksPass);
        serverFullKs.setKeyEntry("server", leafEntry.getPrivateKey(),
            WolfSSLTestFactory.jksPass,
            new Certificate[] { leafCert, interCert });

        /* Server 2 sends only [leaf], trying to ride wolfSSL's cached
         * intermediate CA on the shared client SSLContext */
        KeyStore serverLeafOnlyKs = KeyStore.getInstance(tf.keyStoreType);
        serverLeafOnlyKs.load(null, WolfSSLTestFactory.jksPass);
        serverLeafOnlyKs.setKeyEntry("server", leafEntry.getPrivateKey(),
            WolfSSLTestFactory.jksPass,
            new Certificate[] { leafCert });

        KeyManagerFactory kmfFull = KeyManagerFactory.getInstance(
            "SunX509", "wolfJSSE");
        kmfFull.init(serverFullKs, WolfSSLTestFactory.jksPass);
        SSLContext srvFullCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        srvFullCtx.init(kmfFull.getKeyManagers(), null, null);

        KeyManagerFactory kmfLeafOnly = KeyManagerFactory.getInstance(
            "SunX509", "wolfJSSE");
        kmfLeafOnly.init(serverLeafOnlyKs, WolfSSLTestFactory.jksPass);
        SSLContext srvLeafOnlyCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        srvLeafOnlyCtx.init(kmfLeafOnly.getKeyManagers(), null, null);

        Object policy = newPolicy(
            "TEST_CACHE_POLICY",
            Collections.singleton(fingerprint(rootCert)),
            leafCert.getNotBefore().getTime(),
            "2020-01-01",
            null, 0L, null);
        WolfSSLTrustX509 tm = newTrustManager(
            trustKs, newPolicyEngine("TEST_CACHE_POLICY", policy));
        SSLContext clientCtx = SSLContext.getInstance("TLS", "wolfJSSE");
        clientCtx.init(null, new TrustManager[] { tm }, null);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                /* Connection 1 with policy disabled so handshake succeeds and
                 * wolfSSL caches interCert in clientCtx's cert manager */
                Security.setProperty(PROP_NAME, "");
                SSLEngine srv1 = srvFullCtx.createSSLEngine();
                srv1.setUseClientMode(false);
                SSLEngine cli1 = clientCtx.createSSLEngine();
                cli1.setUseClientMode(true);
                int ret1 = tf.testConnection(
                    srv1, cli1, null, null, "conn1");
                assertEquals("Connection 1 with policy disabled must succeed",
                    0, ret1);
                tf.CloseConnection(srv1, cli1, false);

                /* Enable policy: [leaf, inter] is rejected by policy */
                Security.setProperty(PROP_NAME, "TEST_CACHE_POLICY");
                SSLEngine srv2 = srvFullCtx.createSSLEngine();
                srv2.setUseClientMode(false);
                SSLEngine cli2 = clientCtx.createSSLEngine();
                cli2.setUseClientMode(true);
                int ret2 = tf.testConnection(
                    srv2, cli2, null, null, "conn2");
                closeQuietly(srv2);
                closeQuietly(cli2);
                assertFalse("Connection 2 with [leaf, inter] must fail",
                    ret2 == 0);
                assertTrue("Expected TEST_CACHE_POLICY in conn2 failure",
                    hasCertificateExceptionWithMessage(
                        tf.lastConnectionException, "TEST_CACHE_POLICY"));

                /* Connection 3 on the SAME clientCtx: [leaf] only passes
                 * native verify via cached interCert, so the incomplete-chain
                 * guard in checkServerChain() must reject it */
                SSLEngine srv3 = srvLeafOnlyCtx.createSSLEngine();
                srv3.setUseClientMode(false);
                SSLEngine cli3 = clientCtx.createSSLEngine();
                cli3.setUseClientMode(true);
                int ret3 = tf.testConnection(
                    srv3, cli3, null, null, "conn3");
                closeQuietly(srv3);
                closeQuietly(cli3);
                assertFalse("Connection 3 with [leaf] only must fail",
                    ret3 == 0);
                assertTrue("Expected incomplete-chain rejection naming " +
                    PROP_NAME + ", got: " + tf.lastConnectionException,
                    hasCertificateExceptionWithMessage(
                        tf.lastConnectionException, "incomplete"));
                assertTrue("Expected " + PROP_NAME + " in conn3 failure",
                    hasCertificateExceptionWithMessage(
                        tf.lastConnectionException, PROP_NAME));
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testMutatedKeyStoreRebuildsIndex() throws Exception {

        KeyStore.PrivateKeyEntry goodRoot = tf.generateCert(
            "Good Mutate Root", true, null, "keyCertSign,cRLSign");
        KeyStore.PrivateKeyEntry goodLeaf = tf.generateCert(
            "good.example.com", false, goodRoot,
            "digitalSignature,keyEncipherment");

        KeyStore.PrivateKeyEntry badRoot = tf.generateCert(
            "Bad Mutate Root", true, null, "keyCertSign,cRLSign");
        KeyStore.PrivateKeyEntry badLeaf = tf.generateCert(
            "bad.example.com", false, badRoot,
            "digitalSignature,keyEncipherment");

        X509Certificate goodRootCert =
            (X509Certificate) goodRoot.getCertificate();
        X509Certificate goodLeafCert =
            (X509Certificate) goodLeaf.getCertificate();
        X509Certificate badRootCert =
            (X509Certificate) badRoot.getCertificate();
        X509Certificate badLeafCert =
            (X509Certificate) badLeaf.getCertificate();

        KeyStore ks = KeyStore.getInstance(tf.keyStoreType);
        ks.load(null, WolfSSLTestFactory.jksPass);
        ks.setCertificateEntry("good", goodRootCert);

        /* Use the earlier goodLeafCert notBefore as the cutoff so both leaves
         * pass the date filter and every checkServerTrusted() call builds or
         * rebuilds the TrustStoreIndex */
        Object policy = newPolicy(
            "TEST_MUTATE_POLICY",
            Collections.singleton(fingerprint(badRootCert)),
            goodLeafCert.getNotBefore().getTime(),
            "2020-01-01",
            null, 0L, null);
        WolfSSLTrustX509 tm = newTrustManager(
            ks, newPolicyEngine("TEST_MUTATE_POLICY", policy));

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_MUTATE_POLICY");

                /* First call populates TrustStoreIndex with only goodRoot */
                tm.checkServerTrusted(
                    new X509Certificate[] { goodLeafCert }, "RSA");

                /* Add distrusted root to the live KeyStore */
                ks.setCertificateEntry("bad", badRootCert);
                assertBothPathsVerdict(tm,
                    new X509Certificate[] { badLeafCert },
                    false, "TEST_MUTATE_POLICY");

                /* Now test in-place alias overwrite keeping store size = 1 */
                ks.deleteEntry("bad");
                tm.checkServerTrusted(
                    new X509Certificate[] { goodLeafCert }, "RSA");
                ks.setCertificateEntry("good", badRootCert);
                assertBothPathsVerdict(tm,
                    new X509Certificate[] { badLeafCert },
                    false, "TEST_MUTATE_POLICY");
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    @Test
    public void testDuplicateSameDnKeyAnchorsOrderIndependent()
        throws Exception {

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair rootKp = kpg.generateKeyPair();
        KeyPair leafKp = kpg.generateKeyPair();

        Date nowMinusDay = new Date(System.currentTimeMillis() - 86400000L);
        Date nowPlusYear = new Date(
            System.currentTimeMillis() + 365L * 86400000L);

        /* Two roots with identical DN and key, different serial numbers */
        X509Certificate distrustedRoot = mintCert("Twin Root CA",
            rootKp.getPublic(), "Twin Root CA", rootKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 4001L);
        X509Certificate reissuedTwin = mintCert("Twin Root CA",
            rootKp.getPublic(), "Twin Root CA", rootKp.getPrivate(),
            true, "keyCertSign,cRLSign", nowMinusDay, nowPlusYear, 4002L);
        X509Certificate leaf = mintCert("twin.example.com",
            leafKp.getPublic(), "Twin Root CA", rootKp.getPrivate(),
            false, "digitalSignature,keyEncipherment",
            nowMinusDay, nowPlusYear, 4003L);

        Object policy = newPolicy(
            "TEST_TWIN_POLICY",
            Collections.singleton(fingerprint(distrustedRoot)),
            leaf.getNotBefore().getTime(),
            "2020-01-01",
            null, 0L, null);
        Object engine = newPolicyEngine("TEST_TWIN_POLICY", policy);

        KeyStore ksTwinFirst = KeyStore.getInstance(tf.keyStoreType);
        ksTwinFirst.load(null, WolfSSLTestFactory.jksPass);
        ksTwinFirst.setCertificateEntry("a_twin", reissuedTwin);
        ksTwinFirst.setCertificateEntry("z_distrusted", distrustedRoot);
        WolfSSLTrustX509 tmTwinFirst = newTrustManager(ksTwinFirst, engine);

        KeyStore ksDistrustedFirst = KeyStore.getInstance(tf.keyStoreType);
        ksDistrustedFirst.load(null, WolfSSLTestFactory.jksPass);
        ksDistrustedFirst.setCertificateEntry("a_distrusted", distrustedRoot);
        ksDistrustedFirst.setCertificateEntry("z_twin", reissuedTwin);
        WolfSSLTrustX509 tmDistrustedFirst =
            newTrustManager(ksDistrustedFirst, engine);

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_TWIN_POLICY");
                X509Certificate[] chain = new X509Certificate[] { leaf };

                /* Both alias orders must reject */
                assertBothPathsVerdict(
                    tmTwinFirst, chain, false, "TEST_TWIN_POLICY");
                assertBothPathsVerdict(
                    tmDistrustedFirst, chain, false, "TEST_TWIN_POLICY");
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    /**
     * Create an in-memory KeyStore that holds any type of Certificate.
     */
    private static KeyStore newKeyStore(
        final Map<String, Certificate> entries) throws Exception {

        KeyStoreSpi spi = new KeyStoreSpi() {
            @Override
            public Key engineGetKey(String alias, char[] password) {
                return null;
            }
            @Override
            public Certificate[] engineGetCertificateChain(String alias) {
                return null;
            }
            @Override
            public Certificate engineGetCertificate(String alias) {
                return entries.get(alias);
            }
            @Override
            public Date engineGetCreationDate(String alias) {
                return new Date(0L);
            }
            @Override
            public void engineSetKeyEntry(String alias, Key key,
                char[] password, Certificate[] chain) { }
            @Override
            public void engineSetKeyEntry(String alias, byte[] key,
                Certificate[] chain) { }
            @Override
            public void engineSetCertificateEntry(String alias,
                Certificate cert) {
                entries.put(alias, cert);
            }
            @Override
            public void engineDeleteEntry(String alias) {
                entries.remove(alias);
            }
            @Override
            public Enumeration<String> engineAliases() {
                return Collections.enumeration(entries.keySet());
            }
            @Override
            public boolean engineContainsAlias(String alias) {
                return entries.containsKey(alias);
            }
            @Override
            public int engineSize() {
                return entries.size();
            }
            @Override
            public boolean engineIsKeyEntry(String alias) {
                return false;
            }
            @Override
            public boolean engineIsCertificateEntry(String alias) {
                return entries.containsKey(alias);
            }
            @Override
            public String engineGetCertificateAlias(Certificate cert) {
                for (Map.Entry<String, Certificate> e : entries.entrySet()) {
                    if (e.getValue().equals(cert)) {
                        return e.getKey();
                    }
                }
                return null;
            }
            @Override
            public void engineStore(OutputStream stream, char[] password) { }
            @Override
            public void engineLoad(InputStream stream, char[] password) { }
        };

        KeyStore ks = new KeyStore(spi, null, "TEST") { };
        ks.load(null, null);

        return ks;
    }

    @Test
    public void testUnfingerprintableCertInKeyStore() throws Exception {

        KeyStore.PrivateKeyEntry rdEntry = tf.generateCert(
            "Unfp Distrust Root", true, null, "keyCertSign,cRLSign");
        KeyStore.PrivateKeyEntry leafEntry = tf.generateCert(
            "unfp.example.com", false, rdEntry,
            "digitalSignature,keyEncipherment");

        X509Certificate rdCert = (X509Certificate) rdEntry.getCertificate();
        X509Certificate leafCert =
            (X509Certificate) leafEntry.getCertificate();
        StubX509Cert badCa = new StubX509Cert(
            null, utcDate(2015, 1, 1, 0, 0, 0, 0),
            "CN=Unencodable CA", true, 0);

        Map<String, Certificate> entries =
            new LinkedHashMap<String, Certificate>();
        entries.put("badca", badCa);
        entries.put("rd", rdCert);

        KeyStore customKs = newKeyStore(entries);

        Object policy = newPolicy(
            "TEST_UNFP_POLICY",
            Collections.singleton(fingerprint(rdCert)),
            leafCert.getNotBefore().getTime(),
            "2020-01-01",
            null, 0L, null);
        WolfSSLTrustX509 tm = newTrustManager(
            customKs, newPolicyEngine("TEST_UNFP_POLICY", policy));

        synchronized (WolfSSLTestFactory.jdkCaDistrustPoliciesLock) {
            String orig = Security.getProperty(PROP_NAME);
            try {
                Security.setProperty(PROP_NAME, "TEST_UNFP_POLICY");
                try {
                    invokeCheckServerCADistrust(tm,
                        new X509Certificate[] { leafCert });
                    fail("Expected TEST_UNFP_POLICY rejection");
                } catch (CertificateException expected) {
                    assertTrue("Unexpected message: " + expected.getMessage(),
                        expected.getMessage().contains("TEST_UNFP_POLICY"));
                }
            } finally {
                restoreSecurityProperty(orig);
            }
        }
    }

    /**
     * Verify that KeyStore entries other than X.509 certs are skipped.
     */
    @Test
    public void testNonX509CertInKeyStore() throws Exception {

        KeyStore.PrivateKeyEntry rootEntry = tf.generateCert(
            "Non-X509 Test Root", true, null, "keyCertSign,cRLSign");
        KeyStore.PrivateKeyEntry leafEntry = tf.generateCert(
            "nonx509.example.com", false, rootEntry,
            "digitalSignature,keyEncipherment");

        Certificate other = new Certificate("OTHER") {
            private static final long serialVersionUID = 1L;

            @Override public byte[] getEncoded() { return new byte[0]; }
            @Override public void verify(PublicKey key) { }
            @Override public void verify(PublicKey key, String provider) { }
            @Override public String toString() { return "OTHER"; }
            @Override public PublicKey getPublicKey() { return null; }
        };

        Map<String, Certificate> entries =
            new LinkedHashMap<String, Certificate>();
        entries.put("other", other);
        entries.put("root", rootEntry.getCertificate());

        WolfSSLTrustX509 tm = newTrustManager(
            newKeyStore(entries), getDefaultPolicyEngine());

        assertEquals(1, tm.getAcceptedIssuers().length);
        tm.checkServerTrusted(new X509Certificate[] {
            (X509Certificate) leafEntry.getCertificate() }, "RSA");
    }
}
