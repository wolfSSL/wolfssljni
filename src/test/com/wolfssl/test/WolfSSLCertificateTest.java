/* WolfSSLCertificate.java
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

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.Locale;
import java.time.Instant;
import java.time.Duration;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.io.ByteArrayInputStream;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.InvalidKeySpecException;
import java.security.interfaces.RSAPrivateKey;
import java.security.KeyPairGenerator;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.PrivateKey;
import java.security.NoSuchAlgorithmException;

import java.util.Collection;
import java.util.List;

import org.junit.Assume;
import org.junit.AssumptionViolatedException;
import org.junit.Rule;
import org.junit.Test;
import org.junit.BeforeClass;
import org.junit.rules.TestRule;
import static org.junit.Assert.*;

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLX509Name;
import com.wolfssl.WolfSSLCertificate;
import com.wolfssl.WolfSSLCertManager;
import com.wolfssl.WolfSSLAltName;
import com.wolfssl.WolfSSLException;
import com.wolfssl.WolfSSLJNIException;

/**
 *
 * @author wolfSSL
 */
public class WolfSSLCertificateTest {
    public final static int TEST_FAIL    = -1;
    public final static int TEST_SUCCESS =  0;

    public static String cliCertDer = "examples/certs/client-cert.der";
    public static String cliCertPem = "examples/certs/client-cert.pem";
    public static String cliKeyDer = "examples/certs/client-key.der";
    public static String cliKeyPubDer = "examples/certs/client-keyPub.der";
    public static String caCertPem = "examples/certs/ca-cert.pem";
    public static String caKeyDer = "examples/certs/ca-key.der";
    public static String caKeyPkcs8Der = "examples/certs/ca-keyPkcs8.der";
    public static String serverCertPem = "examples/certs/server-cert.pem";
    public static String external = "examples/certs/ca-google-root.der";
    public static String sanTestDir = "examples/certs/san-test";
    public static String crlDpCertPem = "examples/certs/test/crl-dp-cert.pem";
    public static String ekuAnyMixedCertPem =
        "examples/certs/test/eku-any-mixed-cert.pem";
    public static String ekuUnknownCertPem =
        "examples/certs/test/eku-unknown-cert.pem";
    public static String ekuUnknownMixedCertPem =
        "examples/certs/test/eku-unknown-mixed-cert.pem";
    public static String ekuLargeArcCertPem =
        "examples/certs/test/eku-large-arc-cert.pem";
    public static String ekuBadOidCertPem =
        "examples/certs/test/eku-bad-oid-cert.pem";
    public static String kuBit9CertPem =
        "examples/certs/test/ku-bit9-cert.pem";
    public static String kuBit15CertPem =
        "examples/certs/test/ku-bit15-cert.pem";
    public static String kuBit10Bit12CertPem =
        "examples/certs/test/ku-bit10-bit12-cert.pem";
    public static String sanTestUpnCert = null;
    public static String sanTestAllTypesCert = null;
    public static String sanTestAllTypesDer = null;
    public static String sanTestDnsIpCert = null;
    public static String sanTestDnsIpDer = null;
    public static String sanTestEmailUriCert = null;
    public static String sanTestDirNameRidCert = null;
    public static String sanTestCaCert = null;
    public static String aiaMultiCertPem =
        "examples/certs/aia/multi-aia-cert.pem";
    public static String aiaOverflowCertPem =
        "examples/certs/aia/overflow-aia-cert.pem";
    public static String bogusFile = "/dev/null";
    private WolfSSLCertificate cert;

    private interface ThrowingRunnable {
        void run() throws WolfSSLException, WolfSSLJNIException, IOException;
    }

    private boolean isNotCompiledIn(WolfSSLException e) {
        String msg = e.getMessage();
        if (msg == null) {
            return false;
        }
        return msg.contains(Integer.toString(WolfSSL.NOT_COMPILED_IN)) ||
               msg.contains("NOT_COMPILED_IN");
    }

    private void runOrAllowNotCompiled(ThrowingRunnable r)
        throws WolfSSLException, WolfSSLJNIException, IOException {

        try {
            r.run();
        } catch (WolfSSLException e) {
            if (isNotCompiledIn(e)) {
                return;
            }
            throw e;
        }
    }

    @Rule
    public TestRule testWatcher = TimedTestWatcher.create();

    /* WolfSSL() sets the NID values these tests use */
    private static WolfSSL sslLib = null;

    @BeforeClass
    public static void setCertPaths() throws WolfSSLException {

        System.out.println("WolfSSLCertificate Class");

        try {
            WolfSSL.loadLibrary();
        } catch (UnsatisfiedLinkError ule) {
            fail("failed to load native JNI library");
        }
        sslLib = new WolfSSL();

        cliCertDer = WolfSSLTestCommon.getPath(cliCertDer);
        cliCertPem = WolfSSLTestCommon.getPath(cliCertPem);
        cliKeyDer = WolfSSLTestCommon.getPath(cliKeyDer);
        cliKeyPubDer = WolfSSLTestCommon.getPath(cliKeyPubDer);
        caCertPem = WolfSSLTestCommon.getPath(caCertPem);
        caKeyDer = WolfSSLTestCommon.getPath(caKeyDer);
        caKeyPkcs8Der = WolfSSLTestCommon.getPath(caKeyPkcs8Der);
        serverCertPem = WolfSSLTestCommon.getPath(serverCertPem);
        external   = WolfSSLTestCommon.getPath(external);
        sanTestDir = WolfSSLTestCommon.getPath(sanTestDir);
        crlDpCertPem = WolfSSLTestCommon.getPath(crlDpCertPem);
        ekuAnyMixedCertPem = WolfSSLTestCommon.getPath(ekuAnyMixedCertPem);
        ekuUnknownCertPem = WolfSSLTestCommon.getPath(ekuUnknownCertPem);
        ekuUnknownMixedCertPem =
            WolfSSLTestCommon.getPath(ekuUnknownMixedCertPem);
        ekuLargeArcCertPem = WolfSSLTestCommon.getPath(ekuLargeArcCertPem);
        ekuBadOidCertPem = WolfSSLTestCommon.getPath(ekuBadOidCertPem);
        kuBit9CertPem = WolfSSLTestCommon.getPath(kuBit9CertPem);
        kuBit15CertPem = WolfSSLTestCommon.getPath(kuBit15CertPem);
        kuBit10Bit12CertPem = WolfSSLTestCommon.getPath(kuBit10Bit12CertPem);
        sanTestUpnCert = sanTestDir + "/san-test-othername-upn.pem";
        sanTestAllTypesCert = sanTestDir + "/san-test-all-types.pem";
        sanTestAllTypesDer = sanTestDir + "/san-test-all-types.der";
        sanTestDnsIpCert = sanTestDir + "/san-test-dns-ip.pem";
        sanTestDnsIpDer = sanTestDir + "/san-test-dns-ip.der";
        sanTestEmailUriCert = sanTestDir + "/san-test-email-uri.pem";
        sanTestDirNameRidCert = sanTestDir + "/san-test-dirname-rid.pem";
        sanTestCaCert = sanTestDir + "/san-test-ca-cert.pem";
        aiaMultiCertPem = WolfSSLTestCommon.getPath(aiaMultiCertPem);
        aiaOverflowCertPem = WolfSSLTestCommon.getPath(aiaOverflowCertPem);
    }


    @Test
    public void testCertFromDerArray() throws WolfSSLException {
        test_WolfSSLCertificate_new_derArray();
        test_runCertTestsAfterConstructor();
    }

    @Test
    public void testCertFromPemArray() throws WolfSSLException {
        test_WolfSSLCertificate_new_pemArray();
        test_runCertTestsAfterConstructor();
    }

    @Test
    public void testCertFromDerFile() throws WolfSSLException {
        Assume.assumeTrue(WolfSSL.FileSystemEnabled());
        test_WolfSSLCertificate_new_derFile();
        test_runCertTestsAfterConstructor();
    }

    @Test
    public void testCertFromPemFile() throws WolfSSLException {
        Assume.assumeTrue(WolfSSL.FileSystemEnabled());
        test_WolfSSLCertificate_new_pemFile();
        test_runCertTestsAfterConstructor();
    }

    public void test_runCertTestsAfterConstructor() {
        test_getSerial();
        test_notBefore();
        test_notAfter();
        test_getVersion();
        test_getSignature();
        test_isCA();
        test_getIssuer();
        test_getSubject();
        test_getPubkey();
        test_getPubkeyType();
        test_getPathLen();
        test_getSignatureType();
        test_verify();
        test_getSignatureOID();
        if (WolfSSL.getLibVersionHex() > 0x05006003) {
            /* Key Usage and Extended Key Usage only work with wolfSSL
             * later than 5.6.3 */
            test_getKeyUsage();
            test_getExtendedKeyUsage();
        }
        test_getExtensionSet();
        test_toString();
        test_free();
    }


    public void test_WolfSSLCertificate_new_derArray() {
        File f = new File(cliCertDer);
        byte[] der = null;

        try {
            InputStream stream = new FileInputStream(f);
            der = new byte[(int) f.length()];
            stream.read(der, 0, der.length);
            stream.close();
        } catch (IOException ex) {
            fail("Unable to read file " + cliCertDer);
        }

        try {
            this.cert = new WolfSSLCertificate(der);
        } catch (WolfSSLException ex) {
            fail("Unable to initialize class");
        }
    }


    public void test_WolfSSLCertificate_new_derFile() {
        try {
            this.cert = new WolfSSLCertificate(cliCertDer,
                                WolfSSL.SSL_FILETYPE_ASN1);
        } catch (WolfSSLException ex) {
            fail("Unable to initialize class");
        }
    }


    public void test_WolfSSLCertificate_new_pemArray() {
        File f = new File(cliCertPem);
        byte[] pem = null;

        try {
            InputStream stream = new FileInputStream(f);
            pem = new byte[(int) f.length()];
            stream.read(pem, 0, pem.length);
            stream.close();
        } catch (IOException ex) {
            fail("Unable to read file " + cliCertPem);
        }

        try {
            this.cert = new WolfSSLCertificate(pem, WolfSSL.SSL_FILETYPE_PEM);
        } catch (WolfSSLException ex) {
            fail("Unable to initialize class");
        }
    }


    public void test_WolfSSLCertificate_new_pemFile() {
        try {
            this.cert = new WolfSSLCertificate(cliCertPem,
                                WolfSSL.SSL_FILETYPE_PEM);
        } catch (WolfSSLException ex) {
            fail("Unable to initialize class");
        }
    }

    private byte[] fileToByteArray(String filePath)
        throws IOException {
        File f = new File(filePath);
        byte[] fBytes = null;

        InputStream stream = new FileInputStream(f);
        fBytes = new byte[(int) f.length()];
        stream.read(fBytes, 0, fBytes.length);
        stream.close();

        return fBytes;
    }

    /* getX509Certificate() must surface errors, not return null: a valid
     * cert converts, and an unavailable DER raises CertificateException. */
    @Test
    public void test_getX509Certificate()
        throws WolfSSLException, CertificateException, IOException,
               WolfSSLJNIException {

        byte[] der = fileToByteArray(cliCertDer);

        WolfSSLCertificate valid = new WolfSSLCertificate(der);
        try {
            assertNotNull(valid.getX509Certificate());
        }
        finally {
            valid.free();
        }

        WolfSSLCertificate noDer = new WolfSSLCertificate(der) {
            @Override
            public byte[] getDer() {
                return null;
            }
        };
        try {
            noDer.getX509Certificate();
            fail("expected CertificateException when DER unavailable");
        }
        catch (CertificateException e) {
            /* expected */
        }
        finally {
            noDer.free();
        }
    }


    public void test_getSerial() {
        byte[] expected = new byte[] {
            (byte)0x75, (byte)0x90, (byte)0x2e, (byte)0xa0, (byte)0xc3,
            (byte)0xe1, (byte)0x96, (byte)0xe1, (byte)0x92, (byte)0x48,
            (byte)0xb7, (byte)0xa5, (byte)0xc5, (byte)0x83, (byte)0xa1,
            (byte)0xc9, (byte)0xa7, (byte)0x3e, (byte)0xe9, (byte)0x5f
        };
        byte[] serial;
        int i;
        BigInteger bigi = cert.getSerial();

        serial = bigi.toByteArray();
        for (i = 0; i < serial.length && i < expected.length; i++) {
            if (serial[i] != expected[i]) {
                fail("Unexpected serial number");
            }
        }
    }

    @SuppressWarnings("deprecation")
    public void test_notBefore() {
        Date date = cert.notBefore();
        Date expected = new Date("Jun 11 21:44:27 2026 GMT");
        if (date.compareTo(expected) != 0) {
            fail("Unexpected not before date");
        }
    }


    @SuppressWarnings("deprecation")
    public void test_notAfter() {
        Date date = cert.notAfter();
        Date expected = new Date("Mar  7 21:44:27 2029 GMT");
        if (date.compareTo(expected) != 0) {
            fail("Unexpected not after date");
        }
    }

    public void test_getVersion() {
        int version = cert.getVersion();

        if (version != 3) {
            fail("Unexpected version number");
        }
    }

    public void test_getSignature() {
        byte[] sig = cert.getSignature();
        byte[] expected = new byte[] {
            (byte)0x4f, (byte)0x7c, (byte)0x37, (byte)0xd9, (byte)0xbf,
            (byte)0xb6, (byte)0xb7, (byte)0x18, (byte)0x12, (byte)0x2e,
            (byte)0xfb, (byte)0x6b, (byte)0xa8, (byte)0x0c, (byte)0x9e,
            (byte)0x24, (byte)0x03, (byte)0xf1, (byte)0xc3, (byte)0x7e,
            (byte)0xa0, (byte)0xc0, (byte)0x33, (byte)0xda, (byte)0x13,
            (byte)0x83, (byte)0xee, (byte)0xa3, (byte)0x52, (byte)0x11,
            (byte)0x0d, (byte)0x66, (byte)0x0c, (byte)0x20, (byte)0x1b,
            (byte)0x9d, (byte)0x89, (byte)0x91, (byte)0x0f, (byte)0x1c,
            (byte)0xa6, (byte)0xe0, (byte)0x16, (byte)0xe7, (byte)0xf7,
            (byte)0xd3, (byte)0xc5, (byte)0xd7, (byte)0xd7, (byte)0x11,
            (byte)0x31, (byte)0xc5, (byte)0x17, (byte)0x90, (byte)0x0f,
            (byte)0x12, (byte)0x96, (byte)0x95, (byte)0xdc, (byte)0xc5,
            (byte)0xca, (byte)0x6c, (byte)0x33, (byte)0xfa, (byte)0x35,
            (byte)0xf0, (byte)0xdf, (byte)0x3b, (byte)0x0b, (byte)0xb4,
            (byte)0x10, (byte)0x86, (byte)0x31, (byte)0xe6, (byte)0xa5,
            (byte)0x11, (byte)0x90, (byte)0xc2, (byte)0xd1, (byte)0x95,
            (byte)0xf2, (byte)0x3f, (byte)0x86, (byte)0xfa, (byte)0x29,
            (byte)0x9e, (byte)0xd1, (byte)0x6c, (byte)0xc0, (byte)0x1f,
            (byte)0x97, (byte)0x76, (byte)0x13, (byte)0xe4, (byte)0xb0,
            (byte)0x26, (byte)0x65, (byte)0x9c, (byte)0xd6, (byte)0x3e,
            (byte)0x43, (byte)0xd2, (byte)0x2e, (byte)0xaa, (byte)0x0c,
            (byte)0x14, (byte)0x95, (byte)0xaa, (byte)0x8e, (byte)0x65,
            (byte)0xd5, (byte)0xf5, (byte)0x61, (byte)0x1c, (byte)0xd6,
            (byte)0xa3, (byte)0xc0, (byte)0x4c, (byte)0x2c, (byte)0x90,
            (byte)0x49, (byte)0xab, (byte)0xeb, (byte)0x3c, (byte)0x13,
            (byte)0x5f, (byte)0x85, (byte)0x8c, (byte)0xf8, (byte)0x22,
            (byte)0x20, (byte)0xa9, (byte)0x3a, (byte)0x94, (byte)0xea,
            (byte)0xfb, (byte)0xfd, (byte)0x40, (byte)0xa4, (byte)0x88,
            (byte)0x20, (byte)0x06, (byte)0x31, (byte)0xe3, (byte)0xee,
            (byte)0x6e, (byte)0xc8, (byte)0x6d, (byte)0x77, (byte)0xad,
            (byte)0xf6, (byte)0xc4, (byte)0x1e, (byte)0xd8, (byte)0x7a,
            (byte)0x8e, (byte)0xa4, (byte)0x64, (byte)0x1a, (byte)0x73,
            (byte)0x6c, (byte)0xe6, (byte)0x7d, (byte)0x79, (byte)0xd9,
            (byte)0x1e, (byte)0x44, (byte)0x18, (byte)0xd1, (byte)0x31,
            (byte)0xb0, (byte)0x97, (byte)0x85, (byte)0xe9, (byte)0xc9,
            (byte)0xf0, (byte)0x8e, (byte)0xdf, (byte)0x0e, (byte)0xf8,
            (byte)0x78, (byte)0xec, (byte)0x48, (byte)0x9c, (byte)0x70,
            (byte)0xc8, (byte)0x12, (byte)0x38, (byte)0xf0, (byte)0x04,
            (byte)0x4f, (byte)0x3e, (byte)0xad, (byte)0xbd, (byte)0x90,
            (byte)0xdd, (byte)0xd8, (byte)0x5d, (byte)0x66, (byte)0x67,
            (byte)0xb3, (byte)0xe9, (byte)0xa7, (byte)0x6b, (byte)0x79,
            (byte)0xab, (byte)0x9c, (byte)0x04, (byte)0x79, (byte)0x91,
            (byte)0xe0, (byte)0xe6, (byte)0x36, (byte)0xe5, (byte)0x1f,
            (byte)0x82, (byte)0x81, (byte)0x4c, (byte)0x20, (byte)0x71,
            (byte)0xea, (byte)0x09, (byte)0x83, (byte)0x9f, (byte)0xce,
            (byte)0xa7, (byte)0x42, (byte)0x74, (byte)0x00, (byte)0xc2,
            (byte)0x15, (byte)0x77, (byte)0x8a, (byte)0xa2, (byte)0xc6,
            (byte)0x91, (byte)0x47, (byte)0x94, (byte)0x01, (byte)0x2d,
            (byte)0x0d, (byte)0xd7, (byte)0xde, (byte)0x78, (byte)0x5f,
            (byte)0xd4, (byte)0x2a, (byte)0x43, (byte)0xf4, (byte)0xfc,
            (byte)0x79, (byte)0x53, (byte)0x6d, (byte)0xc4, (byte)0x61,
            (byte)0x8f
        };
        int i;
        for (i = 0; i < sig.length && i < expected.length; i++) {
            if (sig[i] != expected[i]) {
                fail("Unexpected signature");
            }
        }
    }

    public void test_isCA() {
        if (this.cert.isCA() != 1) {
            fail("Expected isCA to be set");
        }
    }

    public void test_getSubject() {
        String expected = "/C=US/ST=Montana/L=Bozeman/O=wolfSSL_2048" +
            "/OU=Programming-2048/CN=www.wolfssl.com" +
            "/emailAddress=facts@wolfssl.com";

        if (!cert.getSubject().equals(expected)) {
            fail("Unexpected subject");
        }
    }

    public void test_getIssuer() {
        String expected = "/C=US/ST=Montana/L=Bozeman/O=wolfSSL_2048" +
            "/OU=Programming-2048/CN=www.wolfssl.com" +
            "/emailAddress=facts@wolfssl.com";

        if (!cert.getIssuer().equals(expected)) {
            fail("Unexpected issuer");
        }
    }

    public void test_getPubkey() {
        byte[] expected = new byte[] {
            (byte)0x30, (byte)0x82, (byte)0x01, (byte)0x22,
            (byte)0x30, (byte)0x0D, (byte)0x06, (byte)0x09,
            (byte)0x2A, (byte)0x86, (byte)0x48, (byte)0x86,
            (byte)0xF7, (byte)0x0D, (byte)0x01, (byte)0x01,
            (byte)0x01, (byte)0x05, (byte)0x00, (byte)0x03,
            (byte)0x82, (byte)0x01, (byte)0x0F, (byte)0x00,
            (byte)0x30, (byte)0x82, (byte)0x01, (byte)0x0A,
            (byte)0x02, (byte)0x82, (byte)0x01, (byte)0x01,
            (byte)0x00, (byte)0xC3, (byte)0x03, (byte)0xD1,
            (byte)0x2B, (byte)0xFE, (byte)0x39, (byte)0xA4,
            (byte)0x32, (byte)0x45, (byte)0x3B, (byte)0x53,
            (byte)0xC8, (byte)0x84, (byte)0x2B, (byte)0x2A,
            (byte)0x7C, (byte)0x74, (byte)0x9A, (byte)0xBD,
            (byte)0xAA, (byte)0x2A, (byte)0x52, (byte)0x07,
            (byte)0x47, (byte)0xD6, (byte)0xA6, (byte)0x36,
            (byte)0xB2, (byte)0x07, (byte)0x32, (byte)0x8E,
            (byte)0xD0, (byte)0xBA, (byte)0x69, (byte)0x7B,
            (byte)0xC6, (byte)0xC3, (byte)0x44, (byte)0x9E,
            (byte)0xD4, (byte)0x81, (byte)0x48, (byte)0xFD,
            (byte)0x2D, (byte)0x68, (byte)0xA2, (byte)0x8B,
            (byte)0x67, (byte)0xBB, (byte)0xA1, (byte)0x75,
            (byte)0xC8, (byte)0x36, (byte)0x2C, (byte)0x4A,
            (byte)0xD2, (byte)0x1B, (byte)0xF7, (byte)0x8B,
            (byte)0xBA, (byte)0xCF, (byte)0x0D, (byte)0xF9,
            (byte)0xEF, (byte)0xEC, (byte)0xF1, (byte)0x81,
            (byte)0x1E, (byte)0x7B, (byte)0x9B, (byte)0x03,
            (byte)0x47, (byte)0x9A, (byte)0xBF, (byte)0x65,
            (byte)0xCC, (byte)0x7F, (byte)0x65, (byte)0x24,
            (byte)0x69, (byte)0xA6, (byte)0xE8, (byte)0x14,
            (byte)0x89, (byte)0x5B, (byte)0xE4, (byte)0x34,
            (byte)0xF7, (byte)0xC5, (byte)0xB0, (byte)0x14,
            (byte)0x93, (byte)0xF5, (byte)0x67, (byte)0x7B,
            (byte)0x3A, (byte)0x7A, (byte)0x78, (byte)0xE1,
            (byte)0x01, (byte)0x56, (byte)0x56, (byte)0x91,
            (byte)0xA6, (byte)0x13, (byte)0x42, (byte)0x8D,
            (byte)0xD2, (byte)0x3C, (byte)0x40, (byte)0x9C,
            (byte)0x4C, (byte)0xEF, (byte)0xD1, (byte)0x86,
            (byte)0xDF, (byte)0x37, (byte)0x51, (byte)0x1B,
            (byte)0x0C, (byte)0xA1, (byte)0x3B, (byte)0xF5,
            (byte)0xF1, (byte)0xA3, (byte)0x4A, (byte)0x35,
            (byte)0xE4, (byte)0xE1, (byte)0xCE, (byte)0x96,
            (byte)0xDF, (byte)0x1B, (byte)0x7E, (byte)0xBF,
            (byte)0x4E, (byte)0x97, (byte)0xD0, (byte)0x10,
            (byte)0xE8, (byte)0xA8, (byte)0x08, (byte)0x30,
            (byte)0x81, (byte)0xAF, (byte)0x20, (byte)0x0B,
            (byte)0x43, (byte)0x14, (byte)0xC5, (byte)0x74,
            (byte)0x67, (byte)0xB4, (byte)0x32, (byte)0x82,
            (byte)0x6F, (byte)0x8D, (byte)0x86, (byte)0xC2,
            (byte)0x88, (byte)0x40, (byte)0x99, (byte)0x36,
            (byte)0x83, (byte)0xBA, (byte)0x1E, (byte)0x40,
            (byte)0x72, (byte)0x22, (byte)0x17, (byte)0xD7,
            (byte)0x52, (byte)0x65, (byte)0x24, (byte)0x73,
            (byte)0xB0, (byte)0xCE, (byte)0xEF, (byte)0x19,
            (byte)0xCD, (byte)0xAE, (byte)0xFF, (byte)0x78,
            (byte)0x6C, (byte)0x7B, (byte)0xC0, (byte)0x12,
            (byte)0x03, (byte)0xD4, (byte)0x4E, (byte)0x72,
            (byte)0x0D, (byte)0x50, (byte)0x6D, (byte)0x3B,
            (byte)0xA3, (byte)0x3B, (byte)0xA3, (byte)0x99,
            (byte)0x5E, (byte)0x9D, (byte)0xC8, (byte)0xD9,
            (byte)0x0C, (byte)0x85, (byte)0xB3, (byte)0xD9,
            (byte)0x8A, (byte)0xD9, (byte)0x54, (byte)0x26,
            (byte)0xDB, (byte)0x6D, (byte)0xFA, (byte)0xAC,
            (byte)0xBB, (byte)0xFF, (byte)0x25, (byte)0x4C,
            (byte)0xC4, (byte)0xD1, (byte)0x79, (byte)0xF4,
            (byte)0x71, (byte)0xD3, (byte)0x86, (byte)0x40,
            (byte)0x18, (byte)0x13, (byte)0xB0, (byte)0x63,
            (byte)0xB5, (byte)0x72, (byte)0x4E, (byte)0x30,
            (byte)0xC4, (byte)0x97
        };
        int i;
        byte[] pub;

        pub = cert.getPubkey();
        for (i = 0; i < pub.length && i < expected.length; i++) {
            if (pub[i] != expected[i]) {
                fail("Unexpected public key value");
            }
        }
    }

    public void test_getPubkeyType() {
        String expected = "RSA";
        if (!expected.equals(this.cert.getPubkeyType())) {
            fail("Unexpected public key type value");
        }
    }

    public void test_getPathLen() {
        int expected = -1;
        if (this.cert.getPathLen() != expected) {
            fail("Unexpected path length value");
        }
    }

    public void test_getSignatureType() {
        String expected = "SHA256withRSA";
        if (!expected.equals(this.cert.getSignatureType())) {
            fail("Unexpected signature type");
        }
    }

    public void test_verify() {
        byte[] pubkey;

        pubkey = this.cert.getPubkey();
        if (pubkey == null) {
            fail("Could not get public key");
            return;
        }

        if (this.cert.verify(pubkey, pubkey.length) != true) {
            fail("Verify signature failed");
        }
    }

    public void test_getSignatureOID() {
        /* make sure is sha256WithRSAEncryption OID */
        if (!this.cert.getSignatureOID().equals("1.2.840.113549.1.1.11")) {
            fail("Could not get public key");
        }
    }

    public void test_getKeyUsage() {
        WolfSSLCertificate ext;
        boolean[] expected = {
            true, false, false, false, false, true, true, false, false
        };

        if (this.cert.getKeyUsage() != null) {
            fail("Found key usage extension when not expecting any");
        }

        /* test with certificate that has key usage extension */
        try {
            int i;
            boolean[] kuse;

            if (WolfSSL.FileSystemEnabled() == true) {
                ext = new WolfSSLCertificate(external);
            } else {
                ext = new WolfSSLCertificate(fileToByteArray(external),
                                             WolfSSL.SSL_FILETYPE_ASN1);
            }

            kuse = ext.getKeyUsage();
            if (kuse == null) {
                fail("Did not find key usage extension");
                return;
            }

            for (i = 0; i < kuse.length; i++) {
                if (kuse[i] != expected[i]) {
                    fail("Found wrong key usage extension");
                }
            }
            ext.free();
        } catch (Exception ex) {
            fail("Error loading external certificate");
        }
    }

    @Test
    public void test_getKeyUsageUndefinedBits() throws WolfSSLException {

        boolean[] expected;
        WolfSSLCertificate cert;

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        /* digitalSignature and bit 9 */
        expected = new boolean[10];
        expected[0] = true;
        expected[9] = true;
        cert = new WolfSSLCertificate(kuBit9CertPem, WolfSSL.SSL_FILETYPE_PEM);
        try {
            assertArrayEquals(expected, cert.getKeyUsage());
        } finally {
            cert.free();
        }

        /* digitalSignature and bit 15 */
        expected = new boolean[16];
        expected[0] = true;
        expected[15] = true;
        cert = new WolfSSLCertificate(
            kuBit15CertPem, WolfSSL.SSL_FILETYPE_PEM);
        try {
            assertArrayEquals(expected, cert.getKeyUsage());
        } finally {
            cert.free();
        }

        /* Bits 10 and 12 only */
        expected = new boolean[13];
        expected[10] = true;
        expected[12] = true;
        cert = new WolfSSLCertificate(
            kuBit10Bit12CertPem, WolfSSL.SSL_FILETYPE_PEM);
        try {
            assertArrayEquals(expected, cert.getKeyUsage());
        } finally {
            cert.free();
        }
    }

    public void test_getExtendedKeyUsage() {
        int i;
        String[] eku;
        String[] expected = {
            "1.3.6.1.5.5.7.3.1",  /* TLS Web Server Authentication */
            "1.3.6.1.5.5.7.3.2"   /* TLS Web Client Authentication */
        };

        /* Client cert has Extended Key Usage extension with serverAuth
         * and clientAuth */
        eku = this.cert.getExtendedKeyUsage();
        if (eku == null) {
            fail("getExtendedKeyUsage() returned null for client cert");
        }

        if (eku.length != expected.length) {
            fail("Expected " + expected.length + " EKU OIDs, got: " +
                 eku.length);
        }

        /* Verify expected OIDs are present */
        for (i = 0; i < expected.length; i++) {
            boolean found = false;
            for (String oid : eku) {
                if (oid.equals(expected[i])) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                fail("Missing expected OID: " + expected[i]);
            }
        }

        /* Verify all OIDs are properly formatted */
        for (i = 0; i < eku.length; i++) {
            if (eku[i] == null || eku[i].isEmpty()) {
                fail("Extended key usage OID is null or empty");
            }
            if (!eku[i].matches("^[0-9]+(\\.[0-9]+)*$")) {
                fail("Invalid OID format: " + eku[i]);
            }
        }
    }

    /* Generate a self-signed cert with the given EKU value string,
     * return its DER encoding. */
    private byte[] genEkuTestCertDer(String ekuValues)
        throws WolfSSLException, WolfSSLJNIException, IOException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        WolfSSLX509Name name = null;

        try {
            Instant now = Instant.now();
            x509.setNotBefore(Date.from(now));
            x509.setNotAfter(Date.from(now.plus(Duration.ofDays(365))));
            x509.setSerialNumber(BigInteger.valueOf(1124));

            name = new WolfSSLX509Name();
            name.setCommonName("eku test");
            x509.setSubjectName(name);

            x509.setPublicKey(cliKeyPubDer, WolfSSL.RSAk,
                WolfSSL.SSL_FILETYPE_ASN1);

            x509.addExtension(WolfSSL.NID_ext_key_usage, ekuValues, false);

            x509.signCert(cliKeyDer, WolfSSL.RSAk,
                WolfSSL.SSL_FILETYPE_ASN1, "SHA256");

            return x509.getDer();

        } finally {
            if (name != null) {
                name.free();
            }
            x509.free();
        }
    }

    @Test
    public void test_getExtendedKeyUsageAnyOnly()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());
        Assume.assumeTrue(WolfSSL.getLibVersionHex() > 0x05006003);

        WolfSSLCertificate cert =
            new WolfSSLCertificate(genEkuTestCertDer("any"));
        try {
            String[] eku = cert.getExtendedKeyUsage();
            assertNotNull("EKU arr should not be null for any only cert", eku);
            assertEquals(1, eku.length);
            assertEquals("2.5.29.37.0", eku[0]);
        } finally {
            cert.free();
        }
    }

    @Test
    public void test_getExtendedKeyUsageMixedWithAny()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        String[] expected = {
            "1.3.6.1.5.5.7.3.1",
            "1.3.6.1.5.5.7.3.2",
            "2.5.29.37.0"
        };

        /* Fixture cert EKU holds anyExtendedKeyUsage plus serverAuth and
         * clientAuth. wolfSSL cert generation cannot produce this mix, the
         * encoder collapses EKU to the any OID alone when any is set. */
        WolfSSLCertificate cert = new WolfSSLCertificate(
            ekuAnyMixedCertPem, WolfSSL.SSL_FILETYPE_PEM);
        try {
            String[] eku = cert.getExtendedKeyUsage();
            assertNotNull("EKU array should not be null for mixed cert", eku);
            assertEquals(expected.length, eku.length);
            for (String exp : expected) {
                boolean found = false;
                for (String oid : eku) {
                    if (oid.equals(exp)) {
                        found = true;
                        break;
                    }
                }
                assertTrue("Missing expected OID: " + exp, found);
            }
        } finally {
            cert.free();
        }
    }

    @Test
    public void test_getExtendedKeyUsageUnknownOnly()
        throws WolfSSLException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());
        Assume.assumeTrue(WolfSSL.getLibVersionHex() > 0x05006003);

        WolfSSLCertificate cert = new WolfSSLCertificate(
            ekuUnknownCertPem, WolfSSL.SSL_FILETYPE_PEM);
        try {
            /* Smartcard logon, document signing */
            assertArrayEquals(new String[] {
                "1.3.6.1.4.1.311.20.2.2", "1.3.6.1.4.1.311.10.3.12" },
                cert.getExtendedKeyUsage());
        } finally {
            cert.free();
        }
    }

    @Test
    public void test_getExtendedKeyUsageUnknownMixed()
        throws WolfSSLException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());
        Assume.assumeTrue(WolfSSL.getLibVersionHex() > 0x05006003);

        WolfSSLCertificate cert = new WolfSSLCertificate(
            ekuUnknownMixedCertPem, WolfSSL.SSL_FILETYPE_PEM);
        try {
            /* serverAuth, smartcard logon, clientAuth, in certificate order */
            assertArrayEquals(new String[] {
                "1.3.6.1.5.5.7.3.1", "1.3.6.1.4.1.311.20.2.2",
                "1.3.6.1.5.5.7.3.2" }, cert.getExtendedKeyUsage());
        } finally {
            cert.free();
        }
    }

    @Test
    public void test_getExtendedKeyUsageReturnsCopy()
        throws WolfSSLException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());
        Assume.assumeTrue(WolfSSL.getLibVersionHex() > 0x05006003);

        WolfSSLCertificate cert = new WolfSSLCertificate(
            ekuUnknownMixedCertPem, WolfSSL.SSL_FILETYPE_PEM);
        try {
            /* Change the first and a cached return */
            cert.getExtendedKeyUsage()[0] = null;
            cert.getExtendedKeyUsage()[0] = null;
            assertEquals("1.3.6.1.5.5.7.3.1",
                cert.getExtendedKeyUsage()[0]);
        } finally {
            cert.free();
        }
    }

    @Test
    public void test_getExtendedKeyUsageLargeArcs()
        throws WolfSSLException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());
        Assume.assumeTrue(WolfSSL.getLibVersionHex() > 0x05006003);

        WolfSSLCertificate cert = new WolfSSLCertificate(
            ekuLargeArcCertPem, WolfSSL.SSL_FILETYPE_PEM);
        try {
            /* 2^32 + 1 arc must not wrap to serverAuth (1.3.6.1.5.5.7.3.1).
             * Last OID has over 32 bytes of content. */
            assertArrayEquals(new String[] {
                "1.3.6.1.5.5.7.3.4294967297",
                "2.25.329800735698586629295641978511506172918",
                "2.999.1",
                "1.3.6.1.4.1.32473.1.2.3.4.5.6.7.8.9." +
                "1.2.3.4.5.6.7.8.9.1.2.3.4.5.6.7.8.9" },
                cert.getExtendedKeyUsage());
        } finally {
            cert.free();
        }
    }

    @Test
    public void test_getExtendedKeyUsageBadOid() throws WolfSSLException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());
        Assume.assumeTrue(WolfSSL.getLibVersionHex() > 0x05006003);

        /* KeyPurposeId with a non-minimal subidentifier */
        WolfSSLCertificate cert = new WolfSSLCertificate(
            ekuBadOidCertPem, WolfSSL.SSL_FILETYPE_PEM);
        try {
            cert.getExtendedKeyUsage();
            fail("Expected IllegalStateException");
        } catch (IllegalStateException e) {
            /* expected */
        } finally {
            cert.free();
        }
    }

    private static String[] decodeOids(byte[] der) throws Exception {
        Method m = WolfSSLCertificate.class.getDeclaredMethod(
            "decodeOids", byte[].class);
        m.setAccessible(true);
        return (String[])m.invoke(null, (Object)der);
    }

    @Test
    public void test_decodeOids() throws Exception {

        /* 1.3 followed by 299 arcs of 1, two octet long form length */
        byte[] longOid = new byte[4 + 300];
        byte[] longSeq = new byte[4 + longOid.length];
        StringBuilder longStr = new StringBuilder("1.3");

        longOid[0] = 0x06;
        longOid[1] = (byte)0x82;
        longOid[2] = 0x01;
        longOid[3] = 0x2C;
        longOid[4] = 0x2B;
        for (int i = 5; i < longOid.length; i++) {
            longOid[i] = 0x01;
            longStr.append(".1");
        }
        longSeq[0] = 0x30;
        longSeq[1] = (byte)0x82;
        longSeq[2] = 0x01;
        longSeq[3] = 0x30;
        System.arraycopy(longOid, 0, longSeq, 4, longOid.length);

        /* First subidentifier boundaries */
        assertArrayEquals(new String[] { "0.39" },
            decodeOids(new byte[] { 0x06, 0x01, 0x27 }));
        assertArrayEquals(new String[] { "1.0" },
            decodeOids(new byte[] { 0x06, 0x01, 0x28 }));
        assertArrayEquals(new String[] { "1.39" },
            decodeOids(new byte[] { 0x06, 0x01, 0x4F }));
        assertArrayEquals(new String[] { "2.0" },
            decodeOids(new byte[] { 0x06, 0x01, 0x50 }));
        assertArrayEquals(new String[] { "2.999" },
            decodeOids(new byte[] { 0x06, 0x02, (byte)0x88, 0x37 }));

        /* extnValue SEQUENCE, and the bare OIDs inside it */
        assertArrayEquals(new String[] { "1.3", "2.0" }, decodeOids(
            new byte[] { 0x30, 0x06, 0x06, 0x01, 0x2B, 0x06, 0x01, 0x50 }));
        assertArrayEquals(new String[] { "1.3", "2.0" }, decodeOids(
            new byte[] { 0x06, 0x01, 0x2B, 0x06, 0x01, 0x50 }));
        assertArrayEquals(new String[] { longStr.toString() },
            decodeOids(longSeq));

        byte[][] bad = {
            /* Empty input, empty SEQUENCE */
            {}, { 0x30, 0x00 },
            /* Wrong tag, nested SEQUENCE, SEQUENCE after an OID */
            { 0x04, 0x01, 0x2B },
            { 0x30, 0x05, 0x30, 0x03, 0x06, 0x01, 0x2B },
            { 0x06, 0x01, 0x2B, 0x30, 0x03, 0x06, 0x01, 0x2B },
            /* SEQUENCE not spanning the input */
            { 0x30, 0x03, 0x06, 0x01, 0x2B, 0x06 },
            /* Truncated header, long form length of 0 and 4 octets,
             * truncated long form length */
            { 0x06 }, { 0x06, (byte)0x80 },
            { 0x06, (byte)0x84, 0x00, 0x00, 0x00, 0x01, 0x2B },
            { 0x06, (byte)0x82, 0x01 },
            /* Non-minimal long form lengths */
            { 0x06, (byte)0x81, 0x01, 0x2B },
            { 0x06, (byte)0x82, 0x00, 0x01, 0x2B },
            /* Zero length, length past end of input */
            { 0x06, 0x00 }, { 0x06, 0x02, 0x2B },
            /* Non-minimal subidentifiers */
            { 0x06, 0x02, (byte)0x80, 0x01 },
            { 0x06, 0x03, 0x2B, (byte)0x80, 0x01 },
            /* Truncated last subidentifier */
            { 0x06, 0x02, 0x2B, (byte)0x81 }
        };
        for (byte[] der : bad) {
            assertNull(Arrays.toString(der), decodeOids(der));
        }
    }

    @Test
    public void test_getExtendedKeyUsageGeneratedCert()
        throws WolfSSLException, WolfSSLJNIException {

        Assume.assumeTrue(WolfSSL.getLibVersionHex() > 0x05006003);

        /* Cert built in memory has no encoded EKU extension */
        WolfSSLCertificate x509 = new WolfSSLCertificate();
        try {
            x509.addExtension(WolfSSL.NID_ext_key_usage,
                "serverAuth,clientAuth,codeSigning,emailProtection," +
                "timeStamping,OCSPSigning", false);
            assertArrayEquals(new String[] {
                "1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2",
                "1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.4",
                "1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.9" },
                x509.getExtendedKeyUsage());
        } finally {
            x509.free();
        }
    }

    @Test
    public void test_getExtendedKeyUsageAfterAddExtension()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        Assume.assumeTrue(WolfSSL.getLibVersionHex() > 0x05006003);

        WolfSSLCertificate x509 = new WolfSSLCertificate(
            Files.readAllBytes(Paths.get(cliCertDer)));
        try {
            assertArrayEquals(new String[] {
                "1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2" },
                x509.getExtendedKeyUsage());

            x509.addExtension(WolfSSL.NID_ext_key_usage, "codeSigning",
                false);
            assertArrayEquals(new String[] { "1.3.6.1.5.5.7.3.3" },
                x509.getExtendedKeyUsage());
        } finally {
            x509.free();
        }
    }

    @Test
    public void test_getAiaMulti() {
        String[] ocsp;
        String[] ca;
        String ocsp1 = "http://127.0.0.1:22221";
        String ocsp2 = "http://127.0.0.1:22222";
        String ca1 = "http://www.wolfssl.com/ca.pem";
        String ca2 = "https://www.wolfssl.com/ca2.pem";
        WolfSSLCertificate tmp = null;

        try {
            if (WolfSSL.FileSystemEnabled() == true) {
                tmp = new WolfSSLCertificate(aiaMultiCertPem,
                    WolfSSL.SSL_FILETYPE_PEM);
            } else {
                tmp = new WolfSSLCertificate(
                    fileToByteArray(aiaMultiCertPem),
                    WolfSSL.SSL_FILETYPE_PEM);
            }

            int overflow = tmp.getAiaOverflow();
            if (overflow == WolfSSL.NOT_COMPILED_IN) {
                tmp.free();
                tmp = null;
                Assume.assumeTrue("AIA not compiled in", false);
            }

            ocsp = tmp.getOcspUris();
            if (ocsp == null || ocsp.length != 2) {
                fail("Expected 2 OCSP URIs, got " +
                    ((ocsp == null) ? "null" : ocsp.length));
            }
            assertTrue(arrayContains(ocsp, ocsp1));
            assertTrue(arrayContains(ocsp, ocsp2));

            ca = tmp.getCaIssuerUris();
            if (ca == null || ca.length != 2) {
                fail("Expected 2 CA Issuer URIs, got " +
                    ((ca == null) ? "null" : ca.length));
            }
            assertTrue(arrayContains(ca, ca1));
            assertTrue(arrayContains(ca, ca2));

            if (overflow != 0) {
                fail("Expected no AIA overflow, got " + overflow);
            }

            tmp.free();
        } catch (AssumptionViolatedException ave) {
            /* Let JUnit handle the skip; do not wrap as failure. */
            throw ave;
        } catch (Exception ex) {
            if (tmp != null) {
                tmp.free();
            }
            fail("Error loading AIA multi certificate");
        }
    }

    @Test
    public void test_getAiaOverflow() {
        String[] ocsp;
        WolfSSLCertificate tmp = null;

        try {
            if (WolfSSL.FileSystemEnabled() == true) {
                tmp = new WolfSSLCertificate(aiaOverflowCertPem,
                    WolfSSL.SSL_FILETYPE_PEM);
            } else {
                tmp = new WolfSSLCertificate(
                    fileToByteArray(aiaOverflowCertPem),
                    WolfSSL.SSL_FILETYPE_PEM);
            }

            int overflow = tmp.getAiaOverflow();
            if (overflow == WolfSSL.NOT_COMPILED_IN) {
                tmp.free();
                tmp = null;
                Assume.assumeTrue("AIA not compiled in", false);
            }

            ocsp = tmp.getOcspUris();
            if (ocsp == null || ocsp.length != 8) {
                fail("Expected 8 OCSP URIs (overflow), got " +
                    ((ocsp == null) ? "null" : ocsp.length));
            }
            assertTrue(arrayContains(ocsp, "http://127.0.0.1:22220"));
            assertTrue(arrayContains(ocsp, "http://127.0.0.1:22221"));
            assertTrue(arrayContains(ocsp, "http://127.0.0.1:22222"));
            assertTrue(arrayContains(ocsp, "http://127.0.0.1:22223"));
            assertTrue(arrayContains(ocsp, "http://127.0.0.1:22224"));
            assertTrue(arrayContains(ocsp, "http://127.0.0.1:22225"));
            assertTrue(arrayContains(ocsp, "http://127.0.0.1:22226"));
            assertTrue(arrayContains(ocsp, "http://127.0.0.1:22227"));
            assertFalse(arrayContains(ocsp, "http://127.0.0.1:22228"));

            if (overflow != 1) {
                fail("Expected AIA overflow to be set, got " + overflow);
            }

            tmp.free();
        } catch (AssumptionViolatedException ave) {
            /* Let JUnit handle the skip; do not wrap as failure. */
            throw ave;
        } catch (Exception ex) {
            if (tmp != null) {
                tmp.free();
            }
            fail("Error loading AIA overflow certificate");
        }
    }

    private boolean arrayContains(String[] list, String value) {
        if (list == null || value == null) {
            return false;
        }
        for (String s : list) {
            if (value.equals(s)) {
                return true;
            }
        }
        return false;
    }

    public void test_getExtensionSet() {
        if (this.cert.getExtensionSet("2.5.29.19") != 1) {
            fail("Error with basic constraint extension");
        }

        if (this.cert.getExtensionSet("2.5.29.14") != 1) {
            fail("Error with subject key ID extension");
        }
    }

    public void test_toString() {
        String s;
        s =  cert.toString();
        if (s == null) {
            fail("Error getting certificate string");
        }
    }

    public void test_free() {
        this.cert.free();
    }

    @Test
    public void testGetExtensionReturnsExtensionValue() throws Exception {

        /* Native wolfSSL stores the DER extension value from 5.8.4 */
        Assume.assumeTrue(WolfSSL.getLibVersionHex() >= 0x05008004);

        byte[] der = Files.readAllBytes(Paths.get(cliCertDer));
        X509Certificate jdkCert = (X509Certificate)CertificateFactory
            .getInstance("X.509").generateCertificate(
                new ByteArrayInputStream(der));
        WolfSSLCertificate cert = new WolfSSLCertificate(der);

        try {
            /* SKID, AKID, basic constraints, SAN, extended key usage */
            for (String oid : new String[] { "2.5.29.14", "2.5.29.35",
                    "2.5.29.19", "2.5.29.17", "2.5.29.37" }) {

                /* JDK wraps the value in an OCTET STRING, strip its header */
                byte[] wrapped = jdkCert.getExtensionValue(oid);
                assertNotNull(oid, wrapped);
                int off = 2;
                if ((wrapped[1] & 0x80) != 0) {
                    off += wrapped[1] & 0x7F;
                }

                assertArrayEquals(oid,
                    Arrays.copyOfRange(wrapped, off, wrapped.length),
                    cert.getExtension(oid));
            }

            /* CRL distribution points, not present in this cert */
            assertNull(cert.getExtension("2.5.29.31"));
        } finally {
            cert.free();
        }
    }

    @Test
    public void testWolfSSLCertificateGeneration()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException, NoSuchAlgorithmException,
               InvalidKeySpecException {

        if (WolfSSL.FileSystemEnabled() == true) {
            testCertGen_SelfSigned_UsingFiles();
            testCertGen_SelfSigned_UsingBuffers();
            testCertGen_SelfSigned_UsingJavaClasses();
            testCertGen_CASigned_UsingFiles();
            testCertGen_CASigned_UsingBuffers();
            testCertGen_CASigned_UsingJavaClasses();
            testCertGen_SelfSigned_WithPathLen();
            testCertGen_SelfSigned_SerialNumberRoundTrip();
        }
    }

    /* A certificate issued from a non-self-signed intermediate CA takes the
     * CA subject name as its issuer name, not the CA's own issuer name. */
    @Test
    public void testSetIssuerNameUsesIssuerCertSubjectDN()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        String intPath = WolfSSLTestCommon.getPath(
            "examples/certs/intermediate/ca-int-cert.pem");
        WolfSSLCertificate intermediate = null;
        WolfSSLCertificate leaf = null;
        WolfSSLCertificate leafFromX509 = null;

        try {
            intermediate =
                new WolfSSLCertificate(intPath, WolfSSL.SSL_FILETYPE_PEM);
            assertNotNull(intermediate);

            /* Not self-signed, so its subject and issuer differ. */
            String caSubject = intermediate.getSubject();
            String caIssuer = intermediate.getIssuer();
            assertNotEquals(caSubject, caIssuer);

            leaf = new WolfSSLCertificate();
            leaf.setIssuerName(intermediate);
            assertEquals(caSubject, leaf.getIssuer());
            assertNotEquals(caIssuer, leaf.getIssuer());

            X509Certificate intX509 = intermediate.getX509Certificate();
            leafFromX509 = new WolfSSLCertificate();
            leafFromX509.setIssuerName(intX509);
            assertEquals(caSubject, leafFromX509.getIssuer());
            assertNotEquals(caIssuer, leafFromX509.getIssuer());
        } finally {
            if (leaf != null) {
                leaf.free();
            }
            if (leafFromX509 != null) {
                leafFromX509.free();
            }
            if (intermediate != null) {
                intermediate.free();
            }
        }
    }

    @Test
    public void testValidityDatesParseUnderNonEnglishLocale()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        Locale saved = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("ru-RU"));

            WolfSSLCertificate cert =
                new WolfSSLCertificate(caCertPem, WolfSSL.SSL_FILETYPE_PEM);
            assertNotNull(cert);
            assertNotNull(cert.notBefore());
            assertNotNull(cert.notAfter());
            cert.free();
        } finally {
            Locale.setDefault(saved);
        }
    }

    @Test
    public void testCertSignFailureThrows()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        WolfSSLCertificate x509 = null;
        WolfSSLX509Name name = null;

        if (WolfSSL.FileSystemEnabled() == false) {
            return;
        }

        x509 = new WolfSSLCertificate();
        name = new WolfSSLX509Name();

        try {
            Instant now = Instant.now();
            x509.setNotBefore(Date.from(now));
            x509.setNotAfter(Date.from(now.plus(Duration.ofDays(365))));
            x509.setSerialNumber(BigInteger.valueOf(1123));

            name.setCommonName("sign failure test");
            x509.setSubjectName(name);

            /* no public key set, native signing fails */
            try {
                x509.signCert(cliKeyDer, WolfSSL.RSAk,
                    WolfSSL.SSL_FILETYPE_ASN1, "SHA256");
                fail("signCert() should throw when native signing fails");
            } catch (WolfSSLException expected) {
                /* expected */
            }
        } finally {
            name.free();
            x509.free();
        }
    }

    /* A validity date after the 2038 32-bit time_t rollover must round-trip
     * through the notBefore and notAfter setters. */
    @Test
    public void test_setNotBeforeNotAfterPost2038RoundTrips()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        Date notBefore = Date.from(Instant.parse("2039-01-01T00:00:00Z"));
        Date notAfter = Date.from(Instant.parse("2040-01-01T00:00:00Z"));
        Date representable = Date.from(Instant.parse("2020-01-01T00:00:00Z"));

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        WolfSSLX509Name name = null;
        byte[] der;

        try {
            /* A representable date must set cleanly. Let a failure here
             * propagate, since it is a real regression not a time_t limit. */
            x509.setNotBefore(representable);

            /* A 32-bit time_t cannot hold a post-2038 date, so the setter
             * rejects it there. Skip rather than fail on those platforms. */
            try {
                x509.setNotBefore(notBefore);
                x509.setNotAfter(notAfter);
            } catch (WolfSSLException e) {
                Assume.assumeNoException(
                    "post-2038 validity dates require 64-bit time_t", e);
            }

            x509.setSerialNumber(BigInteger.valueOf(1125));

            name = new WolfSSLX509Name();
            name.setCommonName("post 2038 test");
            x509.setSubjectName(name);

            x509.setPublicKey(cliKeyPubDer, WolfSSL.RSAk,
                WolfSSL.SSL_FILETYPE_ASN1);
            x509.signCert(cliKeyDer, WolfSSL.RSAk,
                WolfSSL.SSL_FILETYPE_ASN1, "SHA256");
            der = x509.getDer();
        } finally {
            if (name != null) {
                name.free();
            }
            x509.free();
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(der);
        try {
            assertEquals("post-2038 notBefore must round-trip",
                notBefore, cert.notBefore());
            assertEquals("post-2038 notAfter must round-trip",
                notAfter, cert.notAfter());
        } finally {
            cert.free();
        }
    }

    /* Generate a self-signed cert with the given CN and an optional single
     * SubjectAltName entry, return its DER encoding. */
    private byte[] genIpTestCertDer(String cn, String sanValue, int sanType)
        throws WolfSSLException, WolfSSLJNIException, IOException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        WolfSSLX509Name name = new WolfSSLX509Name();

        Instant now = Instant.now();
        x509.setNotBefore(Date.from(now));
        x509.setNotAfter(Date.from(now.plus(Duration.ofDays(365))));
        x509.setSerialNumber(BigInteger.valueOf(1122));

        name.setCountryName("US");
        name.setOrganizationName("wolfSSL Inc.");
        name.setCommonName(cn);
        x509.setSubjectName(name);

        x509.setPublicKey(cliKeyPubDer, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1);

        if (sanValue != null) {
            x509.addAltName(sanValue, sanType);
        }

        x509.signCert(cliKeyDer, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1, "SHA256");

        byte[] der = x509.getDer();

        name.free();
        x509.free();

        return der;
    }

    /* Generate a self-signed cert carrying two dNSName SubjectAltName entries,
     * return its DER encoding. */
    private byte[] genCertWithTwoDnsSans(String san1, String san2)
        throws WolfSSLException, WolfSSLJNIException, IOException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        WolfSSLX509Name name = new WolfSSLX509Name();

        Instant now = Instant.now();
        x509.setNotBefore(Date.from(now));
        x509.setNotAfter(Date.from(now.plus(Duration.ofDays(365))));
        x509.setSerialNumber(BigInteger.valueOf(1123));

        name.setCountryName("US");
        name.setOrganizationName("wolfSSL Inc.");
        name.setCommonName("Embedded NUL SAN Test");
        x509.setSubjectName(name);

        x509.setPublicKey(cliKeyPubDer, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1);

        x509.addAltName(san1, WolfSSL.ASN_DNS_TYPE);
        x509.addAltName(san2, WolfSSL.ASN_DNS_TYPE);

        x509.signCert(cliKeyDer, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1, "SHA256");

        byte[] der = x509.getDer();

        name.free();
        x509.free();

        return der;
    }

    /* Index of the first occurrence of needle in haystack, or -1. */
    private static int indexOf(byte[] haystack, byte[] needle) {
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            int j = 0;
            while (j < needle.length && haystack[i + j] == needle[j]) {
                j++;
            }
            if (j == needle.length) {
                return i;
            }
        }
        return -1;
    }

    /* otherName SAN tests need native wolfSSL 5.7.4 or later. Value bytes
     * need wolfSSL_i2d_ASN1_TYPE(), added in 5.7.4, and older versions do
     * not return the UPN otherName entries in these test certs, even when
     * built with WOLFSSL_SEP and WOLFSSL_FPKI. */
    private static boolean otherNameSanSupported() {
        return WolfSSL.getLibVersionHex() >= 0x05007004;
    }

    /* True if sans holds a dNSName entry whose value equals value. */
    private static boolean hasDnsSan(Collection<List<?>> sans, String value) {
        if (sans == null) {
            return false;
        }
        for (List<?> san : sans) {
            if (san.size() < 2) {
                continue;
            }
            int type = (Integer)san.get(0);
            if (type == WolfSSL.ASN_DNS_TYPE && value.equals(san.get(1))) {
                return true;
            }
        }
        return false;
    }

    /* True if sans holds any entry, of any type, whose value equals value. */
    private static boolean hasSanValue(Collection<List<?>> sans,
        String value) {
        if (sans == null) {
            return false;
        }
        for (List<?> san : sans) {
            if (san.size() >= 2 && value.equals(san.get(1))) {
                return true;
            }
        }
        return false;
    }

    /* An IP address reference identity must be matched only against an
     * iPAddress SAN, never the Subject CN or a dNSName SAN (RFC 6125 /
     * RFC 2818). checkIpAddress() must reject a cert whose only "match" is a
     * CN equal to the IP or a dNSName SAN holding the IP as text, and accept
     * a cert with a real iPAddress SAN. wolfSSL_X509_check_host() would accept
     * the first two by CN or dNSName fallback, which is why IP identities use
     * checkIpAddress() instead. */
    @Test
    public void test_checkIpAddress()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        /* The strict "IP identity never falls back to the Subject CN"
         * behavior that checkIpAddress() relies on was added to native
         * wolfSSL_X509_check_ip_asc() in wolfSSL 5.9.2. On older versions a
         * CN=IP cert with no SAN still matches by CN. Cross-version IP
         * matching is covered by the endpoint-identification test. */
        Assume.assumeTrue(WolfSSL.getLibVersionHex() >= 0x05009002L);

        final String ip = "192.0.2.1";

        /* Case A: CN = IP, no SAN. Must be rejected (no CN fallback). */
        byte[] derA = genIpTestCertDer(ip, null, 0);
        WolfSSLCertificate certA = new WolfSSLCertificate(derA);
        assertEquals("CN=IP with no SAN must not match by IP",
            WolfSSL.SSL_FAILURE, certA.checkIpAddress(ip));
        certA.free();

        /* Case B: dNSName SAN = IP text. Must be rejected (a dNSName is not
         * an iPAddress SAN). */
        byte[] derB = genIpTestCertDer("wolfssl.com", ip, WolfSSL.ASN_DNS_TYPE);
        WolfSSLCertificate certB = new WolfSSLCertificate(derB);
        assertEquals("dNSName SAN holding an IP string must not match by IP",
            WolfSSL.SSL_FAILURE, certB.checkIpAddress(ip));
        certB.free();

        /* Case C: iPAddress SAN = IP. Must be accepted, and a different IP
         * must not match. */
        byte[] derC = genIpTestCertDer("wolfssl.com", ip, WolfSSL.ASN_IP_TYPE);
        WolfSSLCertificate certC = new WolfSSLCertificate(derC);
        assertEquals("iPAddress SAN must match by IP",
            WolfSSL.SSL_SUCCESS, certC.checkIpAddress(ip));
        assertEquals("non-matching IP must be rejected",
            WolfSSL.SSL_FAILURE, certC.checkIpAddress("198.51.100.9"));
        certC.free();
    }

    /* A SubjectAltName with an embedded null must not be returned truncated
     * at that null. The parser drops such an entry. Build a cert with a valid
     * dNSName plus one holding a placeholder byte, then overwrite that byte
     * with a raw null in the DER, keeping all ASN.1 lengths unchanged. */
    @Test
    public void test_getSubjectAltNames_EmbeddedNulNotTruncated()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        final String prefix = "example.com";
        final String marker = prefix + "X.evil.com";
        final String valid = "good.example";

        byte[] der = genCertWithTwoDnsSans(valid, marker);

        /* Unpatched, both names round-trip in full. */
        WolfSSLCertificate before = new WolfSSLCertificate(der);
        Collection<List<?>> sansBefore = before.getSubjectAltNames();
        assertTrue("valid dNSName missing before patch",
            hasDnsSan(sansBefore, valid));
        assertTrue("marker dNSName missing before patch",
            hasDnsSan(sansBefore, marker));
        before.free();

        int at = indexOf(der, marker.getBytes(StandardCharsets.UTF_8));
        assertTrue("marker not found in generated DER", at >= 0);
        der[at + prefix.length()] = 0x00;

        WolfSSLCertificate after = null;
        try {
            after = new WolfSSLCertificate(der);
        } catch (WolfSSLException e) {
            Assume.assumeNoException(
                "build rejects embedded-null cert at parse", e);
        }
        Collection<List<?>> sansAfter = after.getSubjectAltNames();

        /* The valid name still returns, the embedded null name is dropped
         * rather than truncated to its pre null prefix. */
        assertTrue("valid dNSName must survive", hasDnsSan(sansAfter, valid));
        assertFalse("embedded null dNSName must not truncate to a prefix",
            hasDnsSan(sansAfter, prefix));
        after.free();
    }

    /* When the embedded-null SAN is the only SAN, the entry must still be
     * dropped, not returned truncated through the legacy getSubjectAltNames()
     * fallback that runs when no typed SAN entry survives. All three SAN
     * accessors must agree. The native handling is shared across dNSName,
     * rfc822Name, and URI. */
    @Test
    public void test_getSubjectAltNames_EmbeddedNulSingleSanDropped()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        final String prefix = "example.com";
        final String marker = prefix + "X.evil.com";

        byte[] der = genIpTestCertDer("Embedded NUL SAN Test", marker,
            WolfSSL.ASN_DNS_TYPE);

        int at = indexOf(der, marker.getBytes(StandardCharsets.UTF_8));
        assertTrue("marker not found in generated DER", at >= 0);
        der[at + prefix.length()] = 0x00;

        WolfSSLCertificate cert = null;
        try {
            cert = new WolfSSLCertificate(der);
        } catch (WolfSSLException e) {
            Assume.assumeNoException(
                "build rejects embedded-null cert at parse", e);
        }

        /* Legacy accessor must not fall back and return the value truncated
         * at the null. */
        assertFalse("truncated value returned via getSubjectAltNames",
            hasSanValue(cert.getSubjectAltNames(), prefix));

        /* With the sole entry dropped, the typed accessors return null. */
        assertNull("getSubjectAltNamesArray",
            cert.getSubjectAltNamesArray());
        assertNull("getSubjectAltNamesExtended",
            cert.getSubjectAltNamesExtended());

        cert.free();
    }

    @Test
    public void testWolfSSLCertificateExtensionSetters()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        assertNotNull(x509);

        WolfSSLX509Name subjectName = GenerateTestSubjectName();
        assertNotNull(subjectName);

        WolfSSLCertificate issuer =
            new WolfSSLCertificate(caCertPem, WolfSSL.SSL_FILETYPE_PEM);
        assertNotNull(issuer);

        /* Minimal required fields for extensions that depend on */
        /* pubkey/issuer */
        Instant now = Instant.now();
        x509.setNotBefore(Date.from(now));
        x509.setNotAfter(Date.from(now.plus(Duration.ofDays(365))));
        x509.setSerialNumber(BigInteger.valueOf(67890));
        x509.setSubjectName(subjectName);
        x509.setIssuerName(issuer);
        x509.setPublicKey(cliKeyPubDer, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1);

        /* Arbitrary 20-byte test vectors for SKID/AKID content. */
        final byte[] skid = new byte[] {
            0x01, 0x02, 0x03, 0x04, 0x05,
            0x06, 0x07, 0x08, 0x09, 0x0A,
            0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
            0x10, 0x11, 0x12, 0x13, 0x14
        };
        final byte[] akid = new byte[] {
            0x10, 0x11, 0x12, 0x13, 0x14,
            0x15, 0x16, 0x17, 0x18, 0x19,
            0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
            0x1F, 0x20, 0x21, 0x22, 0x23
        };

        runOrAllowNotCompiled(() -> x509.setSubjectKeyId(skid));
        runOrAllowNotCompiled(() -> x509.setSubjectKeyIdEx());
        runOrAllowNotCompiled(() -> x509.setAuthorityKeyId(akid));
        runOrAllowNotCompiled(() -> x509.setAuthorityKeyIdEx(issuer));

        /* Basic Constraints with pathLen */
        try {
            x509.addExtension(WolfSSL.NID_basic_constraints, true, 0, true);
        } catch (WolfSSLException e) {
            if (!isNotCompiledIn(e)) {
                throw e;
            }
        }
        try {
            x509.addExtension(WolfSSL.NID_basic_constraints, true, 3, true);
        } catch (WolfSSLException e) {
            if (!isNotCompiledIn(e)) {
                throw e;
            }
        }

        /* Invalid pathLen (< -1) should throw WolfSSLException */
        try {
            x509.addExtension(WolfSSL.NID_basic_constraints, true, -2, true);
            fail("Expected WolfSSLException for invalid pathLen");
        } catch (WolfSSLException e) {
            /* expected */
        }

        /* pathLen with isCA=false should throw (RFC 5280) */
        try {
            x509.addExtension(WolfSSL.NID_basic_constraints, false, 0, true);
            fail("Expected WolfSSLException for pathLen with isCA=false");
        } catch (WolfSSLException e) {
            /* expected */
        }

        /* Unsupported NID with pathLen overload should throw */
        try {
            x509.addExtension(123456, true, 0, true);
            fail("Expected WolfSSLException for unsupported NID");
        } catch (WolfSSLException e) {
            /* expected */
        }

        runOrAllowNotCompiled(() ->
            x509.addCrlDistPoint("http://crl.example.com/ca.crl", false));

        byte[] crlDpDer = issuer.getExtension("2.5.29.31");
        if (crlDpDer != null && crlDpDer.length > 0) {
            runOrAllowNotCompiled(() -> x509.setCrlDistPoints(crlDpDer));
        }

        runOrAllowNotCompiled(() -> x509.setNsCertType(0x80));

        subjectName.free();
        issuer.free();
        x509.free();
    }

    /* Round trip test for setAuthorityKeyId(byte[]) and
     * setAuthorityKeyIdEx(WolfSSLCertificate).
     *
     * RFC 5280 requires the extension OCTET STRING to wrap a SEQUENCE { [0]
     * keyIdentifier OCTET STRING }. If the encoder writes the raw key ID bytes
     * directly into the OCTET STRING, the resulting cert is malformed and
     * parsers will reject it.
     *
     * This test signs a cert after calling each setter, runs the DER through
     * java.security.cert.CertificateFactory, pulls the AKID extension via
     * getExtensionValue("2.5.29.35"), asserts the inner bytes start with
     * the expected SEQUENCE { [0] keyId }, and that the embedded keyId
     * matches what was supplied. */
    @Test
    public void testWolfSSLCertificateAuthorityKeyIdRoundtrip()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        /* Raw 20-byte key identifier passed to setAuthorityKeyId(byte[]). */
        final byte[] akidRaw = new byte[] {
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
            0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23
        };

        /* SKID stamped on the issuer cert. The AKID derived by
         * setAuthorityKeyIdEx() must match this value exactly. */
        final byte[] issuerSkid = new byte[] {
            0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
            0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43
        };

        /* setAuthorityKeyId(byte[]) round trip. buildSignedCertWithAkid()
         * returns null when the setter is NOT_COMPILED_IN at runtime
         * (older native wolfSSL). */
        byte[] derCert = buildSignedCertWithAkid(akidRaw, null);
        Assume.assumeTrue("AKID setter not compiled in native wolfSSL",
            derCert != null);

        /* Check if the native encoder did not wrap the raw keyId in
         * SEQUENCE { [0] keyId } per RFC 5280 4.2.1.1, skip rather than fail.
         * The encoder bug lives in wolfSSL prior to PR #10370, not wolfssljni.
         * We want the test here to run for wolfSSL versions that are fixed,
         * but not for broken versions. */
        Assume.assumeTrue("Native wolfSSL AKID encoder lacks RFC 5280 " +
            "wrapping fix (wolfSSL PR #10370); upgrade native wolfSSL.",
            akidExtensionWellFormed(derCert));

        assertAkidExtensionMatches(derCert, akidRaw);

        /* setAuthorityKeyIdEx(WolfSSLCertificate issuer) round trip test */
        WolfSSLCertificate issuerCert =
            new WolfSSLCertificate(caCertPem, WolfSSL.SSL_FILETYPE_PEM);
        try {
            try {
                issuerCert.setSubjectKeyId(issuerSkid);
            } catch (WolfSSLException e) {
                if (isNotCompiledIn(e)) {
                    return;
                }
                throw e;
            }

            byte[] derCertEx = buildSignedCertWithAkid(null, issuerCert);
            if (derCertEx != null) {
                assertAkidExtensionMatches(derCertEx, issuerSkid);
            }

        } finally {
            issuerCert.free();
        }
    }

    /* Returns true iff the AKID extension on this DER cert decodes as a well
     * formed SEQUENCE { [0] keyId } per RFC 5280 4.2.1.1. Returns false if the
     * extension is missing, malformed, or the inner content begins with
     * anything other than the SEQUENCE tag (which is the unfixed encoder
     * symptom: raw key id bytes written directly into the OCTET STRING). Used
     * by testWolfSSLCertificateAuthorityKeyIdRoundtrip() to skip on native
     * wolfSSL builds without the AKID encoder fix.
     *
     * X509Certificate.getExtensionValue() returns the DER-encoded extnValue,
     * an OCTET STRING wrapping the inner extension bytes:
     *     04 LL <inner-bytes>
     *
     * For a properly formed AKID, <inner-bytes> starts with 0x30 (SEQUENCE);
     * for an unfixed encoder it is a raw 20-byte keyId starting with whatever
     * happens to be byte 0 of the keyId. */
    private boolean akidExtensionWellFormed(byte[] derCert)
        throws CertificateException {

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate jdkCert = (X509Certificate)cf.generateCertificate(
            new ByteArrayInputStream(derCert));

        if (jdkCert == null) {
            return false;
        }

        byte[] extWrapped = jdkCert.getExtensionValue("2.5.29.35");
        if (extWrapped == null || extWrapped.length < 4) {
            return false;
        }

        /* Skip outer OCTET STRING wrapper. Short-form length only, since real
         * AKID extensions fit in <128 bytes. */
        if ((extWrapped[0] & 0xFF) != 0x04) {
            return false;
        }

        int outerLen = extWrapped[1] & 0xFF;
        if (outerLen >= 0x80 || extWrapped.length != 2 + outerLen) {
            return false;
        }

        /* Inner must start with SEQUENCE tag (0x30) for a properly formed
         * AuthorityKeyIdentifier. */
        return (extWrapped[2] & 0xFF) == 0x30;
    }

    /* Build, populate, AKID-stamp, and sign a cert. Returns the DER bytes or
     * null if the AKID setter returned NOT_COMPILED_IN at runtime (native
     * wolfSSL pre PR 10370). Exactly one of {akidRaw, issuerForEx} must be non
     * null to select which AKID setter to exercise. */
    private byte[] buildSignedCertWithAkid(byte[] akidRaw,
        WolfSSLCertificate issuerForEx) throws WolfSSLException,
        WolfSSLJNIException, IOException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        WolfSSLX509Name subjectName = null;
        WolfSSLCertificate issuer = null;

        try {
            Instant now = Instant.now();
            x509.setNotBefore(Date.from(now));
            x509.setNotAfter(Date.from(now.plus(Duration.ofDays(365))));
            x509.setSerialNumber(BigInteger.valueOf(0xCAFE));

            subjectName = GenerateTestSubjectName();
            x509.setSubjectName(subjectName);

            if (akidRaw != null) {
                issuer = new WolfSSLCertificate(caCertPem,
                    WolfSSL.SSL_FILETYPE_PEM);
                x509.setIssuerName(issuer);
            }
            else {
                x509.setIssuerName(issuerForEx);
            }

            x509.setPublicKey(cliKeyPubDer, WolfSSL.RSAk,
                WolfSSL.SSL_FILETYPE_ASN1);

            try {
                if (akidRaw != null) {
                    x509.setAuthorityKeyId(akidRaw);
                }
                else {
                    x509.setAuthorityKeyIdEx(issuerForEx);
                }

            } catch (WolfSSLException e) {
                if (isNotCompiledIn(e)) {
                    return null;
                }
                throw e;
            }

            x509.signCert(caKeyDer, WolfSSL.RSAk,
                WolfSSL.SSL_FILETYPE_ASN1, "SHA256");

            byte[] der = x509.getDer();
            assertNotNull("getDer() returned null after signing", der);
            assertTrue("getDer() returned empty bytes", der.length > 0);

            return der;

        } finally {
            if (subjectName != null) {
                subjectName.free();
            }
            if (issuer != null) {
                issuer.free();
            }
            x509.free();
        }
    }

    /* Parse DER cert with JDK CertificateFactory and assert the AKID extension
     * (OID 2.5.29.35) decodes as a properly formed SEQUENCE {
     * [0] keyIdentifier OCTET STRING } whose keyId matches expectedKeyId. */
    private void assertAkidExtensionMatches(byte[] derCert,
        byte[] expectedKeyId) throws CertificateException {

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate jdkCert = (X509Certificate)cf.generateCertificate(
            new ByteArrayInputStream(derCert));
        assertNotNull("CertificateFactory rejected the DER cert " +
            "(likely malformed AKID extension)", jdkCert);

        /* getExtensionValue() returns the DER-encoded extnValue, which per
         * X.509 is an OCTET STRING whose contents are the actual extension
         * value. So the bytes look like:
         *     04 LL <inner-bytes>
         *
         * For AKID, <inner-bytes> must be the AuthorityKeyIdentifier
         * SEQUENCE per RFC 5280:
         *     30 LL 80 KL <keyId>
         */
        byte[] extWrapped = jdkCert.getExtensionValue("2.5.29.35");
        assertNotNull("AKID extension (2.5.29.35) was not present in cert",
            extWrapped);

        /* Strip the outer OCTET STRING wrapper. */
        assertTrue("AKID extension envelope too short: " + extWrapped.length,
            extWrapped.length >= 2);
        assertEquals("AKID extension envelope is not OCTET STRING",
            0x04, extWrapped[0] & 0xFF);

        int outerLen = extWrapped[1] & 0xFF;
        /* Short-form length only; AKID for 20-byte keyId fits in <128. */
        assertTrue("Unexpected long-form length in AKID envelope",
            outerLen < 0x80);
        assertEquals("AKID envelope length mismatch",
            extWrapped.length - 2, outerLen);

        /* Inner extension structure for a 20-byte keyId is exactly 24 bytes:
         *   SEQUENCE (0x30) length 22 (0x16)
         *     [0] (0x80) length 20 (0x14)
         *       <20 keyId bytes>
         */
        byte[] inner = new byte[outerLen];
        System.arraycopy(extWrapped, 2, inner, 0, outerLen);
        assertEquals("AKID inner length (expected SEQUENCE { [0] keyId } " +
            "wrapping " + expectedKeyId.length + " bytes = " +
            (expectedKeyId.length + 4) + " total)",
            expectedKeyId.length + 4, inner.length);
        assertEquals("AKID inner not a SEQUENCE, encoder likely wrote " +
            "raw keyId bytes directly into the extension OCTET STRING",
            0x30, inner[0] & 0xFF);
        assertEquals("AKID SEQUENCE length byte unexpected",
            expectedKeyId.length + 2, inner[1] & 0xFF);
        assertEquals("AKID keyIdentifier tag is not [0] context-specific",
            0x80, inner[2] & 0xFF);
        assertEquals("AKID keyIdentifier length byte unexpected",
            expectedKeyId.length, inner[3] & 0xFF);

        byte[] decodedKeyId = new byte[expectedKeyId.length];
        System.arraycopy(inner, 4, decodedKeyId, 0, expectedKeyId.length);
        assertArrayEquals("AKID keyIdentifier bytes do not match input",
            expectedKeyId, decodedKeyId);
    }

    /* Quick sanity check on certificate bytes. Loads cert into new
     * WolfSSLCertificate object, tries to get various elements and
     * simply verify if not null / etc. */
    private void sanityCheckCertFileBytes(byte[] certBytes, int type)
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException {

        if (certBytes == null ||
            (type != WolfSSL.SSL_FILETYPE_ASN1 &&
             type != WolfSSL.SSL_FILETYPE_PEM)) {
            throw new WolfSSLException("certBytes is null or bad type");
        }

        WolfSSLCertificate tmp = new WolfSSLCertificate(certBytes, type);
        assertNotNull(tmp);
        assertNotNull(tmp.getDer());
        assertNotNull(tmp.getPem());
        assertNotNull(tmp.getTbs());
        assertNotNull(tmp.getSerial());
        assertNotNull(tmp.notBefore());
        assertNotNull(tmp.notAfter());
        assertTrue(tmp.getVersion() >= 0);
        assertNotNull(tmp.getSignature());
        assertNotNull(tmp.getSignatureType());
        assertNotNull(tmp.getSignatureOID());
        assertNotNull(tmp.getPubkey());
        assertNotNull(tmp.getPubkeyType());
        int isCA = tmp.isCA();
        assertTrue(isCA == 0 || isCA == 1);
        assertTrue(tmp.getPathLen() >= -1);
        assertNotNull(tmp.getSubject());
        assertNotNull(tmp.getIssuer());
        if (WolfSSL.getLibVersionHex() > 0x05006003) {
            /* Key Usage and Extended Key Usage only work with wolfSSL
             * later than 5.6.3 */
            assertNotNull(tmp.getKeyUsage());
        }
        assertNotNull(tmp.getSubjectAltNames());
        assertNotNull(tmp.getX509Certificate());
        assertNotNull(tmp.toString());
    }

    /* Make sure peer cert can be verified using CertManager and provided
     * CA cert (and optional intermediate CA cert if needed). Supports PEM and
     * DER. Throws WolfSSLException if not valid. */
    private void verifyCertSignatureIsCorrect(
        byte[] peerCert, int peerCertType,
        byte[] intCaCert, int intCaCertType,
        byte[] rootCaCert, int rootCaCertType) throws WolfSSLException {

        int ret = WolfSSL.SSL_FAILURE;
        WolfSSLCertManager cm = new WolfSSLCertManager();

        if (peerCert == null || rootCaCert == null ||
            (peerCertType != WolfSSL.SSL_FILETYPE_ASN1 &&
             peerCertType != WolfSSL.SSL_FILETYPE_PEM) ||
            (rootCaCertType != WolfSSL.SSL_FILETYPE_ASN1 &&
             rootCaCertType != WolfSSL.SSL_FILETYPE_PEM)) {
            throw new WolfSSLException("cert or CA cert is null or bad type");
        }

        /* Load root CA as trusted */
        ret = cm.CertManagerLoadCABuffer(rootCaCert, rootCaCert.length,
                                         rootCaCertType);
        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException("Failed to load CA for verifying");
        }

        /* Load intermediate CA as trusted if needed */
        if (intCaCert != null) {
            if (intCaCertType != WolfSSL.SSL_FILETYPE_ASN1 &&
                intCaCertType != WolfSSL.SSL_FILETYPE_PEM) {
                throw new WolfSSLException("intermediate cert is bad type");
            }

            ret = cm.CertManagerLoadCABuffer(intCaCert, intCaCert.length,
                                             intCaCertType);
            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new WolfSSLException(
                    "Failed to load intermediate CA for verifying");
            }
        }

        ret = cm.CertManagerVerifyBuffer(peerCert, peerCert.length,
            peerCertType);
        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException("Failed to verify peer cert against CA");
        }
    }


    /* Internal helper method, generate test SubjectName for cert generation */
    private WolfSSLX509Name GenerateTestSubjectName() throws WolfSSLException {

        WolfSSLX509Name name = new WolfSSLX509Name();

        name.setCountryName("US");
        name.setStateOrProvinceName("Montana");
        name.setStreetAddress("12345 Test Address");
        name.setLocalityName("Bozeman");
        name.setSurname("Test Surname");
        name.setCommonName("wolfssl.com");
        name.setEmailAddress("support@wolfssl.com");
        name.setOrganizationName("wolfSSL Inc.");
        name.setOrganizationalUnitName("Development Test");
        name.setUserId("TestUserID");

        return name;
    }

    /* Test self-signed certificate generation using files for public key,
     * issuer name, and issuer private key */
    private void testCertGen_SelfSigned_UsingFiles()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        assertNotNull(x509);

        /* Set notBefore/notAfter dates */
        Instant now = Instant.now();
        final Date notBefore = Date.from(now);
        final Date notAfter = Date.from(now.plus(Duration.ofDays(365)));
        x509.setNotBefore(notBefore);
        x509.setNotAfter(notAfter);

        /* Set serial number */
        x509.setSerialNumber(BigInteger.valueOf(12345));

        /* Set Subject Name */
        WolfSSLX509Name subjectName = GenerateTestSubjectName();
        assertNotNull(subjectName);
        x509.setSubjectName(subjectName);

        /* Not setting Issuer, since generating self-signed cert */

        /* Set Public Key from file */
        x509.setPublicKey(cliKeyPubDer, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1);

        /* Set Extensions */
        if (WolfSSL.getLibVersionHex() > 0x05006003) {
            /* Key Usage and Extended Key Usage only work with wolfSSL
             * later than 5.6.3 */
            x509.addExtension(WolfSSL.NID_key_usage,
                "digitalSignature,keyEncipherment,dataEncipherment", false);

            x509.addExtension(WolfSSL.NID_ext_key_usage,
                "clientAuth,serverAuth", false);
        }
        x509.addExtension(WolfSSL.NID_subject_alt_name,
            "test.wolfssl.com", false);
        x509.addExtension(WolfSSL.NID_basic_constraints, true, true);

        /* Sign cert, self-signed */
        x509.signCert(cliKeyDer, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1, "SHA256");

        /* Output to DER and PEM */
        byte[] derCert = x509.getDer();
        byte[] pemCert = x509.getPem();

        assertNotNull(derCert);
        assertTrue(derCert.length > 0);
        assertNotNull(pemCert);
        assertTrue(pemCert.length > 0);

        /* Sanity check generated cert buffers */
        sanityCheckCertFileBytes(derCert, WolfSSL.SSL_FILETYPE_ASN1);
        sanityCheckCertFileBytes(pemCert, WolfSSL.SSL_FILETYPE_PEM);

        /* Sanity check CertManager can verify signature using expected CA */
        verifyCertSignatureIsCorrect(derCert, WolfSSL.SSL_FILETYPE_ASN1,
            null, 0, derCert, WolfSSL.SSL_FILETYPE_ASN1);
        verifyCertSignatureIsCorrect(pemCert, WolfSSL.SSL_FILETYPE_PEM,
            null, 0, derCert, WolfSSL.SSL_FILETYPE_ASN1);

        /* Free native memory */
        subjectName.free();
        x509.free();
    }

    /* Test CA-signed certificate generation using files for public key,
     * issuer name, and issuer private key */
    private void testCertGen_CASigned_UsingFiles()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        assertNotNull(x509);

        /* Set notBefore/notAfter dates */
        Instant now = Instant.now();
        final Date notBefore = Date.from(now);
        final Date notAfter = Date.from(now.plus(Duration.ofDays(365)));
        x509.setNotBefore(notBefore);
        x509.setNotAfter(notAfter);

        /* Set serial number */
        x509.setSerialNumber(BigInteger.valueOf(12345));

        /* Set Subject Name */
        WolfSSLX509Name subjectName = GenerateTestSubjectName();
        assertNotNull(subjectName);
        x509.setSubjectName(subjectName);

        /* Set Issuer Name from existing PEM file */
        WolfSSLCertificate issuer =
            new WolfSSLCertificate(caCertPem, WolfSSL.SSL_FILETYPE_PEM);
        x509.setIssuerName(issuer);

        /* Set Public Key from file */
        x509.setPublicKey(cliKeyPubDer, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1);

        /* Set Extensions */
        if (WolfSSL.getLibVersionHex() > 0x05006003) {
            /* Key Usage and Extended Key Usage only work with wolfSSL
             * later than 5.6.3 */
            x509.addExtension(WolfSSL.NID_key_usage,
                "digitalSignature,keyEncipherment,dataEncipherment", false);
            x509.addExtension(WolfSSL.NID_ext_key_usage,
                "clientAuth,serverAuth", false);
        }
        x509.addExtension(WolfSSL.NID_subject_alt_name,
            "test.wolfssl.com", false);
        x509.addExtension(WolfSSL.NID_basic_constraints, false, true);

        /* Sign cert, CA-signed */
        x509.signCert(caKeyDer, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1, "SHA256");

        /* Output to DER and PEM */
        byte[] derCert = x509.getDer();
        byte[] pemCert = x509.getPem();

        assertNotNull(derCert);
        assertTrue(derCert.length > 0);
        assertNotNull(pemCert);
        assertTrue(pemCert.length > 0);

        /* Sanity check generated cert buffers */
        sanityCheckCertFileBytes(derCert, WolfSSL.SSL_FILETYPE_ASN1);
        sanityCheckCertFileBytes(pemCert, WolfSSL.SSL_FILETYPE_PEM);

        /* Sanity check CertManager can verify signature using expected CA */
        verifyCertSignatureIsCorrect(derCert, WolfSSL.SSL_FILETYPE_ASN1,
            null, 0, issuer.getDer(), WolfSSL.SSL_FILETYPE_ASN1);
        verifyCertSignatureIsCorrect(pemCert, WolfSSL.SSL_FILETYPE_PEM,
            null, 0, issuer.getDer(), WolfSSL.SSL_FILETYPE_ASN1);

        /* Free native memory */
        subjectName.free();
        x509.free();
    }

    /* Test self-signed certificate generation using buffers for public key,
     * issuer name, and issuer private key */
    private void testCertGen_SelfSigned_UsingBuffers()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        assertNotNull(x509);

        /* Set notBefore/notAfter dates */
        Instant now = Instant.now();
        final Date notBefore = Date.from(now);
        final Date notAfter = Date.from(now.plus(Duration.ofDays(365)));
        x509.setNotBefore(notBefore);
        x509.setNotAfter(notAfter);

        /* Set serial number */
        x509.setSerialNumber(BigInteger.valueOf(12345));

        /* Set Subject Name */
        WolfSSLX509Name subjectName = GenerateTestSubjectName();
        assertNotNull(subjectName);
        x509.setSubjectName(subjectName);

        /* Not setting Issuer, since generating self-signed cert */

        /* Set Public Key from file */
        byte[] pubKey = Files.readAllBytes(Paths.get(cliKeyPubDer));
        x509.setPublicKey(pubKey, WolfSSL.RSAk, WolfSSL.SSL_FILETYPE_ASN1);

        /* Set Extensions */
        if (WolfSSL.getLibVersionHex() > 0x05006003) {
            /* Key Usage and Extended Key Usage only work with wolfSSL
             * later than 5.6.3 */
            x509.addExtension(WolfSSL.NID_key_usage,
                "digitalSignature,keyEncipherment,dataEncipherment", false);
            x509.addExtension(WolfSSL.NID_ext_key_usage,
                "clientAuth,serverAuth", false);
        }
        x509.addExtension(WolfSSL.NID_subject_alt_name,
            "test.wolfssl.com", false);
        x509.addExtension(WolfSSL.NID_basic_constraints, true, true);

        /* Sign cert, self-signed */
        byte[] privKey = Files.readAllBytes(Paths.get(cliKeyDer));
        x509.signCert(privKey, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1, "SHA256");

        /* Output to DER and PEM */
        byte[] derCert = x509.getDer();
        byte[] pemCert = x509.getPem();

        assertNotNull(derCert);
        assertTrue(derCert.length > 0);
        assertNotNull(pemCert);
        assertTrue(pemCert.length > 0);

        /* Sanity check generated cert buffers */
        sanityCheckCertFileBytes(derCert, WolfSSL.SSL_FILETYPE_ASN1);
        sanityCheckCertFileBytes(pemCert, WolfSSL.SSL_FILETYPE_PEM);

        /* Sanity check CertManager can verify signature using expected CA */
        verifyCertSignatureIsCorrect(derCert, WolfSSL.SSL_FILETYPE_ASN1,
            null, 0, derCert, WolfSSL.SSL_FILETYPE_ASN1);
        verifyCertSignatureIsCorrect(pemCert, WolfSSL.SSL_FILETYPE_PEM,
            null, 0, derCert, WolfSSL.SSL_FILETYPE_ASN1);

        /* Free native memory */
        subjectName.free();
        x509.free();
    }

    /* Test CA-signed certificate generation using buffers for public key,
     * issuer name, and issuer private key */
    private void testCertGen_CASigned_UsingBuffers()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        assertNotNull(x509);

        /* Set notBefore/notAfter dates */
        Instant now = Instant.now();
        final Date notBefore = Date.from(now);
        final Date notAfter = Date.from(now.plus(Duration.ofDays(365)));
        x509.setNotBefore(notBefore);
        x509.setNotAfter(notAfter);

        /* Set serial number */
        x509.setSerialNumber(BigInteger.valueOf(12345));

        /* Set Subject Name */
        WolfSSLX509Name subjectName = GenerateTestSubjectName();
        assertNotNull(subjectName);
        x509.setSubjectName(subjectName);

        /* Set Issuer Name from existing PEM file */
        WolfSSLCertificate issuer =
            new WolfSSLCertificate(Files.readAllBytes(Paths.get(caCertPem)),
                WolfSSL.SSL_FILETYPE_PEM);
        x509.setIssuerName(issuer);

        /* Set Public Key from file */
        byte[] pubKey = Files.readAllBytes(Paths.get(cliKeyPubDer));
        x509.setPublicKey(pubKey, WolfSSL.RSAk, WolfSSL.SSL_FILETYPE_ASN1);

        /* Set Extensions */
        if (WolfSSL.getLibVersionHex() > 0x05006003) {
            /* Key Usage and Extended Key Usage only work with wolfSSL
             * later than 5.6.3 */
            x509.addExtension(WolfSSL.NID_key_usage,
                "digitalSignature,keyEncipherment,dataEncipherment", false);
            x509.addExtension(WolfSSL.NID_ext_key_usage,
                "clientAuth,serverAuth", false);
        }
        x509.addExtension(WolfSSL.NID_subject_alt_name,
            "test.wolfssl.com", false);
        x509.addExtension(WolfSSL.NID_basic_constraints, false, true);

        /* Sign cert, CA-signed */
        byte[] privKey = Files.readAllBytes(Paths.get(caKeyDer));
        x509.signCert(privKey, WolfSSL.RSAk,
            WolfSSL.SSL_FILETYPE_ASN1, "SHA256");

        /* Output to DER and PEM */
        byte[] derCert = x509.getDer();
        byte[] pemCert = x509.getPem();

        assertNotNull(derCert);
        assertTrue(derCert.length > 0);
        assertNotNull(pemCert);
        assertTrue(pemCert.length > 0);

        /* Sanity check generated cert buffers */
        sanityCheckCertFileBytes(derCert, WolfSSL.SSL_FILETYPE_ASN1);
        sanityCheckCertFileBytes(pemCert, WolfSSL.SSL_FILETYPE_PEM);

        /* Sanity check CertManager can verify signature using expected CA */
        verifyCertSignatureIsCorrect(derCert, WolfSSL.SSL_FILETYPE_ASN1,
            null, 0, issuer.getDer(), WolfSSL.SSL_FILETYPE_ASN1);
        verifyCertSignatureIsCorrect(pemCert, WolfSSL.SSL_FILETYPE_PEM,
            null, 0, issuer.getDer(), WolfSSL.SSL_FILETYPE_ASN1);

        /* Free native memory */
        subjectName.free();
        x509.free();
    }

    /* Test self-signed certificate generation using higher-level Java classes
     * for public key, issuer name, and issuer private key */
    private void testCertGen_SelfSigned_UsingJavaClasses()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException, NoSuchAlgorithmException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        assertNotNull(x509);

        /* Set notBefore/notAfter dates */
        Instant now = Instant.now();
        final Date notBefore = Date.from(now);
        final Date notAfter = Date.from(now.plus(Duration.ofDays(365)));
        x509.setNotBefore(notBefore);
        x509.setNotAfter(notAfter);

        /* Set serial number */
        x509.setSerialNumber(BigInteger.valueOf(12345));

        /* Set Subject Name */
        WolfSSLX509Name subjectName = GenerateTestSubjectName();
        assertNotNull(subjectName);
        x509.setSubjectName(subjectName);

        /* Not setting Issuer, since generating self-signed cert */

        /* Set Public Key from generated java.security.PublicKey */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();
        PublicKey pubKey = keyPair.getPublic();
        x509.setPublicKey(pubKey);

        /* Set Extensions */
        if (WolfSSL.getLibVersionHex() > 0x05006003) {
            /* Key Usage and Extended Key Usage only work with wolfSSL
             * later than 5.6.3 */
            x509.addExtension(WolfSSL.NID_key_usage,
                "digitalSignature,keyEncipherment,dataEncipherment", false);
            x509.addExtension(WolfSSL.NID_ext_key_usage,
                "clientAuth,serverAuth", false);
        }
        x509.addExtension(WolfSSL.NID_subject_alt_name,
            "test.wolfssl.com", false);
        x509.addExtension(WolfSSL.NID_basic_constraints, true, true);

        /* Sign cert, self-signed with java.security.PrivateKey */
        PrivateKey privKey = keyPair.getPrivate();
        x509.signCert(privKey, "SHA256");

        /* Output to DER and PEM */
        byte[] derCert = x509.getDer();
        byte[] pemCert = x509.getPem();

        assertNotNull(derCert);
        assertTrue(derCert.length > 0);
        assertNotNull(pemCert);
        assertTrue(pemCert.length > 0);

        /* Sanity check generated cert buffers */
        sanityCheckCertFileBytes(derCert, WolfSSL.SSL_FILETYPE_ASN1);
        sanityCheckCertFileBytes(pemCert, WolfSSL.SSL_FILETYPE_PEM);

        /* Sanity check CertManager can verify signature using expected CA */
        verifyCertSignatureIsCorrect(derCert, WolfSSL.SSL_FILETYPE_ASN1,
            null, 0, derCert, WolfSSL.SSL_FILETYPE_ASN1);
        verifyCertSignatureIsCorrect(pemCert, WolfSSL.SSL_FILETYPE_PEM,
            null, 0, derCert, WolfSSL.SSL_FILETYPE_ASN1);

        /* Free native memory */
        subjectName.free();
        x509.free();
    }

    /* Test CA-signed certificate generation using higher-level Java classes
     * for public key, issuer name, and issuer private key */
    private void testCertGen_CASigned_UsingJavaClasses()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException, NoSuchAlgorithmException,
               InvalidKeySpecException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        assertNotNull(x509);

        /* Set notBefore/notAfter dates */
        Instant now = Instant.now();
        final Date notBefore = Date.from(now);
        final Date notAfter = Date.from(now.plus(Duration.ofDays(365)));
        x509.setNotBefore(notBefore);
        x509.setNotAfter(notAfter);

        /* Set serial number */
        x509.setSerialNumber(BigInteger.valueOf(12345));

        /* Set Subject Name */
        WolfSSLX509Name subjectName = GenerateTestSubjectName();
        assertNotNull(subjectName);
        x509.setSubjectName(subjectName);

        /* Set Issuer Name from existing PEM file, using server cert since it
         * is a CA, and wolfSSL proper ships a PKCS#8 encoded DER private key
         * needed below */
        WolfSSLCertificate issuer =
            new WolfSSLCertificate(Files.readAllBytes(Paths.get(caCertPem)),
                WolfSSL.SSL_FILETYPE_PEM);
        X509Certificate issuerX509 = issuer.getX509Certificate();
        x509.setIssuerName(issuerX509);

        /* Set Public Key from generated java.security.PublicKey */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();
        PublicKey pubKey = keyPair.getPublic();
        x509.setPublicKey(pubKey);

        /* Set Extensions */
        if (WolfSSL.getLibVersionHex() > 0x05006003) {
            /* Key Usage and Extended Key Usage only work with wolfSSL
             * later than 5.6.3 */
            x509.addExtension(WolfSSL.NID_key_usage,
                "digitalSignature,keyEncipherment,dataEncipherment", false);
            x509.addExtension(WolfSSL.NID_ext_key_usage,
                "clientAuth,serverAuth", false);
        }
        x509.addExtension(WolfSSL.NID_subject_alt_name,
            "test.wolfssl.com", false);
        x509.addExtension(WolfSSL.NID_basic_constraints, false, true);

        /* Sign cert, with CA's private key */
        byte[] privBytes = Files.readAllBytes(Paths.get(caKeyPkcs8Der));
        KeyFactory kf = KeyFactory.getInstance("RSA");
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(privBytes);
        RSAPrivateKey rsaPriv = (RSAPrivateKey)kf.generatePrivate(spec);
        x509.signCert((PrivateKey)rsaPriv, "SHA256");

        /* Output to DER and PEM */
        byte[] derCert = x509.getDer();
        byte[] pemCert = x509.getPem();

        assertNotNull(derCert);
        assertTrue(derCert.length > 0);
        assertNotNull(pemCert);
        assertTrue(pemCert.length > 0);

        /* Sanity check generated cert buffers */
        sanityCheckCertFileBytes(derCert, WolfSSL.SSL_FILETYPE_ASN1);
        sanityCheckCertFileBytes(pemCert, WolfSSL.SSL_FILETYPE_PEM);

        /* Sanity check CertManager can verify signature using expected CA */
        verifyCertSignatureIsCorrect(derCert, WolfSSL.SSL_FILETYPE_ASN1,
            null, 0, issuer.getDer(), WolfSSL.SSL_FILETYPE_ASN1);
        verifyCertSignatureIsCorrect(pemCert, WolfSSL.SSL_FILETYPE_PEM,
            null, 0, issuer.getDer(), WolfSSL.SSL_FILETYPE_ASN1);

        /* Free native memory */
        subjectName.free();
        x509.free();
    }

    /* Test self-signed CA certificate generation with Basic Constraints
     * pathLen set, verifying it round-trips through DER encoding.
     * Requires wolfSSL > 5.8.4 or WOLFSSL_PR9940_PATCH_APPLIED. */
    private void testCertGen_SelfSigned_WithPathLen()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException, NoSuchAlgorithmException {

        WolfSSLCertificate x509 = new WolfSSLCertificate();
        assertNotNull(x509);

        /* Set notBefore/notAfter dates */
        Instant now = Instant.now();
        final Date notBefore = Date.from(now);
        final Date notAfter = Date.from(now.plus(Duration.ofDays(365)));
        x509.setNotBefore(notBefore);
        x509.setNotAfter(notAfter);

        /* Set serial number */
        x509.setSerialNumber(BigInteger.valueOf(99999));

        /* Set Subject Name */
        WolfSSLX509Name subjectName = GenerateTestSubjectName();
        assertNotNull(subjectName);
        x509.setSubjectName(subjectName);

        /* Set Public Key from generated java.security.PublicKey */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();

        /* Test pathLen=0, non-zero (2, 3), and max supported value (127,
         * wolfSSL enforces 7-bit pathLength < 128). */
        int[] pathLens = { 0, 2, 3, 127 };
        for (int expectedPathLen : pathLens) {
            WolfSSLCertificate cert = (expectedPathLen == 0) ? x509 :
                new WolfSSLCertificate();
            if (expectedPathLen != 0) {
                cert.setNotBefore(notBefore);
                cert.setNotAfter(notAfter);
                cert.setSerialNumber(BigInteger.valueOf(99999 +
                    expectedPathLen));
                cert.setSubjectName(subjectName);
            }
            cert.setPublicKey(keyPair.getPublic());

            /* Set Extensions */
            if (WolfSSL.getLibVersionHex() > 0x05006003) {
                cert.addExtension(WolfSSL.NID_key_usage,
                    "digitalSignature,cRLSign,keyCertSign", true);
                cert.addExtension(WolfSSL.NID_ext_key_usage,
                    "clientAuth,serverAuth,OCSPSigning", false);
            }

            /* Basic Constraints: CA=true, pathLen=expectedPathLen. Skip test
             * if pathLen support not compiled in (older wolfSSL). */
            try {
                cert.addExtension(WolfSSL.NID_basic_constraints, true,
                    expectedPathLen, true);
            } catch (WolfSSLException e) {
                if (isNotCompiledIn(e)) {
                    subjectName.free();
                    cert.free();
                    return;
                }
                throw e;
            }

            /* Sign cert, self-signed */
            cert.signCert(keyPair.getPrivate(), "SHA256");

            /* Output to DER */
            byte[] derCert = cert.getDer();
            assertNotNull(derCert);
            assertTrue(derCert.length > 0);

            /* Re-load generated cert and verify pathLen */
            WolfSSLCertificate reloaded = new WolfSSLCertificate(derCert,
                WolfSSL.SSL_FILETYPE_ASN1);
            assertNotNull(reloaded);
            assertEquals(1, reloaded.isCA());
            assertEquals(expectedPathLen, reloaded.getPathLen());

            /* Sanity check generated cert buffers */
            sanityCheckCertFileBytes(derCert, WolfSSL.SSL_FILETYPE_ASN1);

            /* Free native memory */
            reloaded.free();
            cert.free();
        }

        subjectName.free();
    }

    /* Verify setSerialNumber() round-trips through DER encoding on both
     * pre-PR #12172 and post-PR #12172 wolfSSL ASN1_INTEGER formats,
     * including small values and high-bit-set values with leading 0x00. */
    private void testCertGen_SelfSigned_SerialNumberRoundTrip()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException, NoSuchAlgorithmException {

        Instant now = Instant.now();
        final Date notBefore = Date.from(now);
        final Date notAfter = Date.from(now.plus(Duration.ofDays(365)));
        WolfSSLX509Name subjectName = GenerateTestSubjectName();
        assertNotNull(subjectName);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();

        BigInteger[] serials = new BigInteger[] {
            BigInteger.ONE,
            BigInteger.valueOf(12345),
            BigInteger.valueOf(0xFF),
            new BigInteger("80112233445566778899AABBCCDDEEFF", 16),
            /* Max RFC 5280 20-octet positive serial (high bit clear) */
            new BigInteger("7F112233445566778899AABBCCDDEEFF00112233", 16),
            /* Max 19-octet magnitude with high bit set (20 DER octets
             * including the 0x00 sign pad) */
            new BigInteger("80112233445566778899AABBCCDDEEFF001122", 16)
        };

        /* Serials exceeding RFC 5280's 20-octet DER INTEGER limit must fail
         * in setSerialNumber() and never silently truncate:
         * - 20-octet value with high bit set (21 DER octets with 0x00 pad)
         * - 21-octet value with high bit clear
         * - 33-octet value exceeding EXTERNAL_SERIAL_SIZE */
        BigInteger[] oversizedSerials = new BigInteger[] {
            new BigInteger("80112233445566778899AABBCCDDEEFF00112233", 16),
            new BigInteger("01112233445566778899AABBCCDDEEFF0011223344", 16),
            new BigInteger(
                "01112233445566778899AABBCCDDEEFF" +
                "00112233445566778899AABBCCDDEEFF00", 16)
        };

        BigInteger[] nonPositiveSerials = new BigInteger[] {
            BigInteger.ZERO,
            BigInteger.valueOf(-1),
            BigInteger.valueOf(-128),
            BigInteger.valueOf(-256)
        };

        try {
            for (BigInteger expectedSerial : serials) {
                WolfSSLCertificate cert = new WolfSSLCertificate();
                WolfSSLCertificate reloaded = null;
                try {
                    cert.setNotBefore(notBefore);
                    cert.setNotAfter(notAfter);
                    cert.setSerialNumber(expectedSerial);
                    cert.setSubjectName(subjectName);
                    cert.setPublicKey(keyPair.getPublic());
                    cert.signCert(keyPair.getPrivate(), "SHA256");

                    byte[] derCert = cert.getDer();
                    assertNotNull(derCert);
                    assertTrue(derCert.length > 0);

                    reloaded = new WolfSSLCertificate(derCert,
                        WolfSSL.SSL_FILETYPE_ASN1);
                    assertEquals(expectedSerial,
                        reloaded.getX509Certificate().getSerialNumber());
                    assertEquals(expectedSerial, reloaded.getSerial());

                    /* Stale-DER fallback: overwrite serial with a different
                     * high-bit value without re-signing, getSerial() must
                     * return the new value rather than the stale DER serial */
                    BigInteger updatedSerial = new BigInteger(
                        "80AABBCCDDEEFF001122334455667788", 16);
                    if (updatedSerial.equals(expectedSerial)) {
                        updatedSerial = new BigInteger(
                            "90AABBCCDDEEFF001122334455667788", 16);
                    }
                    reloaded.setSerialNumber(updatedSerial);
                    assertEquals(updatedSerial, reloaded.getSerial());
                } finally {
                    if (reloaded != null) {
                        reloaded.free();
                    }
                    cert.free();
                }
            }

            for (BigInteger badSerial : nonPositiveSerials) {
                WolfSSLCertificate cert = new WolfSSLCertificate();
                boolean failed = false;
                try {
                    cert.setSerialNumber(badSerial);
                } catch (WolfSSLException e) {
                    failed = true;
                } finally {
                    cert.free();
                }
                assertTrue("Expected WolfSSLException for non-positive " +
                    "serial: " + badSerial, failed);
            }

            for (BigInteger oversized : oversizedSerials) {
                WolfSSLCertificate cert = new WolfSSLCertificate();
                boolean failed = false;
                try {
                    cert.setSerialNumber(oversized);
                } catch (WolfSSLException e) {
                    failed = true;
                } finally {
                    cert.free();
                }
                assertTrue("Expected WolfSSLException for oversized serial: " +
                    oversized.toString(16), failed);
            }

            /* Direct native validation checks (zero, negative two's-complement,
             * and > CTC_SERIAL_SIZE) plus extractSerialFromDer() edge cases */
            verifyNativeSerialValidationAndDerParser();
        } finally {
            subjectName.free();
        }
    }

    private void verifyNativeSerialValidationAndDerParser() {
        WolfSSLCertificate cert = null;
        try {
            cert = new WolfSSLCertificate();
            Field ptrField = WolfSSLCertificate.class.getDeclaredField(
                "x509Ptr");
            ptrField.setAccessible(true);
            long x509Ptr = ptrField.getLong(cert);

            Method nativeSet = WolfSSLCertificate.class.getDeclaredMethod(
                "X509_set_serialNumber", long.class, byte[].class);
            nativeSet.setAccessible(true);

            byte[] overMax = new byte[21];
            overMax[0] = 0x01;
            byte[][] badNativeInputs = new byte[][] {
                new byte[0],
                new byte[] { 0x00 },
                new byte[] { 0x00, 0x00 },
                new byte[] { (byte)0xFF },
                new byte[] { (byte)0x80, 0x01 },
                overMax
            };
            for (byte[] bad : badNativeInputs) {
                int r = (Integer)nativeSet.invoke(null, x509Ptr, bad);
                assertNotEquals("Native X509_set_serialNumber should reject",
                    WolfSSL.SSL_SUCCESS, r);
            }

            Method extract = WolfSSLCertificate.class.getDeclaredMethod(
                "extractSerialFromDer", byte[].class);
            extract.setAccessible(true);

            /* Long-form 0x81 length on serialNumber INTEGER (no version tag) */
            byte[] longFormDer = new byte[] {
                0x30, 0x07,
                0x30, 0x05,
                0x02, (byte)0x81, 0x02, 0x00, (byte)0x80
            };
            byte[] extracted = (byte[])extract.invoke(null,
                (Object)longFormDer);
            assertArrayEquals(new byte[] { 0x00, (byte)0x80 }, extracted);

            /* Malformed DER inputs must return null cleanly */
            byte[][] malformed = new byte[][] {
                null,
                new byte[0],
                new byte[] { 0x31, 0x00 },
                /* Indefinite length 0x80 */
                new byte[] { 0x30, (byte)0x80, 0x00, 0x00 },
                /* > 4-byte length 0x85 */
                new byte[] { 0x30, (byte)0x85, 0, 0, 0, 0, 1 },
                /* Truncated TBSCertificate */
                new byte[] { 0x30, 0x04, 0x30, 0x02, 0x02 },
                /* Serial length > EXTERNAL_SERIAL_SIZE + 1 (34 bytes) */
                new byte[] {
                    0x30, 0x26, 0x30, 0x24, 0x02, 0x22,
                    1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
                    11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
                    21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
                    31, 32, 33, 34
                }
            };
            for (byte[] badDer : malformed) {
                assertNull(extract.invoke(null, (Object)badDer));
            }
        } catch (Exception e) {
            fail("Unexpected reflection error: " + e);
        } finally {
            if (cert != null) {
                cert.free();
            }
        }
    }

    /* Utility method if needed for testing, print out cert array to file */
    private void writeOutCertFile(byte[] cert, String path)
        throws IOException {
        Files.write(new File(path).toPath(), cert);
    }

    /**
     * Test Subject Alternative Names (SAN) parsing functionality.
     *
     * Tests getSubjectAltNames() and getSubjectAltNamesExtended() methods
     * which return SAN entries with proper type information as per RFC 5280.
     */
    @Test
    public void testSubjectAltNames()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        test_getSubjectAltNames_ServerCert();
        test_getSubjectAltNames_ExampleCert();
        test_getSubjectAltNamesExtended();
        test_getSubjectAltNames_CertWithNoSANs();
        test_getSubjectAltNames_TypeConstants();
    }

    /**
     * Test getSubjectAltNames() with server-cert.pem which has DNS and IP SANs.
     * Server cert has: DNS:example.com, IP Address:127.0.0.1
     */
    public void test_getSubjectAltNames_ServerCert()
        throws WolfSSLException, IOException {

        boolean foundDNS = false;
        boolean foundIP = false;

        String serverCertPath = WolfSSLTestCommon.getPath(serverCertPem);
        WolfSSLCertificate serverCert = null;

        if (WolfSSL.FileSystemEnabled() == true) {
            serverCert = new WolfSSLCertificate(
                serverCertPath, WolfSSL.SSL_FILETYPE_PEM);
        }
        else {
            serverCert = new WolfSSLCertificate(
                fileToByteArray(serverCertPath), WolfSSL.SSL_FILETYPE_PEM);
        }
        assertNotNull(serverCert);

        Collection<List<?>> sans = serverCert.getSubjectAltNames();
        assertNotNull("getSubjectAltNames() returned null", sans);
        assertTrue("Expected at least 2 SANs", sans.size() >= 2);

        for (List<?> san : sans) {
            assertNotNull("SAN entry is null", san);
            assertTrue("SAN entry should have at least 2 elements",
                san.size() >= 2);

            Integer type = (Integer) san.get(0);
            assertNotNull("SAN type is null", type);

            if (type == WolfSSL.ASN_DNS_TYPE) {
                /* DNS name (type 2) */
                Object value = san.get(1);
                assertTrue("DNS value should be String",
                    value instanceof String);
                String dnsName = (String)value;
                if ("example.com".equals(dnsName)) {
                    foundDNS = true;
                }
            }
            else if (type == WolfSSL.ASN_IP_TYPE) {
                /* IP address (type 7) */
                Object value = san.get(1);
                assertTrue("IP value should be byte[]",
                    value instanceof byte[]);
                byte[] ipBytes = (byte[])value;
                /* 127.0.0.1 is 4 bytes: 0x7F, 0x00, 0x00, 0x01 */
                if (ipBytes.length == 4 &&
                    ipBytes[0] == 127 &&
                    ipBytes[1] == 0 &&
                    ipBytes[2] == 0 &&
                    ipBytes[3] == 1) {
                    foundIP = true;
                }
            }
        }

        assertTrue("Did not find DNS SAN 'example.com'", foundDNS);
        assertTrue("Did not find IP SAN '127.0.0.1'", foundIP);

        serverCert.free();
    }

    /**
     * Test getSubjectAltNames() with example-com.der which has multiple
     * DNS SANs.
     */
    public void test_getSubjectAltNames_ExampleCert()
        throws WolfSSLException, IOException {

        String exampleCertPath = WolfSSLTestCommon.getPath(external);
        /* external is ca-google-root.der, use example-com.der instead */
        String exampleComPath = exampleCertPath.replace(
            "ca-google-root.der", "example-com.der");

        WolfSSLCertificate exampleCert = null;

        try {
            if (WolfSSL.FileSystemEnabled() == true) {
                exampleCert = new WolfSSLCertificate(
                    exampleComPath, WolfSSL.SSL_FILETYPE_ASN1);
            }
            else {
                exampleCert = new WolfSSLCertificate(
                    fileToByteArray(exampleComPath), WolfSSL.SSL_FILETYPE_ASN1);
            }
        }
        catch (WolfSSLException e) {
            /* Cert might not exist in test environment */
            return;
        }

        assertNotNull(exampleCert);

        Collection<List<?>> sans = exampleCert.getSubjectAltNames();
        if (sans == null) {
            /* Native method may not be available */
            exampleCert.free();
            return;
        }

        /* example-com.der has 8 DNS SANs */
        assertTrue("Expected multiple DNS SANs", sans.size() >= 1);

        String[] expectedDNS = {
            "www.example.org", "example.com", "example.edu", "example.net",
            "example.org", "www.example.com", "www.example.edu",
            "www.example.net"
        };

        int foundCount = 0;
        for (List<?> san : sans) {
            Integer type = (Integer) san.get(0);
            if (type == WolfSSL.ASN_DNS_TYPE) {
                String dnsName = (String) san.get(1);
                for (String expected : expectedDNS) {
                    if (expected.equals(dnsName)) {
                        foundCount++;
                        break;
                    }
                }
            }
        }

        assertTrue("Expected to find multiple DNS SANs, found: " + foundCount,
            foundCount >= 1);

        exampleCert.free();
    }

    /**
     * Test getSubjectAltNamesExtended() returns full data for otherName.
     * This method should return OID and value bytes for otherName types.
     */
    public void test_getSubjectAltNamesExtended()
        throws WolfSSLException, IOException {

        String serverCertPath = WolfSSLTestCommon.getPath(serverCertPem);
        WolfSSLCertificate serverCert = null;

        if (WolfSSL.FileSystemEnabled() == true) {
            serverCert = new WolfSSLCertificate(
                serverCertPath, WolfSSL.SSL_FILETYPE_PEM);
        }
        else {
            serverCert = new WolfSSLCertificate(
                fileToByteArray(serverCertPath), WolfSSL.SSL_FILETYPE_PEM);
        }
        assertNotNull(serverCert);

        Collection<List<?>> sans = serverCert.getSubjectAltNamesExtended();
        if (sans == null) {
            /* Native method may not be available in some builds */
            serverCert.free();
            return;
        }

        assertTrue("Expected at least 1 SAN", sans.size() >= 1);

        /* Verify structure matches expected format:
         * [type, value] for most types
         * [type, oid, value_bytes] for otherName */
        for (List<?> san : sans) {
            assertNotNull("SAN entry is null", san);
            assertTrue("SAN entry should have at least 2 elements",
                san.size() >= 2);

            Integer type = (Integer) san.get(0);
            assertNotNull("SAN type is null", type);
            assertTrue("Invalid SAN type: " + type,
                type >= 0 && type <= 8);

            /* If otherName (type 0), should have 3 elements */
            if (type == WolfSSL.ASN_OTHER_TYPE) {
                assertTrue("otherName should have 3 elements",
                    san.size() >= 3);
                assertTrue("otherName OID should be String",
                    san.get(1) instanceof String);
                assertTrue("otherName value should be byte[]",
                    san.get(2) instanceof byte[]);
            }
        }

        serverCert.free();
    }

    /**
     * Test getSubjectAltNames() with CA certificate which may have no SANs.
     * If the cert has no SANs, should return an empty collection or null.
     */
    public void test_getSubjectAltNames_CertWithNoSANs()
        throws WolfSSLException, IOException {

        /* CA cert typically doesn't have SANs */
        String caCertPath = WolfSSLTestCommon.getPath(caCertPem);
        WolfSSLCertificate caCert = null;

        if (WolfSSL.FileSystemEnabled() == true) {
            caCert = new WolfSSLCertificate(
                caCertPath, WolfSSL.SSL_FILETYPE_PEM);
        }
        else {
            caCert = new WolfSSLCertificate(
                fileToByteArray(caCertPath), WolfSSL.SSL_FILETYPE_PEM);
        }
        assertNotNull(caCert);

        Collection<List<?>> sans = caCert.getSubjectAltNames();
        /* CA cert may or may not have SANs */
        /* Just verify the method doesn't throw and returns a valid result */
        if (sans != null && !sans.isEmpty()) {
            /* If SANs exist, verify they are well-formed */
            for (List<?> san : sans) {
                assertNotNull("SAN entry should not be null", san);
                assertTrue("SAN entry should have at least 2 elements",
                    san.size() >= 2);
                assertNotNull("SAN type should not be null", san.get(0));
            }
        }

        Collection<List<?>> sansExt = caCert.getSubjectAltNamesExtended();
        /* Extended method should return null for certs without SANs,
         * or a valid collection if SANs exist */
        if (sansExt != null && !sansExt.isEmpty()) {
            for (List<?> san : sansExt) {
                assertNotNull("SAN entry should not be null", san);
                assertTrue("SAN entry should have at least 2 elements",
                    san.size() >= 2);
            }
        }

        caCert.free();
    }

    /**
     * Test that SAN type constants match expected RFC 5280 values.
     */
    public void test_getSubjectAltNames_TypeConstants() {

        /* Verify constants match RFC 5280 GeneralName types */
        assertEquals("ASN_OTHER_TYPE should be 0", 0, WolfSSL.ASN_OTHER_TYPE);
        assertEquals("ASN_RFC822_TYPE should be 1", 1, WolfSSL.ASN_RFC822_TYPE);
        assertEquals("ASN_DNS_TYPE should be 2", 2, WolfSSL.ASN_DNS_TYPE);
        assertEquals("ASN_DIR_TYPE should be 4", 4, WolfSSL.ASN_DIR_TYPE);
        assertEquals("ASN_URI_TYPE should be 6", 6, WolfSSL.ASN_URI_TYPE);
        assertEquals("ASN_IP_TYPE should be 7", 7, WolfSSL.ASN_IP_TYPE);
    }

    /**
     * Test parsing of Microsoft Active Directory UPN (User Principal Name)
     * from an otherName SAN entry.
     *
     * This test demonstrates how to parse MS AD UPN from certificates.
     *
     * MS AD UPN OID: 1.3.6.1.4.1.311.20.2.3
     *
     * This test demonstrates the pattern for parsing MS AD UPN.
     * In a real scenario with an AD certificate containing UPN SAN:
     *
     * WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
     * for (WolfSSLAltName san : sans) {
     *     if (san.isMicrosoftUPN()) {
     *         String upn = san.getOtherNameValueAsString();
     *     }
     * }
     */
    @Test
    public void testMicrosoftADUPNParsing()
        throws WolfSSLException, WolfSSLJNIException, IOException,
               CertificateException, NoSuchAlgorithmException {

        /* MS AD UPN OID */
        final String MS_UPN_OID = "1.3.6.1.4.1.311.20.2.3";

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        /* Test with server cert which has known SANs */
        String serverCertPath = WolfSSLTestCommon.getPath(serverCertPem);
        WolfSSLCertificate serverCert = new WolfSSLCertificate(
            serverCertPath, WolfSSL.SSL_FILETYPE_PEM);
        assertNotNull(serverCert);

        Collection<List<?>> sans = serverCert.getSubjectAltNamesExtended();
        if (sans != null) {
            for (List<?> san : sans) {
                Integer type = (Integer) san.get(0);

                /* If we find an otherName (type 0), verify structure */
                if (type == WolfSSL.ASN_OTHER_TYPE) {
                    assertTrue("otherName should have OID", san.size() >= 2);
                    assertTrue("OID should be String",
                        san.get(1) instanceof String);
                    String oid = (String)san.get(1);
                    assertNotNull("OID should not be null", oid);

                    if (san.size() >= 3) {
                        assertTrue("Value should be byte[]",
                            san.get(2) instanceof byte[]);
                        byte[] valueBytes = (byte[]) san.get(2);
                        assertNotNull("Value bytes should not be null",
                            valueBytes);

                        /* If this is MS UPN, parse the UTF8String value */
                        if (MS_UPN_OID.equals(oid) && valueBytes.length > 2) {
                            /* ASN.1 UTF8String: tag 0x0C + length + data.
                             * Length can be short form (1 byte, <= 127) or
                             * long form (first byte 0x8n, followed by n
                             * bytes of actual length).
                             */
                            if (valueBytes[0] == 0x0C) {
                                int len = valueBytes[1] & 0xFF;
                                int offset = 2;

                                /* Handle long form length encoding */
                                if ((len & 0x80) != 0) {
                                    int numOctets = len & 0x7F;
                                    if (numOctets >= 1 && numOctets <= 4 &&
                                        valueBytes.length >= 2 + numOctets) {
                                        len = 0;
                                        for (int k = 0; k < numOctets; k++) {
                                            len = (len << 8) |
                                                (valueBytes[offset++] & 0xFF);
                                        }
                                    }
                                }

                                if (len > 0 &&
                                    valueBytes.length >= offset + len) {
                                    byte[] strBytes = new byte[len];
                                    System.arraycopy(valueBytes, offset,
                                        strBytes, 0, len);
                                    String upn = new String(strBytes, "UTF-8");
                                    assertNotNull("UPN should not be null",
                                        upn);
                                }
                            }
                        }
                    }
                }
            }
        }

        serverCert.free();

        /* Test with actual MS AD UPN certificate if available */
        test_MSADUPNMigrationPattern();
    }

    /**
     * Test parsing Microsoft AD UPN from certificates using WolfSSLAltName.
     *
     * wolfSSL JNI pattern:
     *   WolfSSLAltName san = ...;
     *   if (san.isMicrosoftUPN()) {
     *       username = san.getOtherNameValueAsString();
     *   }
     */
    private void test_MSADUPNMigrationPattern()
        throws WolfSSLException, IOException {

        /* Check if UPN test cert exists */
        String upnCertPath = sanTestUpnCert;
        File upnCertFile = new File(upnCertPath);

        if (!upnCertFile.exists() || !otherNameSanSupported()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            upnCertPath, WolfSSL.SSL_FILETYPE_PEM);

        try {
            /* Get SANs using the type-safe WolfSSLAltName API */
            WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();

            if (sans == null) {
                return;
            }

            /* Find MS AD UPN and extract username, avoiding names with '$' */
            String deprioritizedUsername = null;
            String finalUsername = null;

            for (WolfSSLAltName san : sans) {
                int type = san.getType();

                /* Check accepted SAN types (0=otherName, 1=email, 2=DNS) */
                if (type != WolfSSLAltName.TYPE_OTHER_NAME &&
                    type != WolfSSLAltName.TYPE_RFC822_NAME &&
                    type != WolfSSLAltName.TYPE_DNS_NAME) {
                    continue;
                }

                String username = null;

                if (san.isMicrosoftUPN()) {
                    /* Parse MS AD UPN - ASN.1 parsing handled internally */
                    username = san.getOtherNameValueAsString();

                    /* Verify we get a valid UPN */
                    assertNotNull("MS UPN should parse to non-null string",
                        username);
                    assertTrue("UPN should contain @ symbol",
                        username.contains("@"));

                } else if (type == WolfSSLAltName.TYPE_OTHER_NAME) {
                    /* Other otherName OID */
                    username = san.getOtherNameValueAsString();
                } else {
                    /* String types: email, DNS */
                    username = san.getStringValue();
                }

                if (username != null) {
                    deprioritizedUsername = username;

                    /* Prefer usernames without '$' (not machine accounts) */
                    if (!username.contains("$")) {
                        finalUsername = username;
                        break;
                    }
                }
            }

            /* Verify we found at least one username */
            assertNotNull("Should find at least one username",
                deprioritizedUsername);

            /* Our test cert has UPNs without '$', so finalUsername
             * should be set */
            assertNotNull("Should find username without '$'", finalUsername);

            /* Verify the UPN values match expected test cert content */
            assertTrue("Username should be a valid UPN format",
                finalUsername.contains("@"));

            /* Test getSubjectAltNamesExtended() for raw byte access */
            Collection<List<?>> sansExt = cert.getSubjectAltNamesExtended();
            assertNotNull("getSubjectAltNamesExtended() should not be null",
                sansExt);

            boolean foundOtherNameWithBytes = false;
            for (List<?> san : sansExt) {
                int type = (Integer) san.get(0);
                if (type == WolfSSLAltName.TYPE_OTHER_NAME && san.size() >= 3) {
                    String oid = (String) san.get(1);
                    byte[] valueBytes = (byte[]) san.get(2);
                    assertNotNull("otherName OID should not be null", oid);
                    assertNotNull("otherName value bytes should not be null",
                        valueBytes);
                    assertTrue("Value bytes should have content",
                        valueBytes.length > 0);
                    foundOtherNameWithBytes = true;
                }
            }
            assertTrue("Should find otherName with bytes in extended API",
                foundOtherNameWithBytes);

        } finally {
            cert.free();
        }
    }

    /**
     * Test regression prevention for SAN parsing functionality.
     *
     * This test ensures the WolfSSLAltName API continues to support all
     * the functionality needed for comprehensive SAN parsing including
     * otherName types used by Microsoft Active Directory.
     */
    @Test
    public void testSANParsingRegressionPrevention()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        test_SAN_OtherNameOID();
        test_SAN_OtherNameValue();
        test_SAN_isMicrosoftUPN();
        test_SAN_AllTypesSupported();
        test_SAN_DeprioritizedUsername();
    }

    /**
     * Test that otherName OID is accessible via getOtherNameOID().
     */
    private void test_SAN_OtherNameOID()
        throws WolfSSLException, IOException {

        String certPath = sanTestUpnCert;
        File certFile = new File(certPath);

        if (!certFile.exists() || !otherNameSanSupported()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            certPath, WolfSSL.SSL_FILETYPE_PEM);

        try {
            WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
            if (sans == null) {
                return;
            }

            boolean foundOID = false;
            for (WolfSSLAltName san : sans) {
                if (san.getType() == WolfSSLAltName.TYPE_OTHER_NAME) {
                    String oid = san.getOtherNameOID();
                    assertNotNull("getOtherNameOID() should return OID", oid);
                    assertTrue("OID should be in dotted format",
                        oid.matches("[0-9]+(\\.[0-9]+)+"));
                    foundOID = true;
                }
            }
            assertTrue("Should find at least one otherName with OID", foundOID);

        } finally {
            cert.free();
        }
    }

    /**
     * Test that otherName value bytes are accessible via getOtherNameValue().
     */
    private void test_SAN_OtherNameValue()
        throws WolfSSLException, IOException {

        String certPath = sanTestUpnCert;
        File certFile = new File(certPath);

        if (!certFile.exists() || !otherNameSanSupported()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            certPath, WolfSSL.SSL_FILETYPE_PEM);

        try {
            WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
            if (sans == null) {
                return;
            }

            boolean foundValue = false;
            for (WolfSSLAltName san : sans) {
                if (san.getType() == WolfSSLAltName.TYPE_OTHER_NAME) {
                    byte[] valueBytes = san.getOtherNameValue();
                    assertNotNull("getOtherNameValue() should return bytes",
                        valueBytes);
                    assertTrue("Value bytes should have content",
                        valueBytes.length > 0);

                    /* Verify ASN.1 structure - should start with tag */
                    assertTrue("Should be valid ASN.1 (tag byte present)",
                        valueBytes.length >= 2);

                    foundValue = true;
                }
            }
            assertTrue("Should find at least one otherName with value",
                foundValue);

        } finally {
            cert.free();
        }
    }

    /**
     * Test isMicrosoftUPN() method for detecting MS AD UPN certificates.
     */
    private void test_SAN_isMicrosoftUPN()
        throws WolfSSLException, IOException {

        String certPath = sanTestUpnCert;
        File certFile = new File(certPath);

        if (!certFile.exists() || !otherNameSanSupported()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            certPath, WolfSSL.SSL_FILETYPE_PEM);

        try {
            WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
            if (sans == null) {
                return;
            }

            boolean foundMSUPN = false;
            for (WolfSSLAltName san : sans) {
                if (san.isMicrosoftUPN()) {
                    foundMSUPN = true;

                    /* Verify OID matches MS UPN */
                    assertEquals("MS UPN should have correct OID",
                        WolfSSLAltName.OID_MS_UPN, san.getOtherNameOID());

                    /* Verify value parses as string */
                    String upn = san.getOtherNameValueAsString();
                    assertNotNull("MS UPN value should parse as string", upn);
                    assertTrue("UPN should contain @", upn.contains("@"));
                }
            }
            assertTrue("Test cert should contain MS UPN", foundMSUPN);

        } finally {
            cert.free();
        }
    }

    /**
     * Test that all SAN types are properly supported.
     */
    private void test_SAN_AllTypesSupported()
        throws WolfSSLException, IOException {

        String certPath = sanTestAllTypesCert;
        File certFile = new File(certPath);

        if (!certFile.exists()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            certPath, WolfSSL.SSL_FILETYPE_PEM);

        try {
            WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
            if (sans == null) {
                return;
            }

            /* Track which types we find */
            boolean foundOtherName = false;
            boolean foundEmail = false;
            boolean foundDNS = false;
            boolean foundURI = false;
            boolean foundIP = false;
            boolean foundDirName = false;

            for (WolfSSLAltName san : sans) {
                switch (san.getType()) {
                    case WolfSSLAltName.TYPE_OTHER_NAME:
                        foundOtherName = true;
                        assertNotNull("otherName should have OID",
                            san.getOtherNameOID());
                        break;
                    case WolfSSLAltName.TYPE_RFC822_NAME:
                        foundEmail = true;
                        assertNotNull("email should have value",
                            san.getStringValue());
                        assertTrue("email should contain @",
                            san.getStringValue().contains("@"));
                        break;
                    case WolfSSLAltName.TYPE_DNS_NAME:
                        foundDNS = true;
                        assertNotNull("DNS should have value",
                            san.getStringValue());
                        break;
                    case WolfSSLAltName.TYPE_URI:
                        foundURI = true;
                        assertNotNull("URI should have value",
                            san.getStringValue());
                        break;
                    case WolfSSLAltName.TYPE_IP_ADDRESS:
                        foundIP = true;
                        assertNotNull("IP should have bytes",
                            san.getIPAddress());
                        assertNotNull("IP should have string",
                            san.getIPAddressString());
                        break;
                    case WolfSSLAltName.TYPE_DIRECTORY_NAME:
                        foundDirName = true;
                        assertNotNull("dirName should have value",
                            san.getStringValue());
                        break;
                }
            }

            /* Verify we found the expected types in all-types cert */
            if (otherNameSanSupported()) {
                assertTrue("Should find otherName", foundOtherName);
            }
            assertTrue("Should find email", foundEmail);
            assertTrue("Should find DNS", foundDNS);
            assertTrue("Should find URI", foundURI);
            assertTrue("Should find IP", foundIP);
            assertTrue("Should find dirName", foundDirName);

        } finally {
            cert.free();
        }
    }

    /**
     * Test the "deprioritized username" pattern for SAN parsing.
     * Avoids usernames containing '$' (MS computer accounts).
     */
    private void test_SAN_DeprioritizedUsername()
        throws WolfSSLException, IOException {

        String certPath = sanTestUpnCert;
        File certFile = new File(certPath);

        if (!certFile.exists()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            certPath, WolfSSL.SSL_FILETYPE_PEM);

        try {
            WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
            if (sans == null) {
                return;
            }

            /* Implement the deprioritized username pattern */
            String deprioritizedUsername = null;
            String finalUsername = null;

            for (WolfSSLAltName san : sans) {
                String username = null;

                if (san.isMicrosoftUPN()) {
                    username = san.getOtherNameValueAsString();
                } else if (san.getType() == WolfSSLAltName.TYPE_RFC822_NAME ||
                           san.getType() == WolfSSLAltName.TYPE_DNS_NAME) {
                    username = san.getStringValue();
                }

                if (username != null) {
                    deprioritizedUsername = username;
                    /* Prefer usernames without '$' */
                    if (!username.contains("$")) {
                        finalUsername = username;
                        break;
                    }
                }
            }

            /* Verify pattern works */
            assertNotNull("Should find at least one username",
                deprioritizedUsername);

            /* Our test cert UPNs don't have '$', so finalUsername
             * should be set */
            if (finalUsername != null) {
                assertFalse("Final username should not contain '$'",
                    finalUsername.contains("$"));
            }

        } finally {
            cert.free();
        }
    }

    /**
     * Test WolfSSLAltName class and getSubjectAltNamesArray() method.
     *
     * This tests the type-safe API for accessing Subject Alternative Names.
     */
    @Test
    public void testWolfSSLAltNameClass()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        test_getSubjectAltNamesArray_ServerCert();
        test_WolfSSLAltName_TypeConstants();
        test_WolfSSLAltName_Methods();
        test_WolfSSLAltName_EqualsHashCode();
        test_getSubjectAltNamesArray_DefensiveCopy();
    }

    /**
     * Test getSubjectAltNamesArray() with server cert.
     */
    public void test_getSubjectAltNamesArray_ServerCert()
        throws WolfSSLException, IOException {

        boolean foundDNS = false;
        boolean foundIP = false;

        if (WolfSSL.FileSystemEnabled() != true) {
            return;
        }

        String serverCertPath = WolfSSLTestCommon.getPath(serverCertPem);
        WolfSSLCertificate serverCert = new WolfSSLCertificate(
            serverCertPath, WolfSSL.SSL_FILETYPE_PEM);
        assertNotNull(serverCert);

        WolfSSLAltName[] sans = serverCert.getSubjectAltNamesArray();
        if (sans == null) {
            serverCert.free();
            return;
        }

        assertTrue("Expected at least 2 SANs", sans.length >= 2);

        for (WolfSSLAltName san : sans) {
            assertNotNull("SAN entry should not be null", san);

            if (san.getType() == WolfSSLAltName.TYPE_DNS_NAME) {
                String dnsName = san.getStringValue();
                assertNotNull("DNS value should not be null", dnsName);
                if ("example.com".equals(dnsName)) {
                    foundDNS = true;
                }
                /* Test toString() */
                assertTrue("toString() should contain dNSName",
                    san.toString().contains("dNSName"));
            }
            else if (san.getType() == WolfSSLAltName.TYPE_IP_ADDRESS) {
                byte[] ipBytes = san.getIPAddress();
                assertNotNull("IP bytes should not be null", ipBytes);
                String ipStr = san.getIPAddressString();
                assertNotNull("IP string should not be null", ipStr);
                if ("127.0.0.1".equals(ipStr)) {
                    foundIP = true;
                }
                /* Test getValue() for IP */
                assertEquals("getValue() should match getIPAddressString()",
                    ipStr, san.getValue());
            }
        }

        assertTrue("Did not find DNS SAN 'example.com'", foundDNS);
        assertTrue("Did not find IP SAN '127.0.0.1'", foundIP);

        serverCert.free();
    }

    /**
     * Test WolfSSLAltName type constants.
     */
    public void test_WolfSSLAltName_TypeConstants() {

        /* Verify constants match RFC 5280 GeneralName types */
        assertEquals("TYPE_OTHER_NAME should be 0",
            0, WolfSSLAltName.TYPE_OTHER_NAME);
        assertEquals("TYPE_RFC822_NAME should be 1",
            1, WolfSSLAltName.TYPE_RFC822_NAME);
        assertEquals("TYPE_DNS_NAME should be 2",
            2, WolfSSLAltName.TYPE_DNS_NAME);
        assertEquals("TYPE_X400_ADDRESS should be 3",
            3, WolfSSLAltName.TYPE_X400_ADDRESS);
        assertEquals("TYPE_DIRECTORY_NAME should be 4",
            4, WolfSSLAltName.TYPE_DIRECTORY_NAME);
        assertEquals("TYPE_EDI_PARTY_NAME should be 5",
            5, WolfSSLAltName.TYPE_EDI_PARTY_NAME);
        assertEquals("TYPE_URI should be 6",
            6, WolfSSLAltName.TYPE_URI);
        assertEquals("TYPE_IP_ADDRESS should be 7",
            7, WolfSSLAltName.TYPE_IP_ADDRESS);
        assertEquals("TYPE_REGISTERED_ID should be 8",
            8, WolfSSLAltName.TYPE_REGISTERED_ID);

        /* Verify MS UPN OID constant */
        assertEquals("OID_MS_UPN should be correct",
            "1.3.6.1.4.1.311.20.2.3", WolfSSLAltName.OID_MS_UPN);
    }

    /**
     * Test WolfSSLAltName helper methods using real certificate data.
     */
    public void test_WolfSSLAltName_Methods()
        throws WolfSSLException, IOException {

        if (WolfSSL.FileSystemEnabled() != true) {
            return;
        }

        /* Get SANs from server cert to test methods on real objects */
        String serverCertPath = WolfSSLTestCommon.getPath(serverCertPem);
        WolfSSLCertificate serverCert = new WolfSSLCertificate(
            serverCertPath, WolfSSL.SSL_FILETYPE_PEM);
        WolfSSLAltName[] sans = serverCert.getSubjectAltNamesArray();

        if (sans == null || sans.length == 0) {
            serverCert.free();
            return;
        }

        /* Find DNS and IP entries to test methods */
        WolfSSLAltName dnsEntry = null;
        WolfSSLAltName ipEntry = null;

        for (WolfSSLAltName san : sans) {
            if (san.getType() == WolfSSLAltName.TYPE_DNS_NAME) {
                dnsEntry = san;
            }
            else if (san.getType() == WolfSSLAltName.TYPE_IP_ADDRESS) {
                ipEntry = san;
            }
        }

        /* Test DNS entry methods */
        if (dnsEntry != null) {
            assertEquals("getTypeName() for DNS should be dNSName",
                "dNSName", dnsEntry.getTypeName());
            assertNotNull("getStringValue() should not be null",
                dnsEntry.getStringValue());
            assertEquals("getValue() should match getStringValue()",
                dnsEntry.getStringValue(), dnsEntry.getValue());
            assertTrue("toString() should contain type name",
                dnsEntry.toString().contains("dNSName"));
            assertNull("getIPAddress() should be null for DNS",
                dnsEntry.getIPAddress());
            assertNull("getOtherNameOID() should be null for DNS",
                dnsEntry.getOtherNameOID());
            assertFalse("isMicrosoftUPN() should be false for DNS",
                dnsEntry.isMicrosoftUPN());
        }

        /* Test IP entry methods */
        if (ipEntry != null) {
            assertEquals("getTypeName() for IP should be iPAddress",
                "iPAddress", ipEntry.getTypeName());
            byte[] ipBytes = ipEntry.getIPAddress();
            assertNotNull("getIPAddress() should not be null", ipBytes);
            assertTrue("IP should be 4 or 16 bytes",
                ipBytes.length == 4 || ipBytes.length == 16);
            String ipStr = ipEntry.getIPAddressString();
            assertNotNull("getIPAddressString() should not be null", ipStr);
            assertEquals("getValue() should match IP string",
                ipStr, ipEntry.getValue());
            assertTrue("toString() should contain iPAddress",
                ipEntry.toString().contains("iPAddress"));
            assertNull("getStringValue() should be null for IP",
                ipEntry.getStringValue());
        }

        /* Test equals() - same entry should equal itself */
        if (dnsEntry != null) {
            assertEquals("Entry should equal itself", dnsEntry, dnsEntry);
            assertEquals("hashCode should be consistent",
                dnsEntry.hashCode(), dnsEntry.hashCode());
        }

        serverCert.free();
    }

    /**
     * Test WolfSSLAltName equals() and hashCode() methods thoroughly.
     */
    public void test_WolfSSLAltName_EqualsHashCode()
        throws WolfSSLException, IOException {

        if (WolfSSL.FileSystemEnabled() != true) {
            return;
        }

        /* Load cert with SANs */
        String serverCertPath = WolfSSLTestCommon.getPath(serverCertPem);
        WolfSSLCertificate cert1 = new WolfSSLCertificate(
            serverCertPath, WolfSSL.SSL_FILETYPE_PEM);
        WolfSSLCertificate cert2 = new WolfSSLCertificate(
            serverCertPath, WolfSSL.SSL_FILETYPE_PEM);

        WolfSSLAltName[] sans1 = cert1.getSubjectAltNamesArray();
        WolfSSLAltName[] sans2 = cert2.getSubjectAltNamesArray();

        if (sans1 == null || sans2 == null || sans1.length == 0) {
            cert1.free();
            cert2.free();
            return;
        }

        /* Test reflexive: x.equals(x) should return true */
        assertTrue("equals() should be reflexive",
            sans1[0].equals(sans1[0]));

        /* Test symmetric: x.equals(y) should match y.equals(x) */
        if (sans1.length > 0 && sans2.length > 0) {
            boolean eq1 = sans1[0].equals(sans2[0]);
            boolean eq2 = sans2[0].equals(sans1[0]);
            assertEquals("equals() should be symmetric", eq1, eq2);

            /* If equal, hashCodes must match */
            if (eq1) {
                assertEquals("Equal objects must have same hashCode",
                    sans1[0].hashCode(), sans2[0].hashCode());
            }
        }

        /* Test null: x.equals(null) should return false */
        assertFalse("equals(null) should return false",
            sans1[0].equals(null));

        /* Test different type: x.equals(differentType) should return false */
        assertFalse("equals(String) should return false",
            sans1[0].equals("not a WolfSSLAltName"));

        /* Test consistency: multiple calls should return same result */
        boolean result1 = sans1[0].equals(sans2[0]);
        boolean result2 = sans1[0].equals(sans2[0]);
        assertEquals("equals() should be consistent", result1, result2);

        /* Test hashCode consistency */
        int hash1 = sans1[0].hashCode();
        int hash2 = sans1[0].hashCode();
        assertEquals("hashCode() should be consistent", hash1, hash2);

        cert1.free();
        cert2.free();
    }

    /**
     * Test that getSubjectAltNamesArray() returns a copy.
     */
    public void test_getSubjectAltNamesArray_DefensiveCopy()
        throws WolfSSLException, IOException {

        if (WolfSSL.FileSystemEnabled() != true) {
            return;
        }

        String serverCertPath = WolfSSLTestCommon.getPath(serverCertPem);
        WolfSSLCertificate cert = new WolfSSLCertificate(
            serverCertPath, WolfSSL.SSL_FILETYPE_PEM);

        WolfSSLAltName[] sans1 = cert.getSubjectAltNamesArray();
        WolfSSLAltName[] sans2 = cert.getSubjectAltNamesArray();

        if (sans1 == null || sans2 == null) {
            cert.free();
            fail("no SANs found in certificate");
            return;
        }

        /* Arrays should be different objects (copy) */
        assertNotSame("getSubjectAltNamesArray() should return copy",
            sans1, sans2);

        /* But contents should be equal */
        assertEquals("Arrays should have same length",
            sans1.length, sans2.length);

        for (int i = 0; i < sans1.length; i++) {
            assertEquals("Array elements should be equal",
                sans1[i], sans2[i]);
        }

        /* Modifying returned array should not affect future calls */
        int origLen = sans1.length;
        sans1[0] = null;  /* Modify the first array */
        WolfSSLAltName[] sans3 = cert.getSubjectAltNamesArray();
        assertNotNull("Modification should not affect cached data", sans3[0]);
        assertEquals("Length should remain unchanged", origLen, sans3.length);

        cert.free();
    }

    /**
     * Test SAN parsing with generated test certificates that have all
     * supported SAN types (DNS, IP, email, URI, otherName/UPN,
     * directoryName, registeredID).
     *
     * Test certificates are generated by:
     * examples/certs/generate-san-test-certs.sh
     */
    @Test
    public void testSANTestCertificates()
        throws WolfSSLException, WolfSSLJNIException, IOException {

        Assume.assumeTrue(WolfSSL.FileSystemEnabled());

        /* Check if test certs exist */
        File sanDir = new File(sanTestDir);
        Assume.assumeTrue(sanDir.exists() && sanDir.isDirectory());

        test_SAN_DnsAndIp();
        test_SAN_EmailAndUri();
        test_SAN_OtherNameUPN();
        test_SAN_DirName();
        test_SAN_AllTypes();
        test_SAN_DerFormat();
        test_SAN_CaCertVerification();
    }

    /**
     * Test DNS and IP address SANs.
     * Certificate has: DNS:localhost, DNS:example.com, DNS:*.wildcard.com,
     *   IP:127.0.0.1, IP:192.168.1.1, IP:::1, IP:fe80::1
     */
    private void test_SAN_DnsAndIp()
        throws WolfSSLException, IOException {

        String certPath = sanTestDnsIpCert;
        File certFile = new File(certPath);
        if (!certFile.exists()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            certPath, WolfSSL.SSL_FILETYPE_PEM);
        assertNotNull(cert);

        WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
        if (sans == null) {
            cert.free();
            return;
        }

        /* Should have at least 7 SANs: 3 DNS + 4 IP */
        assertTrue("Expected at least 7 SANs, got " + sans.length,
            sans.length >= 7);

        /* Track what we find */
        boolean foundLocalhost = false;
        boolean foundExampleCom = false;
        boolean foundWildcard = false;
        boolean foundIPv4_127 = false;
        boolean foundIPv4_192 = false;
        boolean foundIPv6_loopback = false;
        boolean foundIPv6_linklocal = false;

        for (WolfSSLAltName san : sans) {
            if (san.getType() == WolfSSLAltName.TYPE_DNS_NAME) {
                String dns = san.getStringValue();
                if ("localhost".equals(dns)) foundLocalhost = true;
                if ("example.com".equals(dns)) foundExampleCom = true;
                if ("*.wildcard.com".equals(dns)) foundWildcard = true;
            }
            else if (san.getType() == WolfSSLAltName.TYPE_IP_ADDRESS) {
                String ip = san.getIPAddressString();
                byte[] ipBytes = san.getIPAddress();

                if (ipBytes.length == 4) {
                    /* IPv4 */
                    if ("127.0.0.1".equals(ip)) foundIPv4_127 = true;
                    if ("192.168.1.1".equals(ip)) foundIPv4_192 = true;
                }
                else if (ipBytes.length == 16) {
                    /* IPv6 - check for loopback and link-local.
                     * InetAddress produces canonical format (e.g., "::1")
                     * so check for both expanded and compressed forms */
                    if (ip != null && (ip.equals("::1") ||
                        ip.equals("0:0:0:0:0:0:0:1"))) {
                        foundIPv6_loopback = true;
                    }
                    if (ip != null && ip.toLowerCase().startsWith("fe80:")) {
                        foundIPv6_linklocal = true;
                    }
                }
            }
        }

        assertTrue("Did not find DNS 'localhost'", foundLocalhost);
        assertTrue("Did not find DNS 'example.com'", foundExampleCom);
        assertTrue("Did not find DNS '*.wildcard.com'", foundWildcard);
        assertTrue("Did not find IPv4 '127.0.0.1'", foundIPv4_127);
        assertTrue("Did not find IPv4 '192.168.1.1'", foundIPv4_192);
        assertTrue("Did not find IPv6 loopback", foundIPv6_loopback);
        assertTrue("Did not find IPv6 link-local", foundIPv6_linklocal);

        cert.free();
    }

    /**
     * Test Email (rfc822Name) and URI SANs.
     * Certificate has: email:test@example.com, email:admin@wolfssl.com,
     *   URI:https://www.wolfssl.com, URI:ldap://ldap.example.com/cn=test
     */
    private void test_SAN_EmailAndUri()
        throws WolfSSLException, IOException {

        String certPath = sanTestEmailUriCert;
        File certFile = new File(certPath);
        if (!certFile.exists()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            certPath, WolfSSL.SSL_FILETYPE_PEM);
        assertNotNull(cert);

        WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
        if (sans == null) {
            cert.free();
            return;
        }

        /* Should have at least 4 SANs: 2 email + 2 URI */
        assertTrue("Expected at least 4 SANs, got " + sans.length,
            sans.length >= 4);

        boolean foundEmail1 = false;
        boolean foundEmail2 = false;
        boolean foundUri1 = false;
        boolean foundUri2 = false;

        for (WolfSSLAltName san : sans) {
            if (san.getType() == WolfSSLAltName.TYPE_RFC822_NAME) {
                String email = san.getStringValue();
                assertEquals("getTypeName() should be rfc822Name",
                    "rfc822Name", san.getTypeName());
                if ("test@example.com".equals(email)) foundEmail1 = true;
                if ("admin@wolfssl.com".equals(email)) foundEmail2 = true;
            }
            else if (san.getType() == WolfSSLAltName.TYPE_URI) {
                String uri = san.getStringValue();
                assertEquals(
                    "getTypeName() should be uniformResourceIdentifier",
                    "uniformResourceIdentifier", san.getTypeName());
                if ("https://www.wolfssl.com".equals(uri)) foundUri1 = true;
                if (uri != null && uri.contains("ldap://ldap.example.com")) {
                    foundUri2 = true;
                }
            }
        }

        assertTrue("Did not find email 'test@example.com'", foundEmail1);
        assertTrue("Did not find email 'admin@wolfssl.com'", foundEmail2);
        assertTrue("Did not find URI 'https://www.wolfssl.com'", foundUri1);
        assertTrue("Did not find LDAP URI", foundUri2);

        cert.free();
    }

    /**
     * Test otherName SAN with Microsoft UPN.
     * Certificate has: otherName UPN:testuser@example.com,
     *   otherName UPN:admin@wolfssl.local, email:testuser@example.com
     */
    private void test_SAN_OtherNameUPN()
        throws WolfSSLException, IOException {

        String certPath = sanTestUpnCert;
        File certFile = new File(certPath);
        if (!certFile.exists() || !otherNameSanSupported()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            certPath, WolfSSL.SSL_FILETYPE_PEM);
        assertNotNull(cert);

        WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
        if (sans == null) {
            cert.free();
            return;
        }

        /* Should have at least 2 otherName SANs + 1 email */
        assertTrue("Expected at least 3 SANs, got " + sans.length,
            sans.length >= 3);

        boolean foundUPN1 = false;
        boolean foundUPN2 = false;
        int otherNameCount = 0;

        for (WolfSSLAltName san : sans) {
            if (san.getType() == WolfSSLAltName.TYPE_OTHER_NAME) {
                otherNameCount++;
                assertEquals("getTypeName() should be otherName",
                    "otherName", san.getTypeName());

                String oid = san.getOtherNameOID();
                assertNotNull("otherName OID should not be null", oid);

                /* Check if this is MS UPN */
                if (WolfSSLAltName.OID_MS_UPN.equals(oid)) {
                    assertTrue("isMicrosoftUPN() should return true",
                        san.isMicrosoftUPN());

                    byte[] valueBytes = san.getOtherNameValue();
                    assertNotNull("otherName value bytes should not be null",
                        valueBytes);

                    String upnStr = san.getOtherNameValueAsString();
                    if (upnStr != null) {
                        if (upnStr.contains("testuser@example.com")) {
                            foundUPN1 = true;
                        }
                        if (upnStr.contains("admin@wolfssl.local")) {
                            foundUPN2 = true;
                        }
                    }

                    /* Test getValue() for otherName */
                    String val = san.getValue();
                    assertNotNull("getValue() should not be null for UPN", val);
                }

                /* Test toString() contains OID info */
                String str = san.toString();
                assertTrue("toString() should contain OID",
                    str.contains("OID="));
            }
        }

        assertTrue("Expected at least 2 otherName SANs, got " + otherNameCount,
            otherNameCount >= 2);
        assertTrue("Did not find UPN 'testuser@example.com'", foundUPN1);
        assertTrue("Did not find UPN 'admin@wolfssl.local'", foundUPN2);

        cert.free();
    }

    /**
     * Test directoryName SANs.
     * Certificate has: dirName entries.
     */
    private void test_SAN_DirName()
        throws WolfSSLException, IOException {

        String certPath = sanTestDirNameRidCert;
        File certFile = new File(certPath);
        if (!certFile.exists()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            certPath, WolfSSL.SSL_FILETYPE_PEM);
        assertNotNull(cert);

        WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
        if (sans == null) {
            cert.free();
            return;
        }

        /* Should have at least 2 dirName entries */
        assertTrue("Expected at least 2 SANs, got " + sans.length,
            sans.length >= 2);

        int dirNameCount = 0;

        for (WolfSSLAltName san : sans) {
            if (san.getType() == WolfSSLAltName.TYPE_DIRECTORY_NAME) {
                dirNameCount++;
                assertEquals("getTypeName() should be directoryName",
                    "directoryName", san.getTypeName());

                String dirName = san.getStringValue();
                assertNotNull("directoryName value should not be null",
                    dirName);

                /* Verify dirName contains expected DN components */
                assertTrue("dirName should contain CN",
                    dirName.contains("CN=") || dirName.contains("Directory"));
            }
        }

        assertTrue("Expected at least 2 directoryName SANs, got " +
            dirNameCount, dirNameCount >= 2);

        cert.free();
    }

    /**
     * Test comprehensive certificate with multiple SAN types.
     * Certificate has: otherName (UPN), rfc822Name (email), dNSName,
     *   directoryName, URI, iPAddress (v4 and v6).
     *
     * Note: registeredID (type 8) is excluded from this test cert as it
     * can cause parsing issues in some wolfSSL builds.
     */
    private void test_SAN_AllTypes()
        throws WolfSSLException, IOException {

        String certPath = sanTestAllTypesCert;
        File certFile = new File(certPath);
        if (!certFile.exists()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            certPath, WolfSSL.SSL_FILETYPE_PEM);
        assertNotNull(cert);

        WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
        if (sans == null) {
            cert.free();
            return;
        }

        /* Should have many SANs (otherName, email x2, DNS x3, dirName,
         * URI x2, IP x4) = at least 13 */
        assertTrue("Expected at least 10 SANs, got " + sans.length,
            sans.length >= 10);

        /* Track found types */
        boolean foundOtherName = false;
        boolean foundEmail = false;
        boolean foundDNS = false;
        boolean foundDirName = false;
        boolean foundURI = false;
        boolean foundIPv4 = false;
        boolean foundIPv6 = false;

        /* Track specific values */
        boolean foundUPN = false;
        boolean foundLocalhost = false;
        boolean foundWolfSSLUri = false;

        for (WolfSSLAltName san : sans) {
            int type = san.getType();

            switch (type) {
                case WolfSSLAltName.TYPE_OTHER_NAME:
                    foundOtherName = true;
                    if (san.isMicrosoftUPN()) {
                        String upn = san.getOtherNameValueAsString();
                        if (upn != null &&
                            upn.contains("allsantypes@wolfssl.com")) {
                            foundUPN = true;
                        }
                    }
                    break;

                case WolfSSLAltName.TYPE_RFC822_NAME:
                    foundEmail = true;
                    break;

                case WolfSSLAltName.TYPE_DNS_NAME:
                    foundDNS = true;
                    if ("localhost".equals(san.getStringValue())) {
                        foundLocalhost = true;
                    }
                    break;

                case WolfSSLAltName.TYPE_DIRECTORY_NAME:
                    foundDirName = true;
                    break;

                case WolfSSLAltName.TYPE_URI:
                    foundURI = true;
                    String uri = san.getStringValue();
                    if (uri != null &&
                        uri.contains("https://www.wolfssl.com")) {
                        foundWolfSSLUri = true;
                    }
                    break;

                case WolfSSLAltName.TYPE_IP_ADDRESS:
                    byte[] ipBytes = san.getIPAddress();
                    if (ipBytes != null) {
                        if (ipBytes.length == 4) {
                            foundIPv4 = true;
                        }
                        else if (ipBytes.length == 16) {
                            foundIPv6 = true;
                        }
                    }
                    break;

                default:
                    /* Ignore other types */
                    break;
            }
        }

        /* Verify all expected types found */
        if (otherNameSanSupported()) {
            assertTrue("Did not find otherName SAN", foundOtherName);
        }
        assertTrue("Did not find rfc822Name (email) SAN", foundEmail);
        assertTrue("Did not find dNSName SAN", foundDNS);
        assertTrue("Did not find directoryName SAN", foundDirName);
        assertTrue("Did not find URI SAN", foundURI);
        assertTrue("Did not find IPv4 SAN", foundIPv4);
        assertTrue("Did not find IPv6 SAN", foundIPv6);

        /* Verify specific values */
        if (otherNameSanSupported()) {
            assertTrue("Did not find UPN 'allsantypes@wolfssl.com'",
                foundUPN);
        }
        assertTrue("Did not find DNS 'localhost'", foundLocalhost);
        assertTrue("Did not find URI 'https://www.wolfssl.com'",
            foundWolfSSLUri);

        cert.free();
    }

    /**
     * Test SAN parsing with DER format certificates.
     * Verifies that DER files work the same as PEM files.
     */
    private void test_SAN_DerFormat()
        throws WolfSSLException, IOException {

        /* Test all-types cert in DER format */
        String derPath = sanTestAllTypesDer;
        File derFile = new File(derPath);
        if (!derFile.exists()) {
            return;
        }

        WolfSSLCertificate cert = new WolfSSLCertificate(
            derPath, WolfSSL.SSL_FILETYPE_ASN1);
        assertNotNull(cert);

        WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
        if (sans == null) {
            cert.free();
            return;
        }

        /* Verify we got SANs from DER format */
        assertTrue("Expected SANs from DER cert, got " + sans.length,
            sans.length >= 10);

        /* Verify at least DNS and IP types are present */
        boolean foundDNS = false;
        boolean foundIP = false;

        for (WolfSSLAltName san : sans) {
            if (san.getType() == WolfSSLAltName.TYPE_DNS_NAME) {
                foundDNS = true;
            }
            else if (san.getType() == WolfSSLAltName.TYPE_IP_ADDRESS) {
                foundIP = true;
            }
        }

        assertTrue("Did not find DNS SAN in DER cert", foundDNS);
        assertTrue("Did not find IP SAN in DER cert", foundIP);

        /* Also test dns-ip.der */
        String dnsIpDerPath = sanTestDnsIpDer;
        File dnsIpDerFile = new File(dnsIpDerPath);
        if (dnsIpDerFile.exists()) {
            WolfSSLCertificate dnsIpCert = new WolfSSLCertificate(
                dnsIpDerPath, WolfSSL.SSL_FILETYPE_ASN1);
            assertNotNull(dnsIpCert);

            WolfSSLAltName[] dnsIpSans = dnsIpCert.getSubjectAltNamesArray();
            if (dnsIpSans != null) {
                assertTrue("Expected SANs from dns-ip DER cert",
                    dnsIpSans.length >= 7);
            }

            dnsIpCert.free();
        }

        cert.free();
    }

    /**
     * Test CA certificate and verification of test certificates.
     * Verifies the CA cert was generated correctly and can verify
     * the signed test certificates.
     */
    private void test_SAN_CaCertVerification()
        throws WolfSSLException, IOException {

        String caCertPath = sanTestCaCert;
        File caCertFile = new File(caCertPath);
        if (!caCertFile.exists()) {
            return;
        }

        /* Load CA certificate */
        WolfSSLCertificate caCert = new WolfSSLCertificate(
            caCertPath, WolfSSL.SSL_FILETYPE_PEM);
        assertNotNull(caCert);

        /* Verify CA cert properties - isCA() returns 1 for CA certs */
        assertTrue("CA cert should be CA", caCert.isCA() == 1);
        String caSubject = caCert.getSubject();
        assertNotNull("CA subject should not be null", caSubject);
        assertTrue("CA subject should contain 'SAN Test CA'",
            caSubject.contains("SAN Test CA"));

        /* Load a test certificate and verify it was signed by CA */
        String testCertPath = sanTestAllTypesCert;
        File testCertFile = new File(testCertPath);
        if (testCertFile.exists()) {
            WolfSSLCertificate testCert = new WolfSSLCertificate(
                testCertPath, WolfSSL.SSL_FILETYPE_PEM);
            assertNotNull(testCert);

            /* Get issuer and verify it matches CA subject */
            String issuer = testCert.getIssuer();
            assertNotNull("Test cert issuer should not be null", issuer);
            assertTrue("Test cert issuer should contain 'SAN Test CA'",
                issuer.contains("SAN Test CA"));

            /* Verify the test cert with CA public key */
            byte[] caPubKey = caCert.getPubkey();
            if (caPubKey != null) {
                boolean verified = testCert.verify(caPubKey,
                    caPubKey.length);
                assertTrue("Test cert should verify with CA key", verified);
            }

            testCert.free();
        }

        caCert.free();
    }

    /* Self-signed Ed25519 CA cert */
    private static final String ED25519_CA_CERT =
        "MIIBQDCB86ADAgECAhQhpLTEuD/M7nf3nJdWdmTyeCprFjAFBgMrZXAwFTETMB" +
        "EGA1UEAwwKRWQyNTUxOSBDQTAgFw0yNjAxMDEwMDAwMDBaGA8yMTI2MDEwMTAw" +
        "MDAwMFowFTETMBEGA1UEAwwKRWQyNTUxOSBDQTAqMAUGAytlcAMhAPzvB0TIXj" +
        "fXDrTqad6FFY6Nyum4AfjOFyG7T3t/we42o1MwUTAdBgNVHQ4EFgQUNYG7mP2z" +
        "nf8nKAedy/abdBCtHWEwHwYDVR0jBBgwFoAUNYG7mP2znf8nKAedy/abdBCtHW" +
        "EwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQA0t36reOIHqPB3T7R/DWTXTRIt" +
        "Gh2Cagk5F5NW+mGaOYR1w8MoPr/zXfopTG2CCDlAVBs2UX8fNwF+2QC98Z8B";

    @Test
    public void testVerifyEd25519() throws Exception {

        WolfSSLCertificate ca = null;

        try {
            ca = new WolfSSLCertificate(
                Base64.getDecoder().decode(ED25519_CA_CERT));
        } catch (WolfSSLException e) {
            Assume.assumeNoException("wolfSSL cannot load Ed25519 certs", e);
        }

        try {
            byte[] key = ca.getPubkey();
            assertNotNull(key);

            /* Support depends on the wolfSSL version and build options */
            Assume.assumeTrue("wolfSSL cannot verify Ed25519 certs",
                ca.verify(key, key.length));

            key[key.length - 1] ^= 1;
            assertFalse(ca.verify(key, key.length));
        } finally {
            ca.free();
        }
    }
}
