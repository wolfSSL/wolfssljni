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
package com.wolfssl;

import java.io.IOException;
import java.io.InputStream;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.Serializable;
import java.nio.charset.Charset;
import java.math.BigInteger;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.Locale;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.security.PublicKey;
import java.security.PrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateParsingException;

/**
 * WolfSSLCertificate class, wraps native wolfSSL WOLFSSL_X509 functionality.
 */
public class WolfSSLCertificate implements Serializable {

    private static final long serialVersionUID = 1L;

    /** Flag if this class is active or not */
    private boolean active = false;

    /** Internal pointer for native WOLFSSL_X509 */
    private long x509Ptr = 0;

    /** Does this WolfSSLCertificate own the internal WOLFSSL_X509 pointer?
     * If not, don't try to free native memory on free(). */
    private boolean weOwnX509Ptr = false;

    /** lock around active state */
    private transient final Object stateLock = new Object();

    /** lock around native WOLFSSL_X509 pointer use */
    private transient final Object x509Lock = new Object();

    /** Extended Key Usage set by addExtension(), read from XKU flags */
    private boolean extKeyUsageAdded = false;

    /** Serial number modified via setSerialNumber() since DER was generated */
    private boolean serialNumberSet = false;

    /** Cache Extended Key Usage OIDs once retrieved, empty if not present */
    private String[] extKeyUsage = null;

    /** Cache alt names once retrieved once */
    private ArrayList<List<?>> altNames = null;

    /** Cache alt names array once retrieved once */
    private WolfSSLAltName[] altNamesArray = null;

    /* Public key types used for certificate generation, mirrored from
     * native enum in wolfssl/openssl/evp.h */
    private static final int EVP_PKEY_RSA = 16;
    private static final int EVP_PKEY_EC  = 18;

    static native byte[] X509_get_der(long x509) throws WolfSSLJNIException;
    static native byte[] X509_get_pem(long x509);
    static native byte[] X509_get_tbs(long x509);
    static native void X509_free(long x509);
    static native int X509_get_serial_number(long x509, byte[] out);
    static native String X509_notBefore(long x509);
    static native String X509_notAfter(long x509);
    static native int X509_version(long x509);
    static native byte[] X509_get_signature(long x509);
    static native String X509_get_signature_type(long x509);
    static native String X509_get_signature_OID(long x509);
    static native byte[] X509_print(long x509);
    static native int X509_get_isCA(long x509);
    static native String X509_get_subject_name(long x509);
    static native String X509_get_issuer_name(long x509);
    static native long X509_get_subject_name_ptr(long x509);
    static native byte[] X509_get_subject_name_DER(long x509);
    static native byte[] X509_get_issuer_name_DER(long x509);
    static native byte[] X509_get_pubkey(long x509);
    static native String X509_get_pubkey_type(long x509);
    static native int X509_get_pathLength(long x509);
    static native int X509_verify(long x509, byte[] pubKey, int pubKeySz);
    static native boolean[] X509_get_key_usage(long x509);
    static native String[] X509_get_extended_key_usage(long x509)
        throws WolfSSLJNIException;
    static native String[] X509_get1_ocsp(long x509);
    static native int X509_get_aia_overflow(long x509);
    static native String[] X509_get1_ca_issuers(long x509);
    static native byte[] X509_get_extension(long x509, String oid)
        throws WolfSSLJNIException;
    static native int X509_is_extension_set(long x509, String oid);
    static native String X509_get_next_altname(long x509);
    static native Object[][] X509_get_subject_alt_names_full(long x509);
    static native long X509_load_certificate_buffer(byte[] buf, int format);
    static native long X509_load_certificate_file(String path, int format);
    static native int X509_check_host(long x509, String chk, long flags,
        long peerName);
    static native int X509_check_ip_asc(long x509, String ipasc, long flags);
    static native long X509_get_ext_d2i_name_constraints(long x509);

    /* native functions used for X509v3 certificate generation */
    static native long X509_new();
    static native int X509_set_subject_name(long x509Ptr, long x509NamePtr);
    static native int X509_set_issuer_name(long x509Ptr, long x509NamePtr);
    static native int X509_set_issuer_name_from_der(long x509Ptr, byte[] certDer);
    static native int X509_set_pubkey_native_open(long x509Ptr, int keyType,
        byte[] fileBytes, int format);
    static native int X509_add_altname(long x509Ptr, String name, int type);
    static native int X509_add_ext_via_nconf_nid(long x509Ptr, int nid,
        String extValue, boolean isCritical);
    static native int X509_add_ext_via_set_object_boolean(long x509Ptr,
        int nid, boolean extValue, boolean isCritical, int pathLen);
    static native int X509_set_notBefore(long x509Ptr, long timeSecs);
    static native int X509_set_notAfter(long x509Ptr, long timeSecs);
    static native int X509_set_serialNumber(long x509Ptr, byte[] serialBytes);
    static native int X509_set_subject_key_id(long x509Ptr, byte[] skid);
    static native int X509_set_subject_key_id_ex(long x509Ptr);
    static native int X509_set_authority_key_id(long x509Ptr, byte[] akid);
    static native int X509_set_authority_key_id_ex(long x509Ptr,
        long issuerPtr);
    static native int X509_CRL_set_dist_points(long x509Ptr, byte[] der);
    static native int X509_CRL_add_dist_point(long x509Ptr, String uri,
        boolean critical);
    static native int X509_set_ns_cert_type(long x509Ptr, int nsCertType);
    static native int X509_sign(long x509Ptr, int evpKeyType, byte[] keyBytes,
        int format, String digestAlg);

    /**
     * Create new empty WolfSSLCertificate object, for use with X509v3
     * certificate generation.
     *
     * @throws WolfSSLException if native API call fails.
     */
    public WolfSSLCertificate() throws WolfSSLException {

        x509Ptr = X509_new();
        if (x509Ptr == 0) {
            throw new WolfSSLException("Failed to create WolfSSLCertificate");
        }

        /* x509Ptr has been allocated natively, mark as owned */
        this.weOwnX509Ptr = true;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
            WolfSSLDebug.INFO, x509Ptr,
            () -> "creating new WolfSSLCertificate");

        synchronized (stateLock) {
            this.active = true;
        }
    }

    /**
     * Create new WolfSSLCertificate from DER-encoded byte array.
     *
     * @param der ASN.1/DER encoded X.509 certificate
     *
     * @throws WolfSSLException if input is null, input array length is 0,
     *                          or native API call fails.
     */
    public WolfSSLCertificate(byte[] der) throws WolfSSLException {

        if (der == null || der.length == 0) {
            throw new WolfSSLException(
                "Input array must not be null or zero length");
        }

        x509Ptr = X509_load_certificate_buffer(der, WolfSSL.SSL_FILETYPE_ASN1);
        if (x509Ptr == 0) {
            throw new WolfSSLException("Failed to create WolfSSLCertificate");
        }

        WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
            WolfSSLDebug.INFO, x509Ptr,
            () -> "creating new WolfSSLCertificate(byte[])");

        /* x509Ptr has been allocated natively, mark as owned */
        this.weOwnX509Ptr = true;

        synchronized (stateLock) {
            this.active = true;
        }
    }

    /**
     * Create WolfSSLCertificate from byte array in specified format.
     *
     * @param in X.509 certificate byte array in format specified
     * @param format format of certificate, either WolfSSL.SSL_FILETYPE_ASN1
     *               or WolfSSL.SSL_FILETYPE_PEM
     *
     * @throws WolfSSLException if in array is null, input array length is 0,
     *                          format does not match valid options, or
     *                          native API call fails.
     */
    public WolfSSLCertificate(byte[] in, int format) throws WolfSSLException {

        if (in == null || in.length == 0) {
            throw new WolfSSLException(
                "Input array must not be null or zero length");
        }

        if ((format != WolfSSL.SSL_FILETYPE_ASN1) &&
            (format != WolfSSL.SSL_FILETYPE_PEM)) {
            throw new WolfSSLException(
                "Input format must be WolfSSL.SSL_FILETYPE_ASN1 or " +
                "WolfSSL.SSL_FILETYPE_PEM");
        }

        x509Ptr = X509_load_certificate_buffer(in, format);
        if (x509Ptr == 0) {
            throw new WolfSSLException("Failed to create WolfSSLCertificate");
        }

        WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
            WolfSSLDebug.INFO, x509Ptr,
            () -> "creating new WolfSSLCertificate(byte[], format: " +
            format +")");

        /* x509Ptr has been allocated natively, mark as owned */
        this.weOwnX509Ptr = true;

        synchronized (stateLock) {
            this.active = true;
        }
    }

    /**
     * Create WolfSSLCertificate from specified ASN.1/DER X.509 file.
     *
     * @param fileName path to X.509 certificate file in ASN.1/DER format
     *
     * @throws WolfSSLException if fileName is null or native API
     *                          call fails with error.
     */
    public WolfSSLCertificate(String fileName) throws WolfSSLException {

        if (fileName == null) {
            throw new WolfSSLException("Input filename cannot be null");
        }

        x509Ptr = X509_load_certificate_file(fileName,
                                             WolfSSL.SSL_FILETYPE_ASN1);
        if (x509Ptr == 0) {
            throw new WolfSSLException("Failed to create WolfSSLCertificate");
        }

        WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
            WolfSSLDebug.INFO, x509Ptr,
            () -> "creating new WolfSSLCertificate(" + fileName + ")");

        /* x509Ptr has been allocated natively, mark as owned */
        this.weOwnX509Ptr = true;

        synchronized (stateLock) {
            this.active = true;
        }
    }

    /**
     * Create WolfSSLCertificate from specified X.509 file in specified
     * format.
     *
     * @param fileName path to X.509 certificate file
     * @param format format of certificate file, either
     *               WolfSSL.SSL_FILETYPE_ASN1 or
     *               WolfSSL.SSL_FILETYPE_PEM
     *
     * @throws WolfSSLException if input fileName is null, format is not
     *                          valid, or native API call fails.
     */
    public WolfSSLCertificate(String fileName, int format)
            throws WolfSSLException {

        if (fileName == null) {
            throw new WolfSSLException("Input filename cannot be null");
        }

        if ((format != WolfSSL.SSL_FILETYPE_ASN1) &&
            (format != WolfSSL.SSL_FILETYPE_PEM)) {
            throw new WolfSSLException(
                "Input format must be WolfSSL.SSL_FILETYPE_ASN1 or " +
                "WolfSSL.SSL_FILETYPE_PEM");
        }

        x509Ptr = X509_load_certificate_file(fileName, format);
        if (x509Ptr == 0) {
            throw new WolfSSLException("Failed to create WolfSSLCertificate");
        }

        WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
            WolfSSLDebug.INFO, x509Ptr,
            () -> "creating new WolfSSLCertificate(" + fileName +
            ", format: " + format + ")");

        /* x509Ptr has been allocated natively, mark as owned */
        this.weOwnX509Ptr = true;

        synchronized (stateLock) {
            this.active = true;
        }
    }

    /**
     * Create WolfSSLCertificate from pre existing native pointer.
     *
     * @param x509 pre existing native pointer to WOLFSSL_X509 structure.
     * @param doFree should this WOLFSSL_X509 structure be freed when free()
     *        is called? true to free memory, false to skip free. Free
     *        should be skipped if caller is controlling memory for this
     *        WOLFSSL_X509 struct pointer.
     *
     * @throws WolfSSLException if input pointer is invalid
     */
    public WolfSSLCertificate(long x509, boolean doFree)
        throws WolfSSLException {

        if (x509 == 0) {
            throw new WolfSSLException("Input pointer may not be 0/NULL");
        }
        x509Ptr = x509;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
            WolfSSLDebug.INFO, x509Ptr,
            () -> "creating new WolfSSLCertificate(ptr, doFree: " +
            doFree + ")");


        if (!doFree) {
            /* x509Ptr has NOT been allocated natively, do not mark as owned.
             * Original owner is responsible for freeing. */
            this.weOwnX509Ptr = false;
        }
        else {
            this.weOwnX509Ptr = true;
        }

        synchronized (stateLock) {
            this.active = true;
        }
    }

    /**
     * Verifies that the current WolfSSLCertificate object is active.
     *
     * @throws IllegalStateException if object has been freed
     */
    private void confirmObjectIsActive()
        throws IllegalStateException {

        synchronized (stateLock) {
            if (this.active == false) {
                throw new IllegalStateException(
                    "WolfSSLCertificate object has been freed");
            }
        }
    }

    /**
     * Protected method to be used by objects of this class to get
     * internal WOLFSSL_X509 pointer.
     *
     * @return internal WOLFSSL_X509 pointer value
     * @throws IllegalStateException if object has been freed
     */
    protected long getX509Ptr() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            return this.x509Ptr;
        }
    }

    /**
     * Set the Subject Name to be used with this WolfSSLCertificate.
     * Note that the WolfSSLX509Name object should be completely set up
     * before calling this method. This method copies/duplicates the contents
     * of the WOLFSSL_X509_NAME (WolfSSLX509Name) into the native
     * WOLFSSL_X509 structure.
     *
     * @param name Initialized and populated WolfSSLX509 name to be set into
     *        Subject Name of WolfSSLCertificate for cert generation.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if native JNI error occurs.
     */
    public void setSubjectName(WolfSSLX509Name name)
        throws IllegalStateException, WolfSSLException {

        if (name == null) {
            throw new WolfSSLException("Subject name is null");
        }

        int ret;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setSubjectName(" + name + ")");

            synchronized (name) {
                ret = X509_set_subject_name(this.x509Ptr,
                    name.getNativeX509NamePtr());
            }
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting subject name (ret: " + ret + ")");
        }
    }

    /**
     * Set the Issuer Name to be used with this WolfSSLCertificate.
     * Note that the WolfSSLX509Name object should be completely set up
     * before calling this method. This method copies/duplicates the contents
     * of the WOLFSSL_X509_NAME (WolfSSLX509Name) into the native
     * WOLFSSL_X509 structure.
     *
     * @param name Initialized and populated WolfSSLX509 name to be set into
     *        Issuer Name of WolfSSLCertificate for cert generation.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if native JNI error occurs.
     */
    public void setIssuerName(WolfSSLX509Name name)
        throws IllegalStateException, WolfSSLException {

        if (name == null) {
            throw new WolfSSLException("Issuer name is null");
        }

        int ret;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setIssuerName(" + name + ")");

            synchronized (name) {
                ret = X509_set_issuer_name(this.x509Ptr,
                    name.getNativeX509NamePtr());
            }
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting issuer name (ret: " + ret + ")");
        }
    }

    /**
     * Set the Issuer Name to be used with this WolfSSLCertificate.
     * Copies the supplied CA certificate's subject name to use as this cert's
     * issuer name.
     *
     * @param cert Initialized and populated WolfSSLCertificate to be set into
     *        Issuer Name of this WolfSSLCertificate for cert generation.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if native JNI error occurs.
     */
    public void setIssuerName(WolfSSLCertificate cert)
        throws IllegalStateException, WolfSSLException {

        int ret;
        long x509NamePtr = 0;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setIssuerName(" + cert + ")");
        }

        x509NamePtr = X509_get_subject_name_ptr(cert.getX509Ptr());
        if (x509NamePtr == 0) {
            throw new WolfSSLException(
                "Error getting subject name from WolfSSLCertificate");
        }

        synchronized (x509Lock) {
            /* TODO somehow lock WolfSSLX509Name object while using pointer? */
            ret = X509_set_issuer_name(this.x509Ptr, x509NamePtr);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting issuer name (ret: " + ret + ")");
        }
    }

    /**
     * Set the Issuer Name to be used with this WolfSSLCertificate.
     * Copies the supplied CA certificate's subject name to use as this
     * certificate's issuer name.
     *
     * @param cert Initialized and populated X509Certificate to be used to set
     *        Issuer Name of this WolfSSLCertificate for cert generation.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if native JNI error occurs.
     * @throws CertificateEncodingException if error occurs while parsing
     *         X509Certificate
     */
    public void setIssuerName(X509Certificate cert)
        throws IllegalStateException, WolfSSLException,
               CertificateEncodingException {

        int ret;
        byte[] certDer = null;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setIssuerName(" + cert + ")");
        }

        /* Get DER encoding of certificate */
        certDer = cert.getEncoded();

        synchronized (x509Lock) {
            ret = X509_set_issuer_name_from_der(this.x509Ptr, certDer);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting issuer name (ret: " + ret + ")");
        }
    }

    /**
     * Set public key for this WolfSSLCertificate, used when generating
     * X509v3 certificates.
     *
     * @param filePath Path to public key file
     * @param keyType Type of public key algorithm, options are:
     *                WolfSSL.RSAk
     *                WolfSSL.ECDSAk
     * @param format Format of public key file, options are:
     *                WolfSSL.SSL_FILETYPE_ASN1 (DER formatted)
     *                WolfSSL.SSL_FILETYPE_PEM  (PEM formatted)
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws IOException on error opening input file
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void setPublicKey(String filePath, int keyType, int format)
        throws IllegalStateException, IOException, WolfSSLException {

        File keyFile = null;
        byte[] fileBytes = null;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setPublicKey(" + filePath + ", keyType: " +
                keyType + ", format: " + format + ")");
        }

        if (filePath == null || filePath.isEmpty()) {
            throw new WolfSSLException("File path is null or empty");
        }

        keyFile = new File(filePath);
        if (!keyFile.exists()) {
            throw new WolfSSLException(
                "Input file does not exist: " + filePath);
        }

        fileBytes = WolfSSL.fileToBytes(keyFile);
        if (fileBytes == null) {
            throw new WolfSSLException(
                "Failed to read bytes from file: " + filePath);
        }

        setPublicKey(fileBytes, keyType, format);
    }

    /**
     * Set public key for this WolfSSLCertificate, used when generating
     * X509v3 certificates.
     *
     * @param key Byte array containing public key
     * @param keyType Type of public key algorithm, options are:
     *                WolfSSL.RSAk
     *                WolfSSL.ECDSAk
     * @param format Format of public key file, options are:
     *                WolfSSL.SSL_FILETYPE_ASN1 (DER formatted)
     *                WolfSSL.SSL_FILETYPE_PEM  (PEM formatted)
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws IOException on error opening input file
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void setPublicKey(byte[] key, int keyType, int format)
        throws IllegalStateException, IOException, WolfSSLException {

        int ret = 0;
        int evpKeyType;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setPublicKey(byte[], keyType: " + keyType +
                ", format: " + format + ")");
        }

        if (key == null || key.length == 0) {
            throw new WolfSSLException("Key array is null or empty");
        }

        if (format != WolfSSL.SSL_FILETYPE_ASN1 &&
            format != WolfSSL.SSL_FILETYPE_PEM) {
            throw new WolfSSLException(
                "Invalid key format, must be PEM or DER");
        }

        if (keyType == WolfSSL.RSAk) {
            evpKeyType = EVP_PKEY_RSA;
        } else if (keyType == WolfSSL.ECDSAk) {
            evpKeyType = EVP_PKEY_EC;
        } else {
            throw new WolfSSLException("Unsupported public key type");
        }

        synchronized (x509Lock) {
            ret = X509_set_pubkey_native_open(this.x509Ptr, evpKeyType,
                    key, format);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting public key into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Set public key for this WolfSSLCertificate, used when generating
     * X509v3 certificates.
     *
     * @param key PublicKey object containing public key to be used when
     *            generating X509v3 certificate.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     * @throws IOException on error opening/reading public key
     */
    public void setPublicKey(PublicKey key)
        throws IllegalStateException, IOException, WolfSSLException {

        int keyType;
        byte[] encodedKey = null;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setPublicKey(" + key + ")");
        }

        if (key instanceof RSAPublicKey) {
            keyType = WolfSSL.RSAk;
        }
        else if (key instanceof ECPublicKey) {
            keyType = WolfSSL.ECDSAk;
        }
        else {
            throw new WolfSSLException(
                "PublicKey must be of type RSAPublicKey or ECPublicKey");
        }

        /* Get DER encoded key */
        encodedKey = key.getEncoded();
        if (encodedKey == null) {
            throw new WolfSSLException(
                "Error getting encoded (DER) format of PublicKey");
        }

        setPublicKey(encodedKey, keyType, WolfSSL.SSL_FILETYPE_ASN1);
    }

    /**
     * Sets the serial number for this WolfSSLCertificate, used when
     * generating X509v3 certificates. Per RFC 5280 Section 4.1.2.2, the
     * serial number must be a positive integer of at most 20 octets when
     * DER-encoded (including any leading 0x00 sign octet). Requires native
     * wolfSSL compiled with OPENSSL_EXTRA.
     *
     * @param serial BigInteger holding positive serial number (at most 20
     *               DER-encoded octets) for generated cert
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void setSerialNumber(BigInteger serial)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;
        byte[] serialBytes = null;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setSerialNumber(" + serial + ")");
        }

        if (serial == null) {
            throw new WolfSSLException("Input BigInteger is null");
        }
        if (serial.signum() <= 0) {
            throw new WolfSSLException("Serial number must be positive");
        }

        serialBytes = serial.toByteArray();
        if (serialBytes == null || serialBytes.length == 0) {
            throw new WolfSSLException(
                "BigInteger.toByteArray() is null or 0 length");
        }
        if (WolfSSL.CTC_SERIAL_SIZE > 0 &&
            serialBytes.length > WolfSSL.CTC_SERIAL_SIZE) {
            throw new WolfSSLException(
                "Serial number exceeds maximum length of " +
                WolfSSL.CTC_SERIAL_SIZE + " octets");
        }

        synchronized (x509Lock) {
            ret = X509_set_serialNumber(this.x509Ptr, serialBytes);
            if (ret == WolfSSL.SSL_SUCCESS) {
                this.serialNumberSet = true;
            }
        }

        if (ret == WolfSSL.NOT_COMPILED_IN) {
            throw new WolfSSLException(
                "setSerialNumber NOT_COMPILED_IN, requires wolfSSL " +
                "built with OPENSSL_EXTRA (ret: " + ret + ")");
        }
        else if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting serial number into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Sets the Subject Key Identifier extension for this WolfSSLCertificate,
     * used when generating X509v3 certificates.
     *
     * @param skid Byte array containing Subject Key Identifier.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void setSubjectKeyId(byte[] skid)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        if (skid == null || skid.length == 0) {
            throw new WolfSSLException("Subject Key Identifier is null/empty");
        }

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setSubjectKeyId(byte[])");

            ret = X509_set_subject_key_id(this.x509Ptr, skid);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting subject key id into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Sets the Subject Key Identifier extension for this WolfSSLCertificate
     * using the public key currently set in the certificate.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if native JNI error occurs.
     */
    public void setSubjectKeyIdEx()
        throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setSubjectKeyIdEx()");

            ret = X509_set_subject_key_id_ex(this.x509Ptr);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting subject key id (ex) into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Sets the Authority Key Identifier extension for this WolfSSLCertificate,
     * used when generating X509v3 certificates.
     *
     * With native wolfSSL with the AKID encoder fix in PR #10370, the bytes are
     * wrapped in SEQUENCE { [0] keyIdentifier } per RFC 5280 4.2.1.1. Older
     * native wolfSSL builds without the fix emit a malformed AKID extension
     * that parsers reject.
     *
     * @param akid Raw key identifier bytes (ex: the SHA-1 hash of the issuer
     *        public key, or the issuer SubjectKeyIdentifier value). Bytes
     *        must not be a pre-encoded AuthorityKeyIdentifier SEQUENCE.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void setAuthorityKeyId(byte[] akid)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        if (akid == null || akid.length == 0) {
            throw new WolfSSLException(
                "Authority Key Identifier is null/empty");
        }

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setAuthorityKeyId(byte[])");

            ret = X509_set_authority_key_id(this.x509Ptr, akid);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting authority key id into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Sets the Authority Key Identifier extension for this WolfSSLCertificate
     * using the issuer certificate.
     *
     * The keyIdentifier value used is the issuer SubjectKeyIdentifier
     * extension contents if present, otherwise the SHA-1 hash of the issuer
     * SubjectPublicKeyInfo.
     *
     * @param issuer Issuer certificate used to derive the Authority Key ID.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void setAuthorityKeyIdEx(WolfSSLCertificate issuer)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;
        long issuerX509Ptr;

        confirmObjectIsActive();

        if (issuer == null) {
            throw new WolfSSLException("Issuer certificate is null");
        }

        issuerX509Ptr = issuer.getX509Ptr();

        synchronized (x509Lock) {

            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setAuthorityKeyIdEx(issuerPtr=" +
                    issuerX509Ptr + ")");

            ret = X509_set_authority_key_id_ex(this.x509Ptr,
                    issuerX509Ptr);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting authority key id (ex) into native " +
                "WOLFSSL_X509 (ret: " + ret + ")");
        }
    }

    /**
     * Sets the CRL Distribution Points extension from DER data.
     *
     * @param der DER-encoded CRL Distribution Points extension.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void setCrlDistPoints(byte[] der)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        if (der == null || der.length == 0) {
            throw new WolfSSLException("CRL dist points DER is null/empty");
        }

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setCrlDistPoints(byte[])");

            ret = X509_CRL_set_dist_points(this.x509Ptr, der);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting CRL dist points into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Adds a CRL Distribution Point URI.
     *
     * @param uri URI string of the distribution point.
     * @param critical Whether to mark the extension critical.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void addCrlDistPoint(String uri, boolean critical)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        if (uri == null || uri.isEmpty()) {
            throw new WolfSSLException("CRL dist point URI is null/empty");
        }

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering addCrlDistPoint(" + uri + ", critical: " +
                critical + ")");

            ret = X509_CRL_add_dist_point(this.x509Ptr, uri, critical);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error adding CRL dist point into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Sets the Netscape Certificate Type extension.
     *
     * @param nsCertType Netscape cert type bitmask.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if native JNI error occurs.
     */
    public void setNsCertType(int nsCertType)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setNsCertType(" + nsCertType + ")");

            ret = X509_set_ns_cert_type(this.x509Ptr, nsCertType);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting ns cert type into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Sets the notBefore date for this WolfSSLCertificate, used when
     * generating X509v3 certificates.
     *
     * @param notBefore Date object representing notBefore date/time to set
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void setNotBefore(Date notBefore)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setNotBefore(" + notBefore + ")");

            ret = X509_set_notBefore(this.x509Ptr, notBefore.getTime() / 1000);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting notBefore date into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Sets the notAfter date for this WolfSSLCertificate, used when
     * generating X509v3 certificates.
     *
     * @param notAfter Date object representing notAfter date/time to set
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void setNotAfter(Date notAfter)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering setNotAfter(" + notAfter + ")");

            ret = X509_set_notAfter(this.x509Ptr, notAfter.getTime() / 1000);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting notAfter date into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Add subject alternative name for this WolfSSLCertificate, used when
     * generating X509v3 certificates.
     *
     * @param name String value of subject alternative name to set
     * @param type Type of subject alt name entry, must be one of:
     *        WolfSSL.ASN_OTHER_TYPE, WolfSSL.ASN_RFC822_TYPE,
     *        WolfSSL.ASN_DNS_TYPE, WolfSSL.ASN_DIR_TYPE, WolfSSL.ASN_URI_TYPE,
     *        WolfSSL.ASN_IP_TYPE
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void addAltName(String name, int type)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering addAltName(" + name + ", type: " + type + ")");

            ret = X509_add_altname(this.x509Ptr, name, type);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting altName into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Add an extension to a WOLFSSL_X509 given the NID and extension
     * value String.
     *
     * This method supports the following extensions:
     *    - Key Usage (WolfSSL.NID_key_usage)
     *    - Extended Key Usage (WolfSSL.NID_ext_key_usage)
     *    - Subject Alt Name (WolfSSL.NID_subject_alt_name)
     *
     * Note that when adding a Subject Alternative Name with this method,
     * the value String is encoded as a DNS name (hostname) type entry.
     * To add Subject Alternative Name entries of other types (e.g., IP
     * address, email address, URI), use
     * {@link #addAltName(String, int)} instead.
     *
     * @param nid NID of extension to add. Must be one of:
     *        WolfSSL.NID_key_usage
     *        WolfSSL.NID_ext_key_usage
     *        WolfSSL.NID_subject_alt_name
     * @param value String value of extension to set. For keyUsage and
     *              extKeyUsage this should be a comma-delimited list.
     *              For subjectAltName, this is a single value. Possible
     *              values for keyUsage and extKeyUsage are:
     *
     *              NID_key_usage:
     *                  digitalSignature
     *                  nonRepudiation
     *                  contentCommitment
     *                  keyEncipherment
     *                  dataEncipherment
     *                  keyAgreement
     *                  keyCertSign
     *                  cRLSign
     *                  encipherOnly
     *                  decipherOnly
     *
     *              NID_ext_key_usage:
     *                  serverAuth
     *                  clientAuth
     *                  codeSigning
     *                  emailProtection
     *                  timeStamping
     *                  OCSPSigning
     *                  any
     *
     * @param isCritical Boolean flag indicating if this extension is
     *        critical
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void addExtension(int nid, String value, boolean isCritical)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering addExtension(nid: " + nid + ", value: " +
                value + ", isCritical: " + isCritical + ")");
        }

        if (nid != WolfSSL.NID_key_usage &&
            nid != WolfSSL.NID_subject_alt_name &&
            nid != WolfSSL.NID_ext_key_usage) {
            throw new WolfSSLException(
                "Unsupported X509v3 extension NID: " + nid);
        }

        synchronized (x509Lock) {
            ret = X509_add_ext_via_nconf_nid(this.x509Ptr, nid, value,
                    isCritical);
            if ((ret == WolfSSL.SSL_SUCCESS) &&
                (nid == WolfSSL.NID_ext_key_usage)) {
                this.extKeyUsageAdded = true;
                this.extKeyUsage = null;
            }
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            if ((WolfSSL.getLibVersionHex() <= 0x05006003) &&
                (nid == WolfSSL.NID_key_usage ||
                 nid == WolfSSL.NID_ext_key_usage)) {

                /* wolfSSL versions 5.6.3 and earlier did not include code
                 * fixes to native wolfSSL allowing this extension support to
                 * work. Use a version > 5.6.3 or apply patch from wolfSSL
                 * PR 6585 for correct support */
                throw new WolfSSLException(
                    "Error setting extension into native WOLFSSL_X509 " +
                    "(ret: " + ret + ").\nNeed to use wolfSSL version " +
                    "greater than 5.6.3 for extension support (PR 6585).");
            }

            throw new WolfSSLException(
                "Error setting extension into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Add an extension to a WOLFSSL_X509 given the NID and extension
     * value true/false value.
     *
     * This method supports the following extensions:
     *    - Basic Constraints (WolfSSL.NID_basic_constraints)
     *
     * @param nid NID of extension to add. Must be one of:
     *            WolfSSL.NID_basic_constraints
     * @param value Boolean value of extension (true/false)
     * @param isCritical Boolean flag indicating if this extension is
     *        critical
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void addExtension(int nid, boolean value, boolean isCritical)
        throws IllegalStateException, WolfSSLException {

        addExtension(nid, value, -1, isCritical);
    }

    /**
     * Add Basic Constraints extension with CA flag and path length
     * constraint to a WOLFSSL_X509.
     *
     * This method allows setting the Basic Constraints extension with both the
     * CA boolean and an optional path length constraint. The path length limits
     * the number of intermediate CA certificates that may follow this
     * certificate in a valid certification path.
     *
     * To set Basic Constraints without a path length constraint, use
     * {@link #addExtension(int, boolean, boolean)} with
     * {@code WolfSSL.NID_basic_constraints} instead.
     *
     * @param nid NID of extension to add. Must be:
     *            WolfSSL.NID_basic_constraints
     * @param value Boolean value of CA flag (true for CA, false for end entity)
     * @param pathLen Maximum number of intermediate CA certificates allowed
     *        below this CA. Must be &gt;= 0, or -1 to not set a path length
     *        constraint. Only meaningful when value is true.
     * @param isCritical Boolean flag indicating if this extension is critical
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed
     * @throws WolfSSLException if invalid arguments or on native JNI error.
     */
    public void addExtension(int nid, boolean value, int pathLen,
        boolean isCritical) throws IllegalStateException, WolfSSLException {

        int ret = 0;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering addExtension(nid: " + nid + ", value: " +
                value + ", pathLen: " + pathLen + ", isCritical: " +
                isCritical + ")");
        }

        if (nid != WolfSSL.NID_basic_constraints) {
            throw new WolfSSLException(
                "Unsupported X509v3 extension NID: " + nid);
        }

        if (pathLen < -1) {
            throw new WolfSSLException(
                "Path length must be >= 0 or -1, got: " + pathLen);
        }

        if (!value && pathLen >= 0) {
            throw new WolfSSLException(
                "pathLen must not be set when isCA is FALSE (RFC 5280), " +
                "got pathLen: " + pathLen);
        }

        synchronized (x509Lock) {
            ret = X509_add_ext_via_set_object_boolean(this.x509Ptr, nid, value,
                isCritical, pathLen);
        }

        if (ret == WolfSSL.NOT_COMPILED_IN) {
            throw new WolfSSLException(
                "addExtension NOT_COMPILED_IN, pathLen " +
                "support requires wolfSSL > 5.8.4 or " +
                "PR 9940 patch (ret: " + ret + ")");
        }
        else if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error setting extension into native WOLFSSL_X509 " +
                "(ret: " + ret + ")");
        }
    }

    /**
     * Add IP address Subject Alternative Name.
     *
     * Convenience method for adding an IP address to the Subject Alternative
     * Name extension.
     *
     * @param ipAddress IP address string (e.g., "192.168.1.1" or "::1")
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void addAltNameIP(String ipAddress)
        throws IllegalStateException, WolfSSLException {

        if (ipAddress == null || ipAddress.isEmpty()) {
            throw new WolfSSLException(
                "IP address must not be null or empty");
        }

        addAltName(ipAddress, WolfSSL.ASN_IP_TYPE);
    }

    /**
     * Sign certificate with private key from file.
     *
     * @param filePath Path to private key file
     * @param keyType Type of public key algorithm, options are:
     *            WolfSSL.RSAk
     *            WolfSSL.ECDSAk
     * @param format Format of private key file, options are:
     *            WolfSSL.SSL_FILETYPE_ASN1 (DER formatted)
     *            WolfSSL.SSL_FILETYPE_PEM  (PEM formatted)
     * @param digestAlg Message digest algorithm to use for signature
     *        generation. Options include the following, but native algorithm
     *        must be compiled into wolfSSL to be available:
     *            "MD4", "MD5", "SHA1", "SHA224", "SHA256", "SHA384",
     *            "SHA512", "SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512"
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws IOException on error opening input file
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void signCert(String filePath, int keyType, int format,
        String digestAlg) throws IllegalStateException, IOException,
                              WolfSSLException {

        File keyFile = null;
        byte[] fileBytes = null;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering signCert(" +
                filePath + ", keyType: " + keyType + ", format: " + format +
                ", digestAlg: " + digestAlg + ")");
        }

        if (filePath == null || filePath.isEmpty()) {
            throw new WolfSSLException("File path is null or empty");
        }

        keyFile = new File(filePath);
        if (!keyFile.exists()) {
            throw new WolfSSLException(
                "Input file does not exist: " + filePath);
        }

        fileBytes = WolfSSL.fileToBytes(keyFile);
        if (fileBytes == null) {
            throw new WolfSSLException(
                "Failed to read bytes from file: " + filePath);
        }

        try {
            signCert(fileBytes, keyType, format, digestAlg);
        } finally {
            Arrays.fill(fileBytes, (byte)0);
        }
    }

    /**
     * Sign certificate with private key from buffer.
     *
     * @param key Byte array containing private key
     * @param keyType Type of public key algorithm, options are:
     *            WolfSSL.RSAk
     *            WolfSSL.ECDSAk
     * @param format Format of private key file, options are:
     *            WolfSSL.SSL_FILETYPE_ASN1 (DER formatted)
     *            WolfSSL.SSL_FILETYPE_PEM  (PEM formatted)
     * @param digestAlg Message digest algorithm to use for signature
     *        generation. Options include the following, but native algorithm
     *        must be compiled into wolfSSL to be available:
     *            "MD4", "MD5", "SHA1", "SHA224", "SHA256", "SHA384",
     *            "SHA512", "SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512"
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void signCert(byte[] key, int keyType, int format,
        String digestAlg) throws IllegalStateException, WolfSSLException {

        int ret = 0;
        int evpKeyType;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering signCert(byte[], keyType: " + keyType +
                ", format: " + format + ", digestAlg: " + digestAlg + ")");
        }

        if (key == null || key.length == 0) {
            throw new WolfSSLException("Key array is null or empty");
        }

        if (format != WolfSSL.SSL_FILETYPE_ASN1 &&
            format != WolfSSL.SSL_FILETYPE_PEM) {
            throw new WolfSSLException(
                "Invalid key format, must be PEM or DER");
        }

        if (keyType == WolfSSL.RSAk) {
            evpKeyType = EVP_PKEY_RSA;
        } else if (keyType == WolfSSL.ECDSAk) {
            evpKeyType = EVP_PKEY_EC;
        } else {
            throw new WolfSSLException("Unsupported private key type");
        }

        synchronized (x509Lock) {
            ret = X509_sign(this.x509Ptr, evpKeyType, key, format, digestAlg);
            if (ret == WolfSSL.SSL_SUCCESS) {
                this.serialNumberSet = false;
            }
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error signing native WOLFSSL_X509 (ret: " + ret + ")");
        }
    }

    /**
     * Sign certificate with private key from PrivateKey object.
     *
     * @param key java.security.PrivateKey object containing private key,
     *        must be of type RSAPrivateKey or ECPrivateKey
     * @param digestAlg Message digest algorithm to use for signature
     *        generation. Options include the following, but native algorithm
     *        must be compiled into wolfSSL to be available:
     *            "MD4", "MD5", "SHA1", "SHA224", "SHA256", "SHA384",
     *            "SHA512", "SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512"
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLException if invalid arguments or native JNI error occurs.
     */
    public void signCert(PrivateKey key, String digestAlg)
        throws IllegalStateException, WolfSSLException {

        int ret = 0;
        int evpKeyType;
        byte[] encodedKey = null;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering signCert(" + key + ", digestAlg: " +
                digestAlg + ")");
        }

        if (key == null) {
            throw new WolfSSLException("Key object is null");
        }

        if (key instanceof RSAPrivateKey) {
            evpKeyType = EVP_PKEY_RSA;
        }
        else if (key instanceof ECPrivateKey) {
            evpKeyType = EVP_PKEY_EC;
        }
        else {
            throw new WolfSSLException(
                "PrivateKey must be of type RSAPrivateKey or ECPrivateKey");
        }

        /* Get DER encoded key */
        encodedKey = key.getEncoded();
        if (encodedKey == null) {
            throw new WolfSSLException("PrivateKey does not support encoding");
        }

        try {
            synchronized (x509Lock) {
                ret = X509_sign(this.x509Ptr, evpKeyType, encodedKey,
                    WolfSSL.SSL_FILETYPE_ASN1, digestAlg);
                if (ret == WolfSSL.SSL_SUCCESS) {
                    this.serialNumberSet = false;
                }
            }
        } finally {
            Arrays.fill(encodedKey, (byte)0);
        }

        if (ret != WolfSSL.SSL_SUCCESS) {
            throw new WolfSSLException(
                "Error signing native WOLFSSL_X509 (ret: " + ret + ")");
        }
    }

    /**
     * Get ASN.1/DER encoding of this X.509 certificate
     *
     * @return DER encoded array of certificate or null if not available.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLJNIException if native JNI operation fails
     */
    public byte[] getDer() throws IllegalStateException, WolfSSLJNIException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering getDer()");

            return X509_get_der(this.x509Ptr);
        }
    }

    /**
     * Get PEM encoding of this X.509 certificate
     *
     * @return PEM encoded array of certificate or null if not available.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws WolfSSLJNIException if native JNI operation fails
     */
    public byte[] getPem() throws IllegalStateException, WolfSSLJNIException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering getPem()");

            return X509_get_pem(this.x509Ptr);
        }
    }

    /**
     * Get buffer that is To Be Signed (Tbs)
     *
     * @return byte array to be signed
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public byte[] getTbs() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering getTbs()");

            return X509_get_tbs(this.x509Ptr);
        }
    }

    /**
     * Get X.509 serial number as BigInteger.
     *
     * When the certificate DER is available and matches the native serial
     * bytes, the serial is decoded as the signed two's-complement DER INTEGER,
     * matching java.security.cert.X509Certificate.getSerialNumber() for both
     * high-bit positive serials and non-conforming negative serials. Otherwise
     * it is decoded as a positive unsigned magnitude.
     *
     * @return serial number as BigInteger, or null if not available
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public BigInteger getSerial() throws IllegalStateException {

        byte[] out = new byte[WolfSSL.EXTERNAL_SERIAL_SIZE];
        byte[] der = null;
        int sz;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering getSerial()");

            sz = X509_get_serial_number(this.x509Ptr, out);
            /* Only fetch DER when the top bit is set and serial has not been
             * overwritten since DER generation, since only parsed high-bit
             * serials can be ambiguous between positive (00 80..) and
             * non-conforming negative (80..). */
            if (sz > 0 && !this.serialNumberSet && (out[0] & 0x80) != 0) {
                try {
                    der = X509_get_der(this.x509Ptr);
                } catch (WolfSSLJNIException e) {
                    /* Fall back to raw serial bytes if native DER copy fails */
                    der = null;
                }
            }
        }
        if (sz <= 0) {
            return null;
        }

        byte[] raw = Arrays.copyOf(out, sz);
        /* wolfSSL_X509_get_serial_number() strips any leading 0x00 sign-pad
         * octet from the ASN.1 INTEGER, losing the distinction between a
         * high-bit positive serial and a non-conforming negative serial.
         * When DER is available and matches the current serial bytes, decode
         * the untouched two's-complement INTEGER octets directly to match
         * java.security.cert.X509Certificate. */
        if (der != null) {
            byte[] derSerial = extractSerialFromDer(der);
            if (derSerial != null && serialBytesMatch(derSerial, raw)) {
                return new BigInteger(derSerial);
            }
        }

        /* Fallback when no matching DER is available (ex: after
         * setSerialNumber() before signCert()). setSerialNumber() enforces
         * positive serials, so decode as unsigned positive magnitude. */
        return new BigInteger(1, raw);
    }

    /**
     * Read an ASN.1 DER definite length at pos[0] within limit, advancing
     * pos[0] to the first content byte. Returns -1 on malformed input or
     * if the content extends past limit.
     */
    private static int readDerLength(byte[] der, int[] pos, int limit) {

        int first, len, numBytes;

        if (pos[0] >= limit) {
            return -1;
        }

        first = der[pos[0]++] & 0xFF;
        if (first < 0x80) {
            len = first;
        }
        else {
            numBytes = first & 0x7F;
            if (numBytes == 0 || numBytes > 4 ||
                numBytes > limit - pos[0]) {
                return -1;
            }
            len = 0;
            for (int i = 0; i < numBytes; i++) {
                len = (len << 8) | (der[pos[0]++] & 0xFF);
            }
            if (len < 0) {
                return -1;
            }
        }
        if (len > limit - pos[0]) {
            return -1;
        }
        return len;
    }

    /**
     * Extract the raw two's-complement ASN.1 INTEGER content octets of
     * TBSCertificate.serialNumber from a DER-encoded X.509 Certificate.
     * Returns null if der is not a valid X.509 Certificate structure.
     */
    private static byte[] extractSerialFromDer(byte[] der) {

        int certLen, certEnd, tbsLen, tbsEnd, verLen, serLen;
        int[] pos = new int[] { 0 };

        if (der == null || der.length == 0) {
            return null;
        }

        /* Certificate ::= SEQUENCE */
        if ((der[pos[0]] & 0xFF) != 0x30) {
            return null;
        }
        pos[0]++;
        certLen = readDerLength(der, pos, der.length);
        if (certLen < 0) {
            return null;
        }
        certEnd = pos[0] + certLen;

        /* TBSCertificate ::= SEQUENCE */
        if (pos[0] >= certEnd || (der[pos[0]] & 0xFF) != 0x30) {
            return null;
        }
        pos[0]++;
        tbsLen = readDerLength(der, pos, certEnd);
        if (tbsLen < 0) {
            return null;
        }
        tbsEnd = pos[0] + tbsLen;

        /* Optional version [0] EXPLICIT Version DEFAULT v1 */
        if (pos[0] < tbsEnd && (der[pos[0]] & 0xFF) == 0xA0) {
            pos[0]++;
            verLen = readDerLength(der, pos, tbsEnd);
            if (verLen < 0) {
                return null;
            }
            pos[0] += verLen;
        }

        /* serialNumber CertificateSerialNumber ::= INTEGER (0x02) */
        if (pos[0] >= tbsEnd || (der[pos[0]] & 0xFF) != 0x02) {
            return null;
        }
        pos[0]++;
        serLen = readDerLength(der, pos, tbsEnd);
        if (serLen <= 0 || serLen > WolfSSL.EXTERNAL_SERIAL_SIZE + 1) {
            return null;
        }

        return Arrays.copyOfRange(der, pos[0], pos[0] + serLen);
    }

    /**
     * Compare two serial byte arrays ignoring leading 0x00 sign-pad octets
     * (keeping at least one byte for zero).
     */
    private static boolean serialBytesMatch(byte[] a, byte[] b) {

        int aOff = 0;
        int bOff = 0;

        while ((a.length - aOff) > 1 && a[aOff] == 0) {
            aOff++;
        }

        while ((b.length - bOff) > 1 && b[bOff] == 0) {
            bOff++;
        }

        int aLen = a.length - aOff;
        int bLen = b.length - bOff;
        if (aLen != bLen) {
            return false;
        }

        for (int i = 0; i < aLen; i++) {
            if (a[aOff + i] != b[bOff + i]) {
                return false;
            }
        }

        return true;
    }

    /**
     * Return an X.509 serial number as the raw bytes.
     *
     * @return serial number bytes, or null if not available
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    byte[] getSerialBytes() throws IllegalStateException {

        int sz;
        byte[] out = new byte[WolfSSL.EXTERNAL_SERIAL_SIZE];

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getSerialBytes()");

            sz = X509_get_serial_number(this.x509Ptr, out);
        }

        if (sz <= 0) {
            return null;
        }

        return Arrays.copyOf(out, sz);
    }

    /**
     * Get X.509 validity notBefore date
     *
     * @return notBefore date as Date object, or null if not available
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public Date notBefore() throws IllegalStateException {

        String nb;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering notBefore()");

            nb  = X509_notBefore(this.x509Ptr);
        }
        if (nb != null) {
            /* wolfSSL outputs English month names, parse in a fixed locale */
            SimpleDateFormat format = new SimpleDateFormat(
                "MMM dd HH:mm:ss yyyy zzz", Locale.US);
            try {
                return format.parse(nb);
            } catch (ParseException ex) {
                /* error case parsing date */
            }
        }

        return null;
    }

    /**
     * Get X.509 validity notAfter date
     *
     * @return notAfter date as Date object, or null if not available
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public Date notAfter() throws IllegalStateException {

        String nb;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering notAfter()");

            nb = X509_notAfter(this.x509Ptr);
        }
        if (nb != null) {
            /* wolfSSL outputs English month names, parse in a fixed locale */
            SimpleDateFormat format = new SimpleDateFormat(
                "MMM dd HH:mm:ss yyyy zzz", Locale.US);
            try {
                return format.parse(nb);
            } catch (ParseException ex) {
                /* error case parsing date */
            }
        }

        return null;
    }

    /**
     * Get X.509 version
     *
     * @return version of X.509 certificate
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public int getVersion() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering getVersion()");

            return X509_version(this.x509Ptr);
        }
    }

    /**
     * Get signature from X.509 certificate
     *
     * @return byte array with signature from X.509 certificate, or null
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public byte[] getSignature() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getSignature()");

            return X509_get_signature(this.x509Ptr);
        }
    }

    /**
     * Get signature type from X.509 certificate
     *
     * @return signature type String, or null
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public String getSignatureType() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getSignatureType()");

            return X509_get_signature_type(this.x509Ptr);
        }
    }

    /**
     * Get X.509 signature algorithm OID
     *
     * @return algorithm OID of signature, or null
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public String getSignatureOID() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getSignatureOID()");

            return X509_get_signature_OID(this.x509Ptr);
        }
    }

    /**
     * Get public key from X.509 certificate
     *
     * @return certificate public key, byte array. Or null.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public byte[] getPubkey() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering getPubkey()");

            return X509_get_pubkey(this.x509Ptr);
        }
    }

    /**
     * Get public key type of certificate
     *
     * @return public key type String, or null
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public String getPubkeyType() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getPubkeyType()");

            return X509_get_pubkey_type(this.x509Ptr);
        }
    }

    /**
     * Get certificate isCA value
     *
     * @return X.509 isCA value
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public int isCA() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering isCA()");

            return X509_get_isCA(this.x509Ptr);
        }
    }

    /**
     * Get certificate path length
     *
     * @return path length, or -1 if not set
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public int getPathLen() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering getPathLen()");

            return X509_get_pathLength(this.x509Ptr);
        }
    }

    /**
     * Get certificate Subject
     *
     * @return X.509 Subject String, or null
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public String getSubject() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering getSubject()");

            return X509_get_subject_name(this.x509Ptr);
        }
    }

    /**
     * Get certificate Issuer
     *
     * @return X.509 Issuer String, or null
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public String getIssuer() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr, () -> "entering getIssuer()");

            return X509_get_issuer_name(this.x509Ptr);
        }
    }

    /**
     * Get certificate Subject in DER format
     *
     * This returns the DER-encoded subject name (X500 Distinguished Name)
     * which can be used to create an X500Principal object in Java.
     *
     * @return DER-encoded subject name as byte array, or null on error
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public byte[] getSubjectNameDER() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getSubjectNameDER()");

            return X509_get_subject_name_DER(this.x509Ptr);
        }
    }

    /**
     * Get certificate Issuer in DER format
     *
     * This returns the DER-encoded issuer name (X500 Distinguished Name)
     * which can be used to create an X500Principal object in Java.
     *
     * @return DER-encoded issuer name as byte array, or null on error
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public byte[] getIssuerNameDER() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getIssuerNameDER()");

            return X509_get_issuer_name_DER(this.x509Ptr);
        }
    }

    /**
     * Verify signature in certificate with provided public key
     *
     * @param pubKey public key, ASN.1/DER formatted
     * @param pubKeySz size of public key array, bytes
     *
     * @return true if verified, otherwise false
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public boolean verify(byte[] pubKey, int pubKeySz)
        throws IllegalStateException {

        int ret;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering verify(byte[], pubKeySz: " + pubKeySz + ")");

            ret  = X509_verify(this.x509Ptr, pubKey, pubKeySz);
        }
        if (ret == WolfSSL.SSL_SUCCESS) {
            return true;
        }

        return false;
    }

    /**
     * Get array of key usage values set in certificate
     *
     * Array returned will represent the following key usages (true/false):
     *    [0] = KEYUSE_DIGITAL_SIG
     *    [1] = KEYUSE_CONTENT_COMMIT
     *    [2] = KEYUSE_KEY_ENCIPHER
     *    [3] = KEYUSE_DATA_ENCIPHER
     *    [4] = KEYUSE_KEY_AGREE
     *    [5] = KEYUSE_KEY_CERT_SIGN
     *    [6] = KEYUSE_CRL_SIGN
     *    [7] = KEYUSE_ENCIPHER_ONLY
     *    [8] = KEYUSE_DECIPHER_ONLY
     *
     * RFC 5280 defines no bits past [8]. The array has 9 elements, extended
     * to the highest bit set in [9] to [15], ex: 10 elements when bit 9 is
     * the highest set.
     *
     * @return arrray of key usages set for certificate, or null
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public boolean[] getKeyUsage() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getKeyUsage()");

            return X509_get_key_usage(this.x509Ptr);
        }
    }

    /**
     * Get extended key usage OIDs from X.509 certificate.
     *
     * Returns an array of OID strings representing the extended key usage
     * values present in the certificate. Common OIDs include:
     *   - 1.3.6.1.5.5.7.3.1 (TLS Web Server Authentication / serverAuth)
     *   - 1.3.6.1.5.5.7.3.2 (TLS Web Client Authentication / clientAuth)
     *   - 1.3.6.1.5.5.7.3.3 (Code Signing / codeSigning)
     *   - 1.3.6.1.5.5.7.3.4 (Email Protection / emailProtection)
     *   - 2.5.29.37.0 (Any Extended Key Usage / anyExtendedKeyUsage)
     *
     * @return Array of OID strings, or null if Extended Key Usage extension
     *         is not present in certificate
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed,
     *         or the Extended Key Usage extension cannot be read or decoded.
     *         The latter has a CertificateParsingException cause.
     */
    public String[] getExtendedKeyUsage() throws IllegalStateException {

        byte[] ext = null;
        String[] ret = null;
        String msg = null;
        int isSet = 0;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getExtendedKeyUsage()");

            if (this.extKeyUsage != null) {
                if (this.extKeyUsage.length == 0) {
                    return null;
                }
                return this.extKeyUsage.clone();
            }

            try {
                if (!this.extKeyUsageAdded) {
                    /* Short name resolves without WOLFSSL_CERT_EXT */
                    ext = X509_get_extension(this.x509Ptr, "extendedKeyUsage");

                    if (ext == null) {
                        /* XKU flags drop unrecognized OIDs, don't fall back */
                        isSet = X509_is_extension_set(this.x509Ptr,
                            "extendedKeyUsage");
                        if (isSet != 0) {
                            msg = "Unable to read EKU extension";
                            throw new IllegalStateException(msg,
                                new CertificateParsingException(msg));
                        }
                    }
                }

                /* Set by addExtension() or not present */
                if (ext == null) {
                    ret = X509_get_extended_key_usage(this.x509Ptr);
                }
                else {
                    ret = decodeOids(ext);
                    if (ret == null) {
                        msg = "Unable to decode Extended Key Usage OIDs";
                        throw new IllegalStateException(msg,
                            new CertificateParsingException(msg));
                    }
                }
            } catch (WolfSSLJNIException e) {
                throw new IllegalStateException(e.getMessage(),
                    new CertificateParsingException(e.getMessage(), e));
            }

            if (ret == null) {
                this.extKeyUsage = new String[0];
                return null;
            }

            this.extKeyUsage = ret;

            return ret.clone();
        }
    }

    /**
     * Decode DER encoded KeyPurposeIds to dotted OID strings.
     *
     * Accepts the extnValue SEQUENCE, or the concatenated OBJECT IDENTIFIERs
     * inside it that native wolfSSL before 5.8.4 returns. Arcs are decoded
     * as BigInteger, so arcs of any size stay exact.
     *
     * @param der DER encoded KeyPurposeIds
     *
     * @return array of OID strings, or null if the encoding is malformed
     */
    private static String[] decodeOids(byte[] der) {

        List<String> oids = new ArrayList<String>();
        BigInteger eighty = BigInteger.valueOf(80);
        int idx = 0;

        while (idx < der.length) {
            StringBuilder sb = new StringBuilder();
            BigInteger arc = BigInteger.ZERO;
            boolean arcDone = true;
            boolean atStart = (idx == 0);
            int tag;
            int len;
            int end;

            tag = der[idx++];
            if (idx >= der.length) {
                return null;
            }

            len = der[idx++] & 0xFF;
            if (len > 0x7F) {
                int n = len & 0x7F;
                /* DER long form: no leading zero, length 128 or more */
                if ((n < 1) || (n > 3) || (n > der.length - idx) ||
                    (der[idx] == 0)) {
                    return null;
                }
                len = 0;
                while (n-- > 0) {
                    len = (len << 8) | (der[idx++] & 0xFF);
                }
                if (len < 0x80) {
                    return null;
                }
            }

            if ((len < 1) || (len > der.length - idx)) {
                return null;
            }

            /* Decode the OIDs inside a SEQUENCE spanning the input */
            if ((tag == 0x30) && atStart && (len == der.length - idx)) {
                continue;
            }
            if (tag != 0x06) {
                return null;
            }

            for (end = idx + len; idx < end; idx++) {
                int b = der[idx] & 0xFF;

                /* Reject non-minimal subidentifier encoding */
                if (arcDone && (b == 0x80)) {
                    return null;
                }
                arc = arc.shiftLeft(7).or(BigInteger.valueOf(b & 0x7F));
                arcDone = ((b & 0x80) == 0);
                if (!arcDone) {
                    continue;
                }

                if (sb.length() == 0) {
                    /* First subidentifier encodes the first two arcs */
                    int first = arc.min(eighty).intValue() / 40;
                    sb.append(first).append('.')
                      .append(arc.subtract(BigInteger.valueOf(first * 40)));
                }
                else {
                    sb.append('.').append(arc);
                }
                arc = BigInteger.ZERO;
            }

            /* Last subidentifier must not be truncated */
            if (!arcDone) {
                return null;
            }
            oids.add(sb.toString());
        }

        if (oids.isEmpty()) {
            return null;
        }

        return oids.toArray(new String[oids.size()]);
    }

    /**
     * Get OCSP responder URIs from the certificate Authority Information
     * Access (AIA) extension.
     *
     * @return Array of OCSP responder URIs, or null if not present.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed
     */
    public String[] getOcspUris() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getOcspUris()");

            return X509_get1_ocsp(this.x509Ptr);
        }
    }

    /**
     * Check if AIA parsing overflowed the internal URI list.
     *
     * @return 1 if AIA parsing overflowed, 0 if not, or
     *         WolfSSL.NOT_COMPILED_IN if not available.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed
     */
    public int getAiaOverflow() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getAiaOverflow()");

            return X509_get_aia_overflow(this.x509Ptr);
        }
    }

    /**
     * Get CA Issuer URIs from the certificate Authority Information Access
     * (AIA) extension.
     *
     * @return Array of CA Issuer URIs, or null if not present.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed
     */
    public String[] getCaIssuerUris() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getCaIssuerUris()");

            return X509_get1_ca_issuers(this.x509Ptr);
        }
    }

    /**
     * Get DER encoded extension value from a specified OID
     *
     * Returns the contents of the extension's extnValue OCTET STRING. Native
     * wolfSSL releases before 5.8.4 store a per-type format instead of the
     * DER value, which is returned on those releases.
     *
     * @param oid OID value of extension to retreive value for
     *
     * @return DER encoded extension value, an empty array if the extension
     *         is present but native wolfSSL stores no value for its type,
     *         or null if not present
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed,
     *         or the extension value cannot be copied.
     */
    public byte[] getExtension(String oid) throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getExtension(oid: " + oid + ")");

            if (oid == null) {
                return null;
            }

            try {
                return X509_get_extension(this.x509Ptr, oid);
            } catch (WolfSSLJNIException e) {
                throw new IllegalStateException(e.getMessage(), e);
            }
        }
    }

    /**
     * Poll if certificate extension is set for this certificate
     *
     * @param oid OID value of extension to poll for
     *
     * @return 1 if extension OID is set but not critical,
     *         2 if extension OID is set and is critical,
     *         0 if not set,
     *         otherwise negative value on error
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public int getExtensionSet(String oid) throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getExtensionSet(oid: " + oid + ")");

            return X509_is_extension_set(this.x509Ptr, oid);
        }
    }

    /**
     * Checks that given hostname matches this certificate SubjectAltName
     * or CommonName entries.
     *
     * @param hostname Hostname to check certificate against
     *
     * @return WolfSSL.SSL_SUCCESS on successful hostname match,
     *         WolfSSL.SSL_FAILURE on invalid match or error, or
     *         WolfSSL.NOT_COMPILED_IN if native wolfSSL has been compiled
     *         with NO_ASN defined and native API is not available.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public int checkHost(String hostname) throws IllegalStateException {

        return checkHost(hostname, 0);
    }

    /**
     * Checks that given hostname matches this certificate SubjectAltName
     * or CommonName entries, behavior can be controlled via flags.
     *
     * @param hostname Hostname to check certificate against
     * @param flags Flags to control hostname check behavior. Supported options
     *        include WolfSSL.WOLFSSL_LEFT_MOST_WILDCARD_ONLY to only match
     *        wildcards on left-most position.
     *
     * @return WolfSSL.SSL_SUCCESS on successful hostname match,
     *         WolfSSL.SSL_FAILURE on invalid match or error, or
     *         WolfSSL.NOT_COMPILED_IN if native wolfSSL has been compiled
     *         with NO_ASN defined and native API is not available.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public int checkHost(String hostname, long flags)
        throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering checkHost(" + hostname + ", flags: " +
                flags + ")");

            return X509_check_host(this.x509Ptr, hostname, flags, 0);
        }
    }

    /**
     * Checks that the given IP address literal matches an iPAddress entry in
     * this certificate's SubjectAltName extension.
     *
     * Unlike {@link #checkHost(String)}, this only matches iPAddress SAN
     * entries. It never falls back to the Subject CommonName or a dNSName
     * SAN, as required for IP address reference identities by RFC 6125 and
     * RFC 2818.
     *
     * @param ipAddress IP address literal to check certificate against, in
     *        text form (ex: "192.0.2.1" or "::1")
     *
     * @return WolfSSL.SSL_SUCCESS on successful iPAddress match,
     *         WolfSSL.SSL_FAILURE on invalid match or error, or
     *         WolfSSL.NOT_COMPILED_IN if native wolfSSL has been compiled
     *         with NO_ASN defined and native API is not available.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public int checkIpAddress(String ipAddress) throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering checkIpAddress(" + ipAddress + ")");

            return X509_check_ip_asc(this.x509Ptr, ipAddress, 0);
        }
    }

    /**
     * Returns an immutable Collection of subject alternative names from this
     * certificate's SubjectAltName extension.
     *
     * Each collection item is a List containing two objects:
     *     [0] = Integer representing type of name, 0-8 (ex: 2 == dNSName)
     *     [1] = Object representing altname entry value:
     *           - For types 1, 2, 6, 8: String value
     *           - For type 4 (directoryName): String (X.500 name)
     *           - For type 7 (iPAddress): byte[] containing IP address bytes
     *           - For type 0 (otherName): String containing the OID
     *
     * GeneralName types (from RFC 5280):
     *   0 = otherName
     *   1 = rfc822Name (email)
     *   2 = dNSName
     *   3 = x400Address (not supported)
     *   4 = directoryName
     *   5 = ediPartyName (not supported)
     *   6 = uniformResourceIdentifier (URI)
     *   7 = iPAddress
     *   8 = registeredID
     *
     * For otherName entries (type 0) that need the full value data, use
     * getSubjectAltNamesExtended() which returns the OID and ASN.1
     * encoded value bytes.
     *
     * A SAN entry whose value contains an embedded null byte is omitted,
     * so it is never returned truncated at the null.
     *
     * @return immutable Collection of subject alternative names, empty
     *         if the certificate has none
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public Collection<List<?>> getSubjectAltNames()
        throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getSubjectAltNames()");

            if (this.altNames != null) {
                /* already gathered, return cached version */
                return Collections.unmodifiableCollection(this.altNames);
            }

            ArrayList<List<?>> names = new ArrayList<List<?>>();

            WolfSSLAltName[] sans = getAltNamesArrayInternal();
            if (sans != null) {
                for (WolfSSLAltName san : sans) {
                    Object[] entry = new Object[2];
                    entry[0] = san.getType();

                    switch (san.getType()) {
                        case WolfSSLAltName.TYPE_OTHER_NAME:
                            /* For otherName, use OID as value */
                            entry[1] = san.getOtherNameOID();
                            break;
                        case WolfSSLAltName.TYPE_IP_ADDRESS:
                            /* For iPAddress, use byte array */
                            entry[1] = san.getIPAddress();
                            break;
                        default:
                            /* For string types, use string value */
                            entry[1] = san.getStringValue();
                            break;
                    }

                    List<?> entryList = Arrays.asList(entry);
                    names.add(Collections.unmodifiableList(entryList));
                }
            }
            else {
                /* Fall back to legacy method prior to WolfSSLAltName support,
                 * only supports dNSName types with second entry
                 * being a String. */
                String nextAltName = X509_get_next_altname(this.x509Ptr);
                while (nextAltName != null) {
                    Object[] entry = new Object[2];
                    entry[0] = Integer.valueOf(WolfSSLAltName.TYPE_DNS_NAME);
                    entry[1] = nextAltName;
                    List<?> entryList = Arrays.asList(entry);
                    names.add(Collections.unmodifiableList(entryList));
                    nextAltName = X509_get_next_altname(this.x509Ptr);
                }
            }

            /* cache altNames collection for later use */
            this.altNames = names;

            return Collections.unmodifiableCollection(this.altNames);
        }
    }

    /**
     * Returns Subject Alternative Names with extended information for
     * otherName types.
     *
     * This method is similar to getSubjectAltNames() but provides additional
     * data for otherName (type 0) entries, which is needed for parsing
     * Microsoft Active Directory User Principal Names (UPNs) and other
     * otherName values.
     *
     * Each collection item is a List containing:
     *   - For most types (1,2,4,6,8): [Integer type, String value]
     *   - For iPAddress (type 7): [Integer 7, byte[] ipAddressBytes]
     *   - For otherName (type 0): [Integer 0, String oid, byte[] valueBytes]
     *     where valueBytes is the ASN.1 DER encoded value, or null if not
     *     available. valueBytes is always null when wolfSSL JNI is built
     *     against native wolfSSL older than 5.7.4.
     *
     * GeneralName types (from RFC 5280):
     *   0 = otherName - includes OID and ASN.1 encoded value
     *   1 = rfc822Name (email)
     *   2 = dNSName
     *   3 = x400Address (not supported)
     *   4 = directoryName
     *   5 = ediPartyName (not supported)
     *   6 = uniformResourceIdentifier (URI)
     *   7 = iPAddress
     *   8 = registeredID
     *
     * Microsoft AD UPN OID: 1.3.6.1.4.1.311.20.2.3
     *
     * Example usage for parsing MS AD UPN:
     * <pre>
     * Collection&lt;List&lt;?&gt;&gt; sans = cert.getSubjectAltNamesExtended();
     * for (List&lt;?&gt; san : sans) {
     *     int type = (Integer) san.get(0);
     *     if (type == 0) { &#47;* otherName *&#47;
     *         String oid = (String) san.get(1);
     *         if ("1.3.6.1.4.1.311.20.2.3".equals(oid)) {
     *             byte[] valueBytes = (byte[]) san.get(2);
     *             if (valueBytes != null) {
     *                 &#47;* Parse DER encoded UTF8String to get UPN *&#47;
     *             }
     *         }
     *     }
     * }
     * </pre>
     *
     * A SAN entry whose value contains an embedded null byte is omitted,
     * so it is never returned truncated at the null.
     *
     * @return immutable Collection of subject alternative names with extended
     *         data, or null if no SANs present or native method not available
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public Collection<List<?>> getSubjectAltNamesExtended()
        throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getSubjectAltNamesExtended()");

            WolfSSLAltName[] sans = getAltNamesArrayInternal();
            if (sans == null) {
                return null;
            }

            ArrayList<List<?>> names = new ArrayList<List<?>>();

            for (WolfSSLAltName san : sans) {
                Object[] entry;

                /* Convert WolfSSLAltName to extended format */
                switch (san.getType()) {
                    case WolfSSLAltName.TYPE_OTHER_NAME:
                        /* otherName: [type, oid, valueBytes] */
                        entry = new Object[3];
                        entry[0] = san.getType();
                        entry[1] = san.getOtherNameOID();
                        entry[2] = san.getOtherNameValue();
                        break;
                    case WolfSSLAltName.TYPE_IP_ADDRESS:
                        /* iPAddress: [type, ipBytes] */
                        entry = new Object[2];
                        entry[0] = san.getType();
                        entry[1] = san.getIPAddress();
                        break;
                    default:
                        /* String types: [type, stringValue] */
                        entry = new Object[2];
                        entry[0] = san.getType();
                        entry[1] = san.getStringValue();
                        break;
                }

                List<?> entryList = Arrays.asList(entry);
                names.add(Collections.unmodifiableList(entryList));
            }

            if (names.isEmpty()) {
                return null;
            }

            return Collections.unmodifiableCollection(names);
        }
    }

    /**
     * Returns Subject Alternative Names as an array of WolfSSLAltName objects.
     *
     * This is the preferred method for accessing SAN data as it provides
     * type-safe access to all SAN types including otherName entries used by
     * Microsoft Active Directory for User Principal Names (UPNs).
     *
     * Example usage for parsing Microsoft AD UPN:
     * <pre>
     * WolfSSLAltName[] sans = cert.getSubjectAltNamesArray();
     * if (sans != null) {
     *     for (WolfSSLAltName san : sans) {
     *         if (san.isMicrosoftUPN()) {
     *             String upn = san.getOtherNameValueAsString();
     *             System.out.println("UPN: " + upn);
     *         } else if (san.getType() == WolfSSLAltName.TYPE_DNS_NAME) {
     *             System.out.println("DNS: " + san.getStringValue());
     *         } else if (san.getType() == WolfSSLAltName.TYPE_IP_ADDRESS) {
     *             System.out.println("IP: " + san.getIPAddressString());
     *         }
     *     }
     * }
     * </pre>
     *
     * A SAN entry whose value contains an embedded null byte is omitted,
     * so it is never returned truncated at the null.
     *
     * @return array of WolfSSLAltName objects, or null if no SANs present
     *         or native method not available
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @see WolfSSLAltName
     */
    public WolfSSLAltName[] getSubjectAltNamesArray()
        throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getSubjectAltNamesArray()");

            WolfSSLAltName[] cached = getAltNamesArrayInternal();
            if (cached == null || cached.length == 0) {
                return null;
            }

            /* Return copy to prevent caller from modifying cache */
            WolfSSLAltName[] copy = new WolfSSLAltName[cached.length];
            System.arraycopy(cached, 0, copy, 0, cached.length);

            return copy;
        }
    }

    /**
     * Internal method to get or populate the cached altNamesArray.
     * Caller must hold x509Lock before calling this method.
     *
     * @return cached WolfSSLAltName array, or null if no SANs
     */
    private WolfSSLAltName[] getAltNamesArrayInternal() {

        int count = 0;

        /* Return cached array if already populated */
        if (this.altNamesArray != null) {
            return this.altNamesArray;
        }

        Object[][] fullNames = X509_get_subject_alt_names_full(this.x509Ptr);
        if (fullNames == null || fullNames.length == 0) {
            return null;
        }

        WolfSSLAltName[] result = new WolfSSLAltName[fullNames.length];

        for (Object[] sanEntry : fullNames) {
            if ((sanEntry == null) || (sanEntry.length < 2) ||
                (sanEntry[0] == null) || (sanEntry[1] == null)) {
                continue;
            }

            try {
                int type = (Integer)sanEntry[0];
                WolfSSLAltName altName = null;

                switch (type) {

                    case WolfSSLAltName.TYPE_OTHER_NAME:
                        /* otherName: [type, oid, valueBytes] */
                        if (sanEntry.length >= 3) {
                            String oid = (String) sanEntry[1];
                            byte[] value = (byte[]) sanEntry[2];
                            altName = new WolfSSLAltName(oid, value);
                        }
                        break;

                    case WolfSSLAltName.TYPE_IP_ADDRESS:
                        /* iPAddress: [type, ipBytes] */
                        byte[] ipBytes = (byte[]) sanEntry[1];
                        altName = new WolfSSLAltName(type, ipBytes);
                        break;

                    case WolfSSLAltName.TYPE_RFC822_NAME:
                    case WolfSSLAltName.TYPE_DNS_NAME:
                    case WolfSSLAltName.TYPE_DIRECTORY_NAME:
                    case WolfSSLAltName.TYPE_URI:
                    case WolfSSLAltName.TYPE_REGISTERED_ID:
                        /* String types: [type, stringValue] */
                        String strValue = (String) sanEntry[1];
                        altName = new WolfSSLAltName(type, strValue);
                        break;

                    default:
                        /* Unsupported type, skip */
                        continue;
                }

                if (altName != null) {
                    result[count++] = altName;
                }
            }
            catch (ClassCastException e) {
                /* Skip malformed entries */
                WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                    WolfSSLDebug.ERROR, this.x509Ptr,
                    () -> "Invalid SAN entry format: " + e.getMessage());
                continue;
            }
        }

        if (count == 0) {
            this.altNamesArray = new WolfSSLAltName[0];
            return this.altNamesArray;
        }

        /* Trim array if needed and cache result */
        if (count < result.length) {
            this.altNamesArray = new WolfSSLAltName[count];
            System.arraycopy(result, 0, this.altNamesArray, 0, count);
        }
        else {
            this.altNamesArray = result;
        }

        return this.altNamesArray;
    }

    /**
     * Get the Name Constraints extension from this certificate.
     *
     * Returns the Name Constraints extension if present, which specifies
     * permitted and excluded name subtrees for certificates issued by
     * this CA. See RFC 5280 Section 4.2.1.10.
     *
     * Caller should call {@link WolfSSLNameConstraints#free()} when done,
     * although free() will also be called upon garbage collection of the
     * WolfSSLNameConstraints object.
     *
     * @return WolfSSLNameConstraints object, or null if extension not present
     *         or native wolfSSL was compiled with IGNORE_NAME_CONSTRAINTS.
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     */
    public WolfSSLNameConstraints getNameConstraints()
        throws IllegalStateException {

        long ncPtr = 0;

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getNameConstraints()");

            ncPtr = X509_get_ext_d2i_name_constraints(this.x509Ptr);
        }

        if (ncPtr == 0) {
            return null;
        }
        return new WolfSSLNameConstraints(ncPtr);
    }

    /**
     * Returns X509Certificate object based on this certificate.
     *
     * @return X509Certificate object
     *
     * @throws IllegalStateException if WolfSSLCertificate has been freed.
     * @throws CertificateException on error
     * @throws IOException on error closing ByteArrayInputStream
     * @throws WolfSSLJNIException if native JNI error occurs
     */
    public X509Certificate getX509Certificate()
        throws IllegalStateException, CertificateException, IOException,
               WolfSSLJNIException {

        byte[] der = null;
        X509Certificate cert = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        confirmObjectIsActive();

        synchronized (x509Lock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.x509Ptr,
                () -> "entering getX509Certificate()");
        }

        der = this.getDer();
        if (der == null) {
            throw new CertificateException(
                "DER encoding not available for this certificate");
        }

        try (InputStream in = new ByteArrayInputStream(der)) {
            cert = (X509Certificate)cf.generateCertificate(in);
        }

        return cert;
    }

    /**
     * Free native WOLFSSL_X509 structure pointer.
     * This method should be called with caution, so that double free
     * issues do not happen. Calling code should take extra caution to ensure
     * control is maintained around this native pointer and synchronization
     * is used correctly to ensure multiple threads will not free the same
     * pointer simultaneously.
     *
     * This method is needed when WolfSSLSession.getPeerCertificate()
     * is called with wolfSSL versions later than or equal to 5.3.0.
     * See wolfSSL PR 4807.
     *
     * @param x509 pointer to initialized WOLFSSL_X509 structure to be freed
     *        by calling wolfSSL_X509_free() at the JNI level.
     */
    public static void freeX509(long x509) {

        /* No object active check or synchronization needed, since this
         * method is working on a standalone pointer, not related to this
         * object. Method placed here since it relates to common
         * WOLFSSL_X509 / WolfSSLCertificate functionality */
        X509_free(x509);
    }

    @Override
    public String toString() {

        byte[] x509Text;

        synchronized (stateLock) {
            if (this.active == false) {
                return super.toString();
            }

            synchronized (x509Lock) {
                x509Text = X509_print(this.x509Ptr);
            }
            if (x509Text != null) {
                /* let Java do the modified UTF-8 conversion */
                return new String(x509Text, Charset.forName("UTF-8"));
            }
        }

        return super.toString();
    }

    /**
     * Frees WolfSSLCertificate native resources.
     */
    public synchronized void free() {

        synchronized (stateLock) {

            if (this.active == false) {
                /* already freed, just return */
                return;
            }

            /* set altNames caches to null so GC can free */
            this.altNames = null;
            this.altNamesArray = null;
            this.extKeyUsage = null;

            synchronized (x509Lock) {
                /* only free native resources if we own pointer */
                if (this.weOwnX509Ptr == true) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                        WolfSSLDebug.INFO, this.x509Ptr,
                        () -> "entering free()");

                    /* free native resources */
                    X509_free(this.x509Ptr);
                }
                else {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                        WolfSSLDebug.INFO, this.x509Ptr,
                        () -> "entering free(not freeing ptr, we do not own)");
                }

                /* free Java resources */
                this.active = false;
                this.x509Ptr = 0;
            }
        }
    }

    @SuppressWarnings({"deprecation", "removal"})
    @Override
    protected void finalize() throws Throwable
    {
        this.free();
        super.finalize();
    }
}
