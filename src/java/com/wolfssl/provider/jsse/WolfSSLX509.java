/* WolfSSLX509.java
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

package com.wolfssl.provider.jsse;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Principal;
import java.security.Provider;
import java.security.PublicKey;
import javax.security.auth.x500.X500Principal;
import java.security.Signature;
import java.security.KeyFactory;
import java.security.SignatureException;
import java.security.spec.X509EncodedKeySpec;
import java.security.spec.InvalidKeySpecException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.Set;
import java.util.TreeSet;
import java.util.List;
import java.util.Collection;

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLDebug;
import com.wolfssl.WolfSSLCertificate;
import com.wolfssl.WolfSSLException;
import com.wolfssl.WolfSSLJNIException;

/**
 * wolfSSL implementation of X509Certificate
 *
 * @author wolfSSL
 */
public class WolfSSLX509 extends X509Certificate {

    /* X509Certificate class is serializable */
    private static final long serialVersionUID = 1L;

    /** Inner WolfSSLCertificate object */
    private WolfSSLCertificate cert = null;

    /** Cached serial number, immutable for the lifetime of this cert */
    private transient volatile BigInteger serialNumber = null;

    /** Certificate extension OID values */
    private String[] extensionOid = {
        "2.5.29.15", /* key usage */
        "2.5.29.19", /* basic constraint */
        "2.5.29.17", /* subject alt names */
        "2.5.29.14", /* subject key ID */
        "2.5.29.35", /* auth key ID */
        "2.5.29.31"  /* CRL dist */
    };

    /**
     * Create new WolfSSLX509 object
     *
     * @param der ASN.1/DER encoded X.509 certificate
     *
     * @throws WolfSSLException if certificate parsing fails
     */
    public WolfSSLX509(byte[] der) throws WolfSSLException{
        super();
        this.cert = new WolfSSLCertificate(der);

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "created new WolfSSLX509(byte[] der)");
    }

    /**
     * Create new WolfSSLX509 object
     *
     * @param derName ASN.1/DER X.509 certificate file name to load
     *
     * @throws WolfSSLException if certificate parsing fails
     */
    public WolfSSLX509(String derName) throws WolfSSLException {
        super();
        this.cert = new WolfSSLCertificate(derName);

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "created new WolfSSLX509(String derName)");
    }

    /**
     * Create new WolfSSLX509 object
     *
     * @param x509 initialized pointer to native WOLFSSL_X509 struct
     * @param doFree should this WOLFSSL_X509 structure be freed when free()
     *        is called? true to free memory, false to skip free. Free
     *        should be skipped if caller is controlling memory for this
     *        WOLFSSL_X509 struct pointer.
     *
     * @throws WolfSSLException if certificate parsing fails
     */
    public WolfSSLX509(long x509, boolean doFree) throws WolfSSLException {
        super();
        this.cert = new WolfSSLCertificate(x509, doFree);

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "created new WolfSSLX509(long x509, boolean doFree)");
    }

    @Override
    public void checkValidity()
        throws CertificateExpiredException, CertificateNotYetValidException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered checkValidity()");

        this.checkValidity(new Date());
    }

    @Override
    public void checkValidity(Date date)
        throws CertificateExpiredException, CertificateNotYetValidException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered checkValidity(Date date)");

        if (this.cert == null) {
            throw new CertificateExpiredException();
        }

        Date after = this.cert.notAfter();
        Date before = this.cert.notBefore();

        if (date.after(after)) {
            throw new CertificateExpiredException();
        }
        if (date.before(before)) {
            throw new CertificateNotYetValidException();
        }
    }

    @Override
    public int getVersion() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getVersion()");

        if (this.cert == null) {
            return 0;
        }
        return this.cert.getVersion();
    }

    @Override
    public BigInteger getSerialNumber() {

        BigInteger sn;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSerialNumber()");

        if (this.cert == null) {
            return null;
        }

        sn = this.serialNumber;
        if (sn == null) {
            sn = this.cert.getSerial();
            this.serialNumber = sn;
        }
        return sn;
    }

    @SuppressWarnings("deprecation")
    @Override
    public Principal getIssuerDN() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getIssuerDN()");

        if (this.cert == null) {
            return null;
        }
        String name = this.cert.getIssuer();
        return new WolfSSLPrincipal(name);
    }

    @SuppressWarnings("deprecation")
    @Override
    public Principal getSubjectDN() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSubjectDN()");

        if (this.cert == null) {
            return null;
        }
        String name = this.cert.getSubject();
        return new WolfSSLPrincipal(name);
    }

    @Override
    public X500Principal getSubjectX500Principal() {

        byte[] derName;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSubjectX500Principal()");

        if (this.cert == null) {
            return null;
        }

        derName = this.cert.getSubjectNameDER();
        if (derName == null) {
            return null;
        }

        return new X500Principal(derName);
    }

    @Override
    public X500Principal getIssuerX500Principal() {

        byte[] derName;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getIssuerX500Principal()");

        if (this.cert == null) {
            return null;
        }

        derName = this.cert.getIssuerNameDER();
        if (derName == null) {
            return null;
        }

        return new X500Principal(derName);
    }

    @Override
    public Date getNotBefore() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getNotBefore()");

        if (this.cert == null) {
            return null;
        }
        return this.cert.notBefore();
    }

    @Override
    public Date getNotAfter() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getNotAfter()");

        if (this.cert == null) {
            return null;
        }
        return this.cert.notAfter();
    }

    @Override
    public byte[] getTBSCertificate() throws CertificateEncodingException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getTBSCertificate()");

        if (this.cert == null) {
            return null;
        }
        return this.cert.getTbs();
    }

    @Override
    public byte[] getSignature() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSignature()");

        if (this.cert == null) {
            return null;
        }
        return this.cert.getSignature();
    }

    @Override
    public String getSigAlgName() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSigAlgName()");

        if (this.cert == null) {
            return null;
        }
        return this.cert.getSignatureType();
    }

    @Override
    public String getSigAlgOID() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSigAlgOID()");

        if (this.cert == null) {
            return null;
        }
        return this.cert.getSignatureOID();
    }

    @Override
    public byte[] getSigAlgParams() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSigAlgParams()");

        throw new UnsupportedOperationException(
            "X509Certificate.getSigAlgParams() not supported yet");
    }

    @Override
    public boolean[] getIssuerUniqueID() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getIssuerUniqueID()");

        throw new UnsupportedOperationException(
            "X509Certificate.getIssuerUniqueID() not supported yet");
    }

    @Override
    public boolean[] getSubjectUniqueID() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSubjectUniqueID()");

        throw new UnsupportedOperationException(
            "X509Certificate.getSubjectUniqueID() not supported yet");
    }

    @Override
    public boolean[] getKeyUsage() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getKeyUsage()");

        if (this.cert == null) {
            return null;
        }
        return this.cert.getKeyUsage();
    }

    @Override
    public List<String> getExtendedKeyUsage()
        throws CertificateParsingException {

        String[] ekuArray;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getExtendedKeyUsage()");

        if (this.cert == null) {
            return null;
        }

        try {
            ekuArray = this.cert.getExtendedKeyUsage();
        } catch (IllegalStateException e) {
            /* Rethrow read and decode errors, not a freed certificate */
            if (e.getCause() instanceof CertificateParsingException) {
                throw (CertificateParsingException)e.getCause();
            }
            throw e;
        }

        if (ekuArray == null) {
            return null;
        }

        /* Convert String[] to List<String> as required by
         * X509Certificate.getExtendedKeyUsage() API */
        List<String> ekuList = new ArrayList<String>();
        for (String oid : ekuArray) {
            ekuList.add(oid);
        }

        return Collections.unmodifiableList(ekuList);
    }

    @Override
    public int getBasicConstraints() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getBasicConstraints()");

        if (this.cert == null) {
            return -1;
        }

        if (this.cert.isCA() == 1) {
            int pLen = this.cert.getPathLen();
            if (pLen == -1) { /* if not set then return max int value */
                return Integer.MAX_VALUE;
            }
            return pLen;
        }

        return -1;
    }

    @Override
    public byte[] getEncoded() throws CertificateEncodingException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getEncoded()");

        if (this.cert == null) {
            return null;
        }

        try {
            byte[] ret = this.cert.getDer();
            if (ret == null) {
                throw new CertificateEncodingException();
            }
            return ret;

        } catch (WolfSSLJNIException e) {
            throw new CertificateEncodingException(e);
        }
    }

    @Override
    public Collection<List<?>> getSubjectAlternativeNames()
        throws CertificateParsingException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getSubjectAlternativeNames()");

        if (this.cert == null) {
            return null;
        }
        return this.cert.getSubjectAltNames();
    }

    @Override
    public void verify(PublicKey key)
        throws CertificateException, NoSuchAlgorithmException,
               InvalidKeyException, SignatureException {
        byte[] pubKey;
        boolean ret;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered verify(PublicKey key)");

        if (key == null) {
            throw new InvalidKeyException();
        }
        if (this.cert == null) {
            throw new CertificateException();
        }
        pubKey = key.getEncoded();

        ret = this.cert.verify(pubKey, pubKey.length);
        if (ret != true) {
            throw new SignatureException();
        }
    }

    @Override
    public void verify(PublicKey key, String sigProvider)
        throws CertificateException, NoSuchAlgorithmException,
               InvalidKeyException, NoSuchProviderException,
               SignatureException {
        Signature sig;
        String sigOID;
        byte[] sigBuf;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered verify(PublicKey key, String sigProvider)");

        if (key == null || sigProvider == null) {
            throw new InvalidKeyException();
        }
        if (this.cert == null) {
            throw new CertificateException();
        }

        sigOID = this.getSigAlgName();
        sigBuf = this.getSignature();
        sig = Signature.getInstance(sigOID, sigProvider);
        if (sig == null || sigBuf == null) {
            throw new CertificateException();
        }

        sig.initVerify(key);
        sig.update(this.getTBSCertificate());
        if (sig.verify(sigBuf) == false) {
            throw new SignatureException();
        }
    }

    /* This method was added in Android API level 24 */
    /* @Override */
    public void verify(PublicKey key, Provider p)
            throws CertificateException, NoSuchAlgorithmException,
                   InvalidKeyException, SignatureException {
        Signature sig;
        String sigOID;
        byte[] sigBuf;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered verify(PublicKey key, Provider p)");

        if (key == null || p == null) {
            throw new InvalidKeyException();
        }
        if (this.cert == null) {
            throw new CertificateException();
        }

        sigOID = this.getSigAlgName();
        sigBuf = this.getSignature();

        sig = Signature.getInstance(sigOID, p);
        if (sig == null || sigBuf == null) {
            throw new CertificateException();
        }

        try {
            sig.initVerify(key);
            sig.update(this.getTBSCertificate());
        } catch (Exception e) {
            throw new CertificateException(e);
        }

        if (sig.verify(this.getSignature()) == false) {
            throw new SignatureException();
        }
    }

    @Override
    public String toString() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered toString()");

        if (this.cert == null) {
            /* return empty string instead of null */
            return "";
        }
        return this.cert.toString();
    }

    /**
     * Free native resources used by this object.
     */
    public void free() {
        try {
            if (this.cert != null) {
                this.cert.free();
                this.cert = null;
            }
            this.serialNumber = null;
        } catch (IllegalStateException e) {
            /* was already free'd */
        }
    }

    @Override
    public PublicKey getPublicKey() {

        String type = null;
        byte[] der = null;
        KeyFactory kf = null;
        PublicKey key = null;
        X509EncodedKeySpec spec = null;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getPublicKey()");

        if (this.cert == null) {
            return null;
        }

        type = this.cert.getPubkeyType();
        der = this.cert.getPubkey();

        try {
            if (type.equals("RSA")) {
                kf = KeyFactory.getInstance("RSA");
            } else if (type.equals("ECC")) {
                kf = KeyFactory.getInstance("EC");
            } else if (type.equals("DSA")) {
                kf = KeyFactory.getInstance("DSA");
            } else if (type.equals("EdDSA")) {
                kf = KeyFactory.getInstance("EdDSA");
            } else if (type.equals("RSASSA-PSS")) {
                kf = KeyFactory.getInstance("RSASSA-PSS");
            } else if (type.equals("ML-DSA")) {
                kf = KeyFactory.getInstance("ML-DSA");
            }

            if (kf != null) {
                spec = new X509EncodedKeySpec(der);
                key = kf.generatePublic(spec);
            }

        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            return null;
        }

        return key;
    }

    /* If unsupported critical extension is found then wolfSSL should not parse
     * the certificate. */
    @Override
    public boolean hasUnsupportedCriticalExtension() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered hasUnsupportedCriticalExtension()");

        /* @TODO further testing*/
        return false;
    }


    /* Shared impl for the critical/non-critical extension OID getters below.
     * wantExtSet selects which to collect: 2 critical, 1 non-critical (per
     * WolfSSLCertificate.getExtensionSet()). Per the X509Certificate contract,
     * returns null only when no extensions are present, else a possibly-empty
     * Set. Presence is only detected for the extensionOid list above, so a
     * cert carrying only other extensions is treated as having none. */
    private Set<String> getExtensionOIDs(int wantExtSet) {
        int i;
        int extCount = 0;
        Set<String> ret = new TreeSet<String>();

        if (this.cert == null) {
            return null;
        }

        for (i = 0; i < this.extensionOid.length; i++) {
            int extSet = this.cert.getExtensionSet(this.extensionOid[i]);
            if (extSet == 1 || extSet == 2) {
                extCount++;
            }
            if (extSet == wantExtSet) {
                ret.add(this.extensionOid[i]);
            }
        }

        if (extCount == 0) {
            return null;
        }

        return ret;
    }


    public Set<String> getCriticalExtensionOIDs() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getCriticalExtensionOIDs()");

        return getExtensionOIDs(2);
    }


    public Set<String> getNonCriticalExtensionOIDs() {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getNonCriticalExtensionOIDs()");

        return getExtensionOIDs(1);
    }


    /* Returns the extnValue wrapped in a DER OCTET STRING, as required by
     * X509Extension.getExtensionValue(). Returns null with native wolfSSL
     * before 5.8.4, which does not store the DER extension value. */
    public byte[] getExtensionValue(String oid) {

        byte[] value;
        byte[] ret;
        int lenBytes = 0;
        int i;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered getExtensionValue()");

        if ((this.cert == null) ||
            (WolfSSL.getLibVersionHex() < 0x05008004)) {
            return null;
        }

        value = this.cert.getExtension(oid);
        if (value == null) {
            return null;
        }

        /* Octets needed for a long form length */
        if (value.length >= 0x80) {
            for (i = value.length; i != 0; i >>>= 8) {
                lenBytes++;
            }
        }

        ret = new byte[2 + lenBytes + value.length];
        ret[0] = 0x04;
        if (lenBytes == 0) {
            ret[1] = (byte)value.length;
        }
        else {
            ret[1] = (byte)(0x80 | lenBytes);
            for (i = 0; i < lenBytes; i++) {
                ret[2 + i] = (byte)(value.length >>> (8 * (lenBytes - 1 - i)));
            }
        }
        System.arraycopy(value, 0, ret, 2 + lenBytes, value.length);

        return ret;
    }


    @SuppressWarnings({"deprecation", "removal"})
    @Override
    protected void finalize() throws Throwable {
        try {
            this.free();
        } finally {
            super.finalize();
        }
    }

    /* wolfSSL Principal class */
    private static class WolfSSLPrincipal implements Principal {
        private String name;
        private String[] DNs = { "/emailAddress=", "/CN=", "/OU=",
                "/O=", "/L=", "/ST=", "/C="};

        /* Replace the wolfSSL version of the tag. Returns replacement
         * on success. */
        private String getReplace(String in) {
            if (in.equals("/emailAddress=")) {
                return "EMAILADDRESS=";
            }
            if (in.equals("/CN=")) {
                return "CN=";
            }
            if (in.equals("/OU=")) {
                return "OU=";
            }
            if (in.equals("/O=")) {
                return "O=";
            }
            if (in.equals("/L=")) {
                return "L=";
            }
            if (in.equals("/ST=")) {
                return "ST=";
            }
            if (in.equals("/C=")) {
                return "C=";
            }
            return null;
        }

        /* Map "TAG=value" component to its JSSE spelling, leaving
         * unrecognized tags unchanged. */
        private String mapComponent(String component) {
            for (int i = 0; i < DNs.length; i++) {
                /* DNs entries carry a leading '/', drop it to compare */
                String tag = DNs[i].substring(1);
                if (component.startsWith(tag)) {
                    String replace = getReplace(DNs[i]);
                    if (replace != null) {
                        return replace.concat(
                            component.substring(tag.length()));
                    }
                }
            }
            return component;
        }

        /* Convert name from having "/DN=" format to "DN= ," format
         * returns the new reformatted string on success */
        private String reformatList(String in) {
            if (in == null) {
                return null;
            }

            /* Split before each '/' followed by a "TAG=" attribute type,
             * then reverse the RDN order. wolfSSL does not escape '/', so
             * '/' inside a value followed by "TAG=" will split too.
             * Unrecognized RDN types pass through unchanged. */
            String[] parts = in.split("/(?=[A-Za-z0-9.]+=)");
            ArrayList<String> list = new ArrayList<String>();
            for (int i = 0; i < parts.length; i++) {
                if (!parts[i].isEmpty()) {
                    list.add(mapComponent(parts[i]));
                }
            }

            StringBuilder sb = new StringBuilder();
            for (int i = list.size() - 1; i >= 0; i--) {
                sb.append(list.get(i));
                if (i > 0) {
                    sb.append(", ");
                }
            }

            return sb.toString();
        }

        private WolfSSLPrincipal(String in) {
            this.name = reformatList(in);

            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "created new WolfSSLPrincipal");
        }

        @Override
        public String getName() {

            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "entered getName()");

            return this.name;
        }

        @Override
        public String toString() {
            return getName();
        }

        /**
         * Compares by DN string against any Principal for X500Name
         * compatibility. Note: this is intentionally asymmetric —
         * wolfSSLPrincipal.equals(x500Principal) may return true
         * while x500Principal.equals(wolfSSLPrincipal) returns false
         * since X500Principal.equals() checks for exact type match.
         */
        @Override
        public boolean equals(Object obj) {
            if (this == obj) return true;
            if (obj instanceof Principal) {
                String thisName = getName();
                if (thisName == null) {
                    return ((Principal) obj).getName() == null;
                }
                return thisName.equals(((Principal) obj).getName());
            }
            return false;
        }

        @Override
        public int hashCode() {
            String n = getName();
            return (n != null) ? n.hashCode() : 0;
        }

    }
}
