/* WolfSSLUtil.java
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

import java.util.List;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.Matcher;
import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.AlgorithmParameters;
import java.security.Security;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import javax.net.ssl.SSLException;

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLCertificate;
import com.wolfssl.WolfSSLDebug;
import com.wolfssl.WolfSSLException;

/**
 * Utility class to help with JSSE-level functionality.
 *
 * @author wolfSSL
 */
public class WolfSSLUtil {

    /** RSASSA-PSS OID, RFC 4055 */
    private static final String RSASSA_PSS_OID = "1.2.840.113549.1.1.10";

    /** DER encoding of ASN.1 NULL */
    private static final byte[] DER_NULL = new byte[] { 0x05, 0x00 };

    /**
     * Default constructor for WolfSSLUtil class.
     */
    public WolfSSLUtil() {
    }

    /**
     * Sanitize or filter protocol list based on system property limitations
     * and current TLS/DTLS protocol being established.
     *
     * Supported system properties which limit protocol list are:
     *    - java.security.Security:
     *        jdk.tls.disabledAlgorithms
     *
     * These system properties should contain a comma-separated list of
     * values, for example:
     *
     *    jdk.tls.disabledAlgorithms="TLSv1, TLSv1.1"
     *
     * @param protocols Full list of protocols to sanitize/filter, should be
     *                  in a format similar to: "TLSv1", "TLSv1.1", etc.
     * @param currentVersion current protocol being used by the object
     *                       that is calling this method. If WolfSSL.INVALID
     *                       is passed in, no filtering is done on protocol
     *                       list based on currentVersion.
     *
     * @return New filtered String array of protocol strings
     */
    protected static String[] sanitizeProtocols(String[] protocols,
        WolfSSL.TLS_VERSION currentVersion) {

        /* Return null if protocols is null, let caller handle */
        if (protocols == null) {
            return null;
        }

        ArrayList<String> filtered = new ArrayList<String>();

        String disabledAlgos =
            Security.getProperty("jdk.tls.disabledAlgorithms");
        List<?> disabledList = null;

        final String tmpDisabledAlgos = disabledAlgos;
        WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
            () -> "sanitizing enabled protocols");
        WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
            () -> "jdk.tls.disabledAlgorithms: " + tmpDisabledAlgos);

        if (disabledAlgos == null) {
            disabledAlgos = "";
        }

        /*
         * WolfJSSE only supports DTLSv1.3, automatically add DTLSv1,
         * and DTLSv1.2 to disabled algorithms for now */

        disabledAlgos += ",DTLSv1,DTLSv1.2";

        /* If WolfSSL.INVALID is passed in as currentVersion, no filtering
         * is done based on current protocol */
        if (currentVersion != WolfSSL.TLS_VERSION.INVALID) {
            /* Remove DTLS protocols if using TLS explicitly. Needed
             * since native wolfSSL doesn't have protocol masks for DTLS. */
            if (currentVersion != WolfSSL.TLS_VERSION.DTLSv1_3) {
                disabledAlgos += ",DTLSv1.3";
            }
        }

        /* Remove spaces after commas, split into List */
        disabledAlgos = disabledAlgos.replaceAll(", ",",");
        disabledList = Arrays.asList(disabledAlgos.split(","));

        for (int i = 0; i < protocols.length; i++) {
            if (!disabledList.contains(protocols[i])) {
                filtered.add(protocols[i]);
            }
        }

        return filtered.toArray(new String[filtered.size()]);
    }

    /**
     * Sanitize or filter SSL/TLS cipher suite list based on custom wolfJSSE
     * system property limitations.
     *
     * When filterAnon is true, this method filters the default enabled cipher
     * suite list, removing anonymous cipher suites to match SunJSSE behavior.
     * When filterAnon is false, anonymous cipher suites are preserved, allowing
     * applications to explicitly enable them via
     * SSLEngine.setEnabledCipherSuites() or SSLSocket.setEnabledCipherSuites().
     *
     * Filtering applied:
     *
     * 1. If filterAnon is true, anonymous cipher suites (containing
     *    "_anon_" in IANA name) are removed, matching SunJSSE behavior.
     *
     * 2. If the wolfjsse.enabledCipherSuites security property is set,
     *    the list is further filtered to only include suites in that
     *    property. This should contain a comma-separated list of values,
     *    for example:
     *
     *    wolfjsse.enabledCipherSuites=
     *        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, \
     *         TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
     *
     * @param suites Full list of TLS cipher suites to sanitize/filter,
     *               should be in format similar to: "SUITE1", "SUITE2",
     *               etc.
     * @param filterAnon If true, anonymous cipher suites (containing "_anon_"
     *                   in IANA name) will be filtered out. If false, anonymous
     *                   suites are preserved.
     *
     * @return New filtered String array of cipher suites, or null if input
     *         is null.
     */
    protected static String[] sanitizeSuites(String[] suites,
        boolean filterAnon) {

        ArrayList<String> filtered = new ArrayList<String>();

        if (suites == null) {
            return null;
        }

        /* Filter out anonymous cipher suites if requested. SunJSSE also
         * excludes them from the default enabled list. Anonymous suites
         * contain "_anon_" in IANA format. When filterAnon is false, all
         * non-null suites pass through. */
        for (int i = 0; i < suites.length; i++) {
            if (suites[i] != null) {
                if (!filterAnon || !suites[i].contains("_anon_")) {
                    filtered.add(suites[i]);
                }
            }
        }

        String enabledSuites =
            Security.getProperty("wolfjsse.enabledCipherSuites");
        List<?> enabledList = null;

        /* If system property not set, return filtered list */
        if (enabledSuites == null || enabledSuites.isEmpty()) {
            return filtered.toArray(new String[filtered.size()]);
        }

        final String tmpSuites = enabledSuites;
        WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
            () -> "sanitizing enabled cipher suites");
        WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
            () -> "wolfjsse.enabledCipherSuites: " + tmpSuites);

        /* Remove spaces after commas, split into List */
        enabledSuites = enabledSuites.replaceAll(", ",",");
        enabledList = Arrays.asList(enabledSuites.split(","));

        /* Further filter by wolfjsse.enabledCipherSuites property */
        ArrayList<String> propFiltered = new ArrayList<String>();
        for (int i = 0; i < filtered.size(); i++) {
            if (enabledList.contains(filtered.get(i))) {
                propFiltered.add(filtered.get(i));
            }
        }

        return propFiltered.toArray(new String[propFiltered.size()]);
    }

    /**
     * Translate SignatureSchemes property string to wolfJSSE
     * Signature Algorithm format.
     *
     * Signature Algorithms produced from the signature schemes property
     * will not appear in the returned string if they already appear in the
     * given signature algorithms list.
     *
     * @param sigAlgs Full list of TLS signature algorithms to format, provided
     *        by "wolfjsse.enabledSignatureAlgorithms". Should be in format
     *        similar to: "SCHEME1:SCHEME2". See {@link
     *        #getSignatureAlgorithms()}.
     *
     * @param sigSchemes String list of TLS signature schemes to format,
     *        provided by Signature Schemes property. Should be in format
     *        similar to: "SCHEME1,SCHEME2", etc. See {@link
     *        #getSignatureSchemes(boolean)}.
     *
     * @return New colon separated String of filtered signature algorithms.
     *         Returns null if both signature algorithms and signature schemes
     *         lists are null.
     */
    protected static String formatSigSchemes(String sigAlgs,
                                             String sigSchemes) {
        ArrayList<String> sigAlgList = null;
        if (sigAlgs == null && sigSchemes == null) {
            return null;
        }
        else if (sigAlgs != null && sigSchemes == null) {
            return sigAlgs;
        }

        if (sigAlgs != null) {
            sigAlgList = new ArrayList<>(Arrays.asList(sigAlgs.split(":")));
        }
        else {
            sigAlgList = new ArrayList<String>();
        }

        /* Separate schemes, trimming whitespace around each token */
        String[] schemes = splitCommaList(sigSchemes);

        /* Tokenize scheme components and convert to signature algo format */
        for (String scheme : schemes) {
            /* Locale.ROOT for locale-independent case conversion of protocol */
            scheme = scheme.toUpperCase(Locale.ROOT);

            String[] schemeComp = scheme.split("_");
            String algorithm = schemeComp[0];
            String hash = null;

            /* Handle standalone algorithms with no hash component */
            if (schemeComp.length == 1) {
                if (algorithm.equals("ED25519") || algorithm.equals("ED448")) {
                    if (!sigAlgList.contains(algorithm)) {
                        sigAlgList.add(algorithm);
                    }
                    continue;
                }
                /* Map ML-DSA spellings to the FIPS 204 name "ML-DSA-NN" used
                 * by native wolfSSL. Accept the compact IETF SignatureScheme
                 * spelling "mldsa44/65/87" (as used in
                 * jdk.tls.{client,server}.SignatureSchemes) and the canonical
                 * name itself, as advertised by
                 * getLocalSupportedSignatureAlgorithms(). Both derive from
                 * the shared WolfSSL.ML_DSA_PARAM_SET_NAMES list. */
                String mldsaCanonical = null;
                String compact = algorithm.replace("-", "");
                for (String name : WolfSSL.ML_DSA_PARAM_SET_NAMES) {
                    if (algorithm.equals(name) ||
                        compact.equals(name.replace("-", ""))) {
                        mldsaCanonical = name;
                        break;
                    }
                }
                if (mldsaCanonical != null &&
                    !sigAlgList.contains(mldsaCanonical)) {
                    sigAlgList.add(mldsaCanonical);
                }
                /* Otherwise invalid format, skip */
                continue;
            }

            if (schemeComp.length < 2) {
                /* Invalid format, skip */
                continue;
            }

            if (schemeComp.length >= 3 &&
                schemeComp[0].equals("RSA") &&
                schemeComp[1].equals("PSS")) {
                algorithm = "RSA-PSS";
                hash = schemeComp[schemeComp.length - 1];
            } else {
                /* Standard case: algorithm_curvePadding_hash */
                hash = schemeComp[schemeComp.length - 1];
            }

            /* Validate algorithm is supported */
            if (!algorithm.equals("ECDSA") && !algorithm.equals("RSA") &&
                !algorithm.equals("RSA-PSS") && !algorithm.equals("ED25519") &&
                !algorithm.equals("ED448") && !algorithm.equals("DSA")) {
                /* Unknown algorithm, skip */
                WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
                    () -> "Unknown algorithm, skip");
                continue;
            }

            if (!hash.startsWith("SHA") &&
                !hash.equals("MD5")) {
                /* Invalid hash format, skip */
                continue;
            }

            String sigAlg = algorithm + "+" + hash;

            if (!sigAlgList.contains(sigAlg)) {
                sigAlgList.add(sigAlg);
            }
        }

        return String.join(":", sigAlgList);
    }

    /**
     * Check if a given String-based Security property is set.
     *
     * @param property security property to check
     * @return true if security property is set (meaning not null or
     *         empty string), otherwise false.
     */
    protected static boolean isSecurityPropertyStringSet(String property) {

        if (property == null || property.isEmpty()) {
            return false;
        }

        String sysProp = Security.getProperty(property);
        if (sysProp == null || sysProp.isEmpty()) {
            return false;
        }

        return true;
    }

    /**
     * Return TLS signature algorithms allowed if set in
     * wolfjsse.enabledSignatureAlgorithms system Security property.
     *
     * @return Colon delimited list of signature algorithms to be set
     *         in the ClientHello.
     */
    protected static String getSignatureAlgorithms() {

        String sigAlgos =
            Security.getProperty("wolfjsse.enabledSignatureAlgorithms");

        if (sigAlgos == null || sigAlgos.isEmpty()) {
            return null;
        }

        final String tmpSigAlgos = sigAlgos;
        WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
            () -> "restricting enabled ClientHello signature algorithms");
        WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
            () -> "wolfjsse.enabledSigAlgos: " + tmpSigAlgos);

        /* Remove spaces between colons if present */
        sigAlgos = sigAlgos.replaceAll(" : ", ":");

        return sigAlgos;
    }

    /**
     * Return TLS signature algorithms allowed if set in
     * jdk.tls.client.SignatureSchemes or jdk.tls.server.SignatureSchemes
     * System property.
     *
     * This security property should contain a comma-separated list of
     * values, for example:
     *      jdk.tls.server.SignatureSchemes=
     *          "ecdsa_secp384r1_sha384"
     *      jdk.tls.client.SignatureSchemes=
     *          "ecdsa_secp256r1_sha256,ecdsa_secp384r1_sha384"
     *
     * @param clientMode Get Client or Server SignatureSchemes
     * @return comma delimited list of signature schemes.
     *         Returns null if property has not been set or is empty.
     */
    protected static String getSignatureSchemes(boolean clientMode) {
        String sigSchemes;
        if (clientMode) {
            sigSchemes = System.getProperty("jdk.tls.client.SignatureSchemes");
        }
        else {
            sigSchemes = System.getProperty("jdk.tls.server.SignatureSchemes");
        }

        if (sigSchemes == null || sigSchemes.isEmpty()) {
            return null;
        }

        final String tmpSigSchemes = sigSchemes;
        WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
            () -> "jdk.tls." + (clientMode ? "client" : "server")
                + ".SignatureSchemes: " + tmpSigSchemes);

        return sigSchemes;
    }

    /**
     * Split a comma-separated property value into tokens, trimming whitespace
     * around each token and dropping empty tokens.
     *
     * Returns an empty array (not null) when the input contains no non-empty
     * tokens (ex: only commas/whitespace), so callers can distinguish an
     * explicitly set but unusable value from an unset property and fail
     * closed instead of silently ignoring it.
     *
     * @param list comma-separated String, must not be null
     *
     * @return String array of trimmed tokens, empty array if no non-empty
     *         tokens remain
     */
    protected static String[] splitCommaList(String list) {

        String[] tokens = list.split(",");
        ArrayList<String> out = new ArrayList<String>(tokens.length);

        for (String tok : tokens) {
            tok = tok.trim();
            if (!tok.isEmpty()) {
                out.add(tok);
            }
        }

        return out.toArray(new String[out.size()]);
    }

    /**
     * Return TLS supported groups to be set in the supported_groups extension,
     * as configured by the wolfJSSE {@code wolfjsse.enabledSupportedCurves}
     * Security property.
     *
     * <p>This is the lowest-precedence named-groups configuration source.
     * {@code SSLParameters.setNamedGroups()} (JDK 20, JDK-8281236) and the
     * {@code jdk.tls.namedGroups} System property both override it. Only
     * a single source is applied per session. The restriction applies to
     * both client and server mode.
     *
     * @return String array of named groups, or null if property unset.
     */
    protected static String[] getSupportedCurves() {

        String curves = Security.getProperty("wolfjsse.enabledSupportedCurves");

        if (curves == null || curves.isEmpty()) {
            return null;
        }

        final String tmpCurves = curves;
        WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
            () -> "restricting enabled supported groups");
        WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
            () -> "wolfjsse.enabledSupportedCurves: " + tmpCurves);

        return splitCommaList(curves);
    }

    /**
     * Return TLS named groups to be set in the supported_groups extension,
     * as configured by the JSSE {@code jdk.tls.namedGroups} System property.
     *
     * <p>{@code SSLParameters.setNamedGroups()} takes precedence over this
     * System property. This property takes precedence over the
     * {@code wolfjsse.enabledSupportedCurves} Security property. The
     * restriction applies to both client and server mode, matching SunJSSE
     * behavior on JDK 20+.
     *
     * @return String array of named groups, or null if property unset.
     */
    protected static String[] getJdkTlsNamedGroups() {

        String groups = System.getProperty("jdk.tls.namedGroups");

        if (groups == null || groups.isEmpty()) {
            return null;
        }

        final String tmpGroups = groups;
        WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
            () -> "jdk.tls.namedGroups: " + tmpGroups);

        return splitCommaList(groups);
    }

    /**
     * Return KeyStore type restriction if set in java.security
     * with 'wolfjsse.keystore.type.required' Security property.
     *
     * @return String with required KeyStore type, or null if no
     *         requirement set
     */
    protected static String getRequiredKeyStoreType() {

        String requiredType =
            Security.getProperty("wolfjsse.keystore.type.required");

        if (requiredType == null || requiredType.isEmpty()) {
            return null;
        }
        else {
            requiredType = requiredType.toUpperCase();
        }

        return requiredType;
    }

    /**
     * Return if session cache has been disabled in java.security
     * with 'wolfjsse.clientSessionCache.disabled' Security property.
     *
     * @return true if disabled, otherwise false
     */
    protected static boolean sessionCacheDisabled() {

        String disabled =
            Security.getProperty("wolfjsse.clientSessionCache.disabled");

        if (disabled == null || disabled.isEmpty()) {
            return false;
        }

        if (disabled.equalsIgnoreCase("true")) {
            return true;
        }

        return false;
    }

    /**
     * Return if TLS Extended Master Secret support has been enabled or
     * disabled via the following System property:
     *
     * jdk.tls.useExtendedMasterSecret
     *
     * If property is not set (null) or an empty string, we default to
     * leaving TLS Extended Master Secret enabled.
     *
     * @return true if enabled, otherwise false
     */
    protected static boolean useExtendedMasterSecret() {

        String useEMS =
            System.getProperty("jdk.tls.useExtendedMasterSecret");

        /* Native wolfSSL defaults to having extended master secret support
         * enabled. Do the same here if property not set or empty. */
        if (useEMS == null || useEMS.isEmpty()) {
            return true;
        }

        if (useEMS.equalsIgnoreCase("false")) {
            return false;
        }

        return true;
    }

    /**
     * Return if a legacy (non-Extended) TLS master secret is allowed, set
     * by the following System property:
     *
     * jdk.tls.allowLegacyMasterSecret
     *
     * If property is not set (null), we default to allowing it. A set value
     * must be "true" or "false" (case insensitive).
     *
     * @return false if the property is "false", true if it is "true" or not set
     * @throws SSLException if the property is set to any other value
     */
    protected static boolean allowLegacyMasterSecret() throws SSLException {

        String allowLegacy =
            System.getProperty("jdk.tls.allowLegacyMasterSecret");

        if (allowLegacy == null || allowLegacy.equalsIgnoreCase("true")) {
            return true;
        }

        if (allowLegacy.equalsIgnoreCase("false")) {
            return false;
        }

        throw new SSLException("Value of jdk.tls.allowLegacyMasterSecret " +
            "must be either 'true' or 'false'");
    }

    /**
     * Check given KeyStore against any pre-defind requirements for
     * KeyStore use, including the following.
     *
     * Restricted KeyStore type: wolfjsse.keystore.type.required
     *
     * @param store Input KeyStore to check against requirements
     *
     * @throws KeyStoreException if KeyStore given does not meet wolfJSSE
     *         requirements
     */
    protected static void checkKeyStoreRequirements(
        KeyStore store) throws KeyStoreException {

        String requiredType = null;

        if (store == null) {
            return;
        }

        requiredType = getRequiredKeyStoreType();
        if ((requiredType != null) &&
            (!store.getType().equals(requiredType))) {
            throw new KeyStoreException(
                "KeyStore does not match required type, got " +
                store.getType() + ", required " + requiredType);
        }
    }

    /**
     * Return minimum key size allowed if set in jdk.tls.disabledAlgorithms
     * security property for specified algorithm.
     *
     * @param algo Algorithm to search for key size limitation for, options
     *             are "RSA", "DH", and "EC".
     *
     * @return minimum key size allowed for algo, or 0 if not set in property
     *
     * @throws WolfSSLException if algorithm string does not match
     *         a supported string.
     */
    protected static int getDisabledAlgorithmsKeySizeLimit(String algo)
        throws WolfSSLException {

        int ret = 0;
        List<String> disabledList = null;
        Pattern p = Pattern.compile("\\d+");
        Matcher match = null;
        String needle = null;

        String disabledAlgos =
            Security.getProperty("jdk.tls.disabledAlgorithms");

        if (disabledAlgos == null) {
            return ret;
        }

        switch (algo) {
            case "RSA":
                needle = "RSA keySize <";
                break;
            case "DH":
                needle = "DH keySize <";
                break;
            case "EC":
                needle = "EC keySize <";
                break;
            default:
                throw new WolfSSLException(
                    "Invalid algorithm string for key size limitation");
        }

        /* Remove spaces after commas, split into List */
        disabledAlgos = disabledAlgos.replaceAll(", ",",");
        disabledList = Arrays.asList(disabledAlgos.split(","));

        for (String s: disabledList) {
            if (s.contains(needle)) {
                match = p.matcher(s);
                if (match.find()) {
                    ret = Integer.parseInt(match.group());
                    final int tmpRet = ret;
                    WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
                        () -> algo + " key size limitation found " +
                        "[jdk.tls.disabledAlgorithms]: " + tmpRet);
                }
            }
        }

        return ret;
    }

    /**
     * Normalize an algorithm name for comparison. Ignore case, and drop the
     * hyphen from SHA-1 and SHA-2 names, which have two spellings ("SHA-256",
     * "SHA256"). Other hyphens belong to the name ("SHA3-256", "ML-DSA-65").
     *
     * @param name algorithm name
     *
     * @return normalized name
     */
    private static String normalizeAlgorithmName(String name) {
        return name.toUpperCase(Locale.ROOT).replace("SHA-", "SHA");
    }

    /**
     * Return the algorithms that jdk.certpath.disabledAlgorithms and
     * jdk.tls.disabledAlgorithms disable for certificate signatures.
     *
     * Return every plain name (ex: "SHA1", "MD5withRSA"), including those of
     * protocols and ciphers, which match no signature. Skip "include" entries
     * and names with conditions (keySize, jdkCA, denyAfter, usage).
     *
     * @return normalized algorithm names, empty if none
     */
    protected static Set<String> getDisabledCertSigAlgorithms() {

        String value = null;
        Set<String> disabled = new HashSet<String>();
        String[] properties = new String[] {
            "jdk.certpath.disabledAlgorithms", "jdk.tls.disabledAlgorithms"
        };

        for (String property : properties) {
            value = Security.getProperty(property);
            if (value == null) {
                continue;
            }

            /* Double quotes may enclose the value */
            for (String entry : splitCommaList(value.replace("\"", ""))) {
                /* White space separates a name from its conditions */
                if (entry.matches("\\S+")) {
                    disabled.add(normalizeAlgorithmName(entry));
                }
            }
        }

        return disabled;
    }

    /**
     * Return the name of a certificate's signature algorithm.
     *
     * Java returns an OID for an algorithm it does not know (ex: Ed25519 on
     * Java 8). Native wolfSSL may know its name.
     *
     * @param cert certificate to read
     *
     * @return algorithm name, OID if name is unknown, or null if unavailable
     */
    private static String getCertSigAlgName(X509Certificate cert) {

        String nativeName = null;
        String name = cert.getSigAlgName();
        WolfSSLCertificate wolfCert = null;

        if (name == null || !name.matches("[0-9.]+")) {
            return name;
        }

        try {
            wolfCert = new WolfSSLCertificate(cert.getEncoded());
            nativeName = wolfCert.getSignatureType();
        } catch (Exception e) {
            WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
                () -> "Unable to get native signature type: " + e);
        } finally {
            if (wolfCert != null) {
                wolfCert.free();
            }
        }

        return (nativeName != null) ? nativeName : name;
    }

    /**
     * Return the disabled algorithm that a certificate's signature uses.
     *
     * Compare the OID, the full name (ex: "SHA1withRSA"), its parts ("SHA1",
     * "RSA"), and the signer's key algorithm ("EC" for ECDSA, "EdDSA" for
     * Ed25519, "ML-DSA" for ML-DSA-44). Read RSASSA-PSS digests from the
     * signature parameters, since the name omits them.
     *
     * @param cert certificate to check
     * @param disabled names from getDisabledCertSigAlgorithms()
     *
     * @return disabled algorithm name, or null if allowed. Returns a
     *         description if the algorithm is unreadable, or if the RSASSA-PSS
     *         digest is unreadable and may be disabled.
     */
    protected static String getDisabledCertSigAlgorithm(X509Certificate cert,
        Set<String> disabled) {

        String sigAlg = null;
        String sigOid = null;
        String digest = null;
        byte[] encodedParams = null;
        AlgorithmParameters params = null;
        PSSParameterSpec pss = null;
        List<String> names = new ArrayList<String>();

        if (cert == null || disabled.isEmpty()) {
            return null;
        }

        /* WolfSSLX509 omits signature parameters, so have Java parse the
         * certificate. If Java cannot, use the name from WolfSSLX509. */
        if (cert instanceof WolfSSLX509) {
            try {
                cert = (X509Certificate)CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(
                        cert.getEncoded()));
            } catch (Exception e) {
                WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.INFO,
                    () -> "Java cannot parse WolfSSLX509: " + e);
            }
        }

        sigAlg = getCertSigAlgName(cert);
        if (sigAlg == null) {
            return "unknown";
        }

        /* Some providers and native wolfSSL name SHA-1 "SHA" */
        sigAlg = sigAlg.replaceFirst("(?i)^SHA(?=with)", "SHA1");

        sigOid = cert.getSigAlgOID();
        if (sigOid != null) {
            names.add(sigOid);
        }

        /* Format is <digest>with<encryption>[and<mgf>] */
        names.add(sigAlg);
        names.addAll(Arrays.asList(sigAlg.split("(?i)with|and")));

        if (RSASSA_PSS_OID.equals(sigOid)) {
            names.add("RSASSA-PSS");
            names.add("RSA");
            names.add("MGF1");
            try {
                encodedParams = cert.getSigAlgParams();
                if (encodedParams == null ||
                    Arrays.equals(encodedParams, DER_NULL)) {
                    /* RFC 4055 default for signature and MGF1 */
                    digest = "SHA1";
                } else {
                    params = AlgorithmParameters.getInstance(RSASSA_PSS_OID);
                    params.init(encodedParams);
                    pss = params.getParameterSpec(PSSParameterSpec.class);
                    digest = pss.getDigestAlgorithm();
                    if (pss.getMGFParameters() instanceof MGF1ParameterSpec) {
                        names.add(((MGF1ParameterSpec)pss.getMGFParameters())
                            .getDigestAlgorithm());
                    }
                }
                names.add(digest);
                names.add(digest + "withRSAandMGF1");
            } catch (Exception e) {
                /* Early Java 8 lacks RSASSA-PSS parameters */
                WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.ERROR,
                    () -> "Unable to read RSASSA-PSS parameters: " + e);
                /* Reject if any digest the signature may use is disabled */
                for (String name : disabled) {
                    if (name.matches("SHA[0-9/-]+(WITHRSAANDMGF1)?")) {
                        return "RSASSA-PSS with unknown digest";
                    }
                }
            }
        }
        else if (sigAlg.matches("(?i).*ECDSA")) {
            names.add("EC");
        }
        else if (sigAlg.matches("(?i)ED(25519|448)")) {
            names.add("EdDSA");
        }
        else if (sigAlg.matches("(?i)ML-DSA.*")) {
            names.add("ML-DSA");
        }

        for (String name : names) {
            if (disabled.contains(normalizeAlgorithmName(name))) {
                return name;
            }
        }

        return null;
    }

    /**
     * Get Java home directory path, append trailing slash if needed.
     *
     * First checks JAVA_HOME environment variable. If not set, falls back
     * to java.home system property which should be set by the JVM.
     *
     * @return String path to Java home directory, otherwise null if not set
     */
    protected static String getJavaHome() {

        String javaHome = System.getenv("JAVA_HOME");

        if (javaHome == null) {
            javaHome = System.getProperty("java.home");
        }

        if (javaHome != null) {
            if (!javaHome.endsWith("/") &&
                !javaHome.endsWith("\\")) {
                /* add trailing slash if not there already */
                javaHome = javaHome.concat("/");
            }
        }

        return javaHome;
    }

    /**
     * Detect if we are running on Android or not.
     *
     * @return true if we are running on an Android VM, otherwise false
     */
    protected static boolean isAndroid() {

        String vmVendor = System.getProperty("java.vm.vendor");

        if ((vmVendor != null) &&
            vmVendor.equals("The Android Project")) {
            return true;
        }

        return false;
    }

    /**
     * Check if wolfJCE WKS KeyStore is available for use.
     *
     * @return true if WKS KeyStore type available, otherwise false
     */
    protected static boolean WKSAvailable() {

        boolean wksAvailable = false;

        try {
            KeyStore.getInstance("WKS");
            wksAvailable = true;
        } catch (KeyStoreException e) {
            /* wolfJCE WKS not available, may be that wolfJCE is not being
             * used or hasn't bee installed in system */
        }

        return wksAvailable;
    }

    /**
     * Try to get KeyStore instance of type specified and load from
     * given file using provided password.
     *
     * @param file KeyStore file to load into new KeyStore object
     * @param pass KeyStore password used to verify KeyStore integrity
     * @param type KeyStore type of file to load
     *
     * @return new KeyStore object loaded with KeyStore file, or null
     *         if unable to load KeyStore
     */
    protected static KeyStore loadKeyStoreFileByType(String file, char[] pass,
        String type) {

        KeyStore ks = null;
        FileInputStream stream = null;

        try {
            ks = KeyStore.getInstance(type);

            try {
                /* Initialize KeyStore, loading certs below will overwrite if
                 * needed, but Android needs this to be initialized here */
                ks.load(null, null);

            } catch (Exception e) {
                WolfSSLDebug.log(WolfSSLUtil.class, WolfSSLDebug.ERROR,
                    () -> "Error initializing KeyStore with load(null, null)");
                return null;
            }

            stream = new FileInputStream(file);
            ks.load(stream, pass);

        } catch (KeyStoreException | IOException | NoSuchAlgorithmException |
                 CertificateException e) {
            return null;
        } finally {
            try {
                if (stream != null) {
                    stream.close();
                }
            } catch (IOException e) {
            }
        }

        return ks;
    }

    /**
     * Verify a reference identity (host name or IP address literal) against a
     * peer certificate.
     *
     * IP address literals are matched only against iPAddress SAN entries, via
     * wolfSSL_X509_check_ip_asc(). They are never matched against the Subject
     * CommonName or a dNSName SAN, as required by RFC 6125 and RFC 2818. Host
     * names use wolfSSL_X509_check_host(), which matches dNSName SANs with a
     * CN fallback.
     *
     * @param peerCert peer certificate to check against
     * @param name reference identity (host name or IP literal) to verify
     * @param flags checkHost flags, applied only to host name matching
     *
     * @return WolfSSL.SSL_SUCCESS on match, otherwise WolfSSL.SSL_FAILURE
     */
    protected static int verifyHostnameOrIp(WolfSSLCertificate peerCert,
        String name, long flags) {

        if (peerCert == null || name == null) {
            return WolfSSL.SSL_FAILURE;
        }

        if (isIpAddress(name)) {
            /* Match against iPAddress SANs using the bracket-free form. A
             * cert stores IPv6 addresses without the "[...]" brackets that
             * can wrap an IPv6 literal in a URL or host:port string. */
            return peerCert.checkIpAddress(stripIpv6Brackets(name));
        }

        return peerCert.checkHost(name, flags);
    }

    /**
     * Return true if the given string is an IPv4 or IPv6 address literal.
     *
     * Does not perform DNS resolution. Used to route IP reference identities
     * to iPAddress SAN matching, since a host name and an IP literal are
     * verified against different certificate fields (RFC 6125).
     *
     * @param host string to test, may be null
     *
     * @return true if host is an IP address literal, otherwise false
     */
    protected static boolean isIpAddress(String host) {

        String h;

        if (host == null || host.isEmpty()) {
            return false;
        }

        h = stripIpv6Brackets(host);

        /* A DNS host name never contains ':', so any ':' means IPv6 literal. */
        if (h.indexOf(':') != -1) {
            return true;
        }

        return isIPv4Literal(h);
    }

    /**
     * Strip surrounding "[...]" brackets from an IPv6 address literal, ex:
     * "[::1]" becomes "::1". Returns the input unchanged if not bracketed.
     * A certificate stores IPv6 iPAddress SANs without brackets, so they must
     * be removed before matching an IP reference identity against the cert.
     *
     * @param host string to strip, may be null
     *
     * @return host with any surrounding IPv6 brackets removed
     */
    private static String stripIpv6Brackets(String host) {

        boolean bracketed;

        if (host == null || host.length() < 2) {
            return host;
        }

        bracketed = (host.charAt(0) == '[') &&
            (host.charAt(host.length() - 1) == ']');

        if (bracketed) {
            return host.substring(1, host.length() - 1);
        }

        return host;
    }

    /**
     * Return true if the given string is a strict IPv4 dotted-quad literal,
     * meaning four octets each in the range 0 to 255.
     *
     * @param s string to test
     *
     * @return true if s is an IPv4 literal, otherwise false
     */
    private static boolean isIPv4Literal(String s) {

        int octets = 0;
        int start = 0;
        int len = s.length();

        for (int i = 0; i <= len; i++) {
            if (i == len || s.charAt(i) == '.') {
                int fieldLen = i - start;
                int val = 0;

                if (fieldLen < 1 || fieldLen > 3) {
                    return false;
                }
                for (int j = start; j < i; j++) {
                    char c = s.charAt(j);
                    if (c < '0' || c > '9') {
                        return false;
                    }
                    val = (val * 10) + (c - '0');
                }
                if (val > 255) {
                    return false;
                }
                octets++;
                start = i + 1;
            }
        }

        return (octets == 4);
    }
}

