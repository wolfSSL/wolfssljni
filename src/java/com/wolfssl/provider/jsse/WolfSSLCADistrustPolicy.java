/* WolfSSLCADistrustPolicy.java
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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivilegedAction;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import javax.security.auth.x500.X500Principal;

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLCertManager;
import com.wolfssl.WolfSSLDebug;
import com.wolfssl.WolfSSLException;

/**
 * Enforces jdk.security.caDistrustPolicies security property for TLS server
 * certificate chains.
 *
 * Supported policy names (case-sensitive, comma-separated):
 *   - SYMANTEC_TLS (cutoff 2019-04-16, Apple exempt SubCAs cutoff 2019-12-31)
 *   - ENTRUST_TLS (cutoff 2024-11-11, includes AffirmTrust roots)
 *   - CAMERFIRMA_TLS (cutoff 2025-04-15)
 *   - CHUNGHWA_TLS (cutoff 2026-03-17)
 *
 * wolfJSSE reads Security.getProperty() dynamically so property updates take
 * effect without restarting. Uses explicit UTC epoch millisecond constants
 * and Java 8 collections for Java 8 and Android API 24+ compatibility.
 */
final class WolfSSLCADistrustPolicy {

    static final String PROPERTY_NAME = "jdk.security.caDistrustPolicies";

    static final String SYMANTEC_TLS = "SYMANTEC_TLS";
    static final String ENTRUST_TLS = "ENTRUST_TLS";
    static final String CAMERFIRMA_TLS = "CAMERFIRMA_TLS";
    static final String CHUNGHWA_TLS = "CHUNGHWA_TLS";

    /* Explicit UTC midnight epoch-millisecond boundaries (cutoff + 1 day at
     * 00:00:00.000 UTC) */
    static final long SYMANTEC_REJECT_FROM_MILLIS = 1555459200000L;
    static final long SYMANTEC_EXEMPT_REJECT_FROM_MILLIS = 1577836800000L;
    static final long ENTRUST_REJECT_FROM_MILLIS = 1731369600000L;
    static final long CAMERFIRMA_REJECT_FROM_MILLIS = 1744761600000L;
    static final long CHUNGHWA_REJECT_FROM_MILLIS = 1773792000000L;

    /**
     * Single CA distrust policy definition.
     */
    static final class Policy {

        final String name;
        final Set<String> roots;
        final long rejectFromMillis;
        final String cutoffDateStr;
        final Set<String> exemptSubCAs;
        final long exemptRejectFromMillis;
        final String exemptCutoffDateStr;

        Policy(String name, Set<String> roots, long rejectFromMillis,
            String cutoffDateStr) {
            this(name, roots, rejectFromMillis, cutoffDateStr, null, 0L, null);
        }

        Policy(String name, Set<String> roots, long rejectFromMillis,
            String cutoffDateStr, Set<String> exemptSubCAs,
            long exemptRejectFromMillis, String exemptCutoffDateStr) {

            this.name = name;
            if (roots != null) {
                this.roots = Collections.unmodifiableSet(
                    new HashSet<String>(roots));
            } else {
                this.roots = Collections.<String>emptySet();
            }

            this.rejectFromMillis = rejectFromMillis;
            this.cutoffDateStr = cutoffDateStr;
            if (exemptSubCAs != null) {
                this.exemptSubCAs = Collections.unmodifiableSet(
                    new HashSet<String>(exemptSubCAs));
            } else {
                this.exemptSubCAs = Collections.<String>emptySet();
            }

            this.exemptRejectFromMillis = exemptRejectFromMillis;
            this.exemptCutoffDateStr = exemptCutoffDateStr;
        }

        /**
         * Check whether a validated TLS server chain violates this policy.
         *
         * @param chain validated chain ordered [leaf, intermediates..., anchor]
         * @param anchorFp uppercase SHA-256 hex fingerprint of the anchor
         * @throws CertificateException if the chain is distrusted or cannot be
         *         evaluated safely
         */
        void checkDistrust(X509Certificate[] chain, String anchorFp)
            throws CertificateException {

            Date notBefore = null;
            long activeRejectFrom = this.rejectFromMillis;
            String activeCutoffStr = this.cutoffDateStr;
            String subCaFp = null;

            if (!this.roots.contains(anchorFp)) {
                return;
            }

            if (chain[0] == null) {
                throw new CertificateException("TLS Server leaf cert is null");
            }

            notBefore = chain[0].getNotBefore();
            if (notBefore == null) {
                throw new CertificateException(
                    "TLS Server cert anchored by a distrusted legacy " +
                    this.name + " root CA has null notBefore date");
            }

            /* Check exempt subordinate CAs (chain[chain.length - 2]) when at
             * least one intermediate sits between leaf and anchor */
            if (!this.exemptSubCAs.isEmpty() && chain.length > 2) {
                try {
                    subCaFp = fingerprintSha256(chain[chain.length - 2]);
                } catch (CertificateException e) {
                    throw new CertificateException(
                        "Cannot generate fingerprint for intermediate CA of " +
                        "TLS server cert", e);
                }
                if (this.exemptSubCAs.contains(subCaFp)) {
                    activeRejectFrom = this.exemptRejectFromMillis;
                    activeCutoffStr = this.exemptCutoffDateStr;
                }
            }

            if (notBefore.getTime() >= activeRejectFrom) {
                final String msg = "TLS Server cert issued after " +
                    activeCutoffStr + " and anchored by a distrusted legacy " +
                    this.name + " root CA: " +
                    chain[chain.length - 1].getSubjectX500Principal();
                WolfSSLDebug.log(WolfSSLCADistrustPolicy.class,
                    WolfSSLDebug.INFO, () -> msg);
                throw new CertificateException(msg);
            }
        }
    }

    /**
     * Indexed snapshot of accepted trust anchors for CA distrust checks.
     */
    static final class TrustStoreIndex {

        final X509Certificate[] issuers;
        final Set<String> anchorFingerprints;
        final Map<X509Certificate, String> fpByAnchor;
        final Map<X500Principal, List<X509Certificate>> caBySubject;

        TrustStoreIndex(X509Certificate[] issuers,
            Set<String> anchorFingerprints,
            Map<X509Certificate, String> fpByAnchor,
            Map<X500Principal, List<X509Certificate>> caBySubject) {

            this.issuers = issuers;
            this.anchorFingerprints = anchorFingerprints;
            this.fpByAnchor = fpByAnchor;
            this.caBySubject = caBySubject;
        }

        boolean matchesIssuers(X509Certificate[] current) {
            return Arrays.equals(this.issuers, current);
        }

        String getAnchorFingerprint(X509Certificate anchor)
            throws CertificateException {

            String fp = this.fpByAnchor.get(anchor);
            if (fp != null) {
                return fp;
            }
            return fingerprintSha256(anchor);
        }
    }

    /**
     * Default instance containing the built-in CA distrust policies.
     */
    static final WolfSSLCADistrustPolicy DEFAULT =
        new WolfSSLCADistrustPolicy(buildDefaultPolicies());

    private final Map<String, Policy> policies;

    WolfSSLCADistrustPolicy(Map<String, Policy> policies) {
        if (policies != null) {
            this.policies = Collections.unmodifiableMap(
                new HashMap<String, Policy>(policies));
        } else {
            this.policies = Collections.<String, Policy>emptyMap();
        }
    }

    /**
     * Compute uppercase SHA-256 hex fingerprint of an X509Certificate.
     *
     * @param cert certificate to fingerprint
     * @return 64-character uppercase hex SHA-256 digest
     * @throws CertificateException if cert is null, cannot be encoded, or
     *         SHA-256 is unavailable
     */
    static String fingerprintSha256(X509Certificate cert)
        throws CertificateException {

        byte[] encoded = null;
        byte[] digest = null;
        MessageDigest md = null;

        if (cert == null) {
            throw new CertificateException(
                "Certificate is null for SHA-256 fingerprint");
        }

        try {
            encoded = cert.getEncoded();
        } catch (CertificateEncodingException e) {
            throw new CertificateException(
                "Failed to encode certificate for CA distrust check", e);
        }

        if (encoded == null) {
            throw new CertificateException(
                "Encoded certificate bytes null for CA distrust check");
        }

        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new CertificateException(
                "SHA-256 unavailable for CA distrust check", e);
        }

        digest = md.digest(encoded);

        return WolfSSLUtil.bytesToHex(digest);
    }

    /**
     * Read jdk.security.caDistrustPolicies inside doPrivileged for
     * SecurityManager compatibility on Java 8-17. AccessController is
     * referenced via FQN to avoid import-line removal warnings on JDK 17+.
     */
    private static String readSecurityProperty() {
        @SuppressWarnings("removal")
        String prop = java.security.AccessController.doPrivileged(
            new PrivilegedAction<String>() {
                @Override
                public String run() {
                    return Security.getProperty(PROPERTY_NAME);
                }
            }
        );
        return prop;
    }

    /**
     * Parse a raw jdk.security.caDistrustPolicies value into an unmodifiable
     * list of matching Policy objects.
     *
     * @param prop raw property value (may be null or empty)
     * @return unmodifiable list of active policies
     */
    List<Policy> parsePolicies(String prop) {

        int i = 0;
        String[] tokens = null;
        List<Policy> active = null;
        String token = null;
        Policy policy = null;

        if (prop == null || prop.isEmpty()) {
            return Collections.<Policy>emptyList();
        }

        tokens = WolfSSLUtil.splitCommaList(prop);
        active = new ArrayList<Policy>(tokens.length);

        for (i = 0; i < tokens.length; i++) {
            token = tokens[i];
            policy = this.policies.get(token);
            if (policy != null) {
                if (!active.contains(policy)) {
                    active.add(policy);
                }
            } else {
                final String unknown = token;
                WolfSSLDebug.log(WolfSSLCADistrustPolicy.class,
                    WolfSSLDebug.INFO,
                    () -> "Unknown " + PROPERTY_NAME + " value ignored: " +
                    unknown);
            }
        }

        if (active.isEmpty()) {
            return Collections.<Policy>emptyList();
        }

        return Collections.unmodifiableList(active);
    }

    /**
     * Return the active policies configured in jdk.security.caDistrustPolicies.
     *
     * @return unmodifiable list of active policies (empty if none configured)
     */
    List<Policy> getActivePolicies() {
        return parsePolicies(readSecurityProperty());
    }

    /**
     * Keep only policies whose cutoff could reject a leaf certificate with
     * the given notBefore date. A null notBefore keeps all policies so chains
     * anchored at a distrusted root still fail closed.
     */
    static List<Policy> filterPoliciesByDate(List<Policy> active,
        Date leafNotBefore) {

        int i = 0;
        long notBeforeMs = 0L;
        List<Policy> matched = null;

        if (active == null || active.isEmpty()) {
            return Collections.<Policy>emptyList();
        }

        if (leafNotBefore == null) {
            return active;
        }

        notBeforeMs = leafNotBefore.getTime();
        matched = new ArrayList<Policy>(active.size());
        for (i = 0; i < active.size(); i++) {
            Policy p = active.get(i);
            if (notBeforeMs >= p.rejectFromMillis) {
                matched.add(p);
            }
        }

        if (matched.isEmpty()) {
            return Collections.<Policy>emptyList();
        }

        return matched;
    }

    /**
     * Build an immutable TrustStoreIndex from accepted trust anchors.
     *
     * @param issuers accepted issuer certificates from the TrustManager
     * @return indexed snapshot of issuers
     * @throws CertificateException if SHA-256 is unavailable
     */
    TrustStoreIndex buildTrustStoreIndex(X509Certificate[] issuers)
        throws CertificateException {

        int i = 0;
        X509Certificate[] snapshot = null;
        Set<String> anchorFingerprints = null;
        Map<X509Certificate, String> fpByAnchor = null;
        Map<X500Principal, List<X509Certificate>> caBySubject = null;
        Map<X500Principal, List<X509Certificate>> unmodCaBySubject = null;

        /* Verify SHA-256 available up front so missing digest fails closed */
        try {
            MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new CertificateException(
                "SHA-256 unavailable for CA distrust check", e);
        }

        if (issuers != null) {
            snapshot = issuers.clone();
        } else {
            snapshot = new X509Certificate[0];
        }

        anchorFingerprints = new HashSet<String>(snapshot.length);
        fpByAnchor = new IdentityHashMap<X509Certificate, String>(
            snapshot.length);
        caBySubject = new HashMap<X500Principal, List<X509Certificate>>();

        for (i = 0; i < snapshot.length; i++) {
            final X509Certificate cert = snapshot[i];
            X500Principal subj = null;
            String fp = null;

            if (cert == null) {
                continue;
            }

            try {
                fp = fingerprintSha256(cert);
            } catch (CertificateException ce) {
                /* An unencodable cert cannot be loaded natively or verify
                 * any signature, so log and skip it */
                WolfSSLDebug.log(WolfSSLCADistrustPolicy.class,
                    WolfSSLDebug.INFO,
                    () -> "Skipping unencodable trust anchor for " +
                    PROPERTY_NAME + " check: " + ce.getMessage());
                continue;
            }

            if (!anchorFingerprints.add(fp)) {
                continue;
            }
            fpByAnchor.put(cert, fp);

            subj = cert.getSubjectX500Principal();
            if (subj != null) {
                List<X509Certificate> list = caBySubject.get(subj);
                if (list == null) {
                    list = new ArrayList<X509Certificate>(2);
                    caBySubject.put(subj, list);
                }
                list.add(cert);
            }
        }

        unmodCaBySubject =
            new HashMap<X500Principal, List<X509Certificate>>(
                caBySubject.size());
        for (Map.Entry<X500Principal, List<X509Certificate>> entry :
            caBySubject.entrySet()) {
            unmodCaBySubject.put(entry.getKey(),
                Collections.unmodifiableList(entry.getValue()));
        }

        return new TrustStoreIndex(
            snapshot,
            Collections.unmodifiableSet(anchorFingerprints),
            Collections.unmodifiableMap(fpByAnchor),
            Collections.unmodifiableMap(unmodCaBySubject));
    }

    /**
     * Find the trust anchor for a verified server certificate chain in the
     * given truststore index and check it against the date-matched active
     * CA distrust policies.
     *
     * @param peerChain   peer-sent certificate chain, leaf at index 0
     * @param index       indexed TrustStore snapshot
     * @param dateMatched active policies already filtered by leaf notBefore
     * @return accepted path ordered [leaf, intermediates..., anchor], or null
     *         if no policy applies or the leaf is itself a trust anchor
     * @throws CertificateException if any active policy distrusts the chain
     *         or if the trust anchor cannot be found
     */
    List<X509Certificate> checkServerChain(X509Certificate[] peerChain,
        TrustStoreIndex index, List<Policy> dateMatched)
        throws CertificateException {

        int i = 0;
        String leafFp = null;
        List<Policy> matchingPolicies = null;
        List<X509Certificate> path = null;
        List<CertificateException> rejected = null;
        WolfSSLCertManager cm = null;

        if (dateMatched == null || dateMatched.isEmpty()) {
            return null;
        }

        if (peerChain == null || peerChain.length == 0 ||
            peerChain[0] == null) {
            throw new CertificateException(
                "Peer certificate chain is null or empty for " +
                PROPERTY_NAME + " check");
        }

        /* Keep only policies that have at least one root in the truststore */
        matchingPolicies = new ArrayList<Policy>(dateMatched.size());
        for (i = 0; i < dateMatched.size(); i++) {
            Policy p = dateMatched.get(i);
            if (!Collections.disjoint(p.roots, index.anchorFingerprints)) {
                matchingPolicies.add(p);
            }
        }
        if (matchingPolicies.isEmpty()) {
            return null;
        }

        /* If leaf cert itself is a trusted anchor in the KeyStore, check it
         * as its own anchor */
        leafFp = fingerprintSha256(peerChain[0]);
        if (index.anchorFingerprints.contains(leafFp)) {
            checkDistrustWithAnchorFp(
                new X509Certificate[] { peerChain[0] },
                leafFp, matchingPolicies);
            return null;
        }

        rejected = new ArrayList<CertificateException>();

        try {
            cm = new WolfSSLCertManager();
        } catch (WolfSSLException e) {
            throw new CertificateException(
                "Failed to create native WolfSSLCertManager for " +
                PROPERTY_NAME + " check", e);
        }

        try {
            path = findAllowedPath(cm, peerChain, index,
                matchingPolicies, rejected);
        } finally {
            cm.free();
        }

        if (path == null) {
            if (!rejected.isEmpty()) {
                throw rejected.get(0);
            }
            throw new CertificateException(
                PROPERTY_NAME + " check failed: server certificate chain " +
                "is incomplete or invalid, cannot determine trust anchor");
        }

        return path;
    }

    private static void checkDistrustWithAnchorFp(X509Certificate[] chain,
        String anchorFp, List<Policy> active) throws CertificateException {

        int i = 0;

        for (i = 0; i < active.size(); i++) {
            active.get(i).checkDistrust(chain, anchorFp);
        }
    }

    private static boolean isCertCurrentlyValid(X509Certificate cert) {

        try {
            cert.checkValidity();
            return true;
        } catch (CertificateException e) {
            return false;
        }
    }

    private static boolean isDistrustedAnchor(TrustStoreIndex index,
        X509Certificate anchor, List<Policy> active)
        throws CertificateException {

        int i = 0;
        String fp = index.getAnchorFingerprint(anchor);

        for (i = 0; i < active.size(); i++) {
            if (active.get(i).roots.contains(fp)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Find the distrusted store anchor that cert copies. A key that cannot be
     * read counts as a match.
     *
     * @param cert    peer CA certificate
     * @param anchors store anchors with the same subject DN as cert, or null
     * @param index   indexed TrustStore snapshot
     * @param active  active policies
     * @return distrusted anchor with the same key as cert, or null if none
     * @throws CertificateException if an anchor cannot be fingerprinted
     */
    private static X509Certificate findDistrustedOriginal(X509Certificate cert,
        List<X509Certificate> anchors, TrustStoreIndex index,
        List<Policy> active) throws CertificateException {

        int i = 0;
        PublicKey certKey = cert.getPublicKey();
        PublicKey anchorKey = null;

        if (anchors == null) {
            return null;
        }

        for (i = 0; i < anchors.size(); i++) {
            X509Certificate anchor = anchors.get(i);
            if (!isDistrustedAnchor(index, anchor, active)) {
                continue;
            }
            anchorKey = anchor.getPublicKey();
            if (certKey == null || anchorKey == null ||
                Arrays.equals(certKey.getEncoded(), anchorKey.getEncoded())) {
                return anchor;
            }
        }

        return null;
    }

    /**
     * Check path, ending at anchor, against the active policies.
     *
     * @param rejected receives the exception if a policy rejects the path
     * @return true if no active policy rejects the path
     */
    private static boolean policiesAllow(List<X509Certificate> path,
        X509Certificate anchor, TrustStoreIndex index, List<Policy> active,
        List<CertificateException> rejected) {

        X509Certificate[] chain =
            path.toArray(new X509Certificate[path.size() + 1]);
        chain[path.size()] = anchor;

        try {
            checkDistrustWithAnchorFp(
                chain, index.getAnchorFingerprint(anchor), active);
            return true;
        } catch (CertificateException e) {
            rejected.add(e);
            return false;
        }
    }

    /**
     * Verify path as one chain, from issuer down to the leaf.
     *
     * @param cm     empty CertManager, emptied again before return
     * @param path   certs ordered [leaf, intermediates...]
     * @param issuer trusted issuer of the last cert in path
     * @return true if every cert in path verifies
     * @throws CertificateException if CAs cannot be unloaded from cm
     */
    private static boolean verifyPath(WolfSSLCertManager cm,
        List<X509Certificate> path, X509Certificate issuer)
        throws CertificateException {

        int i = 0;
        boolean loaded = false;
        byte[] encoded = null;

        try {
            encoded = issuer.getEncoded();
            for (i = path.size() - 1; i >= 0; i--) {
                /* Load the issuer of path[i], then verify path[i] */
                if (encoded == null ||
                    cm.CertManagerLoadCABuffer(encoded, encoded.length,
                        WolfSSL.SSL_FILETYPE_ASN1) != WolfSSL.SSL_SUCCESS) {
                    return false;
                }
                loaded = true;

                encoded = path.get(i).getEncoded();
                if (encoded == null ||
                    cm.CertManagerVerifyBuffer(encoded, encoded.length,
                        WolfSSL.SSL_FILETYPE_ASN1) != WolfSSL.SSL_SUCCESS) {
                    return false;
                }
            }
            return true;

        } catch (CertificateEncodingException e) {
            return false;

        } finally {
            if (loaded &&
                cm.CertManagerUnloadCAs() != WolfSSL.SSL_SUCCESS) {
                throw new CertificateException(
                    "Failed to unload CAs from WolfSSLCertManager for " +
                    PROPERTY_NAME + " check");
            }
        }
    }

    /**
     * Find a path from the leaf to a valid trust anchor that every active
     * policy allows.
     *
     * Tries shorter paths first and uses each peer CA only in the shortest path
     * that reaches it, which bounds the work on crafted chains. Checks store
     * anchors before peer intermediates. When multiple store CAs with the same
     * subject DN verify the path, prefers any distrusted anchor so the verdict
     * does not depend on KeyStore order.
     *
     * @param cm        empty CertManager
     * @param peerChain peer-sent certificate chain, leaf at index 0
     * @param index     indexed TrustStore snapshot
     * @param active    active policies
     * @param rejected  receives the exception for each path a policy rejects
     * @return path ordered [leaf, intermediates..., anchor], or null if none
     * @throws CertificateException if CAs cannot be unloaded from cm, or an
     *         anchor cannot be fingerprinted
     */
    private static List<X509Certificate> findAllowedPath(WolfSSLCertManager cm,
        X509Certificate[] peerChain, TrustStoreIndex index,
        List<Policy> active, List<CertificateException> rejected)
        throws CertificateException {

        int i = 0;
        boolean[] extended = new boolean[peerChain.length];
        Queue<List<X509Certificate>> paths =
            new ArrayDeque<List<X509Certificate>>();

        paths.add(Collections.singletonList(peerChain[0]));

        while (!paths.isEmpty()) {
            List<X509Certificate> path = paths.remove();
            X500Principal issuerDN =
                path.get(path.size() - 1).getIssuerX500Principal();
            List<X509Certificate> storeIssuers =
                index.caBySubject.get(issuerDN);
            X509Certificate anchor =
                findAnchor(cm, path, storeIssuers, index, active);

            if (anchor != null) {
                if (policiesAllow(path, anchor, index, active, rejected)) {
                    return append(path, anchor);
                }
                continue;
            }

            /* Otherwise extend path through valid peer CA certificates */
            for (i = 1; i < peerChain.length; i++) {
                X509Certificate cand = peerChain[i];
                /* Skip CAs already used, or dropped for key size */
                if (extended[i] || cand == null) {
                    continue;
                }
                if (!cand.getSubjectX500Principal().equals(issuerDN)) {
                    continue;
                }
                if (!isCertCurrentlyValid(cand)) {
                    continue;
                }
                if (!WolfSSLUtil.mayIssueCertificates(cand)) {
                    continue;
                }
                /* Verify the whole path, as cand may limit certs below it */
                if (!verifyPath(cm, path, cand)) {
                    continue;
                }

                /* Do not extend the path through a cross-signed copy of a
                 * distrusted anchor. The store lookup skips expired anchors. */
                anchor = findDistrustedOriginal(cand, storeIssuers,
                    index, active);
                if (anchor != null &&
                    !policiesAllow(path, anchor, index, active, rejected)) {
                    continue;
                }

                extended[i] = true;
                paths.add(append(path, cand));
            }
        }

        return null;
    }

    /**
     * Find a valid store anchor that verifies path. Prefers a distrusted one.
     *
     * @return anchor, or null if none verifies path
     */
    private static X509Certificate findAnchor(WolfSSLCertManager cm,
        List<X509Certificate> path, List<X509Certificate> storeIssuers,
        TrustStoreIndex index, List<Policy> active)
        throws CertificateException {

        int i = 0;
        X509Certificate found = null;

        if (storeIssuers == null) {
            return null;
        }

        for (i = 0; i < storeIssuers.size(); i++) {
            X509Certificate anchor = storeIssuers.get(i);
            if (isCertCurrentlyValid(anchor) &&
                verifyPath(cm, path, anchor)) {
                if (isDistrustedAnchor(index, anchor, active)) {
                    return anchor;
                }
                if (found == null) {
                    found = anchor;
                }
            }
        }

        return found;
    }

    private static List<X509Certificate> append(List<X509Certificate> path,
        X509Certificate cert) {

        List<X509Certificate> longer =
            new ArrayList<X509Certificate>(path.size() + 1);
        longer.addAll(path);
        longer.add(cert);

        return longer;
    }

    private static Set<String> asSet(String... items) {
        return new HashSet<String>(Arrays.asList(items));
    }

    /**
     * Build the map of built-in CA distrust policies keyed by policy name
     * (SYMANTEC_TLS, ENTRUST_TLS, CAMERFIRMA_TLS, CHUNGHWA_TLS), with each
     * policy's SHA-256 root fingerprints, cutoff date, and any exempt SubCAs.
     *
     * Root cert SHA-256 fingerprints, exempt SubCA fingerprints, and distrust
     * cutoff dates correspond to the public CA distrust dates and root certs
     * documented for jdk.security.caDistrustPolicies in JDK release notes and
     * public CA root stores (cacerts), current through JDK 25.0.4:
     *   - SYMANTEC_TLS: JDK-8207258 (JDK 12 / 11.0.3 / 8u211 release notes)
     *   - ENTRUST_TLS: JDK-8337664 (JDK 23.0.1 / 21.0.5 / 17.0.13 / 11.0.25)
     *   - CAMERFIRMA_TLS: JDK-8346587 (JDK 24.0.1 / 21.0.7 / 17.0.15 / 11.0.27)
     *   - CHUNGHWA_TLS: JDK-8369282 (JDK 26 / JDK 25 update release notes)
     *
     * Update this list as new CA distrust policies are added or changed in
     * future JDK releases.
     *
     * @return map of policy name to Policy definition
     */
    private static Map<String, Policy> buildDefaultPolicies() {

        Map<String, Policy> map = new HashMap<String, Policy>(4);

        /* SYMANTEC_TLS: 16 Symantec / GeoTrust / Thawte / VeriSign roots
         * (cacerts aliases shown in comments).
         *
         * Distrust TLS server certs issued after 2019-04-16 UTC, except
         * certs issued via the 2 Apple IST SubCAs (cutoff 2019-12-31 UTC). */
        Set<String> symantecRoots = asSet(
            /* geotrustglobalca */
            "FF856A2D251DCD88D36656F450126798CFABAADE40799C722DE4D2B5DB36A73A",
            /* geotrustprimaryca */
            "37D51006C512EAAB626421F1EC8C92013FC5F82AE98EE533EB4619B8DEB4D06C",
            /* geotrustprimarycag2 */
            "5EDB7AC43B82A06A8761E8D7BE4979EBF2611F7DD79BF91C1C6B566A219ED766",
            /* geotrustprimarycag3 */
            "B478B812250DF878635C2AA7EC7D155EAA625EE82916E2CD294361886CD1FBD4",
            /* geotrustuniversalca */
            "A0459B9F63B22559F5FA5D4C6DB3F9F72FF19342033578F073BF1D1B46CBB912",
            /* thawteprimaryrootca */
            "8D722F81A9C113C0791DF136A2966DB26C950A971DB46B4199F4EA54B78BFB9F",
            /* thawteprimaryrootcag2 */
            "A4310D50AF18A6447190372A86AFAF8B951FFB431D837F1E5688B45971ED1557",
            /* thawteprimaryrootcag3 */
            "4B03F45807AD70F21BFC2CAE71C9FDE4604C064CF5FFB686BAE5DBAAD7FDD34C",
            /* thawtepremiumserverca */
            "3F9F27D583204B9E09C8A3D2066C4B57D3A2479C3693650880505698105DBCE9",
            /* verisignclass2g2ca */
            "3A43E220FE7F3EA9653D1E21742EAC2B75C20FD8980305BC502CAF8C2D9B41A1",
            /* verisignclass3ca */
            "A4B6B3996FC2F306B3FD8681BD63413D8C5009CC4FA329C2CCF0E2FA1B140305",
            /* verisignclass3g2ca */
            "83CE3C1229688A593D485F81973C0F9195431EDA37CC5E36430E79C7A888638B",
            /* verisignclass3g3ca */
            "EB04CF5EB1F39AFA762F2BB120F296CBA520C1B97DB1589565B81CB9A17B7244",
            /* verisignclass3g4ca */
            "69DDD7EA90BB57C93E135DC85EA6FCD5480B603239BDC454FC758B2A26CF7F79",
            /* verisignclass3g5ca */
            "9ACFAB7E43C8D880D06B262A94DEEEE4B4659989C3D0CAF19BAF6405E41AB7DF",
            /* verisignuniversalrootca */
            "2399561127A57125DE8CEFEA610DDF2FA078B5C8067F4E828290BFB860E84B3C"
        );

        Set<String> symantecExemptSubCAs = asSet(
            /* Apple IST CA 2 - G1 */
            "AC2B922ECFD5E01711772FEA8ED372DE9D1E2245FCE3F57A9CDBEC77296A424B",
            /* Apple IST CA 8 - G1 */
            "A4FE7C7F15155F3F0AEF7AAA83CF6E06DEB97CA3F909DF920AC1490882D488ED"
        );

        map.put(SYMANTEC_TLS, new Policy(
            SYMANTEC_TLS,
            symantecRoots,
            SYMANTEC_REJECT_FROM_MILLIS,
            "2019-04-16",
            symantecExemptSubCAs,
            SYMANTEC_EXEMPT_REJECT_FROM_MILLIS,
            "2019-12-31"
        ));

        /* ENTRUST_TLS: 5 Entrust and 4 AffirmTrust roots. Newer JDK updates
         * drop the AffirmTrust roots.
         * Distrust TLS server certs issued after 2024-11-11 UTC. */
        Set<String> entrustRoots = asSet(
            /* entrustevca */
            "73C176434F1BC6D5ADF45B0E76E727287C8DE57616C1E6E6141A2B2CBC7D8E4C",
            /* entrustrootcaec1 */
            "02ED0EB28C14DA45165C566791700D6451D7FB56F0B2AB1D3B8EB070E56EDFF5",
            /* entrustrootcag2 */
            "43DF5774B03E7FEF5FE40D931A7BEDF1BB2E6B42738C4E6D3841103D3AA7F339",
            /* entrustrootcag4 */
            "DB3517D1F6732A2D5AB97C533EC70779EE3270A62FB4AC4238372460E6F01E88",
            /* entrust2048ca */
            "6DC47172E01CBCB0BF62580D895FE2B8AC9AD4F873801E0C10B9C837D21EB177",
            /* affirmtrustcommercialca */
            "0376AB1D54C5F9803CE4B2E201A0EE7EEF7B57B636E8A93C9B8D4860C96F5FA7",
            /* affirmtrustnetworkingca */
            "0A81EC5A929777F145904AF38D5D509F66B5E2C58FCDB531058B0E17F3F0B41B",
            /* affirmtrustpremiumca */
            "70A73F7F376B60074248904534B11482D5BF0E698ECC498DF52577EBF2E93B9A",
            /* affirmtrustpremiumeccca */
            "BD71FDF6DA97E4CF62D1647ADD2581B07D79ADF8397EB4ECBA9C5E8488821423"
        );

        map.put(ENTRUST_TLS, new Policy(
            ENTRUST_TLS,
            entrustRoots,
            ENTRUST_REJECT_FROM_MILLIS,
            "2024-11-11"
        ));

        /* CAMERFIRMA_TLS: 3 Camerfirma roots covered by JDK-8346587.
         * Distrust TLS server certs issued after 2025-04-15 UTC. */
        Set<String> camerfirmaRoots = asSet(
            /* camerfirmachambersca (Chambers of Commerce Root - 2008) */
            "063E4AFAC491DFD332F3089B8542E94617D893D7FE944E10A7937EE29D9693C0",
            /* camerfirmachamberscommerceca (Chambers of Commerce Root) */
            "0C258A12A5674AEF25F28BA7DCFAECEEA348E541E6F5CC4EE63B71B361606AC3",
            /* camerfirmachambersignca (Global Chambersign Root - 2008) */
            "136335439334A7698016A0D324DE72284E079D7B5220BB8FBD747816EEBEBACA"
        );

        map.put(CAMERFIRMA_TLS, new Policy(
            CAMERFIRMA_TLS,
            camerfirmaRoots,
            CAMERFIRMA_REJECT_FROM_MILLIS,
            "2025-04-15"
        ));

        /* CHUNGHWA_TLS: chunghwaepkirootca
         * Distrust TLS server certs issued after 2026-03-17 UTC. */
        Set<String> chunghwaRoots = asSet(
            "C0A6F4DC63A24BFDCF54EF2A6A082A0A72DE35803E2FF5FF527AE5D87206DFD5"
        );

        map.put(CHUNGHWA_TLS, new Policy(
            CHUNGHWA_TLS,
            chunghwaRoots,
            CHUNGHWA_REJECT_FROM_MILLIS,
            "2026-03-17"
        ));

        return map;
    }
}
