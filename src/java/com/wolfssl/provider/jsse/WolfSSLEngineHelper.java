/* WolfSSLEngineHelper.java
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

import java.util.Arrays;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.net.InetAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.X509TrustManager;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.SSLHandshakeException;
import java.security.Security;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateEncodingException;

import com.wolfssl.WolfSSL;
import com.wolfssl.WolfSSLDebug;
import com.wolfssl.WolfSSLSession;
import com.wolfssl.WolfSSLException;
import com.wolfssl.WolfSSLJNIException;
import com.wolfssl.WolfSSLPskClientCallback;
import com.wolfssl.WolfSSLPskServerCallback;
import java.nio.charset.StandardCharsets;

/**
 * This is a helper class to account for similar methods between SSLSocket
 * and SSLEngine.
 *
 * This class wraps a new WOLFSSL object that is created (inside
 * WolfSSLSession). All methods are protected or private because this class
 * should only be used internally to wolfJSSE.
 *
 * @author wolfSSL
 */
public class WolfSSLEngineHelper {

    /* Cache system and security properties to reduce thread contention */
    private boolean jsseEnableSniExtension;
    private boolean jdkTlsTrustNameService;
    private boolean wolfjsseAutoSni;

    private volatile WolfSSLSession ssl = null;
    private WolfSSLImplementSSLSession session = null;

    /* Alias selected in chooseLocalCertAlias(), copied onto the session at
     * handshake init so per-session identity survives later connections. */
    private String localCertAlias = null;

    /* True once localCertAlias has been chosen for current clientMode */
    private boolean localCertAliasChosen = false;

    private WolfSSLParameters params = null;

    /* Peer hostname, used for session cache lookup (combined with port),
     * and SNI as secondary if user has not set via SSLParameters */
    private String hostname = null;

    /* Peer port, used for session cache lookup (combined with hostname) */
    private int port;

    /* Peer InetAddress, may be set when creating SSLSocket, otherwise
     * will be null if String host constructor was used instead.
     * If hostname above is null, and user has not set SSLParameters,
     * if 'jdk.tls.trustNameService' property has been set will try to set
     * SNI based on this using peerAddr.getHostName() */
    private InetAddress peerAddr = null;

    /* Reference to WolfSSLAuthStore, comes from WolfSSLContext */
    private WolfSSLAuthStore authStore = null;

    /* Is this client side (true) or server (false) */
    private boolean clientMode;

    /* Is session creation allowed for this object */
    private boolean sessionCreation = true;

    /* Has setUseClientMode() been called on this object */
    private boolean modeSet = false;

    /* Flag if handshake has been started, set in initHandshakeInternal(),
     * used to reject setUseClientMode() once handshaking has begun. */
    private boolean handshakeStarted = false;

    /* wolfSSL verification mode, set inside setLocalAuth() */
    private int verifyMask = WolfSSL.SSL_VERIFY_PEER;

    /* Internal Java verify callback, used when user/app is not using
     * com.wolfssl.provider.jsse.WolfSSLTrustX509 and instead using their
     * own TrustManager to perform verification via checkClientTrusted()
     * and/or checkServerTrusted().
     *
     * This object is stored at the native level as a global reference
     * created in Java_com_wolfssl_WolfSSLSession_setVerify()
     * of com_wolfssl_WolfSSLSession.c and deleted in native
     * Java_com_wolfssl_WolfSSLSession_freeSSL(). Deleting the native
     * global reference allows the Java object to be garbage collected. */
    private WolfSSLInternalVerifyCb wicb = null;

    /* Effective enabled protocols for this session, computed by
     * applyConfiguredCipherProtocolSettings() during session setup (after
     * jdk.tls.disabledAlgorithms sanitization and cipher-suite-based protocol
     * filtering). Read by isTLS13Enabled() for PQC named-group decisions and
     * by isPreTLS13Enabled() for the Extended Master Secret requirement. */
    private String[] effectiveProtocols = null;

    /* Cache of per-token native wolfSSL_set1_sigalgs_list() probe results,
     * keyed by native-format sigalg token (ex: "ECDSA+SHA256", "ML-DSA-44").
     * Native support is fixed once the shared library has been loaded, so
     * verdicts never change for the life of the process. Used by
     * applyToSignatureAlgorithms(). */
    private static final Map<String, Boolean> sigAlgProbeCache =
        new ConcurrentHashMap<String, Boolean>();

    /**
     * Private helper method to get System and Security properties.
     * Called once up front by constructor.
     */
    private void getSystemAndSecurityProperties() {
        this.jsseEnableSniExtension =
            checkBooleanProperty("jsse.enableSNIExtension", true);
        this.jdkTlsTrustNameService =
            checkBooleanProperty("jdk.tls.trustNameService", false);
        this.wolfjsseAutoSni =
            checkBooleanProperty("wolfjsse.autoSNI", false);
    }

    /**
     * Always creates a new session
     * @param ssl WOLFSSL session
     * @param store main auth store holding session tables and managers
     * @param params default parameters to use on connection
     * @throws WolfSSLException if an exception happens during session creation
     */
    protected WolfSSLEngineHelper(WolfSSLSession ssl, WolfSSLAuthStore store,
            WolfSSLParameters params) throws WolfSSLException {

        if (params == null || ssl == null || store == null) {
            throw new WolfSSLException("Bad argument");
        }

        getSystemAndSecurityProperties();

        this.ssl = ssl;
        this.params = params;
        this.authStore = store;

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "created new WolfSSLEngineHelper()");
    }

    /**
     * Allows for new session and resume session by default
     * @param ssl WOLFSSL session
     * @param store main auth store holding session tables and managers
     * @param params default parameters to use on connection
     * @param port port number as hint for resume
     * @param hostname hostname as hint for resume and for default SNI
     * @throws WolfSSLException if an exception happens during session resume
     */
    protected WolfSSLEngineHelper(WolfSSLSession ssl, WolfSSLAuthStore store,
            WolfSSLParameters params, int port, String hostname)
            throws WolfSSLException {

        /* SSLEngine(host, -1) is a valid JSSE/Netty unknown-port hint. */
        if (params == null || ssl == null || store == null || port < -1) {
            throw new WolfSSLException("Bad argument");
        }

        getSystemAndSecurityProperties();

        this.ssl = ssl;
        this.params = params;
        this.port = port;
        this.hostname = hostname;
        this.authStore = store;
        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "created new WolfSSLEngineHelper(peer port: " + port +
            ", peer hostname: " + WolfSSLDebug.sanitizeForLog(hostname) + ")");
    }

    /**
     * Allows for new session and resume session by default
     * @param ssl WOLFSSL session
     * @param store main auth store holding session tables and managers
     * @param params default parameters to use on connection
     * @param port port number as hint for resume
     * @param peerAddr InetAddress of peer, used for session resumption and
     *                 SNI if system property is set
     * @throws WolfSSLException if an exception happens during session resume
     */
    protected WolfSSLEngineHelper(WolfSSLSession ssl, WolfSSLAuthStore store,
            WolfSSLParameters params, int port, InetAddress peerAddr)
            throws WolfSSLException {

        if (params == null || ssl == null || store == null ||
                peerAddr == null || port < -1) {
            throw new WolfSSLException("Bad argument");
        }

        getSystemAndSecurityProperties();

        this.ssl = ssl;
        this.params = params;
        this.port = port;
        this.peerAddr = peerAddr;
        this.authStore = store;
        this.session = new WolfSSLImplementSSLSession(store);
        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "created new WolfSSLEngineHelper(peer port: " + port +
            ", peer IP: " + peerAddr.getHostAddress() + ")");
    }

    /**
     * Get the alias from the X509KeyManager to use for finding and loading
     * the private key and certificate chain for this endpoint.
     *
     * @param km X509KeyManager or X509ExtendedKeyManager to poll for
     *        client/server alias name
     * @param socket Socket or SSLSocket from which this peer is being
     *        created, may be null if engine is being used instead
     * @param engine SSLEngine from which this peer is being created, may be
     *        null if socket is being used instead
     *
     * @return alias String, or null if none found
     */
    private String GetKeyAndCertChainAlias(X509KeyManager km, Socket sock,
        SSLEngine engine) {

        String alias = null;
        String javaVersion = System.getProperty("java.version");

        if (sock == null && engine == null) {
            return null;
        }

        /* If javaVersion is null, set to empty string */
        if (javaVersion == null) {
            javaVersion = "";
        }

        /* We only load keys from algorithms enabled in native wolfSSL,
         * and in the priority order of ECC first, then RSA. JDK 1.7.0_201
         * and 1.7.0_171 have a bug that causes PrivateKey.getEncoded() to
         * fail for EC keys. This has been fixed in later JDK versions,
         * but skip adding EC here if we're running on those versions . */
        ArrayList<String> keyAlgos = new ArrayList<String>();
        if (WolfSSL.EccEnabled() &&
            (!javaVersion.equals("1.7.0_201") &&
             !javaVersion.equals("1.7.0_171"))) {
            keyAlgos.add("EC");
        }
        if (WolfSSL.RsaEnabled()) {
            keyAlgos.add("RSA");
            if (WolfSSL.RsaPssEnabled()) {
                keyAlgos.add("RSASSA-PSS");
            }
        }

        /* ML-DSA (FIPS 204) certificates, when enabled in native wolfSSL.
         * Try the JDK 24 / JEP 497 family name "ML-DSA" first, which
         * wolfJSSE's own X509KeyManager matches against any parameter set.
         * Also try the parameter-set names (ML-DSA-44/65/87): third-party
         * KeyManagers (JDK SunX509/NewSunX509, BCJSSE) match keyType
         * exactly against PublicKey.getAlgorithm(), and Bouncy Castle
         * ML-DSA keys report the parameter-set name, not the family name. */
        if (WolfSSL.MLDSAEnabled()) {
            keyAlgos.add("ML-DSA");
            keyAlgos.add("ML-DSA-44");
            keyAlgos.add("ML-DSA-65");
            keyAlgos.add("ML-DSA-87");
        }

        /* On server side, only prefer an ECC alias when an ECDSA certificate
         * can actually complete a key exchange for this session. When the
         * TLS named groups have been explicitly restricted to a list with
         * no ECC curves (ex: FFDHE groups only via jdk.tls.namedGroups),
         * ECDHE/ECDH cipher suites cannot be negotiated. */
        if (!clientMode && keyAlgos.contains("EC") &&
            !eccCertUsableWithNamedGroups()) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "no ECC named groups configured for session, " +
                "preferring non-ECC server cert/key types");
            keyAlgos.remove("EC");
            keyAlgos.add("EC");
        }

        String[] keyTypes = new String[keyAlgos.size()];
        keyTypes = keyAlgos.toArray(keyTypes);

        if (clientMode) {
            if (sock != null) {
                alias = km.chooseClientAlias(keyTypes, null, sock);
            }
            else if (engine != null) {
                if (km instanceof X509ExtendedKeyManager) {
                    alias = ((X509ExtendedKeyManager)km).
                        chooseEngineClientAlias(keyTypes, null, engine);
                }
                else {
                    alias = km.chooseClientAlias(keyTypes, null, null);
                }
            }
        }
        else {
            if (engine instanceof WolfSSLEngine) {
                ((WolfSSLEngine)engine).cacheRequestedServerNamesFromNetData();
            }

            /* Loop through available key types until we find an alias
             * that works, or none that do and return null */
            for (String type : keyTypes) {
                if (sock != null) {
                    alias = km.chooseServerAlias(type, null, sock);
                }
                else if (engine != null) {
                    if (km instanceof X509ExtendedKeyManager) {
                        alias = ((X509ExtendedKeyManager)km).
                            chooseEngineServerAlias(type, null, engine);
                    }
                    else {
                        alias = km.chooseServerAlias(type, null, null);
                    }
                }

                if (alias != null) {
                    break;
                }
            }
        }

        return alias;
    }

    /**
     * Return true if an ECDSA certificate is usable for key exchange on
     * this session, given the configured TLS named groups and the
     * SSLContext protocol version.
     *
     * Reads the named-groups configuration with the same source precedence
     * as setLocalSupportedGroups(): SSLParameters.setNamedGroups(), then
     * jdk.tls.namedGroups System property, then the
     * wolfjsse.enabledSupportedCurves Security property.
     *
     * Returns true when no source is configured (native default groups
     * include ECC curves), when the configured list contains at least one
     * classic ECC curve, or when the SSLContext is (D)TLS 1.3-only, since
     * TLS 1.3 certificate authentication is independent of the negotiated
     * key exchange group.
     */
    private boolean eccCertUsableWithNamedGroups() {

        String[] groups =
            WolfSSLParametersHelper.getNamedGroupsFromParams(this.params);

        if (groups == null) {
            groups = WolfSSLUtil.getJdkTlsNamedGroups();
        }

        if (groups == null) {
            groups = WolfSSLUtil.getSupportedCurves();
        }

        if (groups == null) {
            return true;
        }

        for (String name : groups) {
            if (WolfSSL.isECCNamedGroup(
                WolfSSL.getNamedGroupFromString(name))) {
                return true;
            }
        }

        /* No ECC curves configured. ECDHE/ECDH cannot complete on
         * (D)TLS <= 1.2, but TLS 1.3 does not tie cert type to the group.
         * Use the context protocol version, not the enabled protocols
         * list: cert selection can run before the app finishes configuring
         * the session (ex: SSLEngine.getSession() chooses alias), while
         * a (D)TLS 1.3-only context can never negotiate lower. */
        WolfSSL.TLS_VERSION ctxVersion =
            this.authStore.getProtocolVersion();
        return (ctxVersion == WolfSSL.TLS_VERSION.TLSv1_3 ||
                ctxVersion == WolfSSL.TLS_VERSION.DTLSv1_3);
    }

    /**
     * Choose the X509KeyManager alias to use for this SSLSocket/SSLEngine,
     * if not already chosen for the current client/server mode.
     *
     * @param sock Socket or SSLSocket associated with this connection, may
     *        be null if engine is used instead
     * @param engine SSLEngine associated with this connection, may be null
     *        if sock used instead
     */
    protected synchronized void chooseLocalCertAlias(
        Socket sock, SSLEngine engine) {

        final String alias;    /* KeyStore alias holding private key */
        X509KeyManager km = this.authStore.getX509KeyManager();

        if (km == null || this.localCertAliasChosen) {
            return;
        }

        /* Ask X509KeyManager to choose correct client alias from which to
         * load private key / cert chain */
        alias = GetKeyAndCertChainAlias(km, sock, engine);
        authStore.setCertAlias(alias);
        this.localCertAlias = alias;
        this.localCertAliasChosen = true;

        /* Set alias on session */
        if (this.session != null) {
            this.session.replaceLocalCertAlias(alias);
        }
    }

    /**
     * Loads the private key and certificate chain for this SSLSocket/SSLEngine
     * to be used for performing authentication of this peer during the
     * handshake.
     *
     * If there is no X509KeyManager in our WolfSSLAuthStore, skips loading
     * private key and certificate. This means SSLContext.init() was
     * initialized with a null KeyManager.
     *
     * Should only be called at handshake start, once client/server mode is
     * final, since this does not unload a key or certificate loaded earlier.
     *
     * @param sock Socket or SSLSocket associated with this connection, may
     *        be null if engine is used instead
     * @param engine SSLEngine associated with this connection, may be null
     *        if sock used instead
     *
     * @throws WolfSSLException if private key is not correct format,
     *         WolfSSLAuthStore is null, or native error when loading
     *         private key or certificate.
     * @throws CertificateEncodingException on error getting Certificate
     *         encoding before loading into native WOLFSSL
     * @throws IOException on error concatenating certificate chain into
     *         single byte array
     */
    protected synchronized void loadKeyAndCertChain(
        Socket sock, SSLEngine engine)
        throws WolfSSLException, CertificateEncodingException, IOException {

        int ret;
        final String alias;       /* KeyStore alias holding private key */
        X509KeyManager km = null;  /* X509KeyManager from KeyStore */

        if (this.authStore == null) {
            throw new WolfSSLException("WolfSSLAuthStore is null");
        }

        /* Already loaded, in an earlier attempt to start handshake */
        if (this.handshakeStarted) {
            return;
        }

        km = this.authStore.getX509KeyManager();
        if (km == null) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.ERROR,
                    () -> "internal KeyManager is null, no cert/key to load");
            return;
        }

        /* Ignore any alias chosen before the handshake by getSession(), SNI
         * or keys in KeyManager may have changed since */
        this.localCertAliasChosen = false;
        chooseLocalCertAlias(sock, engine);
        alias = this.localCertAlias;

        /* Load private key into WOLFSSL session */
        PrivateKey privKey = km.getPrivateKey(alias);

        if (privKey != null) {
            byte[] privKeyEncoded = privKey.getEncoded();
            try {
                if (privKeyEncoded == null) {
                    throw new WolfSSLException(
                        "Private key getEncoded() returned null, key may " +
                        "have been destroyed (alias: " + alias + ")");
                }

                if (!"PKCS#8".equals(privKey.getFormat())) {
                    throw new WolfSSLException(
                        "Private key is not in PKCS#8 format");
                }

                /* Pass the full PKCS#8 buffer to native wolfSSL for all
                 * key types. The per-algorithm native decoders detect and
                 * skip the PKCS#8 header themselves (RSA/ECC since at
                 * least wolfSSL 5.0.0), so no Java-side stripping is
                 * needed. For ML-DSA the PKCS#8 AlgorithmIdentifier is
                 * also what tells native which parameter set (44/65/87)
                 * to use, so it must not be stripped. */
                try {
                    ret = this.ssl.usePrivateKeyBuffer(privKeyEncoded,
                        privKeyEncoded.length, WolfSSL.SSL_FILETYPE_ASN1);
                } catch (WolfSSLJNIException e) {
                    throw new WolfSSLException(e);
                }

                if (ret != WolfSSL.SSL_SUCCESS) {
                    throw new WolfSSLException("Failed to load private key " +
                        "buffer into WOLFSSL, err = " + ret);
                }
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "loaded private key from X509KeyManager (alias: " +
                    alias + ")");

            } finally {
                if (privKeyEncoded != null) {
                    Arrays.fill(privKeyEncoded, (byte)0);
                }
            }
        } else {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "no private key found in X509KeyManager " +
                    "(alias: " + alias + "), skipped loading");
        }

        /* Load certificate chain */
        X509Certificate[] cert = km.getCertificateChain(alias);

        if (cert != null) {
            ByteArrayOutputStream certStream = new ByteArrayOutputStream();
            int chainLength = 0;
            for (int i = 0; i < cert.length; i++) {
                /* concatenate certs into single byte array */
                certStream.write(cert[i].getEncoded());
                chainLength++;
            }
            byte[] certChain = certStream.toByteArray();
            certStream.close();

            try {
                ret = this.ssl.useCertificateChainBufferFormat(certChain,
                    certChain.length, WolfSSL.SSL_FILETYPE_ASN1);
            } catch (WolfSSLJNIException e) {
                throw new WolfSSLException(e);
            }

            if (ret != WolfSSL.SSL_SUCCESS) {
                throw new WolfSSLException("Failed to load certificate " +
                    "chain buffer into WOLFSSL, err = " + ret);
            }
            final int tmpChainLength = chainLength;
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "loaded certificate chain from KeyManager (alias: " +
                    alias + ", length: " +
                    tmpChainLength + ")");
        } else {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "no certificate or chain found " +
                    "(alias: " + alias + "), skipped loading");
        }
    }

    /**
     * Set hostname and port
     * Used internally by SSLSocket.connect(SocketAddress)
     *
     * @param hostname peer hostname String
     * @param port peer port number
     */
    protected synchronized void setHostAndPort(String hostname, int port) {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setHostAndPort()");

        this.hostname = hostname;
        this.port = port;
    }

    /**
     * Set peer InetAddress.
     * Used by SSLSocket.connect() when InetAddress is passed in from user.
     *
     * @param peerAddr InetAddress of peer
     */
    protected synchronized void setPeerAddress(InetAddress peerAddr) {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "entered setPeerAddress()");

        this.peerAddr = peerAddr;
    }

    /**
     * Get the com.wolfssl.WolfSSLSession for this object
     *
     * @return com.wolfssl.WolfSSLSession for this object
     */
    protected synchronized WolfSSLSession getWolfSSLSession() {
        return ssl;
    }

    /**
     * Get the cert alias chosen for this connection.
     *
     * @return alias, or null if none has been chosen
     */
    protected synchronized String getLocalCertAlias() {
        return this.localCertAlias;
    }

    /**
     * Get WolfSSLImplementSession for this object
     *
     * @return WolfSSLImplementSession for this object
     */
    protected synchronized WolfSSLImplementSSLSession getSession() {

        if (this.session == null) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "this.session is null, creating new " +
                "WolfSSLImplementSSLSession");

            this.session = new WolfSSLImplementSSLSession(authStore);
            if (this.localCertAliasChosen) {
                this.session.setLocalCertAlias(this.localCertAlias);
            }
            /* Keep client SNI already configured, params null after close */
            if (this.clientMode && this.params != null) {
                this.session.setSNIServerNames(WolfSSLParametersHelper
                    .decoupleParams(this.params).getServerNames());
            }
        }
        return this.session;
    }

    /**
     * Get the last exception from TrustManager certificate verification.
     * Delegates to the internal verify callback if available.
     *
     * @return Exception from last failed verification, or null
     */
    protected synchronized Exception getLastVerifyException() {
        if (this.wicb != null) {
            return this.wicb.getVerifyException();
        }
        return null;
    }

    /**
     * Get all supported cipher suites in native wolfSSL library, which
     * are also allowed by "wolfjsse.enabledCipherSuites" system Security
     * property, if set. Does not auto-filter out anon suites, since this
     * returns all supported suites in native wolfSSL.
     *
     * @return String array of all supported cipher suites
     */
    protected static String[] getAllCiphers() {
        return WolfSSLUtil.sanitizeSuites(WolfSSL.getCiphersIana(), false);
    }

    /**
     * Get all enabled cipher suites, filtered by
     * wolfjsse.enabledCipherSuites system Security property (if set). Does
     * not auto-filter out anon suites, since this returns all enabled suites in
     * native wolfSSL.
     *
     * @return String array of all enabled cipher suites
     */
    protected synchronized String[] getCiphers() {
        return WolfSSLUtil.sanitizeSuites(this.params.getCipherSuites(), false);
    }

    /**
     * Set cipher suites enabled in WolfSSLParameters.
     *
     * Validates input array against supported cipher suites but does
     * not filter anonymous suites, allowing applications to explicitly
     * enable them if needed.
     *
     * @param suites String array of cipher suites to be enabled
     *
     * @throws IllegalArgumentException if input array contains invalid
     *         cipher suites, input array is null, or input array has length
     *         zero
     */
    protected synchronized void setCiphers(String[] suites)
        throws IllegalArgumentException {

        if (suites == null) {
            throw new IllegalArgumentException("input array is null");
        }

        if (suites.length == 0) {
            throw new IllegalArgumentException("input array has length zero");
        }

        /* sanitize cipher array for unsupported strings */
        List<String> supported = Arrays.asList(getAllCiphers());
        for (int i = 0; i < suites.length; i++) {
            if (!supported.contains(suites[i])) {
                throw new IllegalArgumentException("Unsupported CipherSuite: " +
                    suites[i] + "(Supported: " +
                    Arrays.toString(getAllCiphers()) + ")");
            }
        }

        this.params.setCipherSuites(WolfSSLUtil.sanitizeSuites(suites, false));

        if (this.ssl != null && !this.ssl.handshakeDone()) {
            String[] protocols = WolfSSLUtil.sanitizeProtocols(
                this.params.getProtocols(), WolfSSL.TLS_VERSION.INVALID);
            if (protocols != null && protocols.length > 0) {
                applyConfiguredCipherProtocolSettingsFromSetter();
            }
        }
    }

    /**
     * Set protocols enabled in WolfSSLParameters
     *
     * Sanitizes protocol array for invalid protocols
     *
     * @param p String array of SSL/TLS protocols to be enabled
     *
     * @throws IllegalArgumentException if input array is null or
     *         contains invalid/unsupported protocols
     */
    protected synchronized void setProtocols(String[] p)
        throws IllegalArgumentException {

        if (p == null) {
            throw new IllegalArgumentException("input array is null");
        }

        if (p.length == 0) {
            /* Empty array is valid, store empty set */
            this.params.setProtocols(new String[0]);
            return;
        }

        /* sanitize protocol array for unsupported strings */
        List<String> supported = Arrays.asList(getAllProtocols());
        for (int i = 0; i < p.length; i++) {
            if (!supported.contains(p[i])) {
                throw new IllegalArgumentException("Unsupported protocol: " +
                    p[i]);
            }
        }

        this.params.setProtocols(
            WolfSSLUtil.sanitizeProtocols(p, WolfSSL.TLS_VERSION.INVALID));

        if (this.ssl != null && !this.ssl.handshakeDone()) {
            String[] protocols = WolfSSLUtil.sanitizeProtocols(
                this.params.getProtocols(), WolfSSL.TLS_VERSION.INVALID);
            if (protocols != null && protocols.length > 0) {
                applyConfiguredCipherProtocolSettingsFromSetter();
            }
        }
    }

    /**
     * Get enabled SSL/TLS protocols from WolfSSLParameters
     *
     * @return String array of enabled SSL/TLS protocols
     */
    protected synchronized String[] getProtocols() {
        return WolfSSLUtil.sanitizeProtocols(
            this.params.getProtocols(), WolfSSL.TLS_VERSION.INVALID);
    }

    /**
     * Get all supported SSL/TLS protocols in native wolfSSL library,
     * which are also allowed by 'jdk.tls.client.protocols' or
     * 'jdk.tls.server.protocols' if set.
     *
     * @return String array of supported protocols
     */
    protected static String[] getAllProtocols() {
        return WolfSSLUtil.sanitizeProtocols(
            WolfSSL.getProtocols(), WolfSSL.TLS_VERSION.INVALID);
    }

    /**
     * Set client mode for associated WOLFSSL session. Applied to native
     * WOLFSSL later, in initHandshake().
     *
     * @param mode client mode (true/false)
     *
     * @throws IllegalArgumentException if called after the SSL/TLS handshake
     *         has begun. Only allowed before.
     */
    protected synchronized void setUseClientMode(boolean mode)
        throws IllegalArgumentException {

        if (this.handshakeStarted || this.ssl.handshakeDone()) {
            throw new IllegalArgumentException("setUseClientMode() not " +
                "allowed after handshake has begun");
        }

        if (mode != this.clientMode) {
            /* Cert alias and session were set up for the other mode */
            this.localCertAliasChosen = false;
            this.session = null;
        }

        this.clientMode = mode;
        this.modeSet = true;
    }

    /**
     * Get clientMode for associated session
     *
     * @return boolean value of clientMode set for this session
     */
    protected synchronized boolean getUseClientMode() {
        return this.clientMode;
    }

    /**
     * Set if session needs client authentication
     *
     * @param need boolean if session needs client authentication
     */
    protected synchronized void setNeedClientAuth(boolean need) {
        this.params.setNeedClientAuth(need);
    }

    /**
     * Get value of needClientAuth for this session
     *
     * @return boolean value for needClientAuth
     */
    protected synchronized boolean getNeedClientAuth() {
        return this.params.getNeedClientAuth();
    }

    /**
     * Set value of wantClientAuth for this session
     *
     * @param want boolean value of wantClientAuth for this session
     */
    protected synchronized void setWantClientAuth(boolean want) {
        this.params.setWantClientAuth(want);
    }

    /**
     * Get value of wantClientAuth for this session
     *
     * @return boolean value for wantClientAuth
     */
    protected synchronized boolean getWantClientAuth() {
        return this.params.getWantClientAuth();
    }

    /**
     * Set ability to create sessions
     *
     * @param flag boolean to set enable session creation
     */
    protected synchronized void setEnableSessionCreation(boolean flag) {
        this.sessionCreation = flag;
    }

    /**
     * Get boolean if session creation is allowed
     *
     * @return boolean value for enableSessionCreation
     */
    protected synchronized boolean getEnableSessionCreation() {
        return this.sessionCreation;
    }

    /**
     * Enable use of session tickets
     *
     * @param flag boolean to enable/disable session tickets
     */
    protected synchronized void setUseSessionTickets(boolean flag) {
        this.params.setUseSessionTickets(flag);
    }

    /**
     * Set ALPN protocols
     *
     * @param alpnProtos encoded byte array of ALPN protocols
     */
    protected synchronized void setAlpnProtocols(byte[] alpnProtos) {
        this.params.setAlpnProtocols(alpnProtos);
    }

    /**
     * Get selected ALPN protocol
     *
     * Used by some versions of Android, non-standard ALPN API.
     *
     * @return encoded byte array for selected ALPN protocol or null if
     *         handshake has not finished
     */
    protected synchronized byte[] getAlpnSelectedProtocol() {
        if (this.ssl.handshakeDone()) {
            return ssl.getAlpnSelected();
        }
        return null;
    }

    /**
     * Get selected ALPN protocol string
     *
     * @return String representation of selected ALPN protocol, null
     *         if protocol is not available yet, or empty String if
     *         ALPN will not be used for this connection.
     */
    protected synchronized String getAlpnSelectedProtocolString() {
        String proto = ssl.getAlpnSelectedString();

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "selected ALPN protocol = " +
                WolfSSLDebug.sanitizeForLog(proto));

        if (proto == null && this.ssl.handshakeDone()) {
            /* ALPN not used if proto is null and handshake is done */
            return "";
        }

        return proto;
    }

    /********** Calls to transfer over parameter to wolfSSL before connection */

    /*transfer over cipher suites right before establishing a connection */
    private void setLocalCiphers(String[] suites)
            throws IllegalArgumentException {
        try {
            String list;
            StringBuilder sb = new StringBuilder();

            if (suites == null || suites.length == 0) {
                /* use default cipher suites */
                return;
            }

            for (String s : suites) {
                sb.append(s);
                sb.append(":");
            }

            if (sb.length() > 0) {
                /* remove last : */
                sb.deleteCharAt(sb.length() - 1);
                list = sb.toString();
                if (this.ssl.setCipherList(list) != WolfSSL.SSL_SUCCESS) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "error setting cipher list " + list);
                }
            }

            if (this.ssl.getSide() == WolfSSL.WOLFSSL_SERVER_END &&
                !this.params.getUseCipherSuitesOrder()) {
                this.ssl.useClientSuites();
            }

        } catch (IllegalStateException e) {
            throw new IllegalArgumentException(e);
        }
    }

    /* sets the protocol to use with WOLFSSL connections */
    private void setLocalProtocol(String[] p)
        throws SSLException {

        int i;
        long mask = 0;
        boolean[] set = new boolean[5];
        Arrays.fill(set, false);

        if (p == null) {
            /* if null then just use wolfSSL default */
            return;
        }

        if (p.length == 0) {
            throw new SSLException("No protocols enabled or available");
        }

        for (i = 0; i < p.length; i++) {
            /* TLS 1.3 needs to be enabled for DTLS 1.3 */
            if (p[i].equals("TLSv1.3") || p[i].equals("DTLSv1.3")) {
                set[0] = true;
            }
            /* TLS 1.2 needs to be enabled for DTLS 1.2 */
            if (p[i].equals("TLSv1.2") || p[i].equals("DTLSv1.2")) {
                set[1] = true;
            }
            if (p[i].equals("TLSv1.1")) {
                set[2] = true;
            }
            if (p[i].equals("TLSv1")) {
                set[3] = true;
            }
            if (p[i].equals("SSLv3")) {
                set[4] = true;
            }
        }

        /* Note: No SSL_OP_NO_* for DTLS in native wolfSSL */
        if (set[0] == false) {
            mask |= WolfSSL.SSL_OP_NO_TLSv1_3;
        }
        if (set[1] == false) {
            mask |= WolfSSL.SSL_OP_NO_TLSv1_2;
        }
        if (set[2] == false) {
            mask |= WolfSSL.SSL_OP_NO_TLSv1_1;
        }
        if (set[3] == false) {
            mask |= WolfSSL.SSL_OP_NO_TLSv1;
        }
        if (set[4] == false) {
            mask |= WolfSSL.SSL_OP_NO_SSLv3;
        }
        this.ssl.setOptions(mask);
    }

    private boolean isTls13CipherSuite(String suite) {
        if (suite == null) {
            return false;
        }

        return suite.startsWith("TLS_AES_") ||
            suite.startsWith("TLS_CHACHA20_") || suite.startsWith("TLS_SM4_");
    }

    private String[] getEffectiveProtocolsForCiphers(String[] protocols,
        String[] suites) {

        boolean hasTls13Proto = false;
        boolean hasLegacyProto = false;
        boolean hasTls13Suite = false;
        boolean hasLegacySuite = false;
        ArrayList<String> filtered;

        if (protocols == null || suites == null || suites.length == 0) {
            return protocols;
        }

        for (String proto : protocols) {
            if ("TLSv1.3".equals(proto) || "DTLSv1.3".equals(proto)) {
                hasTls13Proto = true;
            }
            else if ("TLSv1.2".equals(proto) || "DTLSv1.2".equals(proto) ||
                "TLSv1.1".equals(proto) || "TLSv1".equals(proto) ||
                "SSLv3".equals(proto)) {
                hasLegacyProto = true;
            }
        }

        if (!hasTls13Proto) {
            return protocols;
        }

        for (String suite : suites) {
            if (isTls13CipherSuite(suite)) {
                hasTls13Suite = true;
            }
            else {
                hasLegacySuite = true;
            }
        }

        if (!hasTls13Suite) {
            filtered = new ArrayList<String>();
            for (String proto : protocols) {
                if (!"TLSv1.3".equals(proto) && !"DTLSv1.3".equals(proto)) {
                    filtered.add(proto);
                }
            }

            if (filtered.isEmpty()) {
                return protocols;
            }

            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "disabling TLSv1.3 since no TLSv1.3 cipher suites " +
                "are enabled");

            return filtered.toArray(new String[filtered.size()]);
        }

        if (!hasLegacySuite && hasLegacyProto) {
            filtered = new ArrayList<String>();
            for (String proto : protocols) {
                if ("TLSv1.3".equals(proto) || "DTLSv1.3".equals(proto)) {
                    filtered.add(proto);
                }
            }

            if (filtered.isEmpty()) {
                return protocols;
            }

            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "disabling pre-TLSv1.3 protocols since only TLSv1.3 " +
                "cipher suites are enabled");

            return filtered.toArray(new String[filtered.size()]);
        }

        return protocols;
    }

    private void applyConfiguredCipherProtocolSettings() throws SSLException {

        String[] suites;
        String[] protocols;

        suites = WolfSSLUtil.sanitizeSuites(
            this.params.getCipherSuites(), false);
        protocols = WolfSSLUtil.sanitizeProtocols(
            this.params.getProtocols(), WolfSSL.TLS_VERSION.INVALID);
        protocols = getEffectiveProtocolsForCiphers(protocols, suites);

        this.effectiveProtocols = protocols;

        this.setLocalCiphers(suites);
        this.setLocalProtocol(protocols);
    }

    private void applyConfiguredCipherProtocolSettingsFromSetter()
        throws IllegalArgumentException {

        try {
            applyConfiguredCipherProtocolSettings();
        } catch (SSLException e) {
            throw new IllegalArgumentException(e);
        }
    }

    /* sets client auth on or off if needed / wanted */
    private void setLocalAuth(SSLSocket socket, SSLEngine engine)
        throws SSLException {

        int mask = WolfSSL.SSL_VERIFY_NONE;

        /* default to client side authenticating the server connecting to */
        if (this.clientMode) {
            mask = WolfSSL.SSL_VERIFY_PEER;
        }

        if (this.params.getWantClientAuth()) {
            mask |= WolfSSL.SSL_VERIFY_PEER;
        }
        if (this.params.getNeedClientAuth()) {
            mask |= (WolfSSL.SSL_VERIFY_PEER |
                    WolfSSL.SSL_VERIFY_FAIL_IF_NO_PEER_CERT);
        }

        X509TrustManager tm = authStore.getX509TrustManager();
        wicb = new WolfSSLInternalVerifyCb(authStore.getX509TrustManager(),
                                           this.clientMode, socket, engine,
                                           this.params);

        if (tm instanceof com.wolfssl.provider.jsse.WolfSSLTrustX509) {
            /* use internal peer verification logic */
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "X509TrustManager is of type WolfSSLTrustX509");
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "Using native internal peer verification logic");

            /* Register Java verify callback for additional hostname
             * verification when SSLParameters Endpoint Identification
             * Algorithm has been set. To get this callback to be called,
             * native wolfSSL should be compiled with the following define:
             * WOLFSSL_ALWAYS_VERIFY_CB
             *
             * WOLFSSL_VERIFY_CB_ALL_CERTS also calls it for each CA cert in
             * the peer chain, before native wolfSSL caches that cert. */
            this.verifyMask = mask;

        } else {
            /* not our own TrustManager, set up callback so JSSE can use
             * TrustManager.checkClientTrusted/checkServerTrusted() */
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "X509TrustManager is not of type WolfSSLTrustX509");
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "Using checkClientTrusted/ServerTrusted() " +
                "for verification");
            this.verifyMask = mask;
        }

        try {
            this.ssl.setVerify(this.verifyMask, wicb);
        } catch (IllegalStateException e) {
            throw new SSLException("Failed to register verify callback", e);
        }
    }


    /**
     * Get the value of a boolean system property.
     * If not set (property is null), use the default value given.
     *
     * @param prop System property to check
     * @param defaultVal Default value to use if property is null
     * @return Boolean value of the property, true/false
     */
    private static boolean checkBooleanProperty(String prop,
        boolean defaultVal) {

        String enabled = System.getProperty(prop);

        if (enabled == null) {
            return defaultVal;
        }

        if (enabled.equalsIgnoreCase("true")) {
            return true;
        }

        return false;
    }

    /**
     * Set SNI server names on client side.
     *
     * SNI names are only set if the 'jsse.enableSNIExtension' system
     * property has not been set to false. Default for this property
     * is defined by Oracle to be true.
     *
     * We first try to set SNI names from SSLParameters if set by the user.
     * If not set in SSLParameters, try to set using InetAddress.getHostName()
     * IFF 'jdk.tls.trustNameService` System property has been set to true.
     * Otherwise fall back and set based on hostname String if not null.
     * hostname String may be either IP address or fully qualified domain
     * name depending on what createSocket() API the user has called and with
     * what String.
     */
    private void setLocalServerNames(SSLEngine engine) {
        boolean autoSNI = this.wolfjsseAutoSni;

        /* Detect HttpsURLConnection usage by checking:
         * - Client mode is set (client-side connection)
         * - Has hostname from URL
         * - Has peer address from socket
         * - No explicit SNI configuration
         * This pattern is unique to HttpsURLConnection initialization
         */
        boolean isHttpsConnection = this.clientMode &&
                this.hostname != null &&
                this.peerAddr != null &&
                this.params.getWolfSSLServerNames() == null &&
                this.params.getServerNames() == null;

        /* SSLEngine(host, port) should send SNI by default if no explicit
         * server names were configured and SNI extension is enabled. */
        boolean isEngineConnectionWithHost = this.clientMode &&
                engine != null && this.hostname != null &&
                this.params.getServerNames() == null;

        /* Enable SNI if explicitly requested via property, if
         * HttpsURLConnection is detected, or for SSLEngine(host, port). */
        autoSNI = autoSNI || isHttpsConnection || isEngineConnectionWithHost;

        if (!this.jsseEnableSniExtension) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "jsse.enableSNIExtension property set to false, " +
                "not adding SNI to ClientHello");
        }
        else if (this.clientMode) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "jsse.enableSNIExtension property set to true, " +
                "enabling SNI");

            /* Explicitly set if user has set through SSLParameters. Check
             * wolfSSL-specific server names first, then fall back to standard
             * SSLParameters server names (set via parent setServerNames()).
             * If neither have been set and session is being resumed, check
             * cached SNI */
            boolean sniSet = false;
            List<WolfSSLSNIServerName> names =
                this.params.getWolfSSLServerNames();
            List<SNIServerName> parentNames =
                this.params.getServerNames();
            List<SNIServerName> sniServerNames =
                (this.session == null) ? null :
                    this.session.getSNIServerNames();
            if (names != null && !names.isEmpty()) {
                WolfSSLSNIServerName sni = names.get(0);
                if (sni != null) {
                    this.ssl.useSNI((byte)sni.getType(), sni.getEncoded());
                    sniSet = true;
                }
            } else if (parentNames != null && !parentNames.isEmpty()) {
                SNIServerName sni = parentNames.get(0);
                if (sni != null) {
                    this.ssl.useSNI((byte)sni.getType(), sni.getEncoded());
                    sniSet = true;
                }
            } else if (sniServerNames != null && !sniServerNames.isEmpty()) {
                SNIServerName sni = sniServerNames.get(0);
                if (sni != null) {
                    this.ssl.useSNI((byte)sni.getType(), sni.getEncoded());
                    sniSet = true;
                }
            }

            if (!sniSet && autoSNI) {
                if (this.peerAddr != null && this.jdkTlsTrustNameService) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "setting SNI extension with " +
                        "InetAddress.getHostName(): " +
                        this.peerAddr.getHostName());

                    this.ssl.useSNI((byte)0,
                        this.peerAddr.getHostName().getBytes(
                            StandardCharsets.UTF_8));

                } else if (this.hostname != null) {
                    if (peerAddr != null) {
                        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                            () -> "jdk.tls.trustNameService not set to true, " +
                            "not doing reverse DNS lookup to set SNI");
                        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                            () -> "setting SNI extension with hostname: " +
                            this.hostname);
                    }
                    else {
                        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                            () -> "peerAddr is null, setting SNI extension " +
                            "with hostname: " + this.hostname);
                    }
                    this.ssl.useSNI((byte)0,
                        this.hostname.getBytes(StandardCharsets.UTF_8));

                } else {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "hostname and peerAddr are null, " +
                        "not setting SNI");
                }
            } else if (sniSet) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "SNI configured through SSLParameters " +
                    "or session resumption");
            } else {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "No SNI configured through SSLParameters " +
                    "or session resumption, not setting SNI");
            }
        }
    }

    /* Session tickets are enabled in different ways depending on the JDK
     * implementation we are running on. For Oracle/OpenJDK, the following
     * system properties enable session tickets and were added in JDK 13:
     *
     * -Djdk.tls.client.enableSessionTicketExtension=true
     * -Djdk.tls.server.enableSessionTicketExtension=true
     *
     *  wolfJSSE currently supports client-side session ticket support, but
     *  not yet enabling of server-side support.
     *
     *  On Android, some libraries/frameworks (ex: okhttp) expect to enable
     *  session tickets per SSLSocket by calling a custom SSLSocket extension
     *  method called SSLSocket.setUseSessionTickets().
     *
     *  Note that for session ticket support in wolfJSSE, underlying native
     *  wolfSSL must be compiled with session ticket support enabled. This
     *  is done via "--enable-session-ticket" or "-DHAVE_SESSION_TICKET".
     */
    private void setLocalSessionTicket() {
        if (this.clientMode) {

            boolean enableFlag = this.params.getUseSessionTickets();
            String enableProperty = System.getProperty(
                    "jdk.tls.client.enableSessionTicketExtension");

            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "SSLSocket.setUseSessionTickets() set to: " +
                String.valueOf(enableFlag));

            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "jdk.tls.client.enableSessionTicketExtension property: " +
                enableProperty);

            if ((enableFlag == true) ||
                ((enableProperty != null) &&
                 (enableProperty.equalsIgnoreCase("true")))) {

                /* enable client-side session ticket support */
                this.ssl.useSessionTicket();

                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "session tickets enabled for this session");

            } else {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "session tickets not enabled on this session");
            }
        }
    }

    /* Set the ALPN to be used for this session */
    private void setLocalAlpnProtocols() {

        /* ALPN protocol list could be stored in either of the following,
         * depending on what platform/JDK we are being used on:
         *     this.params.getAlpnProtos() or
         *     this.params.getApplicationProtocols()
         * For example, Conscrypt consumers on older Android versions with
         * JDK 7 will be in params.getAlpnProtos(). JDK versions > 8, with
         * support for params.getApplicationProtocols() will likely use that
         * instead. */

        int i;
        byte[] alpnProtos = this.params.getAlpnProtos();
        String[] applicationProtocols = this.params.getApplicationProtocols();

        if ((alpnProtos != null && alpnProtos.length > 0) &&
            (applicationProtocols != null && applicationProtocols.length > 0)) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "ALPN protocols found in both params.getAlpnProtos() " +
                "and params.getApplicationProtocols()");
        }

        /* try to set from byte[] first, then overwrite with String[] if
         * both have been set */
        if (alpnProtos != null && alpnProtos.length > 0) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "Setting ALPN protocols for WOLFSSL session from byte[" +
                alpnProtos.length + "]");
            this.ssl.useALPN(alpnProtos);
        }

        if (applicationProtocols != null && applicationProtocols.length > 0) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "Setting Application Protocols for WOLFSSL session " +
                "from String[]:");
            for (i = 0; i < applicationProtocols.length; i++) {
                final int idx = i;
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "\t" + idx + ": " + applicationProtocols[idx]);
            }

            /* fail on mismatch */
            this.ssl.useALPN(applicationProtocols,
                             WolfSSL.WOLFSSL_ALPN_FAILED_ON_MISMATCH);
        }

        if (alpnProtos == null && applicationProtocols == null) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "No ALPN protocols set, not setting for this " +
                "WOLFSSL session");
        }
    }

    private void setLocalSecureRenegotiation() {
        /* Enable secure renegotiation if native wolfSSL has been compiled
         * with HAVE_SECURE_RENEGOTIATION. Some JSSE consuming apps
         * expect that secure renegotiation will be supported. */
        int ret = this.ssl.useSecureRenegotiation();
        if (ret == WolfSSL.SSL_SUCCESS) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "enabled secure renegotiation support for session");
        }
        else if (ret == WolfSSL.NOT_COMPILED_IN) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "native secure renegotiation not compiled in");
        }
        else {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "error enabling secure renegotiation, ret = " + ret);
        }
    }

    private void setLocalSigAlgorithms() throws SSLException {

        String sigAlgos = null;
        String sigSchemes = null;
        String cleanSigList = null;
        String source = null;

        /* SSLParameters.setSignatureSchemes() (JDK 19, JDK-8280494),
         * accessed via reflection to retain Java 8 compatibility, takes
         * precedence over the System/Security property configuration when
         * set, matching SunJSSE. */
        String[] paramSchemes =
            WolfSSLParametersHelper.getSignatureSchemesFromParams(this.params);

        if (paramSchemes != null) {
            if (paramSchemes.length == 0) {
                /* An empty array means no signature schemes are allowed. Fail
                 * closed rather than silently falling back to defaults. */
                throw new SSLException(
                    "SSLParameters.setSignatureSchemes() set to an empty " +
                    "array, no signature schemes allowed");
            }
            sigSchemes = String.join(",", paramSchemes);
            source = "SSLParameters.setSignatureSchemes()";
        }
        else {
            if (this.clientMode) {
                /* Get restricted signature algorithms for ClientHello if
                 * set by user in "wolfjsse.enabledSignatureAlgorithms"
                 * Security property */
                sigAlgos = WolfSSLUtil.getSignatureAlgorithms();
            }
            sigSchemes = WolfSSLUtil.getSignatureSchemes(this.clientMode);

            if (sigAlgos != null && sigSchemes != null) {
                source = "\"wolfjsse.enabledSignatureAlgorithms\" and " +
                    "\"jdk.tls." + (this.clientMode ? "client" : "server") +
                    ".SignatureSchemes\" properties";
            }
            else if (sigAlgos != null) {
                source = "\"wolfjsse.enabledSignatureAlgorithms\" " +
                    "Security property";
            }
            else {
                source = "\"jdk.tls." +
                    (this.clientMode ? "client" : "server") +
                    ".SignatureSchemes\" System property";
            }
        }

        cleanSigList = WolfSSLUtil.formatSigSchemes(sigAlgos, sigSchemes);
        if (cleanSigList == null) {
            /* No signature scheme or algorithm restriction configured */
            return;
        }

        applyToSignatureAlgorithms(cleanSigList, source);
    }

    /**
     * Apply a colon-separated list of native-format signature algorithm
     * tokens to the native wolfSSL session, ignoring tokens not supported
     * by the native build.
     *
     * Matches the JDK signature-schemes contract. The JDK 19+
     * SSLParameters.setSignatureSchemes() javadoc states "Providers should
     * ignore unknown signature scheme names while establishing the
     * SSL/TLS/DTLS connections". Native wolfSSL_set1_sigalgs_list() is
     * all-or-nothing, one unsupported entry rejects an entire list, so
     * each token is probed individually first and unsupported tokens (ex:
     * ML-DSA names on a native parser that does not accept them yet, or
     * RSA schemes on a build without RSA) are skipped with an INFO log.
     * Every native call resets the previous sigalg configuration, which makes
     * sequential probing safe, the final call with the surviving tokens is the
     * one that takes effect. SSLException is thrown only when no usable tokens
     * remain, matching SunJSSE behavior when a restriction yields no supported
     * schemes.
     *
     * @param sigList colon-separated native-format signature algorithm
     *                token list (ex: "ECDSA+SHA256:ML-DSA-44")
     * @param source human-readable label used in log/error messages to
     *               identify which configuration produced the list
     *
     * @throws SSLException when no usable signature algorithms remain
     *         after filtering unsupported tokens
     */
    private void applyToSignatureAlgorithms(String sigList, String source)
        throws SSLException {

        List<String> applied = new ArrayList<String>();
        List<String> skipped = new ArrayList<String>();

        for (String tok : sigList.split(":")) {
            final String token = tok.trim();
            if (token.isEmpty()) {
                continue;
            }

            Boolean supported = sigAlgProbeCache.get(token);
            if (supported == null) {
                int ret = this.ssl.setSignatureAlgorithms(token);
                if (ret == WolfSSL.NOT_COMPILED_IN) {
                    /* Native sigalg list API not compiled in, nothing can
                     * be applied for any token. */
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "Unable to restrict signature algorithms, " +
                        "native support not compiled in.");
                    return;
                }
                supported = Boolean.valueOf(ret == WolfSSL.SSL_SUCCESS);
                sigAlgProbeCache.put(token, supported);
            }

            if (supported.booleanValue()) {
                applied.add(token);
            }
            else {
                skipped.add(token);
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "ignoring signature scheme \"" + token +
                    "\" in " + source + ", not supported by native wolfSSL");
            }
        }

        if (applied.isEmpty()) {
            /* Explicitly configured but no token is usable with this native
             * wolfSSL build. Fail rather than silently using native default
             * signature algorithms, matching SunJSSE behavior when a
             * restriction yields no supported schemes. */
            throw new SSLException(source + " contains no supported " +
                "signature schemes: " + sigList);
        }

        int ret = this.ssl.setSignatureAlgorithms(String.join(":", applied));
        if (ret != WolfSSL.SSL_SUCCESS) {
            /* Unexpected, every token was accepted individually. Possible
             * only if the combined list overflows the native maximum
             * (WOLFSSL_MAX_SIGALGO). */
            throw new SSLException("Error setting signature algorithms " +
                "from " + source + ", ret = " + ret + ", list: " + applied);
        }

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "restricted signature algorithms from " + source + ": " +
            applied + (skipped.isEmpty() ? "" : ", ignored: " + skipped));
    }

    /**
     * Apply TLS supported_groups (named groups) configuration to the native
     * session, selecting a single configuration source in order of precedence:
     *
     * 1. SSLParameters.setNamedGroups(), added in JDK 20 (JDK-8281236),
     *    accessed via reflection to retain Java 8 compatibility.
     * 2. jdk.tls.namedGroups System property.
     * 3. wolfjsse.enabledSupportedCurves Security property.
     *
     * Only the highest-precedence source that is set is applied. An explicit
     * SSLParameters value replaces property configuration rather than
     * accumulating with it, and the JDK System property overrides the wolfJSSE
     * Security property. All sources apply in both client and server mode,
     * matching SunJSSE behavior for jdk.tls.namedGroups on JDK 20+.
     */
    private void setLocalSupportedGroups() throws SSLException {

        String[] groups =
            WolfSSLParametersHelper.getNamedGroupsFromParams(this.params);
        if (groups != null) {
            applyToSupportedGroupsExtension(groups,
                "SSLParameters.setNamedGroups()");
            return;
        }

        groups = WolfSSLUtil.getJdkTlsNamedGroups();
        if (groups != null) {
            applyToSupportedGroupsExtension(groups,
                "jdk.tls.namedGroups System property");
            return;
        }

        groups = WolfSSLUtil.getSupportedCurves();
        if (groups != null) {
            applyToSupportedGroupsExtension(groups,
                "wolfjsse.enabledSupportedCurves Security property");
        }
    }

    /**
     * Apply a list of named-group tokens to the TLS supported_groups
     * extension on the native wolfSSL session.
     *
     * Matches the JDK named-groups contract. The JDK 20+
     * SSLParameters.setNamedGroups() javadoc states "Providers should ignore
     * unknown named group scheme names while establishing the SSL/TLS/DTLS
     * connections", and SunJSSE applies the same skip semantics to
     * jdk.tls.namedGroups. Unrecognized tokens, groups not supported by the
     * native wolfSSL build, and PQC groups on a session without (D)TLS 1.3
     * are all ignored with an INFO log. SSLException is thrown only when no
     * usable groups remain after filtering, matching SunJSSE behavior when
     * jdk.tls.namedGroups contains no supported named groups.
     *
     * @param groups list of named-group tokens to apply
     * @param source human-readable label used in log/error messages to
     *               identify which configuration produced the list
     *
     * @throws SSLException when no usable named groups remain after
     *         filtering unknown and unsupported tokens
     */
    private void applyToSupportedGroupsExtension(String[] groups,
        String source) throws SSLException {

        boolean tls13Enabled = isTLS13Enabled();
        List<String> applied = new ArrayList<String>(groups.length);
        List<String> skipped = new ArrayList<String>();
        int firstGroupId = WolfSSL.WOLFSSL_NAMED_GROUP_INVALID;
        String firstGroupName = null;

        for (String name : groups) {
            int id = WolfSSL.getNamedGroupFromString(name);
            if (id == WolfSSL.WOLFSSL_NAMED_GROUP_INVALID) {
                /* Ignore unknown tokens */
                skipped.add(name);
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "ignoring unrecognized named group \"" + name +
                    "\" in " + source);
                continue;
            }

            /* PQC (ML-KEM standalone and hybrid) groups are TLS 1.3 only.
             * Drop them when (D)TLS 1.3 is not an enabled protocol so they
             * are not offered in a TLS 1.2 ClientHello. */
            if (!tls13Enabled && WolfSSL.isPQCNamedGroup(id)) {
                skipped.add(name);
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "ignoring PQC named group \"" + name + "\" in " +
                    source + ", (D)TLS 1.3 not enabled");
                continue;
            }

            int ret = this.ssl.useSupportedCurves(new int[] { id });
            if (ret == WolfSSL.NOT_COMPILED_IN) {
                /* supported_groups extension not compiled into native
                 * wolfSSL, nothing can be applied for any group. */
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "Unable to set supported_groups, native " +
                    "support not compiled in.");
                return;
            }
            else if (ret != WolfSSL.SSL_SUCCESS) {
                /* Ignore groups this native wolfSSL build rejects */
                skipped.add(name);
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "ignoring named group \"" + name + "\" in " +
                    source + ", not supported by native wolfSSL build, " +
                    "ret = " + ret);
                continue;
            }

            if (applied.isEmpty()) {
                firstGroupId = id;
                firstGroupName = name;
            }
            applied.add(name);
        }

        if (applied.isEmpty()) {
            /* Named groups were explicitly configured but none are usable
             * for this session. Fail rather than silently falling back to
             * native defaults, matching SunJSSE which throws when
             * jdk.tls.namedGroups contains no supported named groups. */
            throw new SSLException(source + " contains no supported named " +
                "groups: " + Arrays.toString(groups));
        }

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "set TLS supported_groups from " + source + ": " + applied +
            (skipped.isEmpty() ? "" : ", ignored: " + skipped));

        /* On the client, pre-generate a TLS 1.3 key share for the user's
         * most-preferred (first) usable group. When no key share has been
         * generated up front, native wolfSSL sends a key share for its own
         * build-default group, which may not match the configured preference
         * order (groups are applied here one at a time with
         * wolfSSL_UseSupportedCurve(), which does not populate native's group
         * ranking). Pre-generating makes the ClientHello key share follow the
         * configured order, avoiding a HelloRetryRequest round trip when the
         * server honors client preference. Servers do not pre-generate key
         * shares: native wolfSSL_UseKeyShare() is a no-op for PQC groups on
         * the server side, which encapsulates against the client public key
         * instead of generating its own keypair. */
        if (this.clientMode && tls13Enabled) {
            int ksRet = this.ssl.useKeyShare(firstGroupId);
            final String name = firstGroupName;
            if (ksRet == WolfSSL.SSL_SUCCESS) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "pre-generated TLS 1.3 key share for group: " + name);
            }
            else if (ksRet != WolfSSL.NOT_COMPILED_IN) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "failed to pre-generate key share for group " + name +
                    ", ret = " + ksRet);
            }
        }
    }

    /**
     * Returns true if TLS 1.3 or DTLS 1.3 is part of the effective enabled
     * protocols list for this session, as computed by
     * applyConfiguredCipherProtocolSettings() earlier in the same
     * setLocalParams() pass (jdk.tls.disabledAlgorithms sanitization plus
     * cipher-suite-based protocol filtering). Used to decide whether PQC
     * named groups are compatible with the active session.
     */
    private boolean isTLS13Enabled() {

        String[] enabled = this.effectiveProtocols;

        if (enabled == null || enabled.length == 0) {
            /* Effective protocol list not computed or empty, defer to
             * native wolfSSL TLS 1.3 availability */
            return WolfSSL.TLSv13Enabled();
        }

        for (String p : enabled) {
            if ("TLSv1.3".equals(p) || "DTLSv1.3".equals(p)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns true if a protocol below (D)TLS 1.3, which derives a master
     * secret, is part of the effective enabled protocols list for this
     * session and compiled into native wolfSSL.
     */
    private boolean isPreTLS13Enabled() {

        String[] enabled = this.effectiveProtocols;
        WolfSSL.TLS_VERSION ctxVersion = this.authStore.getProtocolVersion();

        /* A (D)TLS 1.3-only context can never negotiate lower */
        if (ctxVersion == WolfSSL.TLS_VERSION.TLSv1_3 ||
            ctxVersion == WolfSSL.TLS_VERSION.DTLSv1_3) {
            return false;
        }

        if (!WolfSSL.TLSv12Enabled() && !WolfSSL.TLSv11Enabled() &&
            !WolfSSL.TLSv1Enabled()) {
            return false;
        }

        if (enabled == null || enabled.length == 0) {
            /* Effective protocol list not computed or empty, assume a
             * protocol below TLS 1.3 can be negotiated */
            return true;
        }

        for (String p : enabled) {
            if (!"TLSv1.3".equals(p) && !"DTLSv1.3".equals(p)) {
                return true;
            }
        }

        return false;
    }

    private void setLocalMaximumPacketSize() {
        /* Set maximum packet size, currently only makes a differnce if
         * DTLS is enabled and used. Calling application will set this via
         * SSLParameters.setMaximumPacketSize(). */
        int ret;
        int maxPacketSize = this.params.getMaximumPacketSize();
        if (maxPacketSize != 0) {
            /* Zero size means use implicit sizing logic of implementation,
             * take no special action here if 0. */
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "Maximum packet size found in SSLParameters: " +
                maxPacketSize);

            ret = this.ssl.dtlsSetMTU(maxPacketSize);
            if (ret == WolfSSL.SSL_SUCCESS) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "set maximum packet size (DTLS MTU): " +
                    maxPacketSize);
            }
            else if (ret == WolfSSL.NOT_COMPILED_IN) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "DTLS or MTU not compiled in, skipping setting " +
                    "max packet size");
            }
            else {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "error setting DTLS MTU, ret = " + ret);
            }
        }
    }

    /**
     * Set TLS Extended Master Secret behavior.
     *
     * Native wolfSSL enables TLS Extended Master Secret by default.
     * jdk.tls.useExtendedMasterSecret=false disables it.
     * jdk.tls.allowLegacyMasterSecret=false requires it, and is ignored
     * when EMS is disabled.
     */
    private void setLocalExtendedMasterSecret() throws SSLException {

        int ret;
        boolean useEMS = WolfSSLUtil.useExtendedMasterSecret();
        boolean allowLegacy = WolfSSLUtil.allowLegacyMasterSecret();

        if (!useEMS) {
            ret = this.ssl.disableExtendedMasterSecret();
            if (ret == WolfSSL.SSL_SUCCESS) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "TLS Extended Master Secret disabled due to " +
                    "jdk.tls.useExtendedMasterSecret System property");
            }
            else {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "Failed to disable TLS Extended Master Secret, " +
                    "ret = " + ret);
            }
            if (!allowLegacy) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "Ignoring jdk.tls.allowLegacyMasterSecret=false, " +
                    "TLS Extended Master Secret is disabled");
            }
        }
        else if (!allowLegacy) {
            /* Fail closed: do not fall back to a legacy master secret */
            ret = this.ssl.requireExtendedMasterSecret();
            if (ret == WolfSSL.SSL_SUCCESS) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "TLS Extended Master Secret required due to " +
                    "jdk.tls.allowLegacyMasterSecret System property");
            }
            else if (isPreTLS13Enabled()) {
                throw new SSLException("Unable to require TLS Extended " +
                    "Master Secret (jdk.tls.allowLegacyMasterSecret=false), " +
                    "ret = " + ret);
            }
            else {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "Unable to require TLS Extended Master Secret " +
                    "(ret = " + ret + "), not needed since only (D)TLS 1.3 " +
                    "is enabled");
            }
        }
        else {
            if (WolfSSL.isEnabledTLSExtendedMasterSecret() == 1) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "using TLS Extended Master Secret");
            }
            else {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "not using TLS Extended Master Secret, " +
                    "not compiled in");
            }
        }
    }

    private void setLocalPskSettings() throws SSLException {

        WolfSSLPskClientCallback clientCb = this.params.getPskClientCb();
        WolfSSLPskServerCallback serverCb = this.params.getPskServerCb();
        String identityHint = this.params.getPskIdentityHint();
        boolean keepArr = this.params.getKeepArrays();

        try {
            if (clientCb != null) {
                if (this.clientMode) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "setting PSK client callback " +
                              "from WolfSSLParameters");
                    this.ssl.setPskClientCb(clientCb);
                } else {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "ignoring PSK client callback " +
                              "in server mode");
                }
            }

            if (serverCb != null) {
                if (!this.clientMode) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "setting PSK server callback " +
                              "from WolfSSLParameters");
                    this.ssl.setPskServerCb(serverCb);
                } else {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "ignoring PSK server callback " +
                              "in client mode");
                }
            }

            if (identityHint != null) {
                if (!this.clientMode) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "setting PSK identity hint " +
                              "from WolfSSLParameters");
                    int ret = this.ssl.usePskIdentityHint(identityHint);
                    if (ret != WolfSSL.SSL_SUCCESS) {
                        throw new SSLException(
                            "Error setting PSK identity hint, ret = " + ret);
                    }
                } else {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "ignoring PSK identity hint in client mode");
                }
            }

            if (keepArr) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "enabling keepArrays from WolfSSLParameters");
                this.ssl.keepArrays();
            }

        } catch (IllegalStateException | WolfSSLJNIException e) {
            SSLException sslEx = new SSLException(
                "Error setting PSK parameters: " + e.getMessage());
            sslEx.initCause(e);
            throw sslEx;
        }
    }

    private void setLocalParams(SSLSocket socket, SSLEngine engine)
        throws SSLException {
        applyConfiguredCipherProtocolSettings();
        this.setLocalAuth(socket, engine);
        this.setLocalServerNames(engine);
        this.setLocalSessionTicket();
        this.setLocalAlpnProtocols();
        this.setLocalSecureRenegotiation();
        this.setLocalSigAlgorithms();
        this.setLocalSupportedGroups();
        this.setLocalMaximumPacketSize();
        this.setLocalExtendedMasterSecret();
        this.setLocalPskSettings();
    }

    /**
     * Sets all parameters from WolfSSLParameters into native WOLFSSL object
     * and creates session. Accepts reference to SSLSocket which is calling
     * this, to be used in ExtendedX509TrustManager hostname verification
     * during handshake.
     *
     * This should be called before doHandshake()
     *
     * @param socket SSLSocket from which this method is being called.
     *
     * @throws SSLException if setUseClientMode() has not been called or
     *                      on native socket error
     * @throws SSLHandshakeException session creation is not allowed
     *
     */
    protected synchronized void initHandshake(SSLSocket socket)
        throws SSLException {

        initHandshakeInternal(socket, null);
    }

    /**
     * Sets all parameters from WolfSSLParameters into native WOLFSSL object
     * and creates session. Accepts reference to SSLEngine which is calling
     * this, to be used in ExtendedX509TrustManager hostname verification
     * during handshake.
     *
     * This should be called before doHandshake()
     *
     * @param engine SSLEngine from which this method is being called.
     *
     * @throws SSLException if setUseClientMode() has not been called or
     *                      on native socket error
     * @throws SSLHandshakeException session creation is not allowed
     *
     */
    protected synchronized void initHandshake(SSLEngine engine)
        throws SSLException {

        initHandshakeInternal(null, engine);
    }

    /**
     * Private internal method called by initHandshake() variants which
     * accept either SSLSocket or SSLEngine.
     *
     * Only one or the other between SSLSocket or SSLEngien should be provided
     * at one time, not both. The other should be set to null.
     *
     * @param socket SSLSocket from which this method is being called.
     * @param engine SSLEngine from which this method is being called.
     * @throws SSLHandshakeException session creation is not allowed
     *
     */
    private void initHandshakeInternal(SSLSocket socket, SSLEngine engine)
        throws SSLException {

        String sessCacheHostname = this.hostname;
        List<SNIServerName> cachedSniNames = null;

        if (!modeSet) {
            throw new SSLException("setUseClientMode has not been called");
        }

        /* Handshake is starting, no more client/server mode changes */
        this.handshakeStarted = true;

        /* Set side, native may not allow client to server switch */
        if (this.clientMode) {
            this.ssl.setConnectState();
        }
        else {
            this.ssl.setAcceptState();
        }

        /* If InetAddress was used to create SSLSocket, use IP address for
         * session resumption to avoid DNS lookup with
         * InetAddress.getHostName(). Can cause performance issues if DNS server
         * is not available and timeout is long. */
        if (sessCacheHostname == null && this.peerAddr != null) {
            sessCacheHostname = this.peerAddr.getHostAddress();
        }

        if (this.session != null) {
            List<SNIServerName> existingNames =
                this.session.getSNIServerNames();
            if (existingNames != null && !existingNames.isEmpty()) {
                cachedSniNames = new ArrayList<SNIServerName>(existingNames);
            }
        }

        /* create non null session */
        this.session = this.authStore.getSession(ssl, this.port,
            sessCacheHostname, this.clientMode, getCiphers(), getProtocols());

        if (this.session != null) {
            /* Give the session its own copy of this connection alias. */
            this.session.setLocalCertAlias(this.localCertAlias);

            if (this.clientMode) {
                this.session.setSessionContext(authStore.getClientContext());
                this.session.setSide(WolfSSL.WOLFSSL_CLIENT_END);
            }
            else {
                this.session.setSessionContext(authStore.getServerContext());
                this.session.setSide(WolfSSL.WOLFSSL_SERVER_END);
                if (cachedSniNames != null && !cachedSniNames.isEmpty()) {
                    this.session.setSNIServerNames(cachedSniNames);
                }
                /* Track client auth state for getPeerCertificates() */
                boolean clientAuthRequested =
                    this.params.getNeedClientAuth() ||
                    this.params.getWantClientAuth();
                this.session.setClientAuthRequested(clientAuthRequested);
            }

            if (this.sessionCreation == false && !this.session.isFromTable) {
                /* new handshakes can not be made in this case. */
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "session creation not allowed");

                /* TODO: SunJSSE sends a Handshake Failure alert instead here.
                 * SSLEngine can not deliver alerts from here, since wrap()
                 * throws this same exception on every call. Buffered alerts
                 * would also keep isOutboundDone() false. */
                if (engine == null) {
                    cancelHandshake();
                }

                throw new SSLHandshakeException("Session creation not allowed");
            }
        }

        this.setLocalParams(socket, engine);
    }

    /**
     * Shut down a connection whose handshake has not finished, making sure
     * close_notify is sent, so peer is not left waiting on a response.
     *
     * Native wolfSSL releases after 5.9.2 do not send close_notify from
     * shutdownSSL() while a handshake is still in progress. If shutdownSSL()
     * did not send it for that reason, cancel the handshake with
     * sendUserCanceled() instead, which sends a user_canceled alert followed
     * by close_notify. Older native wolfSSL sends close_notify from
     * shutdownSSL(), so nothing else is sent.
     *
     * @param ssl WolfSSLSession to shut down
     *
     * @return return value of shutdownSSL(), or of sendUserCanceled() if
     *         called
     * @throws SocketException if shutdownSSL() encounters a socket error
     * @throws SocketTimeoutException if shutdownSSL() times out
     */
    protected static int shutdownBeforeHandshakeDone(WolfSSLSession ssl)
        throws SocketException, SocketTimeoutException {

        int ret = ssl.shutdownSSL();
        int err = ssl.getError(ret);

        /* Handshake still in progress, not failed, and no close_notify
         * sent by shutdownSSL() */
        if (((ssl.getShutdown() & WolfSSL.SSL_SENT_SHUTDOWN) == 0) &&
            (err == WolfSSL.SSL_ERROR_NONE ||
             err == WolfSSL.SSL_ERROR_WANT_READ ||
             err == WolfSSL.SSL_ERROR_WANT_WRITE)) {
            int cancelRet = ssl.sendUserCanceled();
            if (cancelRet == WolfSSL.NOT_COMPILED_IN) {
                /* Native wolfSSL older than 5.7.2, keep shutdownSSL() ret */
                return ret;
            }
            ret = cancelRet;

            /* Finish sending a buffered close_notify. If user_canceled is
             * still buffered instead, calling this again finishes, which
             * SSLEngine does on the next wrap(). SSLSocket calls this
             * before any handshake data is sent. */
            if ((ssl.getError(ret) == WolfSSL.SSL_ERROR_WANT_WRITE) &&
                ((ssl.getShutdown() & WolfSSL.SSL_SENT_SHUTDOWN) != 0)) {
                ret = ssl.shutdownSSL();
            }
        }

        return ret;
    }

    /**
     * Cancel a handshake that has not finished, letting the peer know so it
     * is not left waiting on a response.
     *
     * @throws SSLException if shutting down hits a socket error or times out
     */
    private void cancelHandshake() throws SSLException {

        final int ret;

        try {
            ret = shutdownBeforeHandshakeDone(this.ssl);
        } catch (SocketException | SocketTimeoutException e) {
            throw new SSLException(e);
        }

        WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
            () -> "cancelled handshake, shutdown ret: " + ret);
    }

    /**
     * Start or continue handshake
     *
     * Callers should not loop on WANT_READ/WRITE when used with SSLEngine.
     *
     * @param isSSLEngine specifies if this is being called by an SSLEngine
     *                    or not.
     * @param timeout socket timeout (milliseconds) for connect(), or 0 for
     *                infinite/no timeout.
     * @return WolfSSL.SSL_SUCCESS on success or either WolfSSL.SSL_FAILURE
     *         or WolfSSL.SSL_HANDSHAKE_FAILURE on error
     *
     * @throws SSLException if setUseClientMode() has not been called or
     *                      on native socket error
     * @throws SocketTimeoutException if socket timed out
     *
     * @throws WolfSSLException if it fails to check the DH key size after
     *         the handshake.
     */
    protected synchronized int doHandshake(int isSSLEngine, int timeout)
        throws SSLException, SocketTimeoutException, WolfSSLException {

        int ret, err;
        byte[] serverId = null;
        String hostAddress = null;
        String sessCacheHostname = this.hostname;

        if (!modeSet) {
            throw new SSLException("setUseClientMode has not been called");
        }

        if (this.sessionCreation == false && !this.session.isFromTable) {
            /* new handshakes can not be made in this case. */
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "session creation not allowed");

            /* TODO: SunJSSE sends a Handshake Failure alert instead here */
            cancelHandshake();

            return WolfSSL.SSL_HANDSHAKE_FAILURE;
        }

        if ((this.session == null) || !this.session.isValid()) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "session is marked as invalid, try creating a " +
                "new session");
            if (this.sessionCreation == false) {
                /* new handshakes can not be made in this case. */
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "session creation not allowed");

                cancelHandshake();

                return WolfSSL.SSL_HANDSHAKE_FAILURE;
            }

            if (sessCacheHostname == null && this.peerAddr != null) {
                sessCacheHostname = this.peerAddr.getHostAddress();
            }

            this.session = this.authStore.getSession(ssl, this.clientMode,
                sessCacheHostname, this.port);
            if (this.session != null) {
                this.session.setLocalCertAlias(this.localCertAlias);
            }
        }

        if (this.clientMode) {
            /* Associate host:port as serverID for client session cache,
             * helps native wolfSSL for TLS 1.3 sessions with no session ID.
             * If host is null and Socket was created with InetAddress only,
             * try to use IP address:port instead. If both are null, skip
             * setting serverID. Setting newSession to 1 for setServerID since
             * we are controlling get/set session from Java */
            if (this.port >= 0 && hostname != null) {
                serverId = this.hostname.concat(Integer.toString(this.port))
                    .getBytes(StandardCharsets.UTF_8);
            }
            else if (this.port >= 0 && peerAddr != null) {
                hostAddress = this.peerAddr.getHostAddress();
                if (hostAddress != null) {
                    serverId = hostAddress.concat(Integer.toString(this.port))
                        .getBytes(StandardCharsets.UTF_8);
                }
            }
            if (serverId == null) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "null serverId when trying to generate, not setting");
            } else {
                ret = this.ssl.setServerID(serverId, 1);
                if (ret != WolfSSL.SSL_SUCCESS) {
                    return WolfSSL.SSL_HANDSHAKE_FAILURE;
                }
            }
        }

        do {
            /* call connect() or accept() to do handshake, looping on
             * WANT_READ/WANT_WRITE errors in case underlying Socket is
             * non-blocking */
            try {
                if (this.clientMode) {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "calling native wolfSSL_connect()");
                    /* may throw SocketTimeoutException on socket timeout */
                    ret = this.ssl.connect(timeout);

                    checkKeySize(ssl, this.clientMode);
                } else {
                    WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                        () -> "calling native wolfSSL_accept()");
                    ret = this.ssl.accept(timeout);

                    checkKeySize(ssl, this.clientMode);
                }
                err = ssl.getError(ret);

            } catch (SocketException e) {
                /* SocketException may be thrown if native socket
                 * select/poll() fails. Propogate errno back inside new
                 * SSLException. */
                throw new SSLException(e);
            }

        } while (ret != WolfSSL.SSL_SUCCESS && isSSLEngine == 0 &&
                 (err == WolfSSL.SSL_ERROR_WANT_READ ||
                  err == WolfSSL.SSL_ERROR_WANT_WRITE));

        /* Update cached values in WolfSSLImplementSSLSession from
         * WolfSSLSession, in case that goes out of scope and is garbage
         * collected (ex: protocol version). */
        this.session.updateStoredSessionValues();

        if (!this.clientMode && !matchSNI()) {
            throw new SSLHandshakeException("Unrecognized Server Name");
        }

        return ret;
    }

    /**
     * Verify the Diffie-Hellman group negotiated during the handshake is at
     * least the minimum size configured in jdk.tls.disabledAlgorithms.
     */
    private void checkKeySize(WolfSSLSession ssl, boolean clientMode)
        throws SSLException, WolfSSLException {

        /* Skip unless a DHE group was negotiated. getDhKeySize() returns 0
         * for a non-DHE handshake and a negative code when DH is not compiled
         * into native wolfSSL, neither of which needs checking. */
        int dhKeySize = ssl.getDhKeySize();
        if (dhKeySize <= 0) {
            return;
        }

        try {
            int minDHKeySize =
                WolfSSLUtil.getDisabledAlgorithmsKeySizeLimit("DH");

            /* A minimum of 0 means no limit is configured */
            if (dhKeySize < minDHKeySize) {
                if (clientMode) {
                    throw new SSLHandshakeException(
                        "DH ServerKeyExchange does not comply to " +
                        "algorithm constraints");
                } else {
                    throw new SSLHandshakeException(
                        "Received fatal alert: insufficient_security");
                }
            }
        } catch (WolfSSLException e) {
            throw new WolfSSLException(
                "Failed to check DH key size constraints: ", e);
        }
    }

    /**
     * Validates Server Name Indication (SNI) match between client request and
     * server matchers.
     *
     * This helper method is used only on the server side during the TLS
     * handshake to check if there is a server name in the list of requested
     * server names that matches the SNI matcher parameter. The check will be
     * ignored (return true) if no requested server name were sent by client
     * or if the SNI matcher parameter has not been set.
     *
     * Triggers an SSLHandshakeException on server side during handshake when
     * false.
     *
     * @return true on success or false if no match was found
     */
    protected synchronized boolean matchSNI(){
        Collection<SNIMatcher> matchers = this.params.getSNIMatchers();
        if (matchers != null && !matchers.isEmpty()) {
            /* Match a server name to SNI requested by Client */
            List <SNIServerName> serverNames =
                this.session.getRequestedServerNames();
            if (serverNames != null && !serverNames.isEmpty()) {
                for (SNIServerName serverName : serverNames) {
                    if (serverName.getType() == WolfSSL.WOLFSSL_SNI_HOST_NAME) {
                        /* If the SNI is of type WOLFSSL_SNI_HOST_NAME, compare
                         * the name to matchers list */
                        for (SNIMatcher matcher : matchers) {
                            if (matcher.matches(serverName)) {
                                /* If a match is found, accept the server name
                                 * and return true value, break from loop */
                                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                                    () -> "Accepted SNI: " + serverName);
                                    return true;
                            }
                        }
                    }
                }
            } else {
                /* If server names are null or empty, ignore server name
                 * indication */
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "No server names found, ignoring SNI");
                return true;
            }
        } else {
            /* If matchers are null or empty, ignore server name indication */
            WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                () -> "No SNIMatchers set");
            return true;
        }
        return false;
    }

    /**
     * Unset the native verify callback and reset internal verify
     * callback state.
     *
     * This helper method is called by SSLEngine to reset the native
     * wolfSSL verify callback back to null. Since a pointer to that verify
     * callback is stored as a global JNI variable, it can prevent garbage
     * collection from being done. This helper can be called when an SSLEngine
     * or SSLSocket is closed/done to reset the verify callback.
     *
     * The verify callback will be set again if needed when
     * initHandshake() is called.
     */
    protected synchronized void unsetVerifyCallback() {
        /* Set native callback to null, releases JNI global and allows for
         * garbage collection if needed */
        if (this.ssl != null) {
            this.ssl.setVerify(this.verifyMask, null);
        }

        /* Reset internal state of WolfSSLInternalVerifyCallback, removes
         * references to SSLSocket/SSLEngine to allow garbage collection if
         * needed */
        if (this.wicb != null) {
            this.wicb.clearInternalVars();
            this.wicb = null;
        }
    }

    /**
     * Saves session on connection close for resumption
     *
     * @return WolfSSL.SSL_SUCCESS if session was saved into cache, otherwise
     *         WolfSSL.SSL_FAILURE
     */
    protected synchronized int saveSession() {
        if (this.session != null && this.session.isValid()) {
            /* Update values from WOLFSSL which are stored in
             * WolfSSLImplementSSLSession (ex: protocol) */
            this.session.updateStoredSessionValues();

            if (this.clientMode) {
                /* Only need to set resume on client side, server-side
                 * maintains session cache at native level. */
                this.session.setResume();
            }
            if (WolfSSLUtil.sessionCacheDisabled()) {
                WolfSSLDebug.log(getClass(), WolfSSLDebug.INFO,
                    () -> "not storing session in cache, cache has " +
                    "been disabled");
            } else {
                return this.authStore.addSession(this.session);
            }
        }

        return WolfSSL.SSL_FAILURE;
    }

    /**
     * Clear internal state of this WolfSSLEngineHelper.
     */
    protected synchronized void clearObjectState() {
        this.ssl = null;
        this.session = null;
        this.params = null;
        this.authStore = null;
    }

    @SuppressWarnings({"deprecation", "removal"})
    @Override
    protected synchronized void finalize() throws Throwable {

        /* Reset this.ssl to null, but don't explicitly free. This object
         * may be used by wrapper object to WolfSSLEngineHelper and should
         * be freed there */
        this.ssl = null;
        this.wicb = null;

        this.session = null;
        this.params = null;
        this.authStore = null;
        super.finalize();
    }
}
