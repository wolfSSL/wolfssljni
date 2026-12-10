/* WolfSSLX509StoreCtxjava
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

/**
 * WolfSSLX509StoreCtx class
 *
 * @author wolfSSL Inc.
 */
public class WolfSSLX509StoreCtx {

    private boolean active = false;
    private long ctxPtr = 0;

    /* lock around active state */
    private final Object stateLock = new Object();

    /* lock around native WOLFSSL_X509_STORE_CTX pointer use */
    private final Object ctxLock = new Object();

    static native byte[][] X509_STORE_CTX_getDerCerts(long ctxPtr);
    static native int X509_STORE_CTX_getErrorDepth(long ctxPtr);

    /**
     * Create new WolfSSLX509StoreCtx object
     *
     * @param ctxPtr native pointer to WOLFSSL_X509_STORE structure
     *
     * @throws WolfSSLException if ctxPtr is 0
     */
    public WolfSSLX509StoreCtx(long ctxPtr) throws WolfSSLException {

        WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
            WolfSSLDebug.INFO, ctxPtr,
            () -> "creating new WolfSSLX509StoreCtx");

        if (ctxPtr == 0) {
            throw new WolfSSLException(
                "Failed to create WolfSSLX509StoreCtx, input ptr was null");
        }
        this.active = true;
        this.ctxPtr = ctxPtr;
    }

    /**
     * Verifies that the current WolfSSLX509StoreCtx object is active.
     *
     * @throws IllegalStateException if object has been freed
     */
    private synchronized void confirmObjectIsActive()
        throws IllegalStateException {

        synchronized (stateLock) {
            if (this.active == false) {
                throw new IllegalStateException(
                    "WolfSSLX509StoreCtx object has been freed");
            }
        }
    }

    /**
     * Get certificates in WOLFSSL_X509_STORE_CTX as an array of
     * WolfSSLCertificate objects.
     *
     * The certificate chain is returned in order of peer to root, with peer
     * first, then any intermediates, then root last (if present).
     *
     * @return array of certificates
     * @throws WolfSSLException on error
     * @throws IllegalStateException if object has been freed
     */
    public WolfSSLCertificate[] getCerts()
        throws WolfSSLException, IllegalStateException {

        WolfSSLCertificate[] certs = null;

        confirmObjectIsActive();

        synchronized (ctxLock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.ctxPtr, () -> "entering getCerts()");

            byte[][] derCerts = X509_STORE_CTX_getDerCerts(this.ctxPtr);

            if (derCerts != null) {
                certs = new WolfSSLCertificate[derCerts.length];

                for (int i = 0; i < derCerts.length; i++) {
                    byte[] derCert = derCerts[i];
                    certs[i] = new WolfSSLCertificate(derCert);
                }
            }
        }

        return certs;
    }

    /**
     * Get the chain depth of the certificate passed to the verify callback.
     *
     * Native wolfSSL calls back for the peer certificate last, at depth 0.
     *
     * @return chain depth, or WolfSSL.NOT_COMPILED_IN if native wolfSSL may
     *         skip the callback at depth 0
     * @throws IllegalStateException if object has been freed
     */
    public int getErrorDepth() throws IllegalStateException {

        confirmObjectIsActive();

        synchronized (ctxLock) {
            WolfSSLDebug.log(getClass(), WolfSSLDebug.Component.JNI,
                WolfSSLDebug.INFO, this.ctxPtr,
                () -> "entering getErrorDepth()");

            return X509_STORE_CTX_getErrorDepth(this.ctxPtr);
        }
    }
}

