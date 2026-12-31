/* com_wolfssl_WolfSSL.c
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

#include <stdio.h>
#include <stdint.h>
#ifdef WOLFSSL_USER_SETTINGS
    #include <wolfssl/wolfcrypt/settings.h>
#else
    #include <wolfssl/options.h>
#endif
#include <wolfssl/ssl.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/logging.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/memory.h>
#ifdef HAVE_FIPS
    #include <wolfssl/wolfcrypt/fips_test.h>
#endif
#ifndef USE_WINDOWS_API
    #include <sys/errno.h>
#endif

#include "com_wolfssl_globals.h"
#include "com_wolfssl_WolfSSL.h"

#ifdef _MSC_VER
    /* 4996 warning to use MS extensions e.g., strncat_s instead of XSTRNCAT */
    #pragma warning(disable: 4996)
#endif

/* global JavaVM reference for JNIEnv lookup */
JavaVM*  g_vm;

/* global object refs for logging callbacks */
static jobject g_loggingCbIfaceObj;

/* Serializes g_loggingCbIfaceObj reads/updates between NativeLoggingCallback
 * and cleanup()/setLoggingCb(). Init in JNI_OnLoad, freed JNI_OnUnload. */
static wolfSSL_Mutex g_loggingCbMutex;
static int g_loggingCbMutexInit = 0;

/* Tracks one-time native registration of NativeLoggingCallback and its return
 * value. We do not deregister during normal operation: wolfssl_log reads
 * LogFunction without a lock, so clearing it while another thread logs would
 * crash. JNI_OnUnload deregisters it when the class loader that loaded this
 * library is garbage collected.
 * Guarded by g_loggingCbMutex. */
static int g_loggingCbNativeReg = 0;
static int g_loggingCbNativeRet = 0;

static int NativeLoggingCbMutexInit(void)
{
    if (g_loggingCbMutexInit) {
        return 0;
    }

    if (wc_InitMutex(&g_loggingCbMutex) != 0) {
        return -1;
    }

    g_loggingCbMutexInit = 1;

    return 0;
}

static void NativeLoggingCbMutexFree(void)
{
    if (g_loggingCbMutexInit) {
        wc_FreeMutex(&g_loggingCbMutex);
        g_loggingCbMutexInit = 0;
    }
}

static int NativeLoggingCbLock(void)
{
    int rc;

    if (!g_loggingCbMutexInit) {
        return 0;
    }

    rc = wc_LockMutex(&g_loggingCbMutex);
    if (rc != 0) {
        WOLFSSL_MSG("Failed to lock logging callback mutex");
    }

    return rc;
}

static int NativeLoggingCbUnlock(void)
{
    int rc;

    if (!g_loggingCbMutexInit) {
        return 0;
    }

    rc = wc_UnLockMutex(&g_loggingCbMutex);
    if (rc != 0) {
        WOLFSSL_MSG("Failed to unlock logging callback mutex");
    }

    return rc;
}

/* global method IDs we can cache for performance */
jmethodID g_sslIORecvMethodId = NULL;
jmethodID g_sslIORecvMethodId_BB = NULL;
jmethodID g_sslIOSendMethodId = NULL;
jmethodID g_sslIOSendMethodId_BB = NULL;
jmethodID g_isArrayIORecvCallbackSet = NULL;
jmethodID g_isArrayIOSendCallbackSet = NULL;
jmethodID g_isByteBufferIORecvCallbackSet = NULL;
jmethodID g_isByteBufferIOSendCallbackSet = NULL;
jmethodID g_bufferPositionMethodId = NULL;
jmethodID g_bufferLimitMethodId = NULL;
jmethodID g_bufferHasArrayMethodId = NULL;
jmethodID g_bufferArrayMethodId = NULL;
jmethodID g_bufferArrayOffsetMethodId = NULL;
jmethodID g_bufferSetPositionMethodId = NULL;
jmethodID g_verifyCallbackMethodId = NULL;

/* WOLFSSL_CTX ex_data slot for per-context verify callback jobject.
 * -1 means not allocated. Populated in Java_com_wolfssl_WolfSSL_init(). */
int g_verifyCbCtxExDataIdx = -1;

#ifdef HAVE_FIPS
/* global object ref for FIPS error callback */
static jobject g_fipsCbIfaceObj;

/* Serializes g_fipsCbIfaceObj reads/updates between NativeFIPSErrorCallback
 * and cleanup()/setFIPSCb(). Init in JNI_OnLoad, freed JNI_OnUnload. */
static wolfSSL_Mutex g_fipsCbMutex;
static int g_fipsCbMutexInit = 0;

static int NativeFipsCbMutexInit(void)
{
    if (g_fipsCbMutexInit) {
        return 0;
    }

    if (wc_InitMutex(&g_fipsCbMutex) != 0) {
        return -1;
    }

    g_fipsCbMutexInit = 1;

    return 0;
}

static void NativeFipsCbMutexFree(void)
{
    if (g_fipsCbMutexInit) {
        wc_FreeMutex(&g_fipsCbMutex);
        g_fipsCbMutexInit = 0;
    }
}

static int NativeFipsCbLock(void)
{
    int rc;

    if (!g_fipsCbMutexInit) {
        return 0;
    }

    rc = wc_LockMutex(&g_fipsCbMutex);
    if (rc != 0) {
        WOLFSSL_MSG("Failed to lock FIPS callback mutex");
    }

    return rc;
}

static int NativeFipsCbUnlock(void)
{
    int rc;

    if (!g_fipsCbMutexInit) {
        return 0;
    }

    rc = wc_UnLockMutex(&g_fipsCbMutex);
    if (rc != 0) {
        WOLFSSL_MSG("Failed to unlock FIPS callback mutex");
    }

    return rc;
}
#endif

/* custom native fn prototypes */
void NativeLoggingCallback(const int logLevel, const char *const logMessage);

/* Called when native library is loaded.
 * We also cache global jmethodIDs here for performance. */
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved)
{
    JNIEnv* env = NULL;
    jclass sslClass = NULL;
    jclass byteBufferClass = NULL;
    jclass verifyClass = NULL;
    (void)reserved;

    /* store JavaVM */
    g_vm = vm;

    /* get JNIEnv from JavaVM */
    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        printf("Unable to get JNIEnv from JavaVM in JNI_OnLoad()\n");
        return JNI_ERR;
    }

    /* Cache the method ID for IO send and recv callbacks */
    sslClass = (*env)->FindClass(env, "com/wolfssl/WolfSSLSession");
    if (sslClass == NULL) {
        return JNI_ERR;
    }

    g_sslIORecvMethodId = (*env)->GetMethodID(env, sslClass,
        "internalIOSSLRecvCallback",
        "(Lcom/wolfssl/WolfSSLSession;[BI)I");
    if (g_sslIORecvMethodId == NULL) {
        return JNI_ERR;
    }

    g_sslIORecvMethodId_BB = (*env)->GetMethodID(env, sslClass,
        "internalIOSSLRecvCallback",
        "(Lcom/wolfssl/WolfSSLSession;Ljava/nio/ByteBuffer;I)I");
    if (g_sslIORecvMethodId_BB == NULL) {
        return JNI_ERR;
    }

    g_sslIOSendMethodId = (*env)->GetMethodID(env, sslClass,
        "internalIOSSLSendCallback",
        "(Lcom/wolfssl/WolfSSLSession;[BI)I");
    if (g_sslIOSendMethodId == NULL) {
        return JNI_ERR;
    }

    g_sslIOSendMethodId_BB = (*env)->GetMethodID(env, sslClass,
        "internalIOSSLSendCallback",
        "(Lcom/wolfssl/WolfSSLSession;Ljava/nio/ByteBuffer;I)I");
    if (g_sslIOSendMethodId_BB == NULL) {
        return JNI_ERR;
    }

    g_isArrayIORecvCallbackSet = (*env)->GetMethodID(env, sslClass,
        "isArrayIORecvCallbackSet", "()Z");
    if (g_isArrayIORecvCallbackSet == NULL) {
        return JNI_ERR;
    }

    g_isArrayIOSendCallbackSet = (*env)->GetMethodID(env, sslClass,
        "isArrayIOSendCallbackSet", "()Z");
    if (g_isArrayIOSendCallbackSet == NULL) {
        return JNI_ERR;
    }

    g_isByteBufferIORecvCallbackSet = (*env)->GetMethodID(env, sslClass,
        "isByteBufferIORecvCallbackSet", "()Z");
    if (g_isByteBufferIORecvCallbackSet == NULL) {
        return JNI_ERR;
    }

    g_isByteBufferIOSendCallbackSet = (*env)->GetMethodID(env, sslClass,
        "isByteBufferIOSendCallbackSet", "()Z");
    if (g_isByteBufferIOSendCallbackSet == NULL) {
        return JNI_ERR;
    }

    /* Cache ByteBuffer method IDs */
    byteBufferClass = (*env)->FindClass(env, "java/nio/ByteBuffer");
    if (byteBufferClass == NULL) {
        return JNI_ERR;
    }

    g_bufferPositionMethodId = (*env)->GetMethodID(env, byteBufferClass,
        "position", "()I");
    if (g_bufferPositionMethodId == NULL) {
        return JNI_ERR;
    }

    g_bufferLimitMethodId = (*env)->GetMethodID(env, byteBufferClass,
        "limit", "()I");
    if (g_bufferLimitMethodId == NULL) {
        return JNI_ERR;
    }

    g_bufferHasArrayMethodId = (*env)->GetMethodID(env, byteBufferClass,
        "hasArray", "()Z");
    if (g_bufferHasArrayMethodId == NULL) {
        return JNI_ERR;
    }

    g_bufferArrayMethodId = (*env)->GetMethodID(env, byteBufferClass,
        "array", "()[B");
    if (g_bufferArrayMethodId == NULL) {
        return JNI_ERR;
    }

    g_bufferArrayOffsetMethodId = (*env)->GetMethodID(env, byteBufferClass,
        "arrayOffset", "()I");
    if (g_bufferArrayOffsetMethodId == NULL) {
        return JNI_ERR;
    }

    g_bufferSetPositionMethodId = (*env)->GetMethodID(env, byteBufferClass,
        "position", "(I)Ljava/nio/Buffer;");
    if (g_bufferSetPositionMethodId == NULL) {
        return JNI_ERR;
    }

    /* Cache verify callback method ID */
    verifyClass = (*env)->FindClass(env, "com/wolfssl/WolfSSLVerifyCallback");
    if (verifyClass == NULL) {
        return JNI_ERR;
    }

    g_verifyCallbackMethodId = (*env)->GetMethodID(env, verifyClass,
        "verifyCallback", "(IJ)I");
    if (g_verifyCallbackMethodId == NULL) {
        return JNI_ERR;
    }

    /* Clean up local reference to class, not needed */
    (*env)->DeleteLocalRef(env, sslClass);
    (*env)->DeleteLocalRef(env, byteBufferClass);
    (*env)->DeleteLocalRef(env, verifyClass);

    /* Initialize the mutex serializing verify callback jobject reads/updates.
     * Done here to guarantee race-free init. */
    if (NativeVerifyCbMutexInit() != 0) {
        return JNI_ERR;
    }

    /* Initialize the mutex serializing missing-CRL callback jobject
     * reads/updates. */
    if (NativeCrlCbMutexInit() != 0) {
        NativeVerifyCbMutexFree();
        return JNI_ERR;
    }

    /* Initialize the logging callback mutex. */
    if (NativeLoggingCbMutexInit() != 0) {
        NativeVerifyCbMutexFree();
        NativeCrlCbMutexFree();
        return JNI_ERR;
    }

#ifdef HAVE_FIPS
    /* Initialize the FIPS callback mutex. */
    if (NativeFipsCbMutexInit() != 0) {
        NativeVerifyCbMutexFree();
        NativeCrlCbMutexFree();
        NativeLoggingCbMutexFree();
        return JNI_ERR;
    }
#endif

    return JNI_VERSION_1_6;
}

/* Called when native library is unloaded.
 * We clear cached method IDs here. */
JNIEXPORT void JNICALL JNI_OnUnload(JavaVM* vm, void* reserved)
{
    JNIEnv* env;

    (void)reserved;

    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        return;
    }

    /* Release process global jobject refs at CTX and session levels. */
    NativeWolfSSLContextCleanup(env);
    NativeWolfSSLSessionCleanup(env);

    /* Free the verify callback synchronization mutex. */
    NativeVerifyCbMutexFree();

    /* Free the missing-CRL callback synchronization mutex. */
    NativeCrlCbMutexFree();

    /* Deregister the native logging callback */
    if (g_loggingCbNativeReg) {
        wolfSSL_SetLoggingCb(NULL);
        g_loggingCbNativeReg = 0;
    }

    /* Release logging callback global ref. */
    if (g_loggingCbIfaceObj != NULL) {
        (*env)->DeleteGlobalRef(env, g_loggingCbIfaceObj);
        g_loggingCbIfaceObj = NULL;
    }

    /* Free the logging callback mutex. */
    NativeLoggingCbMutexFree();

#ifdef HAVE_FIPS
    /* Deregister the native FIPS callback for the same reason. */
    wolfCrypt_SetCb_fips(NULL);

    /* Release FIPS callback global ref. */
    if (g_fipsCbIfaceObj != NULL) {
        (*env)->DeleteGlobalRef(env, g_fipsCbIfaceObj);
        g_fipsCbIfaceObj = NULL;
    }

    /* Free the FIPS callback mutex. */
    NativeFipsCbMutexFree();
#endif

    /* Clear cached method ID */
    g_sslIORecvMethodId = NULL;
    g_sslIORecvMethodId_BB = NULL;
    g_sslIOSendMethodId = NULL;
    g_sslIOSendMethodId_BB = NULL;
    g_isArrayIORecvCallbackSet = NULL;
    g_isArrayIOSendCallbackSet = NULL;
    g_isByteBufferIORecvCallbackSet = NULL;
    g_isByteBufferIOSendCallbackSet = NULL;
    g_bufferPositionMethodId = NULL;
    g_bufferLimitMethodId = NULL;
    g_bufferHasArrayMethodId = NULL;
    g_bufferArrayMethodId = NULL;
    g_bufferArrayOffsetMethodId = NULL;
    g_bufferSetPositionMethodId = NULL;
    g_verifyCallbackMethodId = NULL;
}

/**
 * Throw WolfSSLJNIException
 */
void throwWolfSSLJNIException(JNIEnv* jenv, const char* msg)
{
    jclass excClass = (*jenv)->FindClass(jenv, "com/wolfssl/WolfSSLJNIException");
    if (excClass == NULL) {
        /* Unable to find exception class, give up trying to throw */
        return;
    }
    (*jenv)->ThrowNew(jenv, excClass, msg);
}

/**
 * Throw WolfSSLException
 */
void throwWolfSSLException(JNIEnv* jenv, const char* msg)
{
    jclass excClass = (*jenv)->FindClass(jenv, "com/wolfssl/WolfSSLException");
    if (excClass == NULL) {
        /* Unable to find exception class, give up trying to throw */
        return;
    }
    (*jenv)->ThrowNew(jenv, excClass, msg);
}

#if defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION >= 5) && !defined(WOLFSSL_FIPS_DEV_NO_POST)

/* FIPS CASTs run by init(), gated by FIPS version macro guards. DoCAST() marks
 * a CAST PROCESSING before checking that it is compiled in, so running one
 * that is not would leave it PROCESSING. */
static const int fipsCasts[] = {
#if (!defined(NO_AES) && !defined(NO_AES_CBC)) || ((HAVE_FIPS_VERSION >= 6) && \
    (defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_OFB)))
    FIPS_CAST_AES_CBC,
#endif
#ifdef HAVE_AESGCM
    FIPS_CAST_AES_GCM,
#endif
#ifndef NO_SHA
    FIPS_CAST_HMAC_SHA1,
#endif
    FIPS_CAST_HMAC_SHA2_256,
#ifdef WOLFSSL_SHA512
    FIPS_CAST_HMAC_SHA2_512,
#endif
#ifdef WOLFSSL_SHA3
    FIPS_CAST_HMAC_SHA3_256,
#endif
#if defined(HAVE_HASHDRBG) || \
    ((HAVE_FIPS_VERSION >= 6) && defined(CUSTOM_RAND_GENERATE_BLOCK))
    FIPS_CAST_DRBG,
#endif
#ifndef NO_RSA
    FIPS_CAST_RSA_SIGN_PKCS1v15,
#endif
#if defined(HAVE_ECC_CDH) && defined(HAVE_ECC_CDH_CAST) && \
    ((HAVE_FIPS_VERSION == 5) || defined(HAVE_ECC))
    FIPS_CAST_ECC_CDH,
#endif
#ifdef HAVE_ECC_DHE
    FIPS_CAST_ECC_PRIMITIVE_Z,
#endif
#if defined(HAVE_ECC) && ((HAVE_FIPS_VERSION == 5) || \
    (defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY)))
    FIPS_CAST_ECDSA,
#endif
#ifndef NO_DH
    FIPS_CAST_DH_PRIMITIVE_Z,
#endif
#if defined(WOLFSSL_HAVE_PRF) && \
    ((HAVE_FIPS_VERSION == 5) || !defined(WOLFSSL_NO_TLS12))
    FIPS_CAST_KDF_TLS12,
#endif
#if defined(WOLFSSL_TLS13) && \
    (((HAVE_FIPS_VERSION == 5) && defined(WOLFSSL_HAVE_PRF)) || \
     ((HAVE_FIPS_VERSION >= 6) && defined(HAVE_HKDF) && !defined(NO_HMAC)))
    FIPS_CAST_KDF_TLS13,
#endif
#ifdef WOLFSSL_WOLFSSH
    FIPS_CAST_KDF_SSH,
#endif
#if (HAVE_FIPS_VERSION >= 6)
    #ifdef WC_SRTP_KDF
        FIPS_CAST_KDF_SRTP,
    #endif
    #ifdef HAVE_ED25519
        FIPS_CAST_ED25519,
    #endif
    #ifdef HAVE_ED448
        FIPS_CAST_ED448,
    #endif
    #ifdef HAVE_PBKDF2
        FIPS_CAST_PBKDF2,
    #endif
#endif
/* v7+ CAST IDs were added over several wolfSSL releases */
#if (HAVE_FIPS_VERSION >= 7) && defined(LIBWOLFSSL_VERSION_HEX)
    #if (LIBWOLFSSL_VERSION_HEX >= 0x05008000) && !defined(NO_AES) && \
        defined(HAVE_AES_ECB)
        FIPS_CAST_AES_ECB,
    #endif
    #if (LIBWOLFSSL_VERSION_HEX >= 0x05009002)
        #if defined(HAVE_HASHDRBG) && defined(WOLFSSL_DRBG_SHA512)
            FIPS_CAST_DRBG_SHA512,
        #endif
        #ifdef WOLFSSL_HAVE_MLKEM
            FIPS_CAST_ML_KEM,
        #endif
        #ifdef HAVE_DILITHIUM
            FIPS_CAST_ML_DSA,
        #endif
        #ifdef WOLFSSL_HAVE_LMS
            FIPS_CAST_LMS,
        #endif
        #ifdef WOLFSSL_HAVE_XMSS
            FIPS_CAST_XMSS,
        #endif
        #ifdef WOLFSSL_HAVE_SLHDSA
            FIPS_CAST_SLH_DSA,
        #endif
    #endif
    #if (LIBWOLFSSL_VERSION_HEX >= 0x05009004)
        #if !defined(NO_AES) && defined(WOLFSSL_CMAC)
            FIPS_CAST_AES_CMAC,
        #endif
        #if defined(WOLFSSL_SHAKE128) || defined(WOLFSSL_SHAKE256)
            FIPS_CAST_SHAKE,
        #endif
        #if !defined(NO_AES) && defined(HAVE_AES_KEYWRAP) && \
            defined(WOLFSSL_AES_256)
            FIPS_CAST_AES_KW,
        #endif
    #endif
#endif
};

#ifdef WOLFSSLJNI_FIPS_CAST_COUNT_CHECK
/* Build check enabled in CI: fail the build if the FIPS module has more CASTs
 * than fipsCasts[] was written for, so new CASTs are added above. Not on by
 * default, since FIPS Ready releases may add CASTs and older wolfssljni
 * releases should still build against them. FIPS_CAST_COUNT is 15 for FIPS v5,
 * 19 for v6 and FIPS Ready before 5.8.0, 20 for FIPS Ready 5.8.0 to 5.9.0, 26
 * for 5.9.2 and 29 for 5.9.4. */
#if (HAVE_FIPS_VERSION >= 7) && (LIBWOLFSSL_VERSION_HEX >= 0x05009004)
    #define WOLFSSLJNI_FIPS_CASTS_KNOWN 29
#elif (HAVE_FIPS_VERSION >= 7) && (LIBWOLFSSL_VERSION_HEX >= 0x05009002)
    #define WOLFSSLJNI_FIPS_CASTS_KNOWN 26
#elif (HAVE_FIPS_VERSION >= 7) && (LIBWOLFSSL_VERSION_HEX >= 0x05008000)
    #define WOLFSSLJNI_FIPS_CASTS_KNOWN 20
#elif (HAVE_FIPS_VERSION >= 6)
    #define WOLFSSLJNI_FIPS_CASTS_KNOWN 19
#else
    #define WOLFSSLJNI_FIPS_CASTS_KNOWN 15
#endif
/* FIPS_CAST_COUNT is an enum value, so it can't be compared with #if */
typedef char fipsCasts_missing_new_FIPS_CAST_ids[
    (FIPS_CAST_COUNT <= WOLFSSLJNI_FIPS_CASTS_KNOWN) ? 1 : -1];
#endif /* WOLFSSLJNI_FIPS_CAST_COUNT_CHECK */

/* Run FIPS CASTs in fipsCasts[] that have not been run yet.
 *
 * wc_RunCast_fips() runs a CAST again even if it has passed, and the CAST is
 * PROCESSING while it runs, so another thread using that algorithm at the
 * same time would fail. With FIPS v5.2.1 the module then enters degraded mode
 * and returns FIPS_NOT_ALLOWED_E until the process restarts. CASTs that have
 * passed (for example run by wolfJCE) or that another thread is running now
 * are skipped.
 *
 * Returns 0 on success, non-zero if a CAST fails or has already failed. */
static int NativeRunFipsCasts(void)
{
    int ret = 0;
    int status;
    size_t i;
    size_t numCasts = sizeof(fipsCasts) / sizeof(fipsCasts[0]);

    for (i = 0; (ret == 0) && (i < numCasts); i++) {
        status = wc_GetCastStatus_fips(fipsCasts[i]);
        if (status == FIPS_CAST_STATE_INIT) {
            ret = wc_RunCast_fips(fipsCasts[i]);
            if (ret != 0) {
                printf("FIPS CAST %d failed: %d\n", fipsCasts[i], ret);
            }
        }
        else if (status == FIPS_CAST_STATE_FAILURE) {
            printf("FIPS CAST %d has already failed\n", fipsCasts[i]);
            ret = -1;
        }
    }

    return ret;
}

#endif /* HAVE_FIPS && HAVE_FIPS_VERSION >= 5 && !DEV_NO_POST */

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_init
  (JNIEnv* jenv, jobject jcl, jint skipFIPSCAST)
{
    int ret = 0;

    (void)jenv;
    (void)jcl;
    (void)skipFIPSCAST;

#ifdef WC_RNG_SEED_CB
    ret = wc_SetSeed_Cb(wc_GenerateSeed);
    if (ret != 0) {
        printf("wc_SetSeed_Cb() failed");
    }
#endif

#if defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION >= 5) && !defined(WOLFSSL_FIPS_DEV_NO_POST)
    /* Run FIPS 140-3 CASTs early to prevent multi threaded issues later on.
     * CASTs that have already passed, for example through wolfJCE
     * (WolfCryptProvider), are not run again. Can be skipped entirely by
     * setting the "wolfjsse.skipFIPSCAST" Security property to "true". */
    if ((skipFIPSCAST == 0) && (ret == 0)) {
        ret = NativeRunFipsCasts();
    }
#endif /* HAVE_FIPS && HAVE_FIPS_VERSION >= 5 && !DEV_NO_POST */

    if (ret == 0) {
        ret = (int)wolfSSL_Init();
        if (ret == WOLFSSL_SUCCESS) {
            /* Allocate the per-context verify callback ex_data slot if not
             * allocated yet. Guarded by g_verifyCbMutex (initialized in
             * JNI_OnLoad()). */
            if (NativeVerifyCbSlotEnsure() != 0) {
                ret = WOLFSSL_FAILURE;
            }
        }
        return (jint)ret;
    } else {
        return (jint)WOLFSSL_FAILURE;
    }
}

/* used in unit tests */
JNIEXPORT void JNICALL Java_com_wolfssl_WolfSSL_nativeFree
  (JNIEnv* jenv, jobject jcl, jlong jptr)
{
    void* ptr = NULL;

    (void)jenv;
    (void)jcl;

    ptr = (void*)(uintptr_t)jptr;
    if(ptr != NULL) {
        XFREE(ptr, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
}

/* Functions to get native NID enum values. These must be dynamically
 * obtained since the native wolfSSL values can change depending on
 * wolfSSL configuration. */
JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1surname
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_surname;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1serialNumber
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_serialNumber;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1pkcs9_1unstructuredName
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_pkcs9_unstructuredName;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1pkcs9_1contentType
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_pkcs9_contentType;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1pkcs9_1challengePassword
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_pkcs9_challengePassword;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1givenName
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_givenName;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1initials
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_initials;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1key_1usage
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_key_usage;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1subject_1alt_1name
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_subject_alt_name;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1basic_1constraints
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_basic_constraints;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1ext_1key_1usage
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_ext_key_usage;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1dnQualifier
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return NID_dnQualifier;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1subject_1key_1identifier
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_CERT_EXT
    return NID_subject_key_identifier;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1authority_1key_1identifier
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_CERT_EXT
    return NID_authority_key_identifier;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1crl_1distribution_1points
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_CERT_EXT
    return NID_crl_distribution_points;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getNID_1netscape_1cert_1type
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifndef IGNORE_NETSCAPE_CERT_TYPE
    return NID_netscape_cert_type;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getCTC_1SERIAL_1SIZE
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;
    return (jint)CTC_SERIAL_SIZE;
}

/* functions to return BulkCipherAlgorithm enum values from ./wolfssl/ssl.h  */
JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnumNULL
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_cipher_null;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnumRC4
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_rc4;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnumRC2
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_rc2;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnumDES
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_des;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnum3DES
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_triple_des;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnumDES40
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_des40;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnumAES
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_aes;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnumAESGCM
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_aes_gcm;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnumAESCCM
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_aes_ccm;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnumCHACHA
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_chacha;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getBulkCipherAlgorithmEnumCAMELLIA
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfssl_camellia;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getHmacEnumMD5
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return WC_HASH_TYPE_MD5;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getHmacEnumSHA1
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return WC_HASH_TYPE_SHA;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getHmacEnumSHA256
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return WC_HASH_TYPE_SHA256;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getHmacEnumSHA384
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return WC_HASH_TYPE_SHA384;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getHmacEnumSHA512
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return WC_HASH_TYPE_SHA512;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getKeyTypeEnumDSA
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return DSAk;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getKeyTypeEnumRSA
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return RSAk;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getKeyTypeEnumECDSA
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return ECDSAk;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getKeyTypeEnumED25519
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return ED25519k;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getTls13SecretEnum_1CLIENT_1EARLY_1TRAFFIC_1SECRET
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_SECRET_CALLBACK) && defined(WOLFSSL_TLS13)
    return CLIENT_EARLY_TRAFFIC_SECRET;
#else
    return NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getTls13SecretEnum_1CLIENT_1HANDSHAKE_1TRAFFIC_1SECRET
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_SECRET_CALLBACK) && defined(WOLFSSL_TLS13)
    return CLIENT_HANDSHAKE_TRAFFIC_SECRET;
#else
    return NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getTls13SecretEnum_1SERVER_1HANDSHAKE_1TRAFFIC_1SECRET
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_SECRET_CALLBACK) && defined(WOLFSSL_TLS13)
    return SERVER_HANDSHAKE_TRAFFIC_SECRET;
#else
    return NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getTls13SecretEnum_1CLIENT_1TRAFFIC_1SECRET
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_SECRET_CALLBACK) && defined(WOLFSSL_TLS13)
    return CLIENT_TRAFFIC_SECRET;
#else
    return NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getTls13SecretEnum_1SERVER_1TRAFFIC_1SECRET
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_SECRET_CALLBACK) && defined(WOLFSSL_TLS13)
    return SERVER_TRAFFIC_SECRET;
#else
    return NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getTls13SecretEnum_1EARLY_1EXPORTER_1SECRET
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_SECRET_CALLBACK) && defined(WOLFSSL_TLS13)
    return EARLY_EXPORTER_SECRET;
#else
    return NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getTls13SecretEnum_1EXPORTER_1SECRET
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_SECRET_CALLBACK) && defined(WOLFSSL_TLS13)
    return EXPORTER_SECRET;
#else
    return NOT_COMPILED_IN;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_TLSv1Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if !defined(NO_OLD_TLS) && defined(WOLFSSL_ALLOW_TLSV10)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_TLSv11Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if !defined(NO_OLD_TLS)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_TLSv12Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if !defined(WOLFSSL_NO_TLS12)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_TLSv13Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_TLS13
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_DTLSv13Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS13)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_ShaEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if !defined(NO_SHA)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_Sha224Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if !defined(NO_SHA256) && defined(WOLFSSL_SHA224)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_Sha256Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if !defined(NO_SHA256)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_Sha384Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_SHA512) && defined(WOLFSSL_SHA384)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_Sha512Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_SHA512)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_EccEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef HAVE_ECC
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_RsaEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifndef NO_RSA
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_DhEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifndef NO_DH
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_RsaPssEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if !defined(NO_RSA) && defined(WC_RSA_PSS)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_Curve25519Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_CURVE25519)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_Curve448Enabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_CURVE448)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_MLKEMEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_HAVE_MLKEM
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_MLDSAEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    /* Final ML-DSA (FIPS 204) OID support requires wolfSSL 5.7.4 or later */
#if defined(WOLFSSL_HAVE_MLDSA) || \
    (defined(HAVE_DILITHIUM) && LIBWOLFSSL_VERSION_HEX >= 0x05007004)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_MLKEMOldIdsEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_ML_KEM_USE_OLD_IDS
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_FileSystemEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef NO_FILESYSTEM
    return JNI_FALSE;
#else
    return JNI_TRUE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_CrlGenerationEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9631_PATCH_APPLIED)) && \
    defined(HAVE_CRL) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_CERT_GEN)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_CrlDecodeEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_CRL) && defined(OPENSSL_EXTRA)
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_certReqEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_CERT_REQ
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_trustPeerCertEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_TRUST_PEER_CERT
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_verifyCbAllCertsEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_VERIFY_CB_ALL_CERTS
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_sessionCertsEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef SESSION_CERTS
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_sessionTicketEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef HAVE_SESSION_TICKET
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_secretCallbackEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef HAVE_SECRET_CALLBACK
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_encryptThenMacEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef HAVE_ENCRYPT_THEN_MAC
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jboolean JNICALL Java_com_wolfssl_WolfSSL_NameConstraintsEnabled
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    /* Name Constraints API was added after wolfSSL 5.8.4 in PR 9705. Version
     * check must be greater than 5.8.4 or patch from PR 9705 must be applied
     * and WOLFSSL_PR9705_PATCH_APPLIED defined when compiling this wrapper. */
#if defined(OPENSSL_EXTRA) && !defined(IGNORE_NAME_CONSTRAINTS) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9705_PATCH_APPLIED))
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_SSLv3_1ServerMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_ALLOW_SSLV3) && !defined(NO_OLD_TLS)
    return (jlong)(uintptr_t)wolfSSLv3_server_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_SSLv3_1ClientMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_ALLOW_SSLV3) && !defined(NO_OLD_TLS)
    return (jlong)(uintptr_t)wolfSSLv3_client_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_1Method
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if !defined(NO_OLD_TLS) && defined(WOLFSSL_ALLOW_TLSV10)
    return (jlong)(uintptr_t)wolfTLSv1_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_1ServerMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if !defined(NO_OLD_TLS) && defined(WOLFSSL_ALLOW_TLSV10)
    return (jlong)(uintptr_t)wolfTLSv1_server_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_1ClientMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if !defined(NO_OLD_TLS) && defined(WOLFSSL_ALLOW_TLSV10)
    return (jlong)(uintptr_t)wolfTLSv1_client_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_11_1Method
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifndef NO_OLD_TLS
    return (jlong)(uintptr_t)wolfTLSv1_1_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_11_1ServerMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifndef NO_OLD_TLS
    return (jlong)(uintptr_t)wolfTLSv1_1_server_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_11_1ClientMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifndef NO_OLD_TLS
    return (jlong)(uintptr_t)wolfTLSv1_1_client_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_12_1Method
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return (jlong)(uintptr_t)wolfTLSv1_2_method();
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_12_1ServerMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return (jlong)(uintptr_t)wolfTLSv1_2_server_method();
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_12_1ClientMethod(
    JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return (jlong)(uintptr_t)wolfTLSv1_2_client_method();
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_13_1Method
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_TLS13
    return (jlong)(uintptr_t)wolfTLSv1_3_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_13_1ServerMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_TLS13
    return (jlong)(uintptr_t)wolfTLSv1_3_server_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_TLSv1_13_1ClientMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_TLS13
    return (jlong)(uintptr_t)wolfTLSv1_3_client_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_DTLSv1_1Method
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_DTLS) && !defined(NO_OLD_TLS)
    return (jlong)(uintptr_t)wolfDTLSv1_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_DTLSv1_1ClientMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_DTLS) && !defined(NO_OLD_TLS)
    return (jlong)(uintptr_t)wolfDTLSv1_client_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_DTLSv1_1ServerMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_DTLS) && !defined(NO_OLD_TLS)
    return (jlong)(uintptr_t)wolfDTLSv1_server_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_DTLSv1_12_1Method
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
    return (jlong)(uintptr_t)wolfDTLSv1_2_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_DTLSv1_12_1ClientMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
    return (jlong)(uintptr_t)wolfDTLSv1_2_client_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_DTLSv1_12_1ServerMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
    return (jlong)(uintptr_t)wolfDTLSv1_2_server_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_DTLSv1_13_1Method
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS13)
    return (jlong)(uintptr_t)wolfDTLSv1_3_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_DTLSv1_13_1ServerMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS13)
    return (jlong)(uintptr_t)wolfDTLSv1_3_server_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_DTLSv1_13_1ClientMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS13)
    return (jlong)(uintptr_t)wolfDTLSv1_3_client_method();
#else
    return 0;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_SSLv23_1Method
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return (jlong)(uintptr_t)wolfSSLv23_method();
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_SSLv23_1ServerMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return (jlong)(uintptr_t)wolfSSLv23_server_method();
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_SSLv23_1ClientMethod
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return (jlong)(uintptr_t)wolfSSLv23_client_method();
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSL_getErrorString
  (JNIEnv* jenv, jclass jcl, jlong errNumber)
{
    char buffer[WOLFSSL_MAX_ERROR_SZ];
    jstring retString;

    (void)jcl;

    wolfSSL_ERR_error_string((unsigned long)errNumber, buffer);
    retString = (*jenv)->NewStringUTF(jenv, buffer);

    return retString;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_cleanup
  (JNIEnv* jenv, jclass jcl)
{
    int ret = WOLFSSL_SUCCESS;
    jobject loggingCbPrior = NULL;
#ifdef HAVE_FIPS
    jobject fipsCbPrior = NULL;
#endif
    (void)jenv;
    (void)jcl;

    /* Call wolfSSL_Cleanup() first since it may use the logging callback,
     * before we free that next. */
    ret = wolfSSL_Cleanup();

    /* release global logging callback object if registered */
    if (NativeLoggingCbLock() == 0) {
        loggingCbPrior = g_loggingCbIfaceObj;
        g_loggingCbIfaceObj = NULL;
        (void)NativeLoggingCbUnlock();
    }
    if (loggingCbPrior != NULL) {
        (*jenv)->DeleteGlobalRef(jenv, loggingCbPrior);
    }

#ifdef HAVE_FIPS
    /* Deregister native FIPS callback from wolfCrypt before releasing */
    wolfCrypt_SetCb_fips(NULL);

    /* release global FIPS error callback object if registered */
    if (NativeFipsCbLock() == 0) {
        fipsCbPrior = g_fipsCbIfaceObj;
        g_fipsCbIfaceObj = NULL;
        (void)NativeFipsCbUnlock();
    }
    if (fipsCbPrior != NULL) {
        (*jenv)->DeleteGlobalRef(jenv, fipsCbPrior);
    }
#endif

    return ret;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_debuggingON
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return wolfSSL_Debugging_ON();
}

JNIEXPORT void JNICALL Java_com_wolfssl_WolfSSL_debuggingOFF
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    wolfSSL_Debugging_OFF();

    return;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_setLoggingCb
  (JNIEnv* jenv, jclass jcl, jobject callback)
{
    int ret = 0;
    jobject newCbObj = NULL;
    jobject priorCbObj = NULL;

    (void)jcl;

    if (jenv == NULL) {
        return BAD_FUNC_ARG;
    }

    if (callback != NULL) {
        /* store Java logging callback Interface object */
        newCbObj = (*jenv)->NewGlobalRef(jenv, callback);
        if (newCbObj == NULL) {
            printf("error storing global logging callback interface\n");
            return SSL_FAILURE;
        }
    }

    /* Swap in new ref and register NativeLoggingCallback once */
    if (NativeLoggingCbLock() != 0) {
        /* Lock failed, free the new global ref and ret without unlocking */
        if (newCbObj != NULL) {
            (*jenv)->DeleteGlobalRef(jenv, newCbObj);
        }
        return SSL_FAILURE;
    }
    priorCbObj = g_loggingCbIfaceObj;
    g_loggingCbIfaceObj = newCbObj;
    if (!g_loggingCbNativeReg) {
        if (newCbObj != NULL) {
            g_loggingCbNativeRet = wolfSSL_SetLoggingCb(NativeLoggingCallback);
            g_loggingCbNativeReg = 1;
        }
        else {
            /* Clearing before any registration. */
            g_loggingCbNativeRet = wolfSSL_SetLoggingCb(NULL);
        }
    }
    ret = g_loggingCbNativeRet;
    (void)NativeLoggingCbUnlock();

    /* free prior ref outside the lock */
    if (priorCbObj != NULL) {
        (*jenv)->DeleteGlobalRef(jenv, priorCbObj);
    }

    return ret;
}

/**
 * Native wolfSSL logging callback.
 *
 * We skip throwing exceptions in this function and just move on without
 * printing the log. Otherwise, our non-important exception here could cause
 * bad things to happen at the Java level - ie, causing the
 * certificate verify callback to fail unnecessarily.
 */
void NativeLoggingCallback(const int logLevel, const char *const logMessage)
{
    JNIEnv*   jenv = NULL;
    jint      vmret  = 0;
    jclass    logClass;
    jmethodID logMethod;
    jstring   logMsg;
    int       needsDetach = 0;  /* Should we explicitly detach? */
    jobjectRefType refcheck;
    jobject   localCbObj = NULL;

    /* get JNIEnv from JavaVM */
    vmret = (int)((*g_vm)->GetEnv(g_vm, (void**) &jenv, JNI_VERSION_1_6));
    if (vmret == JNI_EDETACHED) {
        /* If the JVM is shutting down, we may reach this point. One cause
         * of this can be if wolfSSL_Cleanup() is called from the atexit()
         * handler that native wolfSSL registers. wolfSSL_Cleanup() then does
         * some logging (WOLFSSL_ENTER) which reaches this code. Just return
         * since trying to re-attach was not working for these cases.*/
        return;

    } else if (vmret != JNI_OK) {
        printf("Unable to get JNIEnv from JavaVM in NativeLoggingCallback\n");
        return;
    }

    /* Store global into local ref under mutex so a concurrent cleanup() or
     * setLoggingCb() can't free it while we call into Java. */
    if (NativeLoggingCbLock() == 0) {
        if (g_loggingCbIfaceObj != NULL) {
            localCbObj = (*jenv)->NewLocalRef(jenv, g_loggingCbIfaceObj);
        }
        (void)NativeLoggingCbUnlock();
    }

    /* callback released (part of wolfSSL_Cleanup()), skip this log */
    if (localCbObj == NULL) {
        if (needsDetach == 1) {
            (*g_vm)->DetachCurrentThread(g_vm);
        }
        return;
    }

    /* Defensive check on localCbObj ref validity */
    refcheck = (*jenv)->GetObjectRefType(jenv, localCbObj);
    if (refcheck != JNIInvalidRefType) {

        /* lookup WolfSSLLoggingCallback class from object ref */
        logClass = (*jenv)->GetObjectClass(jenv, localCbObj);
        if (!logClass) {
            if ((*jenv)->ExceptionOccurred(jenv)) {
                (*jenv)->ExceptionDescribe(jenv);
                (*jenv)->ExceptionClear(jenv);
            }

            (*jenv)->DeleteLocalRef(jenv, localCbObj);
            if (needsDetach == 1) {
                (*g_vm)->DetachCurrentThread(g_vm);
            }
            return;
        }

        logMethod = (*jenv)->GetMethodID(jenv, logClass,
                                            "loggingCallback",
                                            "(ILjava/lang/String;)V");
        /* done with logClass, release it now */
        (*jenv)->DeleteLocalRef(jenv, logClass);
        if (logMethod == 0) {
            if ((*jenv)->ExceptionOccurred(jenv)) {
                (*jenv)->ExceptionDescribe(jenv);
                (*jenv)->ExceptionClear(jenv);
            }
            (*jenv)->DeleteLocalRef(jenv, localCbObj);
            if (needsDetach == 1) {
                (*g_vm)->DetachCurrentThread(g_vm);
            }
            return;
        }

        /* create jstring from char* */
        logMsg = (*jenv)->NewStringUTF(jenv, logMessage);

        (*jenv)->CallVoidMethod(jenv, localCbObj, logMethod,
                logLevel, logMsg);

        /* done with logMsg, release it now */
        (*jenv)->DeleteLocalRef(jenv, logMsg);

        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);

            /* Not throwing exception, just move on without printing the log.
             * Otherwise, our non-important exception here could cause
             * bad things to happen at the Java level - ie, causing the
             * certificate verify callback to fail unnecessarily. */
            (*jenv)->DeleteLocalRef(jenv, localCbObj);
            if (needsDetach == 1) {
                (*g_vm)->DetachCurrentThread(g_vm);
            }
            return;
        }

    }

    (*jenv)->DeleteLocalRef(jenv, localCbObj);
    if (needsDetach == 1) {
        (*g_vm)->DetachCurrentThread(g_vm);
    }
}

void NativeFIPSErrorCallback(const int ok, const int err,
                             const char* const hash)
{
#ifdef HAVE_FIPS
    JNIEnv*   jenv = NULL;
    jint      vmret  = 0;
    jclass    fipsCbClass;
    jmethodID errorMethod;
    jobjectRefType refcheck;
    jstring hashString;
    int needsDetach = 0;
    jobject localCbObj = NULL;

    /* get JNIEnv from JavaVM */
    vmret = (int)((*g_vm)->GetEnv(g_vm, (void**) &jenv, JNI_VERSION_1_6));
    if (vmret == JNI_EDETACHED) {
#ifdef __ANDROID__
        vmret = (*g_vm)->AttachCurrentThread(g_vm, &jenv, NULL);
#else
        vmret = (*g_vm)->AttachCurrentThread(g_vm, (void**) &jenv, NULL);
#endif
        if (vmret) {
            printf("Failed to attach JNIEnv to thread\n");
            return;
        }
        needsDetach = 1;

    } else if (vmret != JNI_OK) {
        printf("Unable to get JNIEnv from JavaVM\n");
        return;
    }

    /* Store global into local ref under the mutex so a concurrent cleanup()
     * or setFIPSCb() can't free it while we call into Java. */
    if (NativeFipsCbLock() == 0) {
        if (g_fipsCbIfaceObj != NULL) {
            localCbObj = (*jenv)->NewLocalRef(jenv, g_fipsCbIfaceObj);
        }
        (void)NativeFipsCbUnlock();
    }

    /* Just return if stored callback object reference is NULL/invalid */
    if (localCbObj == NULL) {
        if (needsDetach) {
            (*g_vm)->DetachCurrentThread(g_vm);
        }
        return;
    }

    /* Defensive check on localCbObj ref validity */
    refcheck = (*jenv)->GetObjectRefType(jenv, localCbObj);
    if (refcheck == JNIInvalidRefType) {
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
        }
        (*jenv)->DeleteLocalRef(jenv, localCbObj);
        if (needsDetach) {
            (*g_vm)->DetachCurrentThread(g_vm);
        }
        return;
    }

    /* lookup WolfSSLFIPSErrorCallback class from object ref */
    fipsCbClass = (*jenv)->GetObjectClass(jenv, localCbObj);
    if (!fipsCbClass) {
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
        }
        (*jenv)->DeleteLocalRef(jenv, localCbObj);
        if (needsDetach) {
            (*g_vm)->DetachCurrentThread(g_vm);
        }
        return;
    }

    errorMethod = (*jenv)->GetMethodID(jenv, fipsCbClass, "errorCallback",
                                       "(IILjava/lang/String;)V");
    /* done with fipsCbClass, release it now */
    (*jenv)->DeleteLocalRef(jenv, fipsCbClass);
    if (errorMethod == 0) {
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
        }
        (*jenv)->DeleteLocalRef(jenv, localCbObj);
        if (needsDetach) {
            (*g_vm)->DetachCurrentThread(g_vm);
        }
        return;
    }

    /* create jstring from char* */
    hashString = (*jenv)->NewStringUTF(jenv, hash);

    (*jenv)->CallVoidMethod(jenv, localCbObj, errorMethod,
                            ok, err, hashString);

    /* release local references, since returning to native */
    (*jenv)->DeleteLocalRef(jenv, hashString);
    (*jenv)->DeleteLocalRef(jenv, localCbObj);

    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
    }

    if (needsDetach) {
        (*g_vm)->DetachCurrentThread(g_vm);
    }
#else
    (void)ok;
    (void)err;
    (void)hash;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_setFIPSCb
  (JNIEnv* jenv, jclass jcl, jobject callback)
{
    int ret = NOT_COMPILED_IN;
#ifdef HAVE_FIPS
    jobject newCbObj = NULL;
    jobject priorCbObj = NULL;
#endif
    (void)jcl;

#ifdef HAVE_FIPS
    if (jenv == NULL) {
        return BAD_FUNC_ARG;
    }

    if (callback != NULL) {
        /* store Java FIPS callback Interface object */
        newCbObj = (*jenv)->NewGlobalRef(jenv, callback);
        if (newCbObj == NULL) {
            printf("error storing global wolfCrypt FIPS callback interface\n");
            return SSL_FAILURE;
        }
    }

    /* Swap in the new ref and register/deregister the native FIPS callback,
     * both under the mutex. */
    if (NativeFipsCbLock() != 0) {
        /* Lock failed, free the new global ref and ret without unlocking */
        if (newCbObj != NULL) {
            (*jenv)->DeleteGlobalRef(jenv, newCbObj);
        }
        return SSL_FAILURE;
    }
    priorCbObj = g_fipsCbIfaceObj;
    g_fipsCbIfaceObj = newCbObj;
    if (callback != NULL) {
        /* register NativeFIPSErrorCallback, wraps Java callback */
        ret = wolfCrypt_SetCb_fips(NativeFIPSErrorCallback);
    }
    else {
        /* NULL callback, deregister native FIPS callback */
        ret = wolfCrypt_SetCb_fips(NULL);
    }
    (void)NativeFipsCbUnlock();
    if (ret == 0) {
        ret = SSL_SUCCESS;
    }

    /* free the prior ref outside the lock */
    if (priorCbObj != NULL) {
        (*jenv)->DeleteGlobalRef(jenv, priorCbObj);
    }
#else
    (void)jenv;
    (void)callback;
#endif

    return ret;
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSL_getWolfCryptFIPSCoreHash
  (JNIEnv* jenv, jclass jcl)
{
#ifdef HAVE_FIPS
    (void)jcl;
    return (*jenv)->NewStringUTF(jenv, wolfCrypt_GetCoreHash_fips());
#else
    (void)jenv;
    (void)jcl;
    return NULL;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_memsaveSessionCache
  (JNIEnv* jenv, jclass jcl, jbyteArray mem, jint sz)
{
#ifdef PERSIST_SESSION_CACHE
    int ret;
    int cacheSz;
    unsigned char* memBuf = NULL;

    (void)jcl;

    if (!jenv || !mem || (sz <= 0))
        return BAD_FUNC_ARG;

    memBuf = (unsigned char*)XMALLOC((int)sz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (memBuf == NULL) {
        return MEMORY_E;
    }
    XMEMSET(memBuf, 0, (int)sz);

    ret = wolfSSL_memsave_session_cache(memBuf, sz);

    /* how much data do we need to write? */
    cacheSz = wolfSSL_get_session_cache_memsize();

    /* Make sure size is inside memBuf bounds */
    if (ret == SSL_SUCCESS && (cacheSz < 0 || cacheSz > sz)) {
        ret = SSL_FAILURE;
    }

    /* set jbyteArray for return */
    if (ret == SSL_SUCCESS) {
        (*jenv)->SetByteArrayRegion(jenv, mem, 0, cacheSz, (jbyte*)memBuf);
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            ret = SSL_FAILURE;
        }
    }

    #if (LIBWOLFSSL_VERSION_HEX >= 0x05008004) && \
        !defined(WOLFSSL_NO_FORCE_ZERO)
        wc_ForceZero(memBuf, (int)sz);
    #else
        XMEMSET(memBuf, 0, (int)sz);
    #endif
    XFREE(memBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
#else
    (void)jenv;
    (void)jcl;
    (void)mem;
    (void)sz;
    return NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_memrestoreSessionCache
  (JNIEnv* jenv, jclass jcl, jbyteArray mem, jint sz)
{
#ifdef PERSIST_SESSION_CACHE
    int ret = SSL_SUCCESS;
    unsigned char* memBuf = NULL;

    (void)jcl;

    if (!jenv || !mem || (sz <= 0))
        return BAD_FUNC_ARG;

    memBuf = (unsigned char*)XMALLOC((int)sz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (memBuf == NULL) {
        return MEMORY_E;
    }
    XMEMSET(memBuf, 0, (int)sz);

    (*jenv)->GetByteArrayRegion(jenv, mem, 0, sz, (jbyte*)memBuf);
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
        ret = SSL_FAILURE;
    }

    if (ret == SSL_SUCCESS) {
        ret = wolfSSL_memrestore_session_cache(memBuf, sz);
    }

    #if (LIBWOLFSSL_VERSION_HEX >= 0x05008004) && \
        !defined(WOLFSSL_NO_FORCE_ZERO)
        wc_ForceZero(memBuf, (int)sz);
    #else
        XMEMSET(memBuf, 0, (int)sz);
    #endif
    XFREE(memBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
#else
    (void)jenv;
    (void)jcl;
    (void)mem;
    (void)sz;
    return NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getSessionCacheMemsize
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;
#ifdef PERSIST_SESSION_CACHE
    return wolfSSL_get_session_cache_memsize();
#else
    return NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getPkcs8TraditionalOffset
  (JNIEnv* jenv, jclass jcl, jbyteArray in, jlong idx, jlong sz)
{
    int ret;
    word32 inOutIdx;
    unsigned char* inBuf;

    (void)jcl;

    if (!jenv || !in || (sz <= 0))
        return BAD_FUNC_ARG;

    inBuf = (unsigned char*)XMALLOC((long)sz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (inBuf == NULL) {
        return MEMORY_E;
    }
    XMEMSET(inBuf, 0, (long)sz);

    (*jenv)->GetByteArrayRegion(jenv, in, 0, (jsize)sz, (jbyte*)inBuf);
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
    #if (LIBWOLFSSL_VERSION_HEX >= 0x05008004) && \
        !defined(WOLFSSL_NO_FORCE_ZERO)
        wc_ForceZero(inBuf, (long)sz);
    #else
        XMEMSET(inBuf, 0, (long)sz);
    #endif
        XFREE(inBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return SSL_FAILURE;
    }

    inOutIdx = (word32)idx;
    ret = wc_GetPkcs8TraditionalOffset(inBuf, &inOutIdx, (word32)sz);

    #if (LIBWOLFSSL_VERSION_HEX >= 0x05008004) && \
        !defined(WOLFSSL_NO_FORCE_ZERO)
        wc_ForceZero(inBuf, (long)sz);
    #else
        XMEMSET(inBuf, 0, (long)sz);
    #endif
    XFREE(inBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    if (ret < 0)
        return ret;

    return (int)inOutIdx;
}

JNIEXPORT jbyteArray JNICALL Java_com_wolfssl_WolfSSL_x509_1getDer
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#if defined(KEEP_PEER_CERT) || defined(SESSION_CERTS)
    int outSz = 0;
    const unsigned char* derCert;
    jbyteArray out = NULL;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;

    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    derCert = wolfSSL_X509_get_der(x509, &outSz);

    if (outSz >= 0 && derCert != NULL) {

        out = (*jenv)->NewByteArray(jenv, outSz);
        if (out == NULL) {
            return NULL;
        }

        (*jenv)->SetByteArrayRegion(jenv, out, 0, outSz, (jbyte*)derCert);
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            return NULL;
        }
        return out;

    } else {
        return NULL;
    }
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return NULL;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getHmacMaxSize
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return WC_MAX_DIGEST_SIZE;
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSL_getLibVersionHex
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

    return (jlong)wolfSSL_lib_version_hex();
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSL_getEnabledCipherSuites
  (JNIEnv* jenv, jclass jcl)
{
    int ret;
    char ciphers[4096];
    jstring retString;

    (void)jcl;

    ret = wolfSSL_get_ciphers(ciphers, sizeof(ciphers));
    if (ret != WOLFSSL_SUCCESS) {
        return NULL;
    }

    retString = (*jenv)->NewStringUTF(jenv, ciphers);

    return retString;
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSL_getEnabledCipherSuitesIana
  (JNIEnv *jenv, jclass jcl)
{
    int ret;
    char ciphers[4096];
    jstring retString;

    (void)jcl;

    ret = wolfSSL_get_ciphers_iana(ciphers, sizeof(ciphers));
    if (ret != WOLFSSL_SUCCESS) {
        return NULL;
    }

    retString = (*jenv)->NewStringUTF(jenv, ciphers);

    return retString;
}

/* Returns list of available cipher suites in IANA format. Uses
 * wolfSSL_get_ciphers_compat() in order to get a prioritized list. Normal
 * wolfSSL_get_ciphers() returns list of compiled-in cipher suites, but not
 * in same priority order that would be set during a normal connection.
 *
 * @param protocolVersion protocol version that matches the Enum in
 *        src/java/com/wolfssl/WolfSSL.java:
 *
 *        public static enum TLS_VERSION {
 *            INVALID,  (0)
 *            TLSv1,    (1)
 *            TLSv1_1,  (2)
 *            TLSv1_2,  (3)
 *            TLSv1_3,  (4)
 *            SSLv23,   (5)
 *            DTLSv1,   (6)
 *            DTLSv1_2, (7)
 *            DTLSv1_3  (8)
 *        }
 * @returns colon-separated cipher suite string.
 */
JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSL_getAvailableCipherSuitesIana
  (JNIEnv* jenv, jclass jcl, jint protocolVersion)
{
    char cipherList[4096];
    int i = 0;
    int numCiphers = 0;
#if defined(WOLFSSL_CIPHER_INTERNALNAME) || defined(NO_ERROR_STRINGS) || \
    defined(WOLFSSL_QT)
    int ret = 0;
    int flags;
    byte cipherSuite0;
    byte cipherSuite;
#endif
    long noOpts = 0;
    const char* cipherName = NULL;
    const char* ianaName = NULL;
    WOLFSSL_METHOD* method = NULL;

    WOLFSSL* ssl = NULL;
    WOLFSSL_CTX* ctx = NULL;

    STACK_OF(SSL_CIPHER) *supportedCiphers = NULL;
    const SSL_CIPHER* cipher = NULL;

    jstring retString;
    (void)jcl;

    if (jenv == NULL) {
        return NULL;
    }

    if (protocolVersion < 0 || protocolVersion > 8) {
        WOLFSSL_MSG("Input protocol version invalid");
        return NULL;
    }

    XMEMSET(cipherList, 0, sizeof(cipherList));

    switch (protocolVersion) {
#ifndef NO_OLD_TLS
    #ifdef WOLFSSL_ALLOW_TLSV10
        case 1:
            method = wolfTLSv1_client_method();
            break;
    #endif
        case 2:
            method = wolfTLSv1_1_client_method();
            break;
#endif /* NO_OLD_TLS */
#ifndef WOLFSSL_NO_TLS12
        case 3:
            method = wolfTLSv1_2_client_method();
            noOpts = SSL_OP_NO_TLSv1_3;
            break;
#endif
#ifdef WOLFSSL_TLS13
        case 4:
            method = wolfTLSv1_3_client_method();
            noOpts = SSL_OP_NO_SSLv3 |
                     SSL_OP_NO_TLSv1 |
                     SSL_OP_NO_TLSv1_1 |
                     SSL_OP_NO_TLSv1_2;
            break;
#endif
        case 5:
            method = wolfSSLv23_client_method();
            break;
#ifdef WOLFSSL_DTLS
    #ifndef NO_OLD_TLS
        case 6:
            method = wolfDTLSv1_client_method();
            break;
    #endif
    #ifndef WOLFSSL_NO_TLS12
        case 7:
            method = wolfDTLSv1_2_client_method();
            break;
    #endif
    #ifdef WOLFSSL_DTLS13
        case 8:
            method = wolfDTLSv1_3_client_method();
            break;
    #endif
#endif
        default:
            WOLFSSL_MSG("Input protocol version invalid");
            return NULL;
    }

    /* create temporary WOLFSSL_CTX and WOLFSSL structs to get expected
     * available cipher list */
    ctx = wolfSSL_CTX_new(method);
    if (ctx == NULL) {
        return NULL;
    }

    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return NULL;
    }

    /* Filter cipher suites to only target protocol version */
    if (noOpts != 0) {
        wolfSSL_set_options(ssl, noOpts);
    }

    supportedCiphers = wolfSSL_get_ciphers_compat(ssl);
    if (supportedCiphers == NULL) {
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        return NULL;
    }

    numCiphers = sk_num(supportedCiphers);
    if (numCiphers == 0) {
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        return NULL;
    }

    for (i = 0; i < numCiphers; i++) {
        cipher = (const WOLFSSL_CIPHER*)sk_value(supportedCiphers, i);
        if (cipher != NULL) {
            cipherName =  wolfSSL_CIPHER_get_name(cipher);

        #if defined(WOLFSSL_CIPHER_INTERNALNAME) || \
            defined(NO_ERROR_STRINGS) || defined(WOLFSSL_QT)
            /* CIPHER_get_name() returns internal cipher format in this case,
             * need to convert to IANA format next */
            ret = wolfSSL_get_cipher_suite_from_name(cipherName,
                        &cipherSuite0, &cipherSuite, &flags);
            if (ret == 0) {
                ianaName = wolfSSL_get_cipher_name_iana_from_suite(
                                cipherSuite0, cipherSuite);
            }
        #else
            /* cipherName already in IANA format */
            ianaName = cipherName;
        #endif
            if (ianaName != NULL) {
                /* colon separated list, only prepend separator once cipherList
                 * already holds a name */
                if (cipherList[0] != '\0' &&
                    (XSTRLEN(cipherList) + 1) < sizeof(cipherList)) {
                    XSTRNCAT(cipherList, ":",
                        sizeof(cipherList) - XSTRLEN(cipherList) - 1);
                }
                if ((XSTRLEN(ianaName) + XSTRLEN(cipherList) + 1) <
                    sizeof(cipherList)) {
                    XSTRNCAT(cipherList, ianaName,
                        sizeof(cipherList) - XSTRLEN(cipherList) - 1);
                }
            }
        }
        /* reset ianaName to NULL for next loop */
        ianaName = NULL;
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);

    /* build and return Java String from cipherList array */
    retString = (*jenv)->NewStringUTF(jenv, cipherList);

    return retString;
}

#ifdef WOLFSSLJNI_USE_NATIVE_CRYPTOCB
/**
 * Default native wolfSSL crypto callback function.
 * This is called by default when wolfJSSE's WolfSSLProvider.registerDevId()
 * is called, and is called by the native JNI API below.
 *
 * This function should be directly edited here to meet required
 * functionality, or re-implemented and the registration point in the following
 * function below should be edited:
 *
 * Java_com_wolfssl_WolfSSL_wc_1CryptoCb_1RegisterDevice()
 */
int DefaultNativeCryptoDevCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    int ret = CRYPTOCB_UNAVAILABLE;
    (void)devId;
    (void)info;
    (void)ctx;

    /* Return CRYPTOCB_UNAVAILABLE to bypass HW and use SW. Edit function
     * body here for your correct/expected functionality. */
    return ret;
}
#endif /* WOLFSSLJNI_USE_NATIVE_CRYPTOCB */

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_wc_1CryptoCb_1RegisterDevice
  (JNIEnv* jenv, jclass jcl, jint devId)
{
    (void)jenv;
    (void)jcl;
    (void)devId;

#ifdef WOLF_CRYPTO_CB

    /* WOLFSSLJNI_USE_NATIVE_CRYPTOCB callback is mutually exclusive of other
     * callback support below, and is intended to meet a specific use case
     * where a single user-implemented native crypto callback needs to be
     * written and registered in the stub function above */
    #ifdef WOLFSSLJNI_USE_NATIVE_CRYPTOCB
        return wc_CryptoCb_RegisterDevice((int)devId,
                    DefaultNativeCryptoDevCb, NULL);
    #else
        /* Lookup the devId and see if it matches a known implementation.
         * For future hardware crypto implementations, please consider adding
         * directly to native wolfSSL if possible (ie: HW-specific code
         * inside wolfcrypt/src/port directory). */

        /* WISeKey VaultIC crypto callback implementation */
        #if defined(HAVE_CCBVAULTIC) && defined(WOLF_CRYPTO_CB_CMD)
            #include "ccb_vaultic.h"
            if(devId == CCBVAULTIC420_DEVID) {
                return wc_CryptoCb_RegisterDevice((int)devId,
                                                  ccbVaultIc_CryptoCb, NULL);
            }
        #endif

        /* could add additional elif blocks for ports / known callbacks */

        /* No matching callback, return CRYPTOCB_UNAVAILABLE */
        return CRYPTOCB_UNAVAILABLE;
    #endif
#else
    /* no-op if crypto callbacks not compiled into native wolfSSL */
    return 0;
#endif
}

JNIEXPORT void JNICALL Java_com_wolfssl_WolfSSL_wc_1CryptoCb_1UnRegisterDevice
  (JNIEnv* jenv, jclass jcl, jint devId)
{
    (void)jenv;
    (void)jcl;
    (void)devId;

#ifdef WOLF_CRYPTO_CB
    wc_CryptoCb_UnRegisterDevice((int)devId);
#else
    /* no-op if crypto callbacks not compiled into native wolfSSL */
    return;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledCRL
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef HAVE_CRL
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledCRLMonitor
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef HAVE_CRL_MONITOR
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledOCSP
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef HAVE_OCSP
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledPSK
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifndef NO_PSK
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledDTLS
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_DTLS
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledSendHrrCookie
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_SEND_HRR_COOKIE
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledAtomicUser
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef ATOMIC_USER
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledPKCallbacks
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef HAVE_PK_CALLBACKS
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledTLSExtendedMasterSecret
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#if defined(HAVE_EXTENDED_MASTER) && !defined(NO_WOLFSSL_CLIENT)
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledEMSAlwaysRequired
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WOLFSSL_EMS_ALWAYS_REQUIRED
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_isEnabledX25519HybridOnly
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifdef WC_X25519_HYBRID_ONLY
    return 1;
#else
    return 0;
#endif
}

JNIEXPORT jobjectArray JNICALL Java_com_wolfssl_WolfSSL_getProtocols
  (JNIEnv* jenv, jclass jcl)
{
    return Java_com_wolfssl_WolfSSL_getProtocolsMask(jenv, jcl, 0);
}

JNIEXPORT jobjectArray JNICALL Java_com_wolfssl_WolfSSL_getProtocolsMask
  (JNIEnv* jenv, jclass jcl, jlong mask)
{
    jobjectArray ret;
    int numProtocols = 0, idx = 0;

    (void)jcl;

    /* Get the number of protocols enabled, based on provided mask. Native
     * wolfSSL doesn't have mask values for DTLS, so we lump them together
     * with their corresponding TLS version, if correct defines are set. */
#ifdef WOLFSSL_TLS13
    if(!(mask & SSL_OP_NO_TLSv1_3)) {
        numProtocols += 1;
    #if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS13)
        numProtocols += 1;
    #endif
    }
#endif
#ifndef WOLFSSL_NO_TLS12
    if(!(mask & SSL_OP_NO_TLSv1_2))  {
        numProtocols += 1;
    #if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
        numProtocols += 1;
    #endif
    }
#endif
#ifndef NO_OLD_TLS
    if(!(mask & SSL_OP_NO_TLSv1_1)) {
        numProtocols += 1;
    }
#ifdef WOLFSSL_ALLOW_TLSV10
    if(!(mask & SSL_OP_NO_TLSv1)) {
        numProtocols += 1;
    #ifdef WOLFSSL_DTLS
        numProtocols += 1;
    #endif
    }
#endif /* WOLFSSL_ALLOW_TLSv10 */
#endif /* !NO_OLD_TLS */
#ifdef WOLFSSL_ALLOW_SSLV3
    if(!(mask & SSL_OP_NO_SSLv3)) {
        numProtocols += 1;
    }
#endif

    ret = (*jenv)->NewObjectArray(jenv, numProtocols,
            (*jenv)->FindClass(jenv, "java/lang/String"), NULL);
    if (ret == NULL) {
        return NULL;
    }

#ifdef WOLFSSL_TLS13
    if(!(mask & SSL_OP_NO_TLSv1_3)) {
        (*jenv)->SetObjectArrayElement(jenv, ret, idx++,
                (*jenv)->NewStringUTF(jenv, "TLSv1.3"));
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            throwWolfSSLJNIException(jenv, "Error setting TLSv1.3 string");
            return NULL;
        }
    }
#endif

#ifndef WOLFSSL_NO_TLS12
    if(!(mask & SSL_OP_NO_TLSv1_2)) {
        (*jenv)->SetObjectArrayElement(jenv, ret, idx++,
                (*jenv)->NewStringUTF(jenv, "TLSv1.2"));
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            throwWolfSSLJNIException(jenv, "Error setting TLSv1.2 string");
            return NULL;
        }
    }
#endif

#ifndef NO_OLD_TLS
    if(!(mask & SSL_OP_NO_TLSv1_1)) {
        (*jenv)->SetObjectArrayElement(jenv, ret, idx++,
                (*jenv)->NewStringUTF(jenv, "TLSv1.1"));
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            throwWolfSSLJNIException(jenv, "Error setting TLSv1.1 string");
            return NULL;
        }
    }
#ifdef WOLFSSL_ALLOW_TLSV10
    if(!(mask & SSL_OP_NO_TLSv1)) {
        (*jenv)->SetObjectArrayElement(jenv, ret, idx++,
                (*jenv)->NewStringUTF(jenv, "TLSv1"));
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            throwWolfSSLJNIException(jenv, "Error setting TLSv1 string");
            return NULL;
        }
    }
#endif /* WOLFSSL_ALLOW_TLSv10 */
#endif /* !NO_OLD_TLS */

#ifdef WOLFSSL_ALLOW_SSLV3
    if(!(mask & SSL_OP_NO_SSLv3)) {
        (*jenv)->SetObjectArrayElement(jenv, ret, idx++,
                (*jenv)->NewStringUTF(jenv, "SSLv3"));
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            throwWolfSSLJNIException(jenv, "Error setting SSLv3 string");
            return NULL;
        }
    }
#endif

#ifdef WOLFSSL_DTLS
    #if !defined(NO_OLD_TLS) && defined(WOLFSSL_ALLOW_TLSV10)
        if(!(mask & SSL_OP_NO_TLSv1)) {
            (*jenv)->SetObjectArrayElement(jenv, ret, idx++,
                    (*jenv)->NewStringUTF(jenv, "DTLSv1"));
            if ((*jenv)->ExceptionOccurred(jenv)) {
                (*jenv)->ExceptionDescribe(jenv);
                (*jenv)->ExceptionClear(jenv);
                throwWolfSSLJNIException(jenv, "Error setting DTLSv1 string");
                return NULL;
            }
        }
    #endif
    #ifndef WOLFSSL_NO_TLS12
        if(!(mask & SSL_OP_NO_TLSv1_2)) {
            (*jenv)->SetObjectArrayElement(jenv, ret, idx++,
                    (*jenv)->NewStringUTF(jenv, "DTLSv1.2"));
            if ((*jenv)->ExceptionOccurred(jenv)) {
                (*jenv)->ExceptionDescribe(jenv);
                (*jenv)->ExceptionClear(jenv);
                throwWolfSSLJNIException(jenv, "Error setting DTLSv1.2 string");
                return NULL;
            }
        }
    #endif
    #if defined(WOLFSSL_TLS13) && defined(WOLFSSL_DTLS13)
        if(!(mask & SSL_OP_NO_TLSv1_3)) {
            (*jenv)->SetObjectArrayElement(jenv, ret, idx++,
                    (*jenv)->NewStringUTF(jenv, "DTLSv1.3"));
            if ((*jenv)->ExceptionOccurred(jenv)) {
                (*jenv)->ExceptionDescribe(jenv);
                (*jenv)->ExceptionClear(jenv);
                throwWolfSSLJNIException(jenv, "Error setting DTLSv1.3 string");
                return NULL;
            }
        }
    #endif
#endif
    return ret;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getErrno
  (JNIEnv* jenv, jclass jcl)
{
    (void)jenv;
    (void)jcl;

#ifndef USE_WINDOWS_API
    return errno;
#else
    return WSAGetLastError();
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSL_getSNIFromBuffer
  (JNIEnv* jenv, jclass jcl, jbyteArray clientHello, jbyte type, jbyteArray sni)
{
#ifdef HAVE_SNI
    int ret = 0;
    byte* clientHelloBuf = NULL;
    byte* sniBuf = NULL;
    unsigned int inOutSz = 0;
    int helloSz = 0;
    jclass excClass = NULL;
    char errMsg[WOLFSSL_MAX_ERROR_SZ];
    (void)jcl;

    if (jenv == NULL) {
        return (jint)BAD_FUNC_ARG;
    }

    if (clientHello == NULL || sni == NULL) {
        excClass = (*jenv)->FindClass(jenv,
            "java/lang/IllegalArgumentException");
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            return (jint)BAD_FUNC_ARG;
        }
        (*jenv)->ThrowNew(jenv, excClass,
            "clientHello and sni must be non-null");
        return (jint)BAD_FUNC_ARG;
    }

    inOutSz = (unsigned int)(*jenv)->GetArrayLength(jenv, sni);
    if (inOutSz == 0) {
        return (jint)0;
    }

    helloSz = (*jenv)->GetArrayLength(jenv, clientHello);

    clientHelloBuf = (byte*)(*jenv)->GetByteArrayElements(jenv,
        clientHello, NULL);
    if (clientHelloBuf == NULL) {
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
        }
        return (jint)MEMORY_E;
    }

    sniBuf = (byte*)(*jenv)->GetByteArrayElements(jenv, sni, NULL);
    if (sniBuf == NULL) {
        (*jenv)->ReleaseByteArrayElements(jenv, clientHello,
            (jbyte*)clientHelloBuf, JNI_ABORT);
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
        }
        return (jint)MEMORY_E;
    }

    ret = wolfSSL_SNI_GetFromBuffer(clientHelloBuf, (unsigned int)helloSz,
        (byte)type, sniBuf, &inOutSz);

    if (ret == WOLFSSL_SUCCESS) {
        /* copy back SNI data to Java array */
        (*jenv)->ReleaseByteArrayElements(jenv, sni, (jbyte*)sniBuf, 0);
        (*jenv)->ReleaseByteArrayElements(jenv, clientHello,
            (jbyte*)clientHelloBuf, JNI_ABORT);

        return (jint)inOutSz;

    } else {
        /* discard, don't copy back */
        (*jenv)->ReleaseByteArrayElements(jenv, sni, (jbyte*)sniBuf, JNI_ABORT);
        (*jenv)->ReleaseByteArrayElements(jenv, clientHello,
            (jbyte*)clientHelloBuf, JNI_ABORT);

        if (ret < 0) {
            XSNPRINTF(errMsg, sizeof(errMsg),
                "wolfSSL_SNI_GetFromBuffer() failed: %d", ret);
            excClass = (*jenv)->FindClass(jenv, "com/wolfssl/WolfSSLException");
            if ((*jenv)->ExceptionOccurred(jenv)) {
                (*jenv)->ExceptionDescribe(jenv);
                (*jenv)->ExceptionClear(jenv);
                return (jint)ret;
            }
            (*jenv)->ThrowNew(jenv, excClass, errMsg);
            return (jint)ret;
        }
    }

    /* ret == 0: no SNI found, not an error */
    return (jint)0;

#else
    (void)jenv;
    (void)jcl;
    (void)clientHello;
    (void)type;
    (void)sni;
    return (jint)NOT_COMPILED_IN;
#endif /* HAVE_SNI */
}
