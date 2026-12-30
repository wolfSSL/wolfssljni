/* com_wolfssl_WolfSSLCertificate.c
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
#include <wolfssl/version.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/openssl/evp.h>    /* for EVP_PKEY functions */
#include <wolfssl/openssl/bn.h>     /* for WOLFSSL_BIGNUM functions */
#include <wolfssl/openssl/asn1.h>   /* for WOLFSSL_ASN1_INTEGER functions */
#include <wolfssl/openssl/x509v3.h> /* for WOLFSSL_X509_EXTENSION */
#include <wolfssl/error-ssl.h>

#include "com_wolfssl_globals.h"
#include "com_wolfssl_WolfSSLCertificate.h"

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1new
  (JNIEnv* jenv, jclass jcl)
{
    WOLFSSL_X509* x509 = NULL;
    (void)jcl;

    if (jenv == NULL) {
        return 0;
    }

    x509 = wolfSSL_X509_new();
    if (x509 == NULL) {
        return 0;
    }

    return (jlong)(uintptr_t)x509;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1subject_1name
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jlong x509NamePtr)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_X509_NAME* x509Name = (WOLFSSL_X509_NAME*)(uintptr_t)x509NamePtr;
    int ret = WOLFSSL_FAILURE;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || x509Name == NULL) {
        return ret;
    }

    ret = wolfSSL_X509_set_subject_name(x509, x509Name);

    return ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)x509NamePtr;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1issuer_1name
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jlong x509NamePtr)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_X509_NAME* x509Name = (WOLFSSL_X509_NAME*)(uintptr_t)x509NamePtr;
    int ret = WOLFSSL_FAILURE;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || x509Name == NULL) {
        return ret;
    }

    ret = wolfSSL_X509_set_issuer_name(x509, x509Name);

    return ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)x509NamePtr;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1issuer_1name_1from_1der
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jbyteArray certDer)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_X509* x509In = NULL;
    WOLFSSL_X509_NAME* name = NULL;
    byte* der = NULL;
    int derSz = 0;
    int ret = WOLFSSL_SUCCESS;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || certDer == NULL) {
        return WOLFSSL_FAILURE;
    }

    der = (byte*)(*jenv)->GetByteArrayElements(jenv, certDer, NULL);
    derSz = (*jenv)->GetArrayLength(jenv, certDer);

    if (der == NULL || derSz <= 0) {
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS) {
        x509In = wolfSSL_X509_load_certificate_buffer(der, derSz,
                    SSL_FILETYPE_ASN1);
        if (x509In == NULL) {
            ret = WOLFSSL_FAILURE;
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        /* CA subject name becomes this cert's issuer name. Pointer into
         * WOLFSSL_X509, no free needed on name. */
        name = wolfSSL_X509_get_subject_name(x509In);
        if (name == NULL) {
            ret = WOLFSSL_FAILURE;
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_X509_set_issuer_name(x509, name);
    }

    if (x509In != NULL) {
        wolfSSL_X509_free(x509In);
    }

    if (der != NULL) {
        (*jenv)->ReleaseByteArrayElements(jenv, certDer,
            (jbyte*)der, JNI_ABORT);
    }

    return ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)certDer;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1pubkey_1native_1open
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jint keyType, jbyteArray fileBytes, jint fileFormat)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;

    byte* fileBuf = NULL;
    int fileSz = 0;
    byte* derBuf = NULL;
    int derSz = 0;
    byte derAllocated = 0;
    WOLFSSL_EVP_PKEY* pub = NULL;
    unsigned char* rsaPubBuf = NULL;

    int ret = WOLFSSL_SUCCESS;
    (void)jcl;
    (void)keyType;

    if (jenv == NULL || x509 == NULL || fileBytes == NULL) {
        return WOLFSSL_FAILURE;
    }

    fileBuf = (byte*)(*jenv)->GetByteArrayElements(jenv, fileBytes, NULL);
    fileSz = (*jenv)->GetArrayLength(jenv, fileBytes);

    if (fileBuf == NULL || fileSz == 0) {
        ret = WOLFSSL_FAILURE;
    }

    /* convert PEM to DER if needed */
    if (ret == WOLFSSL_SUCCESS) {
        if ((int)fileFormat == WOLFSSL_FILETYPE_ASN1) {
            /* already in DER */
            derBuf = fileBuf;
            derSz = fileSz;
        }
        else {
            /* get needed buffer size */
            ret = wc_KeyPemToDer(fileBuf, fileSz, NULL, 0, NULL);
            if (ret <= 0) {
                ret = WOLFSSL_FAILURE;
            }
            else {
                derSz = ret;
                derBuf = (byte*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                if (derBuf == NULL) {
                    ret = WOLFSSL_FAILURE;
                }
                else {
                    ret = WOLFSSL_SUCCESS;
                    derAllocated = 1;
                    XMEMSET(derBuf, 0, derSz);
                }
            }
        }
    }

    /* convert PEM to DER if derBuf has been allocated */
    if (derAllocated == 1 && ret == WOLFSSL_SUCCESS) {
        ret = wc_KeyPemToDer(fileBuf, fileSz, derBuf, derSz, NULL);
        if (ret <= 0 || ret != derSz) {
            ret = WOLFSSL_FAILURE;
        }
        else {
            ret = WOLFSSL_SUCCESS;
        }
    }

    /* convert buffer into WOLFSSL_EVP_PKEY */
    if (ret == WOLFSSL_SUCCESS) {
        rsaPubBuf = derBuf;

        pub = wolfSSL_d2i_PUBKEY(NULL, (const unsigned char**)&rsaPubBuf, derSz);
        if (pub == NULL) {
            ret = WOLFSSL_FAILURE;
        }
    }

    /* set WOLFSSL_EVP_PKEY into WOLFSSL_X509 */
    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_X509_set_pubkey(x509, pub);
    }

    if (pub != NULL) {
        /* free WOLFSSL_EVP_PKEY, since X509_set_pubkey() makes copy */
        wolfSSL_EVP_PKEY_free(pub);
    }
    if (derAllocated == 1 && derBuf != NULL) {
        XMEMSET(derBuf, 0, derSz);
        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (fileBuf != NULL) {
        (*jenv)->ReleaseByteArrayElements(jenv, fileBytes,
            (jbyte*)fileBuf, JNI_ABORT);
    }

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)keyType;
    (void)fileBytes;
    (void)fileFormat;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1add_1altname
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jstring altName, jint type)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && defined(OPENSSL_EXTRA)
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    const char* name = NULL;
    int ret = WOLFSSL_SUCCESS;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || altName == NULL) {
        return WOLFSSL_FAILURE;
    }

    name = (*jenv)->GetStringUTFChars(jenv, altName, 0);

    if (name == NULL) {
        ret = WOLFSSL_FAILURE;
    }
    else {
        ret = wolfSSL_X509_add_altname(x509, name, (int)type);
        (*jenv)->ReleaseStringUTFChars(jenv, altName, name);
    }

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)altName;
    (void)type;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1add_1ext_1via_1nconf_1nid
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jint nid, jstring extValue, jboolean isCritical)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && defined(OPENSSL_EXTRA)
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    const char* value = NULL;
    int ret = WOLFSSL_SUCCESS;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || extValue == NULL) {
        return WOLFSSL_FAILURE;
    }

    value = (*jenv)->GetStringUTFChars(jenv, extValue, 0);
    if (value == NULL) {
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS) {
        ext = wolfSSL_X509V3_EXT_nconf_nid(NULL, NULL, (int)nid, value);
        if (ext == NULL) {
            ret = WOLFSSL_FAILURE;
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        if (isCritical == JNI_TRUE) {
            ret = wolfSSL_X509_EXTENSION_set_critical(ext, 1);
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_X509_add_ext(x509, ext, -1);
    }

    if (ext != NULL) {
        wolfSSL_X509_EXTENSION_free(ext);
    }

    if (value != NULL) {
        (*jenv)->ReleaseStringUTFChars(jenv, extValue, value);
    }

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)nid;
    (void)extValue;
    (void)isCritical;
    return (jint)NOT_COMPILED_IN;
#endif
}

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && defined(OPENSSL_EXTRA)
/* Set basicConstraints pathlen compatible with both pre-PR #12172 wolfSSL
 * and post-PR #12172 wolfSSL before adding the extension to WOLFSSL_X509.
 * Probes wolfSSL_ASN1_INTEGER_set(pathlenInt, 0):
 * - Pre-PR #12172 encodes DER TLV (02 01 00, length 3) and wolfSSL_X509_add_ext
 *   reads pathlen->length directly as the pathLen value.
 * - Post-PR #12172 encodes raw magnitude bytes (00, length 1) and
 *   wolfSSL_X509_add_ext decodes via wolfSSL_ASN1_INTEGER_get(). */
int NativeX509SetPathLen(WOLFSSL_ASN1_INTEGER* pathlenInt, int pathLen)
{
    int ret;

    if ((pathlenInt == NULL) || (pathLen < 0)) {
        return WOLFSSL_FAILURE;
    }

    ret = wolfSSL_ASN1_INTEGER_set(pathlenInt, 0);
    if (ret != WOLFSSL_SUCCESS) {
        return WOLFSSL_FAILURE;
    }

    if ((pathlenInt->length == 3) && (pathlenInt->data != NULL) &&
        (pathlenInt->data[0] == ASN_INTEGER) &&
        (pathlenInt->data[1] == 1) && (pathlenInt->data[2] == 0)) {
        pathlenInt->length = pathLen;
        return WOLFSSL_SUCCESS;
    }

    ret = wolfSSL_ASN1_INTEGER_set(pathlenInt, (long)pathLen);
    if (ret != WOLFSSL_SUCCESS) {
        return WOLFSSL_FAILURE;
    }

    return WOLFSSL_SUCCESS;
}
#endif

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1add_1ext_1via_1set_1object_1boolean
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jint nid, jboolean extValue, jboolean isCritical, jint pathLen)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && defined(OPENSSL_EXTRA)
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    int ret = WOLFSSL_SUCCESS;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return WOLFSSL_FAILURE;
    }

    /* pathLen >= 0 requires wolfSSL > 5.8.4 which includes fixes so
     * wolfSSL_ASN1_OBJECT_dup() copies pathlen and wolfSSL_X509_add_ext()
     * correctly sets pathLengthSet for DER encoding. Without these fixes,
     * pathLen is silently dropped during cert generation. */
    if (pathLen >= 0) {
#if !((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
      defined(WOLFSSL_PR9940_PATCH_APPLIED))
        return (jint)NOT_COMPILED_IN;
#endif
    }

    ext = wolfSSL_X509_EXTENSION_new();
    if (ext == NULL) {
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS) {
        if (isCritical == JNI_TRUE) {
            ret = wolfSSL_X509_EXTENSION_set_critical(ext, 1);
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        obj = wolfSSL_OBJ_nid2obj((int)nid);
        if (obj == NULL) {
            ret = WOLFSSL_FAILURE;
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        if (extValue == JNI_TRUE) {
            obj->ca = 1;
        }
        else {
            obj->ca = 0;
        }
    }

    if (ret == WOLFSSL_SUCCESS && pathLen >= 0) {
        obj->pathlen = wolfSSL_ASN1_INTEGER_new();
        if (obj->pathlen == NULL) {
            ret = WOLFSSL_FAILURE;
        }
        else {
            ret = NativeX509SetPathLen(obj->pathlen, (int)pathLen);
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_X509_EXTENSION_set_object(ext, obj);
    }

    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_X509_add_ext(x509, ext, -1);
    }

    if (obj != NULL) {
        wolfSSL_ASN1_OBJECT_free(obj);
    }
    if (ext != NULL) {
        wolfSSL_X509_EXTENSION_free(ext);
    }

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)nid;
    (void)extValue;
    (void)isCritical;
    (void)pathLen;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1notBefore
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jlong notBefore)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))

    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_ASN1_TIME* asnBefore = NULL;
    int ret = WOLFSSL_SUCCESS;
    time_t notBeforeTime = (time_t)notBefore;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return WOLFSSL_FAILURE;
    }

    /* Reject values the platform time_t cannot represent */
    if ((jlong)notBeforeTime != notBefore) {
        return WOLFSSL_FAILURE;
    }

    /* set time_t value into WOLFSSL_ASN1_TIME struct, no adjustment */
    asnBefore = wolfSSL_ASN1_TIME_adj(NULL, notBeforeTime, 0, 0);
    if (asnBefore == NULL) {
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_X509_set_notBefore(x509, asnBefore);
    }

    if (asnBefore != NULL) {
        wolfSSL_ASN1_TIME_free(asnBefore);
    }

    return ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)notBefore;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1notAfter
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jlong notAfter)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))

    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_ASN1_TIME* asnAfter = NULL;
    int ret = WOLFSSL_SUCCESS;
    time_t notAfterTime = (time_t)notAfter;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return WOLFSSL_FAILURE;
    }

    /* Reject values the platform time_t cannot represent */
    if ((jlong)notAfterTime != notAfter) {
        return WOLFSSL_FAILURE;
    }

    /* set time_t value into WOLFSSL_ASN1_TIME struct, no adjustment */
    asnAfter = wolfSSL_ASN1_TIME_adj(NULL, notAfterTime, 0, 0);
    if (asnAfter == NULL) {
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_X509_set_notAfter(x509, asnAfter);
    }

    if (asnAfter != NULL) {
        wolfSSL_ASN1_TIME_free(asnAfter);
    }

    return ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)notAfter;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1serialNumber
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jbyteArray serialBytes)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && defined(OPENSSL_EXTRA)
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_ASN1_INTEGER* serial = NULL;
    WOLFSSL_BIGNUM* bn = NULL;
    byte* serialBuf = NULL;
    int serialSz = 0;
    int i = 0;
    int nonZero = 0;
    int ret = WOLFSSL_SUCCESS;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || serialBytes == NULL) {
        return WOLFSSL_FAILURE;
    }

    serialBuf = (byte*)(*jenv)->GetByteArrayElements(jenv, serialBytes, NULL);
    serialSz = (*jenv)->GetArrayLength(jenv, serialBytes);

    /* Reject null, empty, oversized, negative two's-complement, or zero
     * serial bytes (RFC 5280 caps DER-encoded serials at 20 octets) */
    if (serialBuf == NULL || serialSz <= 0 ||
        serialSz > CTC_SERIAL_SIZE || (serialBuf[0] & 0x80) != 0) {
        ret = WOLFSSL_FAILURE;
    }
    if (ret == WOLFSSL_SUCCESS) {
        for (i = 0; i < serialSz; i++) {
            if (serialBuf[i] != 0) {
                nonZero = 1;
                break;
            }
        }
        if (!nonZero) {
            ret = WOLFSSL_FAILURE;
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        bn = wolfSSL_BN_bin2bn(serialBuf, serialSz, NULL);
        if (bn == NULL) {
            ret = WOLFSSL_FAILURE;
        }
        else {
            serial = wolfSSL_BN_to_ASN1_INTEGER(bn, NULL);
            wolfSSL_BN_free(bn);
            bn = NULL;
            if (serial == NULL) {
                ret = WOLFSSL_FAILURE;
            }
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        /* copies contents of ASN1_INTEGER, we can free below */
        ret = wolfSSL_X509_set_serialNumber(x509, serial);
    }

    if (serial != NULL) {
        wolfSSL_ASN1_INTEGER_free(serial);
    }

    if (serialBuf != NULL) {
        (*jenv)->ReleaseByteArrayElements(jenv, serialBytes,
            (jbyte*)serialBuf, JNI_ABORT);
    }

    return ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)serialBytes;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1subject_1key_1id
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jbyteArray skid)
{
    /* Subject/Authority Key ID support added after wolfSSL 5.8.4 in PR 9713.
     * Version check must be greater than 5.8.4 or patch from PR 9713 must be
     * applied and WOLFSSL_PR9713_PATCH_APPLIED defined when compiling this
     * wrapper. */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_EXT) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9713_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    byte* skidBuf = NULL;
    int skidSz = 0;
    int ret = WOLFSSL_FAILURE;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || skid == NULL) {
        return ret;
    }

    skidBuf = (byte*)(*jenv)->GetByteArrayElements(jenv, skid, NULL);
    skidSz = (*jenv)->GetArrayLength(jenv, skid);

    if (skidBuf != NULL && skidSz > 0) {
        ret = wolfSSL_X509_set_subject_key_id(x509, skidBuf, skidSz);
    }

    if (skidBuf != NULL) {
        (*jenv)->ReleaseByteArrayElements(jenv, skid,
            (jbyte*)skidBuf, JNI_ABORT);
    }

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)skid;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1subject_1key_1id_1ex
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    /* Subject/Authority Key ID support added after wolfSSL 5.8.4 in PR 9713.
     * Version check must be greater than 5.8.4 or patch from PR 9713 must be
     * applied and WOLFSSL_PR9713_PATCH_APPLIED defined when compiling this
     * wrapper. */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_EXT) && !defined(NO_SHA) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9713_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    int ret = WOLFSSL_FAILURE;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return ret;
    }

    ret = wolfSSL_X509_set_subject_key_id_ex(x509);

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1authority_1key_1id
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jbyteArray akid)
{
    /* Subject/Authority Key ID support added after wolfSSL 5.8.4 in PR 9713.
     * Version check must be greater than 5.8.4 or patch from PR 9713 must be
     * applied and WOLFSSL_PR9713_PATCH_APPLIED defined when compiling this
     * wrapper. */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_EXT) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9713_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    byte* akidBuf = NULL;
    int akidSz = 0;
    int ret = WOLFSSL_FAILURE;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || akid == NULL) {
        return ret;
    }

    akidBuf = (byte*)(*jenv)->GetByteArrayElements(jenv, akid, NULL);
    akidSz = (*jenv)->GetArrayLength(jenv, akid);

    if (akidBuf != NULL && akidSz > 0) {
        ret = wolfSSL_X509_set_authority_key_id(x509, akidBuf, akidSz);
    }

    if (akidBuf != NULL) {
        (*jenv)->ReleaseByteArrayElements(jenv, akid,
            (jbyte*)akidBuf, JNI_ABORT);
    }

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)akid;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1authority_1key_1id_1ex
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jlong issuerPtr)
{
    /* Subject/Authority Key ID support added after wolfSSL 5.8.4 in PR 9713.
     * Version check must be greater than 5.8.4 or patch from PR 9713 must be
     * applied and WOLFSSL_PR9713_PATCH_APPLIED defined when compiling this
     * wrapper. */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_EXT) && !defined(NO_SHA) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9713_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_X509* issuer = (WOLFSSL_X509*)(uintptr_t)issuerPtr;
    int ret = WOLFSSL_FAILURE;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || issuer == NULL) {
        return ret;
    }

    ret = wolfSSL_X509_set_authority_key_id_ex(x509, issuer);

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)issuerPtr;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1CRL_1set_1dist_1points
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jbyteArray der)
{
    /* CRL Distribution Points support added after wolfSSL 5.8.4 in PR 9713.
     * Version check must be greater than 5.8.4 or patch from PR 9713 must be
     * applied and WOLFSSL_PR9713_PATCH_APPLIED defined when compiling this
     * wrapper. */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_EXT) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9713_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    byte* derBuf = NULL;
    int derSz = 0;
    int ret = WOLFSSL_FAILURE;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || der == NULL) {
        return ret;
    }

    derBuf = (byte*)(*jenv)->GetByteArrayElements(jenv, der, NULL);
    derSz = (*jenv)->GetArrayLength(jenv, der);

    if (derBuf != NULL && derSz > 0) {
        ret = wolfSSL_X509_CRL_set_dist_points(x509, derBuf, derSz);
    }

    if (derBuf != NULL) {
        (*jenv)->ReleaseByteArrayElements(jenv, der,
            (jbyte*)derBuf, JNI_ABORT);
    }

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)der;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1CRL_1add_1dist_1point
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jstring uri, jboolean critical)
{
    /* CRL Distribution Points support added after wolfSSL 5.8.4 in PR 9713.
     * Version check must be greater than 5.8.4 or patch from PR 9713 must be
     * applied and WOLFSSL_PR9713_PATCH_APPLIED defined when compiling this
     * wrapper. */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    defined(WOLFSSL_CERT_EXT) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9713_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    const char* uriStr = NULL;
    int ret = WOLFSSL_FAILURE;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || uri == NULL) {
        return ret;
    }

    uriStr = (*jenv)->GetStringUTFChars(jenv, uri, 0);
    if (uriStr != NULL) {
        ret = wolfSSL_X509_CRL_add_dist_point(x509, uriStr,
                (critical == JNI_TRUE) ? 1 : 0);
        (*jenv)->ReleaseStringUTFChars(jenv, uri, uriStr);
    }

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)uri;
    (void)critical;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1set_1ns_1cert_1type
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jint nsCertType)
{
    /* Netscape Certificate Type support added after wolfSSL 5.8.4 in PR 9713.
     * Version check must be greater than 5.8.4 or patch from PR 9713 must be
     * applied and WOLFSSL_PR9713_PATCH_APPLIED defined when compiling this
     * wrapper. */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    !defined(IGNORE_NETSCAPE_CERT_TYPE) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9713_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    int ret = WOLFSSL_FAILURE;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return ret;
    }

    ret = wolfSSL_X509_set_ns_cert_type(x509, (int)nsCertType);

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)nsCertType;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1sign
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jint keyType, jbyteArray fileBytes, jint fileFormat, jstring digestAlg)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)) && \
    defined(WOLFSSL_CERT_GEN)
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;

    byte* fileBuf = NULL;
    int fileSz = 0;
    byte* derBuf = NULL;
    int derSz = 0;
    byte derAllocated = 0;
    WOLFSSL_EVP_PKEY* priv = NULL;
    const WOLFSSL_EVP_MD* md = NULL;
    unsigned char* rsaPrivBuf = NULL;
    const char* mdName = NULL;
    jboolean isCopy = JNI_FALSE;

    int ret = WOLFSSL_SUCCESS;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || fileBytes == NULL ||
        digestAlg == NULL) {
        return WOLFSSL_FAILURE;
    }

    fileBuf = (byte*)(*jenv)->GetByteArrayElements(jenv, fileBytes, &isCopy);
    fileSz = (*jenv)->GetArrayLength(jenv, fileBytes);

    if (fileBuf == NULL || fileSz == 0) {
        ret = WOLFSSL_FAILURE;
    }

    /* Set correct WOLFSSL_EVP_MD, does not need to be freed */
    if (ret == WOLFSSL_SUCCESS) {
        mdName = (*jenv)->GetStringUTFChars(jenv, digestAlg, 0);
        if (mdName == NULL) {
            ret = WOLFSSL_FAILURE;
        }
        else {
            md = wolfSSL_EVP_get_digestbyname(mdName);
            if (md == NULL) {
                ret = WOLFSSL_FAILURE;
            }
        }
    }

    /* convert PEM to DER if needed */
    if (ret == WOLFSSL_SUCCESS) {
        if ((int)fileFormat == WOLFSSL_FILETYPE_ASN1) {
            /* already in DER */
            derBuf = fileBuf;
            derSz = fileSz;
        }
        else {
            /* get needed buffer size */
            ret = wc_KeyPemToDer(fileBuf, fileSz, NULL, 0, NULL);
            if (ret <= 0) {
                ret = WOLFSSL_FAILURE;
            }
            else {
                derSz = ret;
                derBuf = (byte*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                if (derBuf == NULL) {
                    ret = WOLFSSL_FAILURE;
                }
                else {
                    ret = WOLFSSL_SUCCESS;
                    derAllocated = 1;
                    XMEMSET(derBuf, 0, derSz);
                }
            }
        }
    }

    /* convert PEM to DER if derBuf has been allocated */
    if (derAllocated == 1 && ret == WOLFSSL_SUCCESS) {
        ret = wc_KeyPemToDer(fileBuf, fileSz, derBuf, derSz, NULL);
        if (ret <= 0 || ret != derSz) {
            ret = WOLFSSL_FAILURE;
        }
        else {
            ret = WOLFSSL_SUCCESS;
        }
    }

    /* convert buffer into WOLFSSL_EVP_PKEY */
    if (ret == WOLFSSL_SUCCESS) {
        rsaPrivBuf = derBuf;

        priv = wolfSSL_d2i_PrivateKey((int)keyType, NULL,
                (const unsigned char**)&rsaPrivBuf, derSz);
        if (priv == NULL) {
            ret = WOLFSSL_FAILURE;
        }
    }

    /* set version to v3 (only supported currently */
    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_X509_set_version(x509, 2L);
    }

    /* sign WOLFSSL_X509 with WOLFSSL_EVP_PKEY, wolfSSL_X509_sign() returns
     * signature size on success or WOLFSSL_FAILURE (0) on error */
    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_X509_sign(x509, priv, md);
        if (ret > 0) {
            ret = WOLFSSL_SUCCESS;
        }
        else {
            ret = WOLFSSL_FAILURE;
        }
    }

    if (priv != NULL) {
        wolfSSL_EVP_PKEY_free(priv);
    }
    if (derAllocated == 1 && derBuf != NULL) {
    #if (LIBWOLFSSL_VERSION_HEX >= 0x05008004) && \
        !defined(WOLFSSL_NO_FORCE_ZERO)
        wc_ForceZero(derBuf, derSz);
    #else
        XMEMSET(derBuf, 0, derSz);
    #endif
        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (fileBuf != NULL) {
        /* Only zero if JVM made a copy */
        if (isCopy == JNI_TRUE) {
        #if (LIBWOLFSSL_VERSION_HEX >= 0x05008004) && \
            !defined(WOLFSSL_NO_FORCE_ZERO)
            wc_ForceZero(fileBuf, fileSz);
        #else
            XMEMSET(fileBuf, 0, fileSz);
        #endif
        }
        (*jenv)->ReleaseByteArrayElements(jenv, fileBytes,
            (jbyte*)fileBuf, JNI_ABORT);
    }
    if (mdName != NULL) {
        (*jenv)->ReleaseStringUTFChars(jenv, digestAlg, mdName);
    }

    return (jint)ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)keyType;
    (void)fileBytes;
    (void)fileFormat;
    (void)digestAlg;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1load_1certificate_1buffer
  (JNIEnv* jenv, jclass jcl, jbyteArray in, jint format)
{
    WOLFSSL_X509* x509 = NULL;
    byte* certBuf = NULL;
    word32 certBufSz = 0;
    (void)jcl;

    if (jenv == NULL || in == NULL) {
        return 0;
    }

    /* get array, might be copy or direct depending on implementation */
    certBuf = (byte*)(*jenv)->GetByteArrayElements(jenv, in, NULL);
    certBufSz = (*jenv)->GetArrayLength(jenv, in);

    if (certBuf != NULL && certBufSz > 0) {
        x509 = wolfSSL_X509_load_certificate_buffer(certBuf, certBufSz, format);
    }

    /* release array, don't copy back contents */
    if (certBuf != NULL) {
        (*jenv)->ReleaseByteArrayElements(jenv, in,
            (jbyte*)certBuf, JNI_ABORT);
    }

    return (jlong)(uintptr_t)x509;
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1load_1certificate_1file
  (JNIEnv* jenv, jclass jcl, jstring filename, jint format)
{
#ifndef NO_FILESYSTEM
    WOLFSSL_X509* x509 = NULL;
    const char* path = NULL;
    (void)jcl;

    if (jenv == NULL || filename == NULL) {
        return 0;
    }

    path = (*jenv)->GetStringUTFChars(jenv, filename, 0);

    if (path != NULL) {
        x509 = wolfSSL_X509_load_certificate_file(path, format);
        (*jenv)->ReleaseStringUTFChars(jenv, filename, path);
    }

    return (jlong)(uintptr_t)x509;
#else
    (void)jenv;
    (void)jcl;
    (void)filename;
    (void)format;
    return 0;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1check_1host
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jstring chk, jlong flags, jlong peerNamePtr)
{
#ifndef NO_ASN
    int ret = WOLFSSL_FAILURE;
    const char* hostname = NULL;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;
    (void)peerNamePtr;

    if (jenv == NULL || chk == NULL) {
        return WOLFSSL_FAILURE;
    }

    hostname = (*jenv)->GetStringUTFChars(jenv, chk, 0);
    if (hostname != NULL) {
        /* peerNamePtr not used */
        ret = wolfSSL_X509_check_host(x509, hostname,
            XSTRLEN(hostname), (unsigned int)flags, NULL);
        (*jenv)->ReleaseStringUTFChars(jenv, chk, hostname);
    }

    return (jint)ret;

#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)chk;
    (void)flags;
    (void)peerNamePtr;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1check_1ip_1asc
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jstring ipasc, jlong flags)
{
#ifndef NO_ASN
    int ret = WOLFSSL_FAILURE;
    const char* ip = NULL;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || ipasc == NULL) {
        return WOLFSSL_FAILURE;
    }

    /* Matches only iPAddress SAN entries. Does not fall back to Subject CN or
       a dNSName, required for IP address ref identities (RFC 6125/2818). */
    ip = (*jenv)->GetStringUTFChars(jenv, ipasc, 0);
    if (ip != NULL) {
        ret = wolfSSL_X509_check_ip_asc(x509, ip, (unsigned int)flags);
        (*jenv)->ReleaseStringUTFChars(jenv, ipasc, ip);
    }

    return (jint)ret;

#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    (void)ipasc;
    (void)flags;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jbyteArray JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1der
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    int sz = 0;
    const byte* der = NULL;
    jbyteArray  derArr = NULL;
    jclass excClass = NULL;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    der = wolfSSL_X509_get_der(x509, &sz);
    if (der == NULL || sz == 0) {
        return NULL;
    }

    derArr = (*jenv)->NewByteArray(jenv, sz);
    if (derArr == NULL) {
        throwWolfSSLJNIException(jenv,
            "Failed to create byte array in native X509_get_der");
        return NULL;
    }

    excClass = (*jenv)->FindClass(jenv, "com/wolfssl/WolfSSLJNIException");
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
        (*jenv)->DeleteLocalRef(jenv, derArr);
        return NULL;
    }

    (*jenv)->SetByteArrayRegion(jenv, derArr, 0, sz, (jbyte*)der);
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
        (*jenv)->DeleteLocalRef(jenv, derArr);
        (*jenv)->ThrowNew(jenv, excClass,
                "Failed to set byte region in native X509_get_der");
        return NULL;
    }
    return derArr;
}

JNIEXPORT jbyteArray JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1pem
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#ifdef WOLFSSL_DER_TO_PEM
    int sz = 0;
    const byte* der = NULL;
    byte* pem = NULL;
    int pemSz = 0;
    jbyteArray pemArr = NULL;
    jclass excClass = NULL;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    der = wolfSSL_X509_get_der(x509, &sz);
    if (der == NULL || sz == 0) {
        return NULL;
    }

    pemSz = wc_DerToPem(der, sz, NULL, 0, CERT_TYPE);
    if (pemSz < 0) {
        return NULL;
    }

    pem = (byte*)XMALLOC(pemSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (pem == NULL) {
        return NULL;
    }
    XMEMSET(pem, 0, pemSz);

    pemSz = wc_DerToPem(der, sz, pem, pemSz, CERT_TYPE);
    if (pemSz < 0) {
        XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }

    pemArr = (*jenv)->NewByteArray(jenv, pemSz);
    if (pemArr == NULL) {
        throwWolfSSLJNIException(jenv,
            "Failed to create byte array in native X509_get_pem");
        XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }

    excClass = (*jenv)->FindClass(jenv, "com/wolfssl/WolfSSLJNIException");
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
        (*jenv)->DeleteLocalRef(jenv, pemArr);
        XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }

    (*jenv)->SetByteArrayRegion(jenv, pemArr, 0, pemSz, (jbyte*)pem);
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
        (*jenv)->DeleteLocalRef(jenv, pemArr);
        (*jenv)->ThrowNew(jenv, excClass,
                "Failed to set byte region in native X509_get_pem");
        XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }

    XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return pemArr;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return NULL;
#endif
}

JNIEXPORT jbyteArray JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1tbs
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    jbyteArray tbsArr;
    int sz;
    const unsigned char* tbs;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    jclass excClass = NULL;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    tbs = wolfSSL_X509_get_tbs(x509, &sz);
    if (tbs == NULL) {
        return NULL;
    }

    tbsArr = (*jenv)->NewByteArray(jenv, sz);
    if (tbsArr == NULL) {
        throwWolfSSLJNIException(jenv,
            "Failed to create byte array in native X509_get_tbs");
        return NULL;
    }

    excClass = (*jenv)->FindClass(jenv, "com/wolfssl/WolfSSLJNIException");
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
        (*jenv)->DeleteLocalRef(jenv, tbsArr);
        return NULL;
    }

    (*jenv)->SetByteArrayRegion(jenv, tbsArr, 0, sz, (jbyte*)tbs);
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
        (*jenv)->DeleteLocalRef(jenv, tbsArr);
        (*jenv)->ThrowNew(jenv, excClass,
                "Failed to set byte region in native X509_get_tbs");
        return NULL;
    }
    return tbsArr;
}

JNIEXPORT void JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1free
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return;
    }

    wolfSSL_X509_free(x509);
}

#define MAX_SERIAL_SIZE 32
JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1serial_1number
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jbyteArray out)
{
    unsigned char s[MAX_SERIAL_SIZE];
    int sz = MAX_SERIAL_SIZE;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    jclass excClass = NULL;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    if (wolfSSL_X509_get_serial_number(x509, s, &sz) == WOLFSSL_SUCCESS) {
        /* find exception class */
        excClass = (*jenv)->FindClass(jenv, "com/wolfssl/WolfSSLJNIException");
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            return 0;
        }

        (*jenv)->SetByteArrayRegion(jenv, out, 0, sz, (jbyte*)s);
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);

            (*jenv)->ThrowNew(jenv, excClass,
                    "Failed to set byte region in native X509_get_serial_number");
            return 0;
        }
        return sz;
    }
    return 0;
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1notBefore
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#if LIBWOLFSSL_VERSION_HEX >= 0x04002000
    WOLFSSL_ASN1_TIME* date = NULL;
#else
    const unsigned char* date = NULL;
#endif
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    char timeStr[CTC_DATE_SIZE];
    char* dateStr = NULL;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

#if LIBWOLFSSL_VERSION_HEX >= 0x04002000
    date = wolfSSL_X509_get_notBefore(x509);
#else
    date = wolfSSL_X509_notBefore(x509);
#endif
    /* returns string holding date i.e. "Thu Jan 07 08:23:09 MST 2021" */
    if (date != NULL) {
        dateStr = wolfSSL_ASN1_TIME_to_string((WOLFSSL_ASN1_TIME*)date,
            timeStr, sizeof(timeStr));
        if (dateStr != NULL) {
            return (*jenv)->NewStringUTF(jenv, dateStr);
        }
    }
    return NULL;
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1notAfter
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#if LIBWOLFSSL_VERSION_HEX >= 0x04002000
    WOLFSSL_ASN1_TIME* date = NULL;
#else
    const unsigned char* date = NULL;
#endif
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    char timeStr[CTC_DATE_SIZE];
    char* dateStr = NULL;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

#if LIBWOLFSSL_VERSION_HEX >= 0x04002000
    date = wolfSSL_X509_get_notAfter(x509);
#else
    date = wolfSSL_X509_notAfter(x509);
#endif
    /* returns string holding date i.e. "Thu Jan 07 08:23:09 MST 2021" */
    if (date != NULL) {
        dateStr = wolfSSL_ASN1_TIME_to_string((WOLFSSL_ASN1_TIME*)date,
            timeStr, sizeof(timeStr));
        if (dateStr != NULL) {
            return (*jenv)->NewStringUTF(jenv, dateStr);
        }
    }
    return NULL;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1version
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return 0;
    }

    return (jint)wolfSSL_X509_version(x509);
}

JNIEXPORT jbyteArray JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1signature
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    int sz = 0;
    unsigned char* buf = NULL;
    jbyteArray ret = NULL;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    if (wolfSSL_X509_get_signature(x509, NULL, &sz) != WOLFSSL_SUCCESS) {
        return NULL;
    }

    ret = (*jenv)->NewByteArray(jenv, sz);
    if (!ret) {
        throwWolfSSLJNIException(jenv,
            "Failed to create byte array in native X509_get_signature");
        return NULL;
    }

    buf = (unsigned char*)XMALLOC(sz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        (*jenv)->DeleteLocalRef(jenv, ret);
        return NULL;
    }

    if (wolfSSL_X509_get_signature(x509, buf, &sz) != WOLFSSL_SUCCESS) {
        (*jenv)->DeleteLocalRef(jenv, ret);
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }

    (*jenv)->SetByteArrayRegion(jenv, ret, 0, sz, (jbyte*)buf);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
        (*jenv)->DeleteLocalRef(jenv, ret);
        return NULL;
    }

    return ret;
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1signature_1type
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    int type;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    type = wolfSSL_X509_get_signature_type(x509);

    switch (type) {
        case CTC_SHAwDSA:
            return (*jenv)->NewStringUTF(jenv, "SHAwithDSA");
        case CTC_MD2wRSA:
            return (*jenv)->NewStringUTF(jenv, "MD2withRSA");
        case CTC_MD5wRSA:
            return (*jenv)->NewStringUTF(jenv, "MD5withRSA");
        case CTC_SHAwRSA:
            return (*jenv)->NewStringUTF(jenv, "SHAwithRSA");
        case CTC_SHAwECDSA:
            return (*jenv)->NewStringUTF(jenv, "SHAwithECDSA");
        case CTC_SHA224wRSA:
            return (*jenv)->NewStringUTF(jenv, "SHA224withRSA");
        case CTC_SHA224wECDSA:
            return (*jenv)->NewStringUTF(jenv, "SHA224withECDSA");
        case CTC_SHA256wRSA:
            return (*jenv)->NewStringUTF(jenv, "SHA256withRSA");
        case CTC_SHA256wECDSA:
            return (*jenv)->NewStringUTF(jenv, "SHA256withECDSA");
        case CTC_SHA384wRSA:
            return (*jenv)->NewStringUTF(jenv, "SHA384withRSA");
        case CTC_SHA384wECDSA:
            return (*jenv)->NewStringUTF(jenv, "SHA384withECDSA");
        case CTC_SHA512wRSA:
            return (*jenv)->NewStringUTF(jenv, "SHA512withRSA");
        case CTC_SHA512wECDSA:
            return (*jenv)->NewStringUTF(jenv, "SHA512withECDSA");
#if LIBWOLFSSL_VERSION_HEX >= 0x04008000
        case CTC_SHA256wDSA:
            return (*jenv)->NewStringUTF(jenv, "SHA256withDSA");
        case CTC_SHA3_224wRSA:
            return (*jenv)->NewStringUTF(jenv, "SHA3-224withRSA");
        case CTC_SHA3_224wECDSA:
            return (*jenv)->NewStringUTF(jenv, "SHA3-224withECDSA");
        case CTC_SHA3_256wRSA:
            return (*jenv)->NewStringUTF(jenv, "SHA3-256withRSA");
        case CTC_SHA3_256wECDSA:
            return (*jenv)->NewStringUTF(jenv, "SHA3-256withECDSA");
        case CTC_SHA3_384wRSA:
            return (*jenv)->NewStringUTF(jenv, "SHA3-384withRSA");
        case CTC_SHA3_384wECDSA:
            return (*jenv)->NewStringUTF(jenv, "SHA3-384withECDSA");
        case CTC_SHA3_512wRSA:
            return (*jenv)->NewStringUTF(jenv, "SHA3-512withRSA");
        case CTC_SHA3_512wECDSA:
            return (*jenv)->NewStringUTF(jenv, "SHA3-512withECDSA");
#endif
        case CTC_ED25519:
            return (*jenv)->NewStringUTF(jenv, "ED25519");
        case CTC_RSASSAPSS:
            return (*jenv)->NewStringUTF(jenv, "RSASSA-PSS");
#ifdef HAVE_ED448
        case CTC_ED448:
            return (*jenv)->NewStringUTF(jenv, "ED448");
#endif
#if defined(WOLFSSL_HAVE_MLDSA)
        /* wolfSSL with ML-DSA naming, after the API rename. */
        case CTC_ML_DSA_44:
            return (*jenv)->NewStringUTF(jenv, "ML-DSA-44");
        case CTC_ML_DSA_65:
            return (*jenv)->NewStringUTF(jenv, "ML-DSA-65");
        case CTC_ML_DSA_87:
            return (*jenv)->NewStringUTF(jenv, "ML-DSA-87");
#elif defined(HAVE_DILITHIUM) && LIBWOLFSSL_VERSION_HEX >= 0x05007004
        /* Released wolfSSL with legacy Dilithium naming. The
         * CTC_ML_DSA_LEVEL* names exist from wolfSSL 5.7.4, the first
         * release able to parse final ML-DSA OID certificates. Releases
         * <= 5.7.2 only know draft Dilithium OIDs. */
        case CTC_ML_DSA_LEVEL2:
            return (*jenv)->NewStringUTF(jenv, "ML-DSA-44");
        case CTC_ML_DSA_LEVEL3:
            return (*jenv)->NewStringUTF(jenv, "ML-DSA-65");
        case CTC_ML_DSA_LEVEL5:
            return (*jenv)->NewStringUTF(jenv, "ML-DSA-87");
#endif
        default:
            throwWolfSSLJNIException(jenv, "Unknown signature type");
            return NULL;
    }
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1signature_1OID
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    WOLFSSL_ASN1_OBJECT* obj;
    char oid[40];
    int  oidSz = sizeof(oid);
    int  nid;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    nid = wolfSSL_X509_get_signature_nid(x509);
    obj = wolfSSL_OBJ_nid2obj(nid);
    if (obj == NULL) {
        return NULL;
    }

    oidSz = wolfSSL_OBJ_obj2txt(oid, oidSz, obj, 1);
    wolfSSL_ASN1_OBJECT_free(obj);
    if (oidSz <= 0) {
        return NULL;
    }

    return (*jenv)->NewStringUTF(jenv, oid);
}

JNIEXPORT jbyteArray JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1print
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    WOLFSSL_BIO* bio;
    int sz = 0;
    char* mem = NULL;
    jbyteArray  memArr = NULL;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem());
    if (bio == NULL) {
        return NULL;
    }

    if (wolfSSL_X509_print(bio, x509) != WOLFSSL_SUCCESS) {
        wolfSSL_BIO_free(bio);
        return NULL;
    }

    sz = wolfSSL_BIO_get_mem_data(bio, &mem);
    if (sz > 0 && mem != NULL) {

        memArr = (*jenv)->NewByteArray(jenv, sz);
        if (memArr == NULL) {
            wolfSSL_BIO_free(bio);
            return NULL;
        }

        (*jenv)->SetByteArrayRegion(jenv, memArr, 0, sz, (jbyte*)mem);
        if ((*jenv)->ExceptionOccurred(jenv)) {
            /* failed to set byte region */
            (*jenv)->DeleteLocalRef(jenv, memArr);
            wolfSSL_BIO_free(bio);
            return NULL;
        }
    }
    wolfSSL_BIO_free(bio);
    return memArr;
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1isCA
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return 0;
    }

    return (jint)wolfSSL_X509_get_isCA(x509);
}


JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1subject_1name
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    WOLFSSL_X509_NAME* name = NULL;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    jstring ret = NULL;
    char* subj = NULL;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    name = wolfSSL_X509_get_subject_name(x509);
    if (name != NULL) {
        subj = wolfSSL_X509_NAME_oneline(name, NULL, 0);
        if (subj == NULL) {
            return NULL;
        }
        ret = (*jenv)->NewStringUTF(jenv, subj);
        XFREE(subj, NULL, DYNAMIC_TYPE_OPENSSL);
        return ret;
    }
    return NULL;
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1issuer_1name
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    WOLFSSL_X509_NAME* name = NULL;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    jstring ret = NULL;
    char* isur = NULL;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    name = wolfSSL_X509_get_issuer_name(x509);
    if (name != NULL) {
        isur = wolfSSL_X509_NAME_oneline(name, NULL, 0);
        if (isur == NULL) {
            return NULL;
        }
        ret = (*jenv)->NewStringUTF(jenv, isur);
        XFREE(isur, NULL, DYNAMIC_TYPE_OPENSSL);
        return ret;
    }
    return NULL;
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1subject_1name_1ptr
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA_X509_SMALL) || defined(KEEP_PEER_CERT) || \
     defined(SESSION_CERTS))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_X509_NAME* name = NULL;

    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return 0;
    }

    name = wolfSSL_X509_get_subject_name(x509);
    if (name == NULL) {
        return 0;
    }

    return (jlong)(uintptr_t)name;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return (jlong)0;
#endif
}

JNIEXPORT jbyteArray JNICALL
Java_com_wolfssl_WolfSSLCertificate_X509_1get_1subject_1name_1DER
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_X509_NAME* name = NULL;
    unsigned char* derBuf = NULL;
    unsigned char* derPtr = NULL;
    int derSz = 0;
    jbyteArray ret = NULL;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    /* Get subject name */
    name = wolfSSL_X509_get_subject_name(x509);
    if (name == NULL) {
        return NULL;
    }

    /* Convert to DER, first call gets size */
    derSz = wolfSSL_i2d_X509_NAME(name, NULL);
    if (derSz <= 0) {
        return NULL;
    }

    /* Allocate buffer */
    derBuf = (unsigned char*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (derBuf == NULL) {
        return NULL;
    }

    /* Convert to DER */
    derPtr = derBuf;
    derSz = wolfSSL_i2d_X509_NAME(name, &derPtr);
    if (derSz <= 0) {
        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }

    /* Create Java byte array */
    ret = (*jenv)->NewByteArray(jenv, derSz);
    if (ret == NULL) {
        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }

    (*jenv)->SetByteArrayRegion(jenv, ret, 0, derSz, (jbyte*)derBuf);
    if ((*jenv)->ExceptionCheck(jenv)) {
        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }
    XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return NULL;
#endif
}

JNIEXPORT jbyteArray JNICALL
Java_com_wolfssl_WolfSSLCertificate_X509_1get_1issuer_1name_1DER
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_X509_NAME* name = NULL;
    unsigned char* derBuf = NULL;
    unsigned char* derPtr = NULL;
    int derSz = 0;
    jbyteArray ret = NULL;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    /* Get issuer name */
    name = wolfSSL_X509_get_issuer_name(x509);
    if (name == NULL) {
        return NULL;
    }

    /* Convert to DER, first call gets size */
    derSz = wolfSSL_i2d_X509_NAME(name, NULL);
    if (derSz <= 0) {
        return NULL;
    }

    /* Allocate buffer */
    derBuf = (unsigned char*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (derBuf == NULL) {
        return NULL;
    }

    /* Convert to DER */
    derPtr = derBuf;
    derSz = wolfSSL_i2d_X509_NAME(name, &derPtr);
    if (derSz <= 0) {
        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }

    /* Create Java byte array */
    ret = (*jenv)->NewByteArray(jenv, derSz);
    if (ret == NULL) {
        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }

    (*jenv)->SetByteArrayRegion(jenv, ret, 0, derSz, (jbyte*)derBuf);
    if ((*jenv)->ExceptionCheck(jenv)) {
        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }
    XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return NULL;
#endif
}

JNIEXPORT jbyteArray JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1pubkey
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    int sz = 0;
    unsigned char* buf;
    jbyteArray ret;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    if (wolfSSL_X509_get_pubkey_buffer(x509, NULL, &sz) != WOLFSSL_SUCCESS) {
        return NULL;
    }

    ret = (*jenv)->NewByteArray(jenv, sz);
    if (!ret) {
        throwWolfSSLJNIException(jenv,
            "Failed to create byte array in native X509_get_pubkey");
        return NULL;
    }

    buf = (unsigned char*)XMALLOC(sz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        (*jenv)->DeleteLocalRef(jenv, ret);
        return NULL;
    }

    if (wolfSSL_X509_get_pubkey_buffer(x509, buf, &sz) != WOLFSSL_SUCCESS) {
        (*jenv)->DeleteLocalRef(jenv, ret);
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }

    (*jenv)->SetByteArrayRegion(jenv, ret, 0, sz, (jbyte*)buf);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
        (*jenv)->DeleteLocalRef(jenv, ret);
        return NULL;
    }

    return ret;
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1pubkey_1type
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    int type;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    type = wolfSSL_X509_get_pubkey_type(x509);
    switch (type) {
        case RSAk:
            return (*jenv)->NewStringUTF(jenv, "RSA");
        case ECDSAk:
            return (*jenv)->NewStringUTF(jenv, "ECC");
        case DSAk:
            return (*jenv)->NewStringUTF(jenv, "DSA");
        case ED25519k:
        case ED448k:
            return (*jenv)->NewStringUTF(jenv, "EdDSA");
        case RSAPSSk:
            return (*jenv)->NewStringUTF(jenv, "RSASSA-PSS");
#if defined(WOLFSSL_HAVE_MLDSA) || \
    (defined(HAVE_DILITHIUM) && LIBWOLFSSL_VERSION_HEX >= 0x05007004)
        case ML_DSA_LEVEL2k:
        case ML_DSA_LEVEL3k:
        case ML_DSA_LEVEL5k:
            return (*jenv)->NewStringUTF(jenv, "ML-DSA");
#endif
        default:
            throwWolfSSLJNIException(jenv, "Unknown public key type");
            return NULL;
    }
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1pathLength
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return 0;
    }

    if (wolfSSL_X509_get_isSet_pathLength(x509)) {
        return (jint)wolfSSL_X509_get_pathLength(x509);
    }
    else {
        return (jint)-1;
    }
}

JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1verify
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jbyteArray pubKey, jint pubKeySz)
{
    WOLFSSL_EVP_PKEY* pkey;
    int ret;
    unsigned char* buff = NULL;
#if LIBWOLFSSL_VERSION_HEX >= 0x04004000
    const unsigned char* ptr = NULL;
#else
    unsigned char* ptr = NULL;
#endif
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;

    (void)jcl;

    if (!jenv || !pubKey || ((int)pubKeySz < 0))
        return BAD_FUNC_ARG;

    /* find exception class */
    jclass excClass = (*jenv)->FindClass(jenv,
            "com/wolfssl/WolfSSLJNIException");
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);
        return WOLFSSL_FAILURE;
    }

    buff = (unsigned char*)XMALLOC(pubKeySz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buff == NULL) {
        return MEMORY_E;
    }
    XMEMSET(buff, 0, pubKeySz);

    (*jenv)->GetByteArrayRegion(jenv, pubKey, 0, pubKeySz, (jbyte*)buff);
    if ((*jenv)->ExceptionOccurred(jenv)) {
        (*jenv)->ExceptionDescribe(jenv);
        (*jenv)->ExceptionClear(jenv);

        XFREE(buff, NULL, DYNAMIC_TYPE_TMP_BUFFER);

        (*jenv)->ThrowNew(jenv, excClass,
                "Failed to get byte region in native wolfSSL_X509_verify");

        return WOLFSSL_FAILURE;
    }
    ptr = buff;

    pkey = wolfSSL_d2i_PUBKEY(NULL, &ptr, (int)pubKeySz);
    if (pkey == NULL) {
        XFREE(buff, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return WOLFSSL_FAILURE;
    }

    ret = wolfSSL_X509_verify(x509, pkey);

    wolfSSL_EVP_PKEY_free(pkey);
    XFREE(buff, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;

}

JNIEXPORT jbooleanArray JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1key_1usage
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    jbooleanArray ret = NULL;
    jboolean values[16];
    unsigned short kuse;
    int len = 9;
    int i;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    kuse = wolfSSL_X509_get_keyUsage(x509);
    if (kuse != 0) {
        values[0] = (kuse & KEYUSE_DIGITAL_SIG)? JNI_TRUE : JNI_FALSE;
        values[1] = (kuse & KEYUSE_CONTENT_COMMIT)? JNI_TRUE : JNI_FALSE;
        values[2] = (kuse & KEYUSE_KEY_ENCIPHER)? JNI_TRUE : JNI_FALSE;
        values[3] = (kuse & KEYUSE_DATA_ENCIPHER)? JNI_TRUE : JNI_FALSE;
        values[4] = (kuse & KEYUSE_KEY_AGREE)? JNI_TRUE : JNI_FALSE;
        values[5] = (kuse & KEYUSE_KEY_CERT_SIGN)? JNI_TRUE : JNI_FALSE;
        values[6] = (kuse & KEYUSE_CRL_SIGN)? JNI_TRUE : JNI_FALSE;
        values[7] = (kuse & KEYUSE_ENCIPHER_ONLY)? JNI_TRUE : JNI_FALSE;
        values[8] = (kuse & KEYUSE_DECIPHER_ONLY)? JNI_TRUE : JNI_FALSE;

        /* Bits 9-15 have no defines, stored just below KEYUSE_DECIPHER_ONLY */
        for (i = 9; i < 16; i++) {
            if (kuse & (KEYUSE_DECIPHER_ONLY >> (i - 8))) {
                values[i] = JNI_TRUE;
                len = i + 1;
            }
            else {
                values[i] = JNI_FALSE;
            }
        }

        ret = (*jenv)->NewBooleanArray(jenv, len);
        if (!ret) {
            throwWolfSSLJNIException(jenv,
                "Failed to create boolean array in native X509_get_key_usage");
            return NULL;
        }

        (*jenv)->SetBooleanArrayRegion(jenv, ret, 0, len, values);
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            (*jenv)->DeleteLocalRef(jenv, ret);
            throwWolfSSLJNIException(jenv,
                    "Failed to set boolean region getting key usage");
            return NULL;
        }
    }

    return ret;
}

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL) || \
     defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY)) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9728_PATCH_APPLIED))

static jobjectArray stackStringToArray(JNIEnv* jenv, jclass jcl,
    WOLF_STACK_OF(WOLFSSL_STRING)* sk)
{
    jobjectArray ret = NULL;
    jclass stringClass = NULL;
    int count;
    int i;
    (void)jcl;

    if (jenv == NULL || sk == NULL) {
        return NULL;
    }

    count = wolfSSL_sk_WOLFSSL_STRING_num(sk);
    if (count <= 0) {
        wolfSSL_X509_email_free(sk);
        return NULL;
    }

    stringClass = (*jenv)->FindClass(jenv, "java/lang/String");
    if (stringClass == NULL) {
        wolfSSL_X509_email_free(sk);
        return NULL;
    }

    ret = (*jenv)->NewObjectArray(jenv, count, stringClass, NULL);
    if (ret == NULL) {
        (*jenv)->DeleteLocalRef(jenv, stringClass);
        wolfSSL_X509_email_free(sk);
        return NULL;
    }

    for (i = 0; i < count; i++) {
        const char* str = wolfSSL_sk_WOLFSSL_STRING_value(sk, i);
        jstring jstr = (*jenv)->NewStringUTF(jenv, (str != NULL) ? str : "");
        if (jstr == NULL) {
            (*jenv)->DeleteLocalRef(jenv, ret);
            (*jenv)->DeleteLocalRef(jenv, stringClass);
            wolfSSL_X509_email_free(sk);
            throwWolfSSLJNIException(jenv,
                "Failed to create String in native AIA getter");
            return NULL;
        }

        (*jenv)->SetObjectArrayElement(jenv, ret, i, jstr);
        (*jenv)->DeleteLocalRef(jenv, jstr);
        if ((*jenv)->ExceptionOccurred(jenv)) {
            (*jenv)->ExceptionDescribe(jenv);
            (*jenv)->ExceptionClear(jenv);
            (*jenv)->DeleteLocalRef(jenv, ret);
            (*jenv)->DeleteLocalRef(jenv, stringClass);
            wolfSSL_X509_email_free(sk);
            throwWolfSSLJNIException(jenv,
                "Failed to set String[] element in native AIA getter");
            return NULL;
        }
    }

    (*jenv)->DeleteLocalRef(jenv, stringClass);
    wolfSSL_X509_email_free(sk);
    return ret;
}
#endif

JNIEXPORT jobjectArray JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1extended_1key_1usage
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    /* OID for each XKU_* flag wolfSSL sets */
    static const struct {
        unsigned int flag;
        const char* oid;
    } ekuFlagOids[] = {
        { XKU_SSL_SERVER, "1.3.6.1.5.5.7.3.1" },
        { XKU_SSL_CLIENT, "1.3.6.1.5.5.7.3.2" },
        { XKU_CODE_SIGN,  "1.3.6.1.5.5.7.3.3" },
        { XKU_SMIME,      "1.3.6.1.5.5.7.3.4" },
        { XKU_TIMESTAMP,  "1.3.6.1.5.5.7.3.8" },
        { XKU_OCSP_SIGN,  "1.3.6.1.5.5.7.3.9" },
        { XKU_ANYEKU,     "2.5.29.37.0" }
    };

    jobjectArray ret = NULL;
    jclass stringClass = NULL;
    jstring ekuStr = NULL;
    unsigned int ekuBits = 0;
    unsigned int knownBits = 0;
    int ekuCount = 0;
    int idx = 0;
    size_t i = 0;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    /* Get extended key usage bitmask from wolfSSL */
    ekuBits = wolfSSL_X509_get_extended_key_usage(x509);
    for (i = 0; i < sizeof(ekuFlagOids) / sizeof(ekuFlagOids[0]); i++) {
        knownBits |= ekuFlagOids[i].flag;
        if (ekuBits & ekuFlagOids[i].flag) {
            ekuCount++;
        }
    }

    /* Fail on a flag missing from the table instead of dropping its EKU */
    if (ekuBits & ~knownBits) {
        throwWolfSSLJNIException(jenv,
            "Unrecognized XKU flag in X509_get_extended_key_usage");
        return NULL;
    }
    if (ekuCount == 0) {
        return NULL;
    }

    /* Create String[] array to return */
    stringClass = (*jenv)->FindClass(jenv, "java/lang/String");
    if (stringClass == NULL) {
        return NULL;
    }
    ret = (*jenv)->NewObjectArray(jenv, ekuCount, stringClass, NULL);
    (*jenv)->DeleteLocalRef(jenv, stringClass);

    for (i = 0; (ret != NULL) &&
        (i < sizeof(ekuFlagOids) / sizeof(ekuFlagOids[0])); i++) {

        if ((ekuBits & ekuFlagOids[i].flag) == 0) {
            continue;
        }

        ekuStr = (*jenv)->NewStringUTF(jenv, ekuFlagOids[i].oid);
        if (ekuStr == NULL) {
            (*jenv)->DeleteLocalRef(jenv, ret);
            ret = NULL;
            break;
        }

        (*jenv)->SetObjectArrayElement(jenv, ret, idx++, ekuStr);
        (*jenv)->DeleteLocalRef(jenv, ekuStr);
    }

    return ret;
}

JNIEXPORT jobjectArray JNICALL
Java_com_wolfssl_WolfSSLCertificate_X509_1get1_1ocsp
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    /* AIA API extensions were added after wolfSSL 5.8.4 in PR 9728. Version
     * check must be greater than 5.8.4 or patch from PR 9728 must be applied
     * and WOLFSSL_PR9728_PATCH_APPLIED defined when compiling this wrapper. */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL) || \
     defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY)) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9728_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLF_STACK_OF(WOLFSSL_STRING)* sk = NULL;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    sk = wolfSSL_X509_get1_ocsp(x509);
    return stackStringToArray(jenv, jcl, sk);
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return NULL;
#endif
}

JNIEXPORT jint JNICALL
Java_com_wolfssl_WolfSSLCertificate_X509_1get_1aia_1overflow
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL) || \
     defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY)) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9728_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return 0;
    }

    return (jint)wolfSSL_X509_get_aia_overflow(x509);
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return (jint)NOT_COMPILED_IN;
#endif
}

JNIEXPORT jobjectArray JNICALL
Java_com_wolfssl_WolfSSLCertificate_X509_1get1_1ca_1issuers
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL) || \
     defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY)) && \
    defined(WOLFSSL_ASN_CA_ISSUER) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9728_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLF_STACK_OF(WOLFSSL_STRING)* sk = NULL;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    sk = wolfSSL_X509_get1_ca_issuers(x509);
    return stackStringToArray(jenv, jcl, sk);
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return NULL;
#endif
}

JNIEXPORT jbyteArray JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1extension
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jstring oidIn)
{
    int nid = 0;
    int idx = 0;
    jbyteArray ret = NULL;
    const char* oid = NULL;
    WOLFSSL_X509_EXTENSION* ext = NULL;
    unsigned char* data = NULL;
    int sz = 0;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || oidIn == NULL || x509 == NULL) {
        return NULL;
    }

    oid = (*jenv)->GetStringUTFChars(jenv, oidIn, 0);
    if (oid == NULL) {
        return NULL;
    }

    nid = wolfSSL_OBJ_txt2nid(oid);
    (*jenv)->ReleaseStringUTFChars(jenv, oidIn, oid);
    if (nid == NID_undef) {
        return NULL;
    }

    /* get extension index, or -1 if not found */
    idx = wolfSSL_X509_get_ext_by_NID(x509, nid, -1);

    if (idx >= 0) {
        /* extension found at idx, get its DER encoded value. Read ext->value
         * directly, wolfSSL_X509_EXTENSION_get_data() converts it
         * to a per-type format under WOLFSSL_OLD_EXTDATA_FMT. */
        ext = wolfSSL_X509_get_ext(x509, idx);
        if (ext != NULL) {
            data = (unsigned char*)ext->value.data;
            sz = (data != NULL) ? ext->value.length : 0;
        }
    }

    if (ext != NULL) {
        /* set extension data into jbytearray and return. Empty when wolfSSL
         * stores no data for the type (ex: CRL DP before wolfSSL 5.8.4) */
        ret = (*jenv)->NewByteArray(jenv, sz);
        if (ret == NULL) {
            throwWolfSSLJNIException(jenv,
                "Failed to create byte array in native X509_get_extension");
        }
        else if (sz > 0) {
            (*jenv)->SetByteArrayRegion(jenv, ret, 0, sz, (jbyte*)data);
            if ((*jenv)->ExceptionOccurred(jenv)) {
                (*jenv)->ExceptionDescribe(jenv);
                (*jenv)->ExceptionClear(jenv);
                (*jenv)->DeleteLocalRef(jenv, ret);
                ret = NULL;
            }
        }
    }

    return ret;
}

/* returns 2 if extension OID is set and is critical
 * returns 1 if extension OID is set but not critical
 * return  0 if not set
 * return negative value on error
 */
JNIEXPORT jint JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1is_1extension_1set
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr, jstring oidIn)
{
    int nid;
    const char* oid;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL || oidIn == NULL) {
        return 0;
    }

    oid = (*jenv)->GetStringUTFChars(jenv, oidIn, 0);
    if (oid == NULL) {
        return -1;
    }

    nid = wolfSSL_OBJ_txt2nid(oid);
    if (nid == NID_undef) {
        (*jenv)->ReleaseStringUTFChars(jenv, oidIn, oid);
        return -1;
    }
    (*jenv)->ReleaseStringUTFChars(jenv, oidIn, oid);

    if (wolfSSL_X509_ext_isSet_by_NID(x509, nid)) {
        if (wolfSSL_X509_ext_get_critical_by_NID(x509, nid)) {
            return 2;
        }
        return 1;
    }

    return 0;
}

JNIEXPORT jstring JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1next_1altname
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#if defined(KEEP_PEER_CERT) || defined(SESSION_CERTS)
    char* altname;
    jstring retString;
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    altname = wolfSSL_X509_get_next_altname(x509);
    if (altname == NULL) {
        return NULL;
    }
    retString = (*jenv)->NewStringUTF(jenv, altname);
    return retString;

#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return NULL;
#endif
}

/* Returns a 2D array (Object[][]) of Subject Alternative Names with type info.
 *
 * Each inner array contains:
 *   - For most types: [Integer type, String value]
 *   - For otherName (type 0): [Integer 0, String oid, byte[] value]
 *     where value is null if it could not be DER encoded, and always null
 *     with wolfSSL older than 5.7.4 (no wolfSSL_i2d_ASN1_TYPE())
 *   - For iPAddress (type 7): [Integer 7, byte[] value]
 *
 * GeneralName types (from RFC 5280):
 *   0 = otherName
 *   1 = rfc822Name (email)
 *   2 = dNSName
 *   3 = x400Address (not supported)
 *   4 = directoryName
 *   5 = ediPartyName (not supported)
 *   6 = uniformResourceIdentifier
 *   7 = iPAddress
 *   8 = registeredID
 */
JNIEXPORT jobjectArray JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1subject_1alt_1names_1full
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && defined(OPENSSL_EXTRA)
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    WOLFSSL_GENERAL_NAMES* names = NULL;
    WOLFSSL_GENERAL_NAME* entry = NULL;
    jobjectArray outerArray = NULL;
    jclass objectClass = NULL;
    jclass objectArrayClass = NULL;
    jclass integerClass = NULL;
    jmethodID integerInit = NULL;
    int numNames = 0;
    int i = 0;
    int idx = 0;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return NULL;
    }

    /* Get SAN extension */
    names = (WOLFSSL_GENERAL_NAMES*)wolfSSL_X509_get_ext_d2i(x509,
        NID_subject_alt_name, NULL, NULL);
    if (names == NULL) {
        return NULL;
    }

    /* Get number of SANs */
    numNames = wolfSSL_sk_GENERAL_NAME_num(names);
    if (numNames <= 0) {
        wolfSSL_sk_GENERAL_NAME_pop_free(names, wolfSSL_GENERAL_NAME_free);
        return NULL;
    }

    /* Find java.lang.Object class for inner array elements */
    objectClass = (*jenv)->FindClass(jenv, "java/lang/Object");
    if (objectClass == NULL || (*jenv)->ExceptionCheck(jenv)) {
        wolfSSL_sk_GENERAL_NAME_pop_free(names, wolfSSL_GENERAL_NAME_free);
        return NULL;
    }

    /* Find Object[] class for outer array (to create Object[][]) */
    objectArrayClass = (*jenv)->FindClass(jenv, "[Ljava/lang/Object;");
    if (objectArrayClass == NULL || (*jenv)->ExceptionCheck(jenv)) {
        wolfSSL_sk_GENERAL_NAME_pop_free(names, wolfSSL_GENERAL_NAME_free);
        return NULL;
    }

    /* Find Integer class and constructor */
    integerClass = (*jenv)->FindClass(jenv, "java/lang/Integer");
    if (integerClass == NULL || (*jenv)->ExceptionCheck(jenv)) {
        wolfSSL_sk_GENERAL_NAME_pop_free(names, wolfSSL_GENERAL_NAME_free);
        return NULL;
    }
    integerInit = (*jenv)->GetMethodID(jenv, integerClass, "<init>", "(I)V");
    if (integerInit == NULL || (*jenv)->ExceptionCheck(jenv)) {
        wolfSSL_sk_GENERAL_NAME_pop_free(names, wolfSSL_GENERAL_NAME_free);
        return NULL;
    }

    /* Create outer array (Object[][]) to hold all SAN entries */
    outerArray = (*jenv)->NewObjectArray(jenv, numNames, objectArrayClass,
        NULL);
    if (outerArray == NULL || (*jenv)->ExceptionCheck(jenv)) {
        wolfSSL_sk_GENERAL_NAME_pop_free(names, wolfSSL_GENERAL_NAME_free);
        return NULL;
    }

    for (i = 0; i < numNames; i++) {
        jobjectArray innerArray = NULL;
        jobject typeObj = NULL;
        jstring valueStr = NULL;
        jbyteArray valueBytes = NULL;
        const char* strValue = NULL;
        int innerSize = 2;  /* default: [type, value] */
        int type = 0;

        /* Check for pending exceptions before each iteration */
        if ((*jenv)->ExceptionCheck(jenv)) {
            break;
        }

        entry = wolfSSL_sk_GENERAL_NAME_value(names, i);
        if (entry == NULL) {
            continue;
        }
        type = entry->type;

        switch (type) {
            case GEN_OTHERNAME: /* 0 - otherName */
            {
                /* For otherName: [type, oid_string, value_bytes] */
                int oidLen = 0;
                WOLFSSL_ASN1_OBJECT* oidObj = NULL;
                char oidBuf[MAX_OID_STRING_SZ];
            #if LIBWOLFSSL_VERSION_HEX >= 0x05007004
                int derSz = 0;
                unsigned char* derBuf = NULL;
                WOLFSSL_ASN1_TYPE* valueType = NULL;
            #endif

                innerSize = 3;
                innerArray = (*jenv)->NewObjectArray(jenv, innerSize,
                    objectClass, NULL);
                if ((innerArray == NULL) || (*jenv)->ExceptionCheck(jenv)) {
                    continue;
                }

                /* Set type (Integer 0) */
                typeObj = (*jenv)->NewObject(jenv, integerClass,
                    integerInit, type);

                if ((typeObj == NULL) || (*jenv)->ExceptionCheck(jenv)) {
                    (*jenv)->DeleteLocalRef(jenv, innerArray);
                    continue;
                }
                (*jenv)->SetObjectArrayElement(jenv, innerArray, 0, typeObj);
                (*jenv)->DeleteLocalRef(jenv, typeObj);

                /* Get and set OID string */
                if ((entry->d.otherName != NULL) &&
                    (entry->d.otherName->type_id != NULL)) {

                    oidObj = entry->d.otherName->type_id;
                    oidLen = wolfSSL_OBJ_obj2txt(oidBuf, sizeof(oidBuf),
                        oidObj, 1);

                    if ((oidLen > 0) && (oidLen < (int)sizeof(oidBuf))) {
                        oidBuf[oidLen] = '\0'; /* Ensure null termination */
                        valueStr = (*jenv)->NewStringUTF(jenv, oidBuf);
                        if ((valueStr != NULL) &&
                            !(*jenv)->ExceptionCheck(jenv)) {
                            (*jenv)->SetObjectArrayElement(jenv, innerArray,
                                1, valueStr);
                            (*jenv)->DeleteLocalRef(jenv, valueStr);
                        }
                    }
                }

            #if LIBWOLFSSL_VERSION_HEX >= 0x05007004
                /* Get and set value bytes (ASN.1 encoded). Needs
                 * wolfSSL_i2d_ASN1_TYPE(), added in wolfSSL 5.7.4. Left null
                 * with older versions. */
                if ((entry->d.otherName != NULL) &&
                    (entry->d.otherName->value != NULL)) {

                    valueType = entry->d.otherName->value;

                    /* Get the DER encoding of the value */
                    derSz = wolfSSL_i2d_ASN1_TYPE(valueType, NULL);
                    if (derSz > 0) {
                        derBuf = (unsigned char*)XMALLOC(derSz, NULL,
                            DYNAMIC_TYPE_TMP_BUFFER);

                        if (derBuf != NULL) {
                            unsigned char* derPtr = derBuf;
                            derSz = wolfSSL_i2d_ASN1_TYPE(valueType, &derPtr);

                            if (derSz > 0) {
                                valueBytes = (*jenv)->NewByteArray(jenv, derSz);
                                if ((valueBytes != NULL) &&
                                    !(*jenv)->ExceptionCheck(jenv)) {
                                    (*jenv)->SetByteArrayRegion(jenv,
                                        valueBytes, 0, derSz, (jbyte*)derBuf);
                                    (*jenv)->SetObjectArrayElement(jenv,
                                        innerArray, 2, valueBytes);
                                    (*jenv)->DeleteLocalRef(jenv, valueBytes);
                                }
                            }
                            XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                            derBuf = NULL;
                        }
                    }
                }
            #endif
                break;
            }

            case GEN_EMAIL: /* 1 - rfc822Name */
            case GEN_DNS:   /* 2 - dNSName */
            case GEN_URI:   /* 6 - uniformResourceIdentifier */
            {
                /* For string types: [type, value_string] */
                int strLen = 0;
                WOLFSSL_ASN1_STRING* asn1Str = NULL;

                innerArray = (*jenv)->NewObjectArray(jenv, innerSize,
                    objectClass, NULL);
                if ((innerArray == NULL) || (*jenv)->ExceptionCheck(jenv)) {
                    continue;
                }

                /* Set type */
                typeObj = (*jenv)->NewObject(jenv, integerClass,
                    integerInit, type);
                if ((typeObj == NULL) || (*jenv)->ExceptionCheck(jenv)) {
                    (*jenv)->DeleteLocalRef(jenv, innerArray);
                    continue;
                }
                (*jenv)->SetObjectArrayElement(jenv, innerArray, 0, typeObj);
                (*jenv)->DeleteLocalRef(jenv, typeObj);

                /* Get string value based on type */
                if (type == GEN_EMAIL) {
                    asn1Str = entry->d.rfc822Name;
                }
                else if (type == GEN_DNS) {
                    asn1Str = entry->d.dNSName;
                }
                else if (type == GEN_URI) {
                    asn1Str = entry->d.uniformResourceIdentifier;
                }

                if (asn1Str != NULL) {
                    strValue = (const char*)wolfSSL_ASN1_STRING_data(asn1Str);
                    strLen = wolfSSL_ASN1_STRING_length(asn1Str);
                    if ((strValue != NULL) && (strLen >= 0)) {
                        /* Copy exactly strLen bytes, null terminate */
                        char* valBuf = (char*)XMALLOC((size_t)strLen + 1, NULL,
                            DYNAMIC_TYPE_TMP_BUFFER);
                        if (valBuf != NULL) {
                            if (strLen > 0) {
                                XMEMCPY(valBuf, strValue, (size_t)strLen);
                            }
                            valBuf[strLen] = '\0';

                            /* A shorter C string means an embedded null.
                             * Skip it so the name is not truncated there. */
                            if (XSTRLEN(valBuf) == (size_t)strLen) {
                                valueStr = (*jenv)->NewStringUTF(jenv, valBuf);
                                if ((valueStr != NULL) &&
                                    !(*jenv)->ExceptionCheck(jenv)) {
                                    (*jenv)->SetObjectArrayElement(jenv,
                                        innerArray, 1, valueStr);
                                    (*jenv)->DeleteLocalRef(jenv, valueStr);
                                }
                            }
                            XFREE(valBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                        }
                    }
                }
                break;
            }

            case GEN_DIRNAME: /* 4 - directoryName */
            {
                /* For directoryName: [type, x500_name_string] */
                char* nameStr = NULL;

                innerArray = (*jenv)->NewObjectArray(jenv, innerSize,
                    objectClass, NULL);
                if ((innerArray == NULL) || (*jenv)->ExceptionCheck(jenv)) {
                    continue;
                }

                /* Set type */
                typeObj = (*jenv)->NewObject(jenv, integerClass,
                    integerInit, type);
                if ((typeObj == NULL) || (*jenv)->ExceptionCheck(jenv)) {
                    (*jenv)->DeleteLocalRef(jenv, innerArray);
                    continue;
                }
                (*jenv)->SetObjectArrayElement(jenv, innerArray, 0, typeObj);
                (*jenv)->DeleteLocalRef(jenv, typeObj);

                /* Get directory name as string */
                if (entry->d.directoryName != NULL) {

                    nameStr = wolfSSL_X509_NAME_oneline(
                        entry->d.directoryName, NULL, 0);

                    if (nameStr != NULL) {
                        valueStr = (*jenv)->NewStringUTF(jenv, nameStr);
                        if (valueStr != NULL &&
                            !(*jenv)->ExceptionCheck(jenv)) {
                            (*jenv)->SetObjectArrayElement(jenv, innerArray,
                                1, valueStr);
                            (*jenv)->DeleteLocalRef(jenv, valueStr);
                        }
                        XFREE(nameStr, NULL, DYNAMIC_TYPE_OPENSSL);
                        nameStr = NULL;
                    }
                }
                break;
            }

            case GEN_IPADD: /* 7 - iPAddress */
            {
                /* For iPAddress: [type, ip_bytes] */
                int ipLen = 0;
                WOLFSSL_ASN1_STRING* ipStr = NULL;
                const unsigned char* ipData = NULL;

                innerArray = (*jenv)->NewObjectArray(jenv, innerSize,
                    objectClass, NULL);
                if ((innerArray == NULL) || (*jenv)->ExceptionCheck(jenv)) {
                    continue;
                }

                /* Set type */
                typeObj = (*jenv)->NewObject(jenv, integerClass,
                    integerInit, type);
                if ((typeObj == NULL) || (*jenv)->ExceptionCheck(jenv)) {
                    (*jenv)->DeleteLocalRef(jenv, innerArray);
                    continue;
                }
                (*jenv)->SetObjectArrayElement(jenv, innerArray, 0, typeObj);
                (*jenv)->DeleteLocalRef(jenv, typeObj);

                /* Get IP address bytes */
                ipStr = entry->d.iPAddress;
                if (ipStr != NULL) {

                    ipData = wolfSSL_ASN1_STRING_data(ipStr);
                    ipLen = wolfSSL_ASN1_STRING_length(ipStr);

                    if ((ipData != NULL) && (ipLen > 0)) {
                        valueBytes = (*jenv)->NewByteArray(jenv, ipLen);
                        if ((valueBytes != NULL) &&
                            !(*jenv)->ExceptionCheck(jenv)) {
                            (*jenv)->SetByteArrayRegion(jenv, valueBytes,
                                0, ipLen, (jbyte*)ipData);
                            (*jenv)->SetObjectArrayElement(jenv, innerArray,
                                1, valueBytes);
                            (*jenv)->DeleteLocalRef(jenv, valueBytes);
                        }
                    }
                }
                break;
            }

            case GEN_RID: /* 8 - registeredID */
            {
                /* For registeredID: [type, oid_string] */
                int oidLen = 0;
                char oidBuf[MAX_OID_STRING_SZ];

                innerArray = (*jenv)->NewObjectArray(jenv, innerSize,
                    objectClass, NULL);
                if ((innerArray == NULL) || (*jenv)->ExceptionCheck(jenv)) {
                    continue;
                }

                /* Set type */
                typeObj = (*jenv)->NewObject(jenv, integerClass,
                    integerInit, type);
                if ((typeObj == NULL) || (*jenv)->ExceptionCheck(jenv)) {
                    (*jenv)->DeleteLocalRef(jenv, innerArray);
                    continue;
                }
                (*jenv)->SetObjectArrayElement(jenv, innerArray, 0, typeObj);
                (*jenv)->DeleteLocalRef(jenv, typeObj);

                /* Get OID string */
                if (entry->d.registeredID != NULL) {

                    oidLen = wolfSSL_OBJ_obj2txt(oidBuf, sizeof(oidBuf),
                        entry->d.registeredID, 1);

                    if ((oidLen > 0) && (oidLen < (int)sizeof(oidBuf))) {
                        oidBuf[oidLen] = '\0'; /* Ensure null termination */
                        valueStr = (*jenv)->NewStringUTF(jenv, oidBuf);
                        if ((valueStr != NULL) &&
                            !(*jenv)->ExceptionCheck(jenv)) {
                            (*jenv)->SetObjectArrayElement(jenv, innerArray,
                                1, valueStr);
                            (*jenv)->DeleteLocalRef(jenv, valueStr);
                        }
                    }
                }
                break;
            }

            default:
                /* Unsupported type, skip */
                continue;
        }

        if (innerArray != NULL) {
            (*jenv)->SetObjectArrayElement(jenv, outerArray, idx, innerArray);
            (*jenv)->DeleteLocalRef(jenv, innerArray);
            idx++;
        }
    }

    wolfSSL_sk_GENERAL_NAME_pop_free(names, wolfSSL_GENERAL_NAME_free);

    /* Check for pending exception from loop processing */
    if ((*jenv)->ExceptionCheck(jenv)) {
        (*jenv)->DeleteLocalRef(jenv, outerArray);
        return NULL;
    }

    /* If we didn't get any valid entries, return NULL */
    if (idx == 0) {
        (*jenv)->DeleteLocalRef(jenv, outerArray);
        return NULL;
    }

    /* If we got fewer entries than expected, create a trimmed array */
    if (idx < numNames) {
        jobjectArray trimmedArray = (*jenv)->NewObjectArray(jenv, idx,
            objectArrayClass, NULL);
        if (trimmedArray != NULL && !(*jenv)->ExceptionCheck(jenv)) {
            for (i = 0; i < idx; i++) {
                jobject elem = (*jenv)->GetObjectArrayElement(jenv,
                    outerArray, i);
                (*jenv)->SetObjectArrayElement(jenv, trimmedArray, i, elem);
                (*jenv)->DeleteLocalRef(jenv, elem);
            }
            (*jenv)->DeleteLocalRef(jenv, outerArray);
            return trimmedArray;
        }
        /* If trimming failed, fall through to return outerArray */
    }

    return outerArray;
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return NULL;
#endif /* !WOLFCRYPT_ONLY && !NO_CERTS && OPENSSL_EXTRA */
}

JNIEXPORT jlong JNICALL Java_com_wolfssl_WolfSSLCertificate_X509_1get_1ext_1d2i_1name_1constraints
  (JNIEnv* jenv, jclass jcl, jlong x509Ptr)
{
    /* Name Constraints API was added after wolfSSL 5.8.4 in PR 9705. Version
     * check must be greater than 5.8.4 or patch from PR 9705 must be applied
     * and WOLFSSL_PR9705_PATCH_APPLIED defined when compiling this wrapper. */
#if defined(OPENSSL_EXTRA) && !defined(IGNORE_NAME_CONSTRAINTS) && \
    ((LIBWOLFSSL_VERSION_HEX > 0x05008004) || \
     defined(WOLFSSL_PR9705_PATCH_APPLIED))
    WOLFSSL_X509* x509 = (WOLFSSL_X509*)(uintptr_t)x509Ptr;
    (void)jcl;

    if (jenv == NULL || x509 == NULL) {
        return 0;
    }

    return (jlong)(uintptr_t)wolfSSL_X509_get_ext_d2i(x509,
        NID_name_constraints, NULL, NULL);
#else
    (void)jenv;
    (void)jcl;
    (void)x509Ptr;
    return 0;
#endif
}
