/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

#include <string.h>
#include <openssl/tsapi.h>
#include "testutil.h"
#include "smtc_sdf_mock/sdfe_api.h"

enum failure {
    NO_FAILURE, FAIL_DEVICE, FAIL_SESSION, FAIL_LOGIN, FAIL_BITMAP,
    NO_FREE_SLOT, FAIL_IMPORT, FAIL_ACCESS, FAIL_SIGN, FAIL_DELETE
};

static struct {
    enum failure fail;
    unsigned int query_area, import_area, import_index;
    unsigned int delete_area, delete_index;
    int imports, signatures, deletes;
} mock;

static int mock_open(void **handle, enum failure where)
{
    if (mock.fail == where)
        return OSSL_SDR_UNKNOWNERR;
    *handle = &mock;
    return OSSL_SDR_OK;
}

static int SDFE_LoginUsr(void *session, sdfe_login_arg_t *arg)
{
    return mock.fail == FAIL_LOGIN ? OSSL_SDR_UNKNOWNERR : OSSL_SDR_OK;
}

static int SDFE_BitmapAsymKey(void *session, unsigned int area,
                              unsigned int type, sdfe_bitmap_t *map)
{
    mock.query_area = area;
    if (mock.fail == FAIL_BITMAP || type != SDFE_ASYM_KEY_TYPE_SM2)
        return OSSL_SDR_UNKNOWNERR;
    /* SIGN slot 0 belongs to the application. ENC slot 0 is free. */
    map->cnt = 1;
    map->bitmap[0] = area == SDFE_ASYM_KEY_AREA_SIGN ? UINT64_C(1) << 63 : 0;
    if (mock.fail == NO_FREE_SLOT)
        map->bitmap[0] = UINT64_MAX;
    return OSSL_SDR_OK;
}

static int SDFE_ImportECCKey(void *session, sdfe_asym_key_ecc_t *key, void *arg)
{
    mock.imports++;
    mock.import_area = key->area;
    mock.import_index = key->index;
    if (mock.fail == FAIL_IMPORT || key->index == 0)
        return OSSL_SDR_UNKNOWNERR;
    return OSSL_SDR_OK;
}

static int mock_sign(unsigned int index, OSSL_ECCSignature *sig)
{
    mock.signatures++;
    if (mock.fail == FAIL_SIGN || index != mock.import_index)
        return OSSL_SDR_SIGNERR;
    return OSSL_SDR_OK;
}

static int SDFE_DelECCKey(void *session, unsigned int area, unsigned int index)
{
    mock.deletes++;
    mock.delete_area = area;
    mock.delete_index = index;
    return mock.fail == FAIL_DELETE ? OSSL_SDR_UNKNOWNERR : OSSL_SDR_OK;
}

/* Exercise the provider's static signing test without loading an SDF driver. */
#ifndef SDF_LIB
# define SDF_LIB
#endif
#undef TSAPI_SDF_OpenDevice
#undef TSAPI_SDF_OpenSession
#undef TSAPI_SDF_CloseDevice
#undef TSAPI_SDF_CloseSession
#undef TSAPI_SDF_GetPrivateKeyAccessRight
#undef TSAPI_SDF_InternalSign_ECC
#undef TSAPI_SDF_InternalDecrypt_ECC
#undef TSAPI_SM2Ciphertext_to_ECCCipher
#undef SELF_TEST_kats
#define TSAPI_SDF_OpenDevice(d) mock_open(d, FAIL_DEVICE)
#define TSAPI_SDF_OpenSession(d, s) mock_open(s, FAIL_SESSION)
#define TSAPI_SDF_CloseDevice(d) ((void)(d))
#define TSAPI_SDF_CloseSession(s) ((void)(s))
#define TSAPI_SDF_GetPrivateKeyAccessRight(s, i, p, n) \
    (mock.fail == FAIL_ACCESS ? OSSL_SDR_PARDENY : OSSL_SDR_OK)
#define TSAPI_SDF_InternalSign_ECC(s, i, d, n, sig) mock_sign(i, sig)
#define TSAPI_SDF_InternalDecrypt_ECC(s, i, c, out, len) OSSL_SDR_NOTSUPPORT
#define TSAPI_SM2Ciphertext_to_ECCCipher(c, len) NULL
#define SELF_TEST_kats mock_smtc_kats
#include "../providers/smtc/self_test_kats.c"

static const struct {
    enum failure fail;
    int imports, signatures, deletes, ok;
} cases[] = {
    { FAIL_DEVICE,  0, 0, 0, 0 },
    { FAIL_SESSION, 0, 0, 0, 0 },
    { FAIL_LOGIN,   0, 0, 0, 0 },
    { FAIL_BITMAP,  0, 0, 0, 0 },
    { NO_FREE_SLOT, 0, 0, 0, 0 },
    { FAIL_IMPORT,  1, 0, 0, 0 },
    { FAIL_ACCESS,  1, 0, 1, 0 },
    { FAIL_SIGN,    1, 1, 1, 0 },
    { FAIL_DELETE,  1, 1, 1, 0 },
    { NO_FAILURE,   1, 1, 1, 1 }
};

static int test_sdf_sign_cleanup(int idx)
{
    int ret;

    memset(&mock, 0, sizeof(mock));
    mock.fail = cases[idx].fail;
    ret = self_test_sign(&st_kat_sign_tests[0], NULL, NULL);
    if (!TEST_int_eq(mock.deletes, cases[idx].deletes)
            || !TEST_int_eq(mock.imports, cases[idx].imports)
            || !TEST_int_eq(mock.signatures, cases[idx].signatures)
            || !TEST_int_eq(ret, cases[idx].ok))
        return 0;
    if (mock.imports != 0
            && (!TEST_uint_eq(mock.query_area, SDFE_ASYM_KEY_AREA_SIGN)
                || !TEST_uint_eq(mock.import_area, mock.query_area)
                || !TEST_uint_eq(mock.import_index, 1)))
        return 0;
    return mock.deletes == 0
        || (TEST_uint_eq(mock.delete_area, mock.import_area)
            && TEST_uint_eq(mock.delete_index, mock.import_index));
}

int setup_tests(void)
{
    ADD_ALL_TESTS(test_sdf_sign_cleanup, OSSL_NELEM(cases));
    return 1;
}
