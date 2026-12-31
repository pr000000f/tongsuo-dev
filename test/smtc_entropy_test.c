/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

/* Keep the mock seeding callbacks private to the code under test. */
#define ossl_prov_get_entropy mock_read
#define ossl_prov_cleanup_entropy mock_release
#define ossl_set_error_state mock_error
#define ossl_smtc_get_entropy test_get_entropy
#define rand_smtc_crng_ossl_ctx_new test_crng_new
#define rand_smtc_crng_ossl_ctx_free test_crng_free
#include "../providers/implementations/rands/smtc_rng.c"
#include <openssl/err.h>
#include <openssl/proverr.h>
#include "testutil.h"

enum fault { NONE, REPEAT, DIGEST };

static const struct entropy_case {
    size_t want;
    size_t lengths[2];
    enum fault fault;
    size_t got;
    int releases;
} cases[] = {
    { 16, {16,  0}, NONE,   16, 1 },
    { 16, { 0,  0}, NONE,    0, 0 },
    { 16, { 8,  0}, NONE,    0, 1 },
    {  8, {16,  0}, NONE,    8, 1 },
    { 24, {16, 16}, NONE,   24, 2 },
    { 24, {16,  0}, NONE,    0, 1 },
    { 24, {16,  8}, NONE,    0, 2 },
    { 16, {16,  0}, REPEAT,  0, 1 },
    { 16, {16,  0}, DIGEST,  0, 1 },
};

static struct {
    const struct entropy_case *tc;
    unsigned char block[CRNGT_BUFSIZ];
    size_t pending;
    int reads, releases, errors, bad, pass, fail;
} mock;

size_t mock_read(PROV_CTX *ctx, unsigned char **out, int entropy,
                 size_t min_len, size_t max_len)
{
    size_t i;

    if (mock.pending != 0 || min_len != CRNGT_BUFSIZ
            || max_len != CRNGT_BUFSIZ || mock.reads >= 2) {
        mock.bad = 1;
        return 0;
    }
    mock.pending = mock.tc->lengths[mock.reads++];
    if (mock.pending == 0)
        return 0;
    for (i = 0; i < mock.pending; ++i)
        mock.block[i] = mock.tc->fault == REPEAT
                        ? 0 : (unsigned char)(mock.reads + i);
    *out = mock.block;
    return mock.pending;
}

void mock_release(PROV_CTX *ctx, unsigned char *p, size_t n)
{
    if (mock.pending == 0 || p != mock.block || n != mock.pending)
        mock.bad = 1;
    mock.releases++;
    mock.pending = 0;
}

void mock_error(const char *type)
{
    if (strcmp(type, OSSL_SELF_TEST_TYPE_CRNG) != 0)
        mock.bad = 1;
    mock.errors++;
}

static int on_event(const OSSL_PARAM params[], void *arg)
{
    const OSSL_PARAM *p;

    p = OSSL_PARAM_locate_const(params, OSSL_PROV_PARAM_SELF_TEST_PHASE);

    if (p != NULL) {
        mock.pass += strcmp(p->data, OSSL_SELF_TEST_PHASE_PASS) == 0;
        mock.fail += strcmp(p->data, OSSL_SELF_TEST_PHASE_FAIL) == 0;
    }
    return 1;
}

static int test_smtc_entropy(int idx)
{
    /* First 16 bytes of SM3(01 00000080 || block) per input block. */
    static const unsigned char expected[] = {
        0xec, 0x02, 0x93, 0x97, 0x3e, 0x7f, 0xd8, 0x1e,
        0x38, 0x0a, 0xe0, 0xc4, 0x25, 0x58, 0xb3, 0x5b,
        0x49, 0x14, 0x48, 0x40, 0xb1, 0x3e, 0x00, 0xbe
    };
    const struct entropy_case *tc = &cases[idx];
    PROV_CTX ctx = { 0 };
    PROV_DRBG drbg = { 0 };
    OSSL_LIB_CTX *prev = NULL;
    unsigned char *out = NULL;
    size_t got = 0;
    int ret = 0, ok = tc->got != 0;

    if (!TEST_ptr(ctx.libctx = OSSL_LIB_CTX_new()))
        return 0;
    OSSL_SELF_TEST_set_callback(ctx.libctx, on_event, NULL);
    drbg.provctx = &ctx;
    memset(&mock, 0, sizeof(mock));
    mock.tc = tc;
    if (tc->fault == DIGEST) {
        /* Make the implicit SM3 fetch fail only in this test context. */
        if (!TEST_true(EVP_set_default_properties(ctx.libctx, "provider=absent"))
                || !TEST_ptr(prev = OSSL_LIB_CTX_set0_default(ctx.libctx)))
            goto end;
    }
    ERR_clear_error();
    got = test_get_entropy(&drbg, &out, 0, tc->want, tc->want, 0);
    ret = TEST_size_t_eq(got, tc->got)
          && TEST_int_eq(out != NULL, ok)
          && (!ok || TEST_mem_eq(out, got, expected, got))
          && TEST_int_eq(mock.reads, tc->want > CRNGT_BUFSIZ ? 2 : 1)
          && TEST_int_eq(mock.releases, tc->releases)
          && TEST_size_t_eq(mock.pending, 0)
          && TEST_int_eq(mock.bad, 0)
          && TEST_int_eq(mock.errors, tc->fault == REPEAT)
          && TEST_int_eq(mock.pass, ok)
          && TEST_int_eq(mock.fail, !ok);
    if (ret && (tc->lengths[0] == 8 || tc->lengths[1] == 8))
        ret = TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
                          PROV_R_ERROR_RETRIEVING_ENTROPY);
 end:
    if (prev != NULL)
        OSSL_LIB_CTX_set0_default(prev);
    OPENSSL_secure_clear_free(out, got);
    OSSL_LIB_CTX_free(ctx.libctx);
    ERR_clear_error();
    return ret;
}

int setup_tests(void)
{
    ADD_ALL_TESTS(test_smtc_entropy, OSSL_NELEM(cases));
    return 1;
}
