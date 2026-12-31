/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

/* Only smtc_sdf_test adds this stand-in for the device SDK to its include path. */
#ifndef OSSL_TEST_SMTC_SDFE_API_H
# define OSSL_TEST_SMTC_SDFE_API_H

# include "crypto/sdf/sdf_local.h"

# define SDFE_ASYM_KEY_AREA_SIGN 1
# define SDFE_ASYM_KEY_AREA_ENC 2
# define SDFE_ASYM_KEY_TYPE_SM2 OSSL_SDFE_ASYM_KEY_TYPE_SM2
# define SDFE_BITMAP_U64_MAX_CNT 1

typedef struct {
    unsigned char name[32], *passwd;
    unsigned int passwd_len;
} sdfe_login_arg_t;

typedef struct {
    uint32_t start, cnt;
    uint64_t bitmap[SDFE_BITMAP_U64_MAX_CNT];
} sdfe_bitmap_t;

typedef struct {
    unsigned int area, index, type;
    unsigned int privkey_bits, privkey_len, pubkey_bits, pubkey_len;
    unsigned char privkey[sizeof(OSSL_ECCrefPrivateKey)];
    unsigned char pubkey[sizeof(OSSL_ECCrefPublicKey)];
} sdfe_asym_key_ecc_t;
#endif
