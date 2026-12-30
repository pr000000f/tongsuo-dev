/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "apps.h"
#include <openssl/ocsp.h>

char *default_config_file = NULL;
BIO *bio_in = NULL, *bio_out = NULL, *bio_err = NULL;

static unsigned int issuer_ids;

static OCSP_CERTID *count_cert_to_id(const EVP_MD *md, const X509 *subject,
                                     const X509 *issuer)
{
    if (subject == NULL)
        issuer_ids++;
    return OCSP_cert_to_id(md, subject, issuer);
}

/* Count real issuer ID constructions without changing the installed app. */
#undef OCSP_cert_to_id
#define OCSP_cert_to_id count_cert_to_id
#include "../apps/ocsp.c"

int main(int argc, char **argv)
{
    int ret = 1;

    bio_err = dup_bio_err(FORMAT_TEXT);
    bio_out = dup_bio_out(FORMAT_TEXT);
    if (bio_err != NULL && bio_out != NULL) {
        ret = ocsp_main(argc, argv);
        if (ret == 0)
            BIO_printf(bio_out, "%u\n", issuer_ids);
    }
    BIO_free(bio_out);
    BIO_free(bio_err);
    return ret;
}
