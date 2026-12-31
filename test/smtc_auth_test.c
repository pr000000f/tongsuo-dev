/*
 * Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt
 */

#include <string.h>
#include <openssl/conf.h>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <openssl/ui.h>
#include "testutil.h"

static const char *configfile;
static const char *expected;
static const char *initial_config;
static int prompts, warnings;

/* Never read a real password or depend on the build's configured value. */
static int reject_prompt(UI *ui, UI_STRING *uis)
{
    if (UI_get_string_type(uis) == UIT_PROMPT) {
        const char *text = UI_get0_output_string(uis);

        prompts++;
        if (text != NULL && strstr(text, "SMTC default password") != NULL)
            warnings++;
    }
    return 0;
}

/* Reject the second login and check the first provider is still usable. */
static int test_separate_contexts(void)
{
    OSSL_LIB_CTX *caller = OSSL_LIB_CTX_set0_default(NULL);
    OSSL_LIB_CTX *a = OSSL_LIB_CTX_new(), *b = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *pa = NULL;
    int ok = 0;

    if (!TEST_ptr(a) || !TEST_ptr(b)
            || !TEST_true(OSSL_LIB_CTX_load_config(a, initial_config))
            || !TEST_true(OSSL_PROVIDER_available(a, "smtc"))
            || !TEST_ptr(pa = OSSL_PROVIDER_load(a, "smtc"))
            || !TEST_int_eq(prompts, 0)
            || !TEST_ptr_eq(OSSL_LIB_CTX_set0_default(NULL), caller))
        goto end;

    /* Config loading can succeed even when provider activation fails. */
    ok = TEST_true(OSSL_LIB_CTX_load_config(b, configfile))
         && TEST_false(OSSL_PROVIDER_available(b, "smtc"))
         && TEST_int_eq(prompts, 1)
         && TEST_int_eq(warnings, 0)
         && TEST_ptr_eq(OSSL_LIB_CTX_set0_default(NULL), caller)
         && TEST_int_eq(OSSL_PROVIDER_status(pa), 1)
         && TEST_true(OSSL_PROVIDER_self_test(pa))
         && TEST_int_eq(prompts, 1)
         && TEST_ptr_eq(OSSL_LIB_CTX_set0_default(NULL), caller);
 end:
    OSSL_PROVIDER_unload(pa);
    OSSL_LIB_CTX_free(b);
    OSSL_LIB_CTX_free(a);
    return ok;
}

static int test_smtc_auth(void)
{
    const UI_METHOD *saved = UI_get_default_method();
    UI_METHOD *method = UI_create_method("SMTC test");
    int ok = 0;

    if (!TEST_ptr(method)
            || !TEST_int_eq(UI_method_set_reader(method, reject_prompt), 0))
        goto end;

    UI_set_default_method(method);
    if (initial_config != NULL) {
        ok = test_separate_contexts();
        goto restore;
    }
    /* An activation failure can be non-fatal to the config loader. */
    ok = TEST_int_gt(CONF_modules_load_file(configfile, NULL, 0), 0)
         && TEST_false(OSSL_PROVIDER_available(NULL, "smtc"))
         && TEST_int_eq(prompts, strcmp(expected, "reject") != 0)
         && TEST_int_eq(warnings, strcmp(expected, "legacy") == 0);
 restore:
    UI_set_default_method(saved);
 end:
    UI_destroy_method(method);
    return ok;
}

OPT_TEST_DECLARE_USAGE("configfile reject|legacy|normal|isolated [initial_config]\n")

int setup_tests(void)
{
    if (!test_skip_common_options()
            || !TEST_ptr(configfile = test_get_argument(0))
            || !TEST_ptr(expected = test_get_argument(1)))
        return 0;
    if (strcmp(expected, "isolated") == 0
            && !TEST_ptr(initial_config = test_get_argument(2)))
        return 0;
    ADD_TEST(test_smtc_auth);
    return 1;
}
