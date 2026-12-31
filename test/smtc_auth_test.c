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
#include <openssl/provider.h>
#include <openssl/ui.h>
#include "testutil.h"

static const char *configfile;
static const char *expected;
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

static int test_smtc_auth(void)
{
    const UI_METHOD *saved = UI_get_default_method();
    UI_METHOD *method = UI_create_method("SMTC test");
    int ok = 0;

    if (!TEST_ptr(method)
            || !TEST_int_eq(UI_method_set_reader(method, reject_prompt), 0))
        goto end;

    UI_set_default_method(method);
    /* An activation failure can be non-fatal to the config loader. */
    ok = TEST_int_gt(CONF_modules_load_file(configfile, NULL, 0), 0)
         && TEST_false(OSSL_PROVIDER_available(NULL, "smtc"))
         && TEST_int_eq(prompts, strcmp(expected, "reject") != 0)
         && TEST_int_eq(warnings, strcmp(expected, "legacy") == 0);
    UI_set_default_method(saved);
 end:
    UI_destroy_method(method);
    return ok;
}

OPT_TEST_DECLARE_USAGE("configfile reject|legacy|normal\n")

int setup_tests(void)
{
    if (!test_skip_common_options()
            || !TEST_ptr(configfile = test_get_argument(0))
            || !TEST_ptr(expected = test_get_argument(1)))
        return 0;
    ADD_TEST(test_smtc_auth);
    return 1;
}
