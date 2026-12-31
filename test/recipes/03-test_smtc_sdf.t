#! /usr/bin/env perl
# Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt

use strict;
use warnings;
use OpenSSL::Test;
use OpenSSL::Test::Simple;
use OpenSSL::Test::Utils;

setup("test_smtc_sdf");

plan skip_all => "SMTC self-test vectors require SM2, SM3 and SM4"
    if disabled("sm2") || disabled("sm3") || disabled("sm4");

simple_test("test_smtc_sdf", "smtc_sdf_test");
