#! /usr/bin/env perl
# Copyright 2023 The Tongsuo Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt

use strict;
use warnings;
use OpenSSL::Test qw/:DEFAULT srctop_file/;
use OpenSSL::Test::Utils;

setup("test_smtc_rand_self_test");

plan skip_all => "SMTC is not supported by this Tongsuo build"
    if disabled("smtc");

plan tests => disabled("smtc-debug") ? 1 : 2;
ok(run(test(["smtc_rand_self_test"])), "SMTC statistical self-tests");

unless (disabled("smtc-debug")) {
    local $ENV{OPENSSL_CONF} = srctop_file("test", "smtc.cnf");
    ok(run(test(["smtc_entropy_test"])), "SMTC entropy collection");
}
