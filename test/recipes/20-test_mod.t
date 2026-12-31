#! /usr/bin/env perl
# Copyright 2023-2026 The Tongsuo Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://github.com/Tongsuo-Project/Tongsuo/blob/master/LICENSE.txt

use strict;
use warnings;

use OpenSSL::Test qw/:DEFAULT srctop_file/;
use OpenSSL::Test::Utils;

setup("test_mod");

plan skip_all => "Test only supported in a smtc build" if disabled("smtc");
my $debug = !disabled("smtc-debug");
my $legacy = "allow-default-password = 1\n";
my $material = "auth-key = 01\nauth-salt = " . ("00" x 64) . "\n";
my $normal = $material . "auth-kek = unused\n";
my @cases = (
    [ "missing credentials",              "reject", "" ],
    [ "disabled default",                 "reject", "allow-default-password = 0\n" ],
    [ "invalid opt-in",                   "reject", "allow-default-password = 1x\n" ],
    [ "KEK alone",                        "reject", "auth-kek = unused\n" ],
    [ "missing KEK",                      "reject", $material ],
    [ "empty KEK",                        "reject", $legacy . "auth-kek =\n" ],
    [ "key without salt",                 "reject", $legacy . "auth-key = 01\n" ],
    [ "salt without key",                 "reject", $legacy . "auth-salt = 00\n" ],
    [ "empty authentication fields",      "reject", $legacy . "auth-key =\nauth-salt =\n" ],
    [ "conflicting enrollment",           "reject", $legacy . $normal ],
    [ "conflicting debug switch",         "reject", $legacy . "verify-pass = 0\n" ],
    [ "explicit migration without KEK",    "legacy", $legacy ],
    [ "explicit migration with KEK",       "legacy", $legacy . "auth-kek = unused\n" ],
    [ "enrolled password without warning", "normal", $normal ],
    [ "independent provider login",        "isolated", $normal ],
);

my @install_cases = (
    [ "installation requires opt-in", qr/requires explicit -allow_default_password/ ],
    [ "KEK does not imply opt-in", qr/requires explicit -allow_default_password/,
      "-kek", "unused" ],
    [ "invalid signature fails activation", qr/SMTC activation failed/,
      "-allow_default_password" ],
);
if ($debug) {
    push @install_cases,
        [ "migration conflicts with disabled authentication",
          qr/requires an authenticated installation/,
          "-allow_default_password", "-no_auth" ];
}

plan tests => scalar @install_cases + ($debug ? 2 + scalar @cases : 0);

# Use a non-signature fixture. Never load the installed module configuration.
$ENV{OPENSSL_CONF} = "";
my $module = srctop_file("test", "smtc.cnf");
my $out = "candidate.cnf";
my $err = "install.err";
my @install = ("openssl", "mod", "-install", "-module", $module,
               "-sigfile", $module, "-out", $out);
for my $case (@install_cases) {
    my ($name, $expected, @opts) = @$case;
    unlink $out;
    my $rc = run(app([@install, @opts], stderr => $err));
    open my $fh, "<", $err or die "Cannot read $err: $!";
    my $errors = do { local $/; <$fh> };
    close $fh;
    ok(!$rc && !-e $out && $errors =~ $expected, $name);
}

if ($debug) {
    # Each test gets a fresh process because SMTC maintains module-wide state.
    for my $case (@cases) {
        my ($name, $expected, $fields) = @$case;
        my $file = "auth.cnf";
        open my $fh, ">", $file or die "Cannot create $file: $!";
        print $fh <<'CONF';
openssl_conf = openssl_init
[openssl_init]
providers = providers
[providers]
smtc = smtc_sect
[smtc_sect]
activate = 1
verify-sig = 0
randomness-poweron-test = 0
syslog = 0
CONF
        print $fh $fields;
        close $fh or die "Cannot close $file: $!";
        my @args = ("smtc_auth_test", $file, $expected);
        push @args, $module if $expected eq "isolated";
        ok(run(test(\@args)), $name);
    }

    $ENV{OPENSSL_CONF} = $module;
    ok(run(app(["openssl", "mod", "-test"])), "mod self test");
    ok(run(app(["openssl", "mod", "-status"])), "mod show status");
}
