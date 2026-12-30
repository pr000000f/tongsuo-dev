#! /usr/bin/env perl
# Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;
use OpenSSL::Test qw/:DEFAULT srctop_file/;
use OpenSSL::Test::Utils;

setup("test_ocsp_cache");

plan skip_all => "OCSP responder cache tests require the app and EC fixtures"
    if anydisabled(qw(apps ocsp ec));

my ($root, $ca, $other, $signer) =
    map { srctop_file("test", "ocsp-tests", $_) }
        qw(root-cert.pem intermediate-cert.pem server-cert.pem ocsp.pem);

open my $bundle, ">:raw", "issuers.pem" or die $!;
for my $file ($root, $ca) {
    open my $in, "<:raw", $file or die $!;
    print $bundle $_ while <$in>;
    close $in;
}
close $bundle or die $!;

open my $index, ">", "index.txt" or die $!;
print $index "V\t370101000000Z\t\t01\tunknown\t/CN=Valid\n",
             "R\t370101000000Z\t241201000000Z\t02\tunknown\t/CN=Revoked\n";
close $index or die $!;

# SHA-256 initially reaches only the first CA. SHA-384 visits both before
# SHA-256 needs the second one. Neither a miss nor a new serial changes
# the number of cached (digest, CA) pairs.
plan tests => 3;
ok(run(app(["openssl", "ocsp", "-no_nonce", "-reqout", "mixed.der",
            "-sha256", "-issuer", $root,  "-serial", 1,
            "-sha384", "-issuer", $ca,    "-serial", 2,
            "-sha256",                    "-serial", 1,
            "-sha384", "-issuer", $root,  "-serial", 1,
            "-sha256", "-issuer", $other, "-serial", 1,
            "-sha384", "-issuer", $ca,    "-serial", 3,
            "-sha256",                    "-serial", 2])),
   "create an interleaved request");

for my $rcid (0, 1) {
    my $name = $rcid ? "override response digest" : "reuse issuer IDs";
    subtest $name => sub {
        plan tests => 5;
        my $ok;
        my $out = $rcid ? "override.der" : "default.der";
        my @opts = $rcid ? ("-rcid", "sha256") : ();
        my @counts = run(test(["ocsp_cache_test", "-reqin", "mixed.der",
                               "-CA", "issuers.pem", "-index", "index.txt",
                               "-rsigner", $signer, "-respout", $out, @opts]),
                         capture => 1, statusvar => \$ok);
        ok($ok, "generate signed response");
        # -rcid also constructs a response ID for each of the six matches.
        chomp @counts;
        is_deeply(\@counts, [$rcid ? 10 : 4],
                  "construct each CA ID only once per digest");
        my @text = run(app(["openssl", "ocsp", "-respin", $out, "-resp_text",
                            "-VAfile", $ca, "-no_nonce"]),
                       capture => 1, statusvar => \$ok);
        ok($ok, "verify response signature");
        my @digests = $rcid ? ("sha256") x 7
                            : qw(sha256 sha384 sha256 sha384 sha256 sha384 sha256);
        is_deeply([map { /Hash Algorithm: (\S+)/ } @text], \@digests,
                  "preserve response digest selection");
        is_deeply([map { /Cert Status: (\w+)/ } @text],
                  [qw(good revoked good good unknown unknown revoked)],
                  "preserve per-item status and issuer matching");
    };
}
