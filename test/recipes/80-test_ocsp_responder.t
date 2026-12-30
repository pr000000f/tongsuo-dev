#! /usr/bin/env perl
# Copyright 2026 The Tongsuo Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;
use OpenSSL::Test qw/:DEFAULT bldtop_file srctop_file/;
use OpenSSL::Test::Utils;

setup("test_ocsp_responder");

plan skip_all => "OCSP responder needs sockets, POSIX I/O and EC test keys"
    if anydisabled(qw(ocsp sock posix-io ec)) || $^O =~ /^(VMS|MSWin32|msys)$/;
plan skip_all => "IP sockets unavailable"
    unless eval { require IO::Socket::IP; 1 } && (have_IPv4() || have_IPv6());

my $issuer = srctop_file("test", "ocsp-tests", "intermediate-cert.pem");
my $cert = srctop_file("test", "ocsp-tests", "server.pem");
my $index = srctop_file("test", "ocsp-tests", "index.txt");
my $signer = srctop_file("test", "ocsp-tests", "ocsp.pem");

# Use the same in-tree launcher and fixtures as test_ocsp_cert_chain.
sub with_responder {
    my ($test, @opts) = @_;
    my $pid = open(my $server, "-|", bldtop_file("util", "shlib_wrap.sh"),
                   bldtop_file("apps", "openssl"), "ocsp", "-port", "0",
                   "-index", $index, "-rsigner", $signer, "-CA", $issuer, @opts)
        or die "Cannot start OCSP responder: $!";
    local $SIG{ALRM} = sub { die "OCSP responder did not finish\n" };
    eval {
        alarm 10;
        my $line = <$server>;
        die "Missing ACCEPT line\n"
            unless defined($line) && $line =~ /^ACCEPT (\S+):(\d+)/;
        my ($address, $port) = ($1, $2);
        $test->($address =~ /:/ ? "::1" : "127.0.0.1", $port);
    };
    alarm 0;
    my $error = $@;
    kill 'TERM', $pid;
    close $server;
    die $error if $error;
}

sub check_request {
    my ($host, $port, $request, $expected, $name) = @_;
    my $sock = IO::Socket::IP->new(PeerHost => $host, PeerPort => $port,
                                   Proto => "tcp", GetAddrInfoFlags => 0)
        or die "Cannot connect to OCSP responder: $@";
    print $sock $request or die "Cannot write request: $!";
    # Keep the write side open so EOF cannot mask a missing timeout.
    local $/;
    my $reply = <$sock> // "";
    my @status = $reply =~ m{^HTTP/1\.\d (\d{3}) }mg;
    is_deeply(\@status, [$expected], $name);
}

plan tests => 14;
ok(run(app(["openssl", "ocsp", "-sha256", "-issuer", $issuer, "-cert", $cert,
            "-no_nonce", "-reqout", "req.der"])), "create OCSP request");
open my $in, "<:raw", "req.der" or die "Cannot open req.der: $!";
my $der = do { local $/; <$in> };
close $in;
my $post = "POST / HTTP/1.0\r\nContent-Type: application/ocsp-request\r\n";
my $len = length($der);
my $headers = $post . "Content-Length: $len\r\n\r\n";

with_responder(sub {
    check_request(@_, $headers . substr($der, 0, 8), 400,
                  "timeout covers incomplete request body");
    check_request(@_, $headers . $der, 200, "valid request after timeout");
    check_request(@_, "GET / HTTP/1.0\r\n\r\n", 200, "single health response");
}, "-timeout", 1);

with_responder(sub {
    check_request(@_, $post . "\r\n" . $der, 411, "POST requires a length");
    check_request(@_, $post . "Content-Length: 0\r\n\r\n" . $der, 400,
                  "zero length");
    check_request(@_, $post . "Content-Length: 12x\r\n\r\n" . $der, 400,
                  "invalid decimal length");
    check_request(@_, $post . "Content-Length: $len\r\n"
                  . "Content-Length: 1\r\n\r\n" . $der, 400,
                  "conflicting lengths");
    check_request(@_, $post . "Transfer-Encoding: chunked\r\n\r\n" . $der,
                  400, "unsupported transfer coding");
    check_request(@_, $post . "Content-Length: 131073\r\n\r\n", 413,
                  "default limit checked before reading the body");
    check_request(@_, $post . "Content-Length: " . ($len + 1) . "\r\n\r\n"
                  . $der . "\0", 400, "trailing data after OCSP request");
    check_request(@_, $post . "Content-Length: $len\r\ncontent-length: $len\r\n"
                  . "\r\n" . $der, 200, "matching repeated lengths");
}, "-timeout", 2);

with_responder(sub {
    check_request(@_, $post . "Content-Length: " . ($len + 1) . "\r\n\r\n",
                  413, "configured limit checked before reading the body");
    check_request(@_, $headers . $der, 200, "request at configured limit");
}, "-max_req_len", $len);
