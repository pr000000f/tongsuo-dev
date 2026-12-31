# Build SMTC

build SMTC with atf_slibce and atf_sdf as follows:

```
./config no-shared no-module enable-ntls enable-smtc enable-smtc-debug enable-ssl-trace enable-trace --debug --prefix=/path/to/tongsuo --libdir=/path/to/tongsuo/lib/ --api=1.1.1 --with-rand-seed=rtcode,rtmem,rtsock -DTONGSUO_RAND_GM_SRNG --strict-warnings enable-atf_slibce --with-atf_slibce-lib=../libatf_slibce.a --smtc-pubkey=/tmp/smtcpub.key enable-sdf-lib --with-sdf-lib=/atf-libs-static/libatf_sdf.a --with-sdf-include=/atf-includes/atf-sdf

make -j

make install
```

# Install SMTC

SMTC requires `auth-key`, `auth-salt` and `auth-kek` for normal authentication.
Existing deployments with all three fields can keep their authentication
settings. Omitting the credentials no longer selects the compiled password.

## Migrate an installation

The installer does not generate a password verifier. For initial setup or
migration, explicitly authorize the compiled password in a trusted installation
environment, then set a deployment-specific password before starting services.
Use a fresh installation process without a preloaded SMTC provider.

```sh
tongsuo mod -install -module /bin/tongsuo -sigfile signature.bin \
    -allow_default_password -kek /secure/provisioned-kek.pem
```

Load the resulting `smtcmodule.cnf` from the active OpenSSL configuration.
Run the following commands in separate processes.

```sh
tongsuo mod -pass
tongsuo mod -status
```

If no KEK is available at installation, omit `-kek` during installation and
supply it when enrolling the password with
`tongsuo mod -pass -kek /secure/provisioned-kek.pem`. A KEK is required to
complete enrollment. The installer stores the KEK in the installation\ndirectory as `auth_kek.pem`. It can reuse the same file contents but will\nrefuse to overwrite different key material. The file must fit the provider's
input buffer (1 to 4095 bytes).

The installation option writes `allow-default-password = 1`. This setting
permits the compiled password only when both `auth-key` and `auth-salt` are
absent. Authentication still runs and displays a warning. The setting does
not expire automatically. Successful enrollment writes the encrypted
authentication key and salt and removes the setting. Never add it to an
enrolled configuration. An invalid value or conflicting fields cause
initialization to fail.

`tongsuo mod -reset` removes the authentication key, salt and migration
setting. It retains the KEK reference. Re-enroll explicitly before use.
The `-no_auth` option is for debug builds only and is mutually exclusive with
`-allow_default_password`.

# SMTC Self Test

```
tongsuo mod -test
```
