#!/usr/bin/env bash
# Makes the client-certificate fixtures in tests/tls/clients for the mTLS tests:
# a client CA, clients with P-256, P-384, Ed25519 and RSA keys, one behind an
# intermediate CA, and the ones vent must refuse: from another CA, expired, under
# an "intermediate" that is no CA, a CA as the client, a server-only or
# encipher-only certificate, a sub-CA past a path length, an intermediate that may
# not sign certificates, an unknown critical extension, name constraints, SHA-1
# by an RSA CA, a 1024-bit RSA issuer, a 2041-bit RSA client key, two common
# names, and a CA that expires before its client. Test keys only; rerun to
# replace them.
#
#   tests/tls/make-clients.sh

set -eu
cd "$(dirname "$0")"
mkdir -p clients
cd clients
rm -f ./*.crt ./*.key ./*.srl
days=36500
ext=(-addext extendedKeyUsage=clientAuth)

ca() {   # name subject [extra req args]
    local name=$1 cn=$2
    shift 2
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$name.key" -out "$name.crt" -days $days \
        -subj "/CN=$cn" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign "$@" 2>/dev/null
}

sub() {  # name cn keyopts issuer basicConstraints keyUsage [extra req args]
    local name=$1 cn=$2 keyopts=$3 issuer=$4 bc=$5 ku=$6
    shift 6
    # shellcheck disable=SC2086
    openssl req -new $keyopts -nodes -keyout "$name.key" -out "$name.csr" -subj "/CN=$cn" \
        -addext "basicConstraints=$bc" -addext "keyUsage=$ku" "$@" 2>/dev/null
    openssl x509 -req -in "$name.csr" -CA "$issuer.crt" -CAkey "$issuer.key" -CAcreateserial -out "$name.crt" \
        -days $days -copy_extensions copyall 2>/dev/null
    rm -f "$name.csr"
}

leaf() { # name cn keyopts issuer [extra x509 args]
    local name=$1 cn=$2 issuer=$4
    # shellcheck disable=SC2086
    openssl req -new $3 -nodes -keyout "$name.key" -out "$name.csr" -subj "/CN=$cn" "${ext[@]}" 2>/dev/null
    shift 4
    openssl x509 -req -in "$name.csr" -CA "$issuer.crt" -CAkey "$issuer.key" -CAcreateserial -out "$name.crt" \
        -days $days -copy_extensions copyall "$@" 2>/dev/null
    rm -f "$name.csr"
}

ca client-ca "vent test client CA"
ca other-ca "some other CA"
leaf alice alice "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1" client-ca
leaf bob bob "-newkey ec -pkeyopt ec_paramgen_curve:secp384r1" client-ca
leaf carol carol "-newkey ed25519" client-ca
leaf dave dave "-newkey rsa:2048" client-ca
leaf mallory mallory "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1" other-ca

p256="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1"
sub int "vent test intermediate" "$p256" client-ca critical,CA:TRUE critical,keyCertSign
leaf frank frank "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1" int
cat frank.crt int.crt > frank-chain.crt

leaf notca "not a CA" "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1" client-ca
leaf grace grace "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1" notca
cat grace.crt notca.crt > grace-chain.crt

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout erin.key -out erin.csr -subj "/CN=erin" "${ext[@]}" 2>/dev/null
openssl x509 -req -in erin.csr -CA client-ca.crt -CAkey client-ca.key -CAcreateserial -out erin.crt \
    -not_before 20200101000000Z -not_after 20210101000000Z -copy_extensions copyall 2>/dev/null
rm -f erin.csr

ext=(-addext extendedKeyUsage=serverAuth)
leaf ivan ivan "$p256" client-ca
ext=(-addext extendedKeyUsage=clientAuth -addext keyUsage=critical,keyEncipherment)
leaf judy judy "-newkey rsa:2048" client-ca
ext=(-addext extendedKeyUsage=clientAuth)

sub int0 "vent test intermediate, path length 0" "$p256" client-ca critical,CA:TRUE,pathlen:0 critical,keyCertSign
sub deep "vent test sub-CA" "$p256" int0 critical,CA:TRUE critical,keyCertSign
leaf kate kate "$p256" deep
cat kate.crt deep.crt int0.crt > kate-chain.crt
leaf liam liam "$p256" int0
cat liam.crt int0.crt > liam-chain.crt

sub nosign "vent test CA that may not sign certificates" "$p256" client-ca critical,CA:TRUE critical,digitalSignature
leaf mike mike "$p256" nosign
cat mike.crt nosign.crt > mike-chain.crt

ext=(-addext extendedKeyUsage=clientAuth -addext 1.3.6.1.4.1.99999.1=critical,ASN1:NULL)
leaf nina nina "$p256" client-ca
ext=(-addext extendedKeyUsage=clientAuth)

sub nc "vent test name-constrained CA" "$p256" client-ca critical,CA:TRUE critical,keyCertSign -addext "nameConstraints=critical,permitted;DNS:example.com"
leaf oscar oscar "$p256" nc
cat oscar.crt nc.crt > oscar-chain.crt

sub rsaint "vent test RSA intermediate" "-newkey rsa:2048" client-ca critical,CA:TRUE critical,keyCertSign
leaf pat pat "$p256" rsaint -sha1
cat pat.crt rsaint.crt > pat-chain.crt
leaf uma uma "$p256" rsaint
cat uma.crt rsaint.crt > uma-chain.crt

sub weak "vent test 1024-bit RSA CA" "-newkey rsa:1024" client-ca critical,CA:TRUE critical,keyCertSign
leaf quinn quinn "$p256" weak
cat quinn.crt weak.crt > quinn-chain.crt

leaf ruth ruth "-newkey rsa:2041" client-ca

# shellcheck disable=SC2086
openssl req -new $p256 -nodes -keyout sam.key -out sam.csr -subj "/CN=sam/CN=ops" "${ext[@]}" 2>/dev/null
openssl x509 -req -in sam.csr -CA client-ca.crt -CAkey client-ca.key -CAcreateserial -out sam.crt -days $days -copy_extensions copyall 2>/dev/null
rm -f sam.csr

ca old-ca "vent test CA that expires in 2030" -not_before 20260101000000Z -not_after 20300101000000Z
leaf tom tom "$p256" old-ca
rm -f ./*.srl
ls
