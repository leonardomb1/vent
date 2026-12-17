#!/usr/bin/env bash
# Makes the client-certificate fixtures in tests/tls/clients for the mTLS tests:
# a client CA, clients with P-256, P-384, Ed25519 and RSA keys, one behind an
# intermediate CA, and three vent must refuse: one from another CA, one expired,
# and one whose "intermediate" is not a CA. Test keys only; rerun to replace them.
#
#   tests/tls/make-clients.sh

set -eu
cd "$(dirname "$0")"
mkdir -p clients
cd clients
rm -f ./*.crt ./*.key ./*.srl
days=36500
ext=(-addext extendedKeyUsage=clientAuth)

ca() {   # name subject [issuer]
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$1.key" -out "$1.crt" -days $days \
        -subj "/CN=$2" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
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

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout int.key -out int.csr -subj "/CN=vent test intermediate" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl x509 -req -in int.csr -CA client-ca.crt -CAkey client-ca.key -CAcreateserial -out int.crt -days $days -copy_extensions copyall 2>/dev/null
rm -f int.csr
leaf frank frank "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1" int
cat frank.crt int.crt > frank-chain.crt

leaf notca "not a CA" "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1" client-ca
leaf grace grace "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1" notca
cat grace.crt notca.crt > grace-chain.crt

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout erin.key -out erin.csr -subj "/CN=erin" "${ext[@]}" 2>/dev/null
openssl x509 -req -in erin.csr -CA client-ca.crt -CAkey client-ca.key -CAcreateserial -out erin.crt \
    -not_before 20200101000000Z -not_after 20210101000000Z -copy_extensions copyall 2>/dev/null
rm -f erin.csr ./*.srl
ls
