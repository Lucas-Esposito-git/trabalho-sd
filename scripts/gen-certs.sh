#!/bin/sh
# Gera a PKI privada do ambiente SA3 (executado pelo servico "certs" do Compose)
#   - CA raiz (EC P-256) que assina os certificados de todos os nos
#   - certificados de servidor/cliente (serverAuth + clientAuth) para mTLS
#   - par de chaves RSA 2048 para assinatura dos JWT (RS256)
# Uso: gen-certs.sh [dir_certificados] [dir_chave_assinatura]   (padrao: /certs /signing)
#   A chave PRIVADA do JWT fica num volume separado, montado somente no identity-service.
set -eu

OUT="${1:-/certs}"
SIGN_DIR="${2:-/signing}"
RUNTIME_UID="${RUNTIME_UID:-10001}"
DAYS=825
SUBJ_BASE="/C=BR/ST=GO/L=Goiania/O=Faculdade SENAI Fatesg/OU=SA3 Marketplace"

mkdir -p "$OUT" "$SIGN_DIR"
cd "$OUT"

if [ -f ca.crt ] && [ -f jwt-public.pem ] && [ -f marketplace-client.crt ]; then
  echo "[certs] material criptografico ja existe em $OUT - nada a fazer"
  exit 0
fi

echo "[certs] gerando CA raiz..."
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "$SUBJ_BASE/CN=sa3-root-ca" -out ca.crt

issue() {
  name="$1"
  san="$2"
  echo "[certs] emitindo certificado para $name ($san)"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$name.key"   # PKCS#8
  openssl req -new -key "$name.key" -subj "$SUBJ_BASE/CN=$name" -out "$name.csr"
  cat > "$name.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyAgreement
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=$san
EOF
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days "$DAYS" -sha256 -extfile "$name.ext" -out "$name.crt"
  rm -f "$name.csr" "$name.ext"
}

issue identity-service    "DNS:identity-service,DNS:localhost,IP:127.0.0.1"
issue marketplace-service "DNS:marketplace-service,DNS:localhost,IP:127.0.0.1"
issue audit-service       "DNS:audit-service,DNS:localhost,IP:127.0.0.1"
issue marketplace-client  "DNS:marketplace-client"

echo "[certs] gerando par de chaves RSA 2048 para JWT RS256..."
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$SIGN_DIR/jwt-private.pem"   # PKCS#8
openssl pkey -in "$SIGN_DIR/jwt-private.pem" -pubout -out jwt-public.pem
chown "$RUNTIME_UID:$RUNTIME_UID" "$SIGN_DIR/jwt-private.pem"
chmod 600 "$SIGN_DIR/jwt-private.pem"

# A chave da CA nao e necessaria em tempo de execucao: removida para reduzir a superficie de ataque.
rm -f ca.key ca.srl

# Os servicos rodam como usuario nao-root (uid 10001)
chown "$RUNTIME_UID:$RUNTIME_UID" ./*
chmod 644 ./*.crt jwt-public.pem
chmod 600 ./*.key

echo "[certs] concluido:"
ls -l "$OUT" "$SIGN_DIR"
