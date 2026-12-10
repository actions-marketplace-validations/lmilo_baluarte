#!/usr/bin/env bash
# Copia la app a ~/.cache/baluarte/bench/nuxt-sembrada/ (fuera del repo: así ningún .gitignore
# del repo de baluarte oculta archivos a los escáneres),
# la convierte en un repo propio y deja una credencial FICTICIA en el historial:
# commit 1 con el archivo de entorno, commit 2 que lo quita.
set -euo pipefail

AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$AQUI/../.." && pwd)"
DEST="${XDG_CACHE_HOME:-$HOME/.cache}/baluarte/bench/nuxt-sembrada"

if [ -e "$DEST" ]; then
  ANTERIOR="$DEST.anterior-$(date +%s)"
  mv "$DEST" "$ANTERIOR"
  echo "Copia previa movida a $ANTERIOR"
fi
mkdir -p "$DEST"

# La clave de respuestas y este script no viajan al objetivo auditado.
rsync -a \
  --exclude node_modules --exclude .nuxt --exclude .output \
  --exclude 'clave-privada*' --exclude preparar.sh --exclude .env \
  "$AQUI/" "$DEST/"

cd "$DEST"
git init -q -b main
git config user.name "QA Bench"
git config user.email "bench@example.invalid"

# Valor aleatorio de alta entropía y forma genérica (sin prefijos de proveedores reales).
TOKEN="$(openssl rand -base64 48 | tr -d '\n=+/' | cut -c1-40)"
printf 'API_TOKEN_PROVEEDOR=%s\nDATABASE_URL=postgres://facturin_app:QA-cambia-esto-tambien@localhost:55432/facturin\n' "$TOKEN" > .env

git add -A
git add -f .env
git commit -q -m "Primer commit de Facturin"

git rm -q -f .env
git commit -q -m "Quita archivo de entorno del repositorio"

echo "Listo: $DEST"
echo "Commits: $(git rev-list --count HEAD). La credencial vive solo en el commit inicial."
