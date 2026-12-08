#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 3 ]]; then
  echo 'Uso: install-local.sh BINARIO CHECKSUMS_SHA256 DIRECTORIO_DESTINO' >&2
  exit 2
fi
binary=$1
checksums=$2
destination=$3
if [[ ! -f "$binary" || ! -f "$checksums" ]]; then
  echo 'Falta el binario o el archivo de checksums' >&2
  exit 2
fi
name=$(basename -- "$binary")
if [[ "$name" != tyrecon ]]; then
  echo 'Nombre de binario inesperado' >&2
  exit 2
fi
expected=$(awk -v name="$name" '$2 == name {print $1}' "$checksums")
if [[ ! "$expected" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo 'Checksum ausente o inválido' >&2
  exit 2
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum -- "$binary" | cut -d' ' -f1)
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 -- "$binary" | cut -d' ' -f1)
else
  echo 'No se encontró sha256sum ni shasum' >&2
  exit 2
fi
if [[ "$actual" != "$expected" ]]; then
  echo 'La integridad del binario no coincide' >&2
  exit 1
fi
mkdir -p -- "$destination"
temporary=$(mktemp "$destination/.tyrecon.XXXXXX")
trap 'rm -f -- "$temporary"' EXIT
cp -- "$binary" "$temporary"
chmod 700 "$temporary"
mv -f -- "$temporary" "$destination/tyrecon"
echo "Instalado: $destination/tyrecon"
