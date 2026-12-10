#!/usr/bin/env bash
# Instala tyrecon para tu usuario (Linux y macOS), sin permisos de administrador.
# Install tyrecon for your user (Linux and macOS), no administrator rights needed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dest=${TYRECON_INSTALL_DIR:-$HOME/.local/bin}

bash "$here/info/install-local.sh" "$here/tyrecon" "$here/info/binary-checksums.sha256" "$dest"

# macOS marks downloaded files as quarantined; the user just verified and installed this one.
if [[ "$(uname -s)" == Darwin ]]; then
  xattr -d com.apple.quarantine "$dest/tyrecon" 2>/dev/null || true
fi

case ":$PATH:" in
  *":$dest:"*)
    echo
    echo "Listo. Abre una terminal y escribe:  tyrecon"
    echo "Done. Open a terminal and type:      tyrecon"
    ;;
  *)
    case "$(basename "${SHELL:-bash}")" in
      zsh) rc='~/.zshrc' ;;
      fish) rc='~/.config/fish/config.fish' ;;
      *) rc='~/.bashrc' ;;
    esac
    echo
    echo "Falta un paso: tu terminal aún no encuentra '$dest'."
    echo "Un paso más / One more step. Copia y ejecuta esta línea, y abre una terminal nueva:"
    if [[ "$rc" == '~/.config/fish/config.fish' ]]; then
      echo "  fish_add_path $dest"
    else
      echo "  echo 'export PATH=\"$dest:\$PATH\"' >> $rc"
    fi
    echo "Después escribe / Then type:  tyrecon"
    ;;
esac
