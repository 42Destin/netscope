#!/bin/sh
set -e
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/netscope" <<EOF
#!/bin/sh
exec python3 -c 'import sys; sys.path.insert(0, "$DIR"); from netscope.cli import main; sys.exit(main())' "\$@"
EOF
chmod +x "$HOME/.local/bin/netscope"
echo "installed: run it from anywhere with   netscope"
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "note: add ~/.local/bin to your PATH (e.g. in ~/.bashrc)" ;;
esac
