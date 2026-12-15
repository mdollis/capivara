#!/bin/zsh
# Publica uma nova versão no GitHub: ./release.sh 1.1
# Atualiza a versão no Info.plist, compila, gera o .zip e cria a release com o arquivo anexado.
# O instalador do Windows é compilado pelo GitHub Actions e anexado à mesma release em alguns minutos.
set -e
cd "$(dirname "$0")"
VERSION="$1"
[ -z "$VERSION" ] && { echo "uso: ./release.sh <versão>  (ex.: 1.1)"; exit 1; }
[ "$(git branch --show-current)" != main ] && { echo "Publique a partir do branch main."; exit 1; }
[ -n "$(git status --porcelain)" ] && { echo "Há alterações sem commit. Faça o commit antes."; exit 1; }

BUILD=$(( $(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" Resources/Info.plist) + 1 ))
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" Resources/Info.plist
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $BUILD" Resources/Info.plist

./build.sh
ZIP=build/Capivara.zip
rm -f "$ZIP"
ditto -c -k --keepParent build/Capivara.app "$ZIP"

git add Resources/Info.plist
git commit -m "Versão $VERSION"
git tag "v$VERSION"
git push origin HEAD --tags
gh release create "v$VERSION" "$ZIP" --title "Capivara $VERSION" --generate-notes
echo "Publicado: v$VERSION (o instalador do Windows chega à release quando o GitHub Actions terminar: gh run watch)"
