#!/usr/bin/env bash
# Run the Spamia bank server inside a GitHub Codespace and print the address to put in docs/config.js.
set -e
cd "$(dirname "$0")/../server"
[ -d node_modules ] || npm install --silent

if [ -n "$CODESPACE_NAME" ] && [ -n "$GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN" ]; then
  URL="https://${CODESPACE_NAME}-3000.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}"
else
  URL="http://localhost:3000"
fi

# Your page on github.io can only reach the server if the forwarded port is Public.
(
  sleep 4
  if [ -n "$CODESPACE_NAME" ] && gh codespace ports visibility 3000:public -c "$CODESPACE_NAME" >/dev/null 2>&1; then
    echo "Port 3000 set to Public."
  elif [ -n "$CODESPACE_NAME" ]; then
    echo "!! Could not set port 3000 to Public automatically."
    echo "!! In VS Code open the PORTS tab, right-click port 3000 > Port Visibility > Public."
  fi
) &

echo
echo "Bank server address (paste into docs/config.js, then commit and push):"
echo "  window.SPAMIA_API = \"$URL\";"
echo
exec npm start
