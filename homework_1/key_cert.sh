#!/bin/bash
openssl req -x509 -newkey rsa:2048 -keyout server_key.key -out certificate.crt \
    -days 365 -nodes -subj "/CN=localhost"
echo "Generated certificate.crt and server_key.key"
