#!/bin/bash


# Create certs directory if it doesn't exist
if [ ! -d "certs" ]; then
    mkdir -p certs
    echo "Created certs directory"
fi

openssl genrsa -out certs/private-key.pem 2048
openssl req -new -key certs/private-key.pem -out certs/cert.csr -subj "/C=US/ST=CA/L=San Francisco/O=Phantom/OU=KMS/CN=localhost"
openssl x509 -req -in certs/cert.csr -signkey certs/private-key.pem -out certs/cert.pem -days 365

# Clean up CSR file
rm certs/cert.csr


