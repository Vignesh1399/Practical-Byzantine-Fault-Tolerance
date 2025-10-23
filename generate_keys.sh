#!/bin/bash

# A script to generate RSA key pairs for all servers and clients

# Create the keys directory
echo "Creating 'keys' directory..."
mkdir -p keys

SERVERS=(
  "localhost:50051"
  "localhost:50052"
  "localhost:50053"
  "localhost:50054"
  "localhost:50055"
  "localhost:50056"
  "localhost:50057"
)

CLIENTS=(A B C D E F G H I J)

echo "Generating server keys..."
for s in "${SERVERS[@]}"; do
  priv_key="keys/${s}.private"
  pub_key="keys/${s}.pub"
  
  openssl genpkey -algorithm RSA \
    -out "$priv_key" \
    -pkeyopt rsa_keygen_bits:2048
    
  openssl pkey -in "$priv_key" -pubout -out "$pub_key"
  
  echo "  Generated $priv_key and $pub_key"
done

# Generate keys for clients
echo "Generating client keys..."
for c in "${CLIENTS[@]}"; do
  priv_key="keys/${c}.private"
  pub_key="keys/${c}.pub"

  openssl genpkey -algorithm RSA \
    -out "$priv_key" \
    -pkeyopt rsa_keygen_bits:2048

  openssl pkey -in "$priv_key" -pubout -out "$pub_key"
  
  echo "  Generated $priv_key and $pub_key"
done

echo "All keys generated successfully."