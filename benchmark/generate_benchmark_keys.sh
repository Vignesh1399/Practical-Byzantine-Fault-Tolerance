#!/bin/bash

# A script to generate RSA key pairs for 10,000 benchmark clients (C1 to C10000)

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

NUM_CLIENTS=10000

echo "Generating server keys..."
for s in "${SERVERS[@]}"; do
  priv_key="keys/${s}.private"
  pub_key="keys/${s}.pub"
  
  # Only generate if key doesn't exist
  if [ ! -f "$priv_key" ]; then
    openssl genpkey -algorithm RSA \
      -out "$priv_key" \
      -pkeyopt rsa_keygen_bits:2048
      
    openssl pkey -in "$priv_key" -pubout -out "$pub_key"
    
    echo "  Generated $priv_key and $pub_key"
  else
    echo "  Skipping $priv_key (already exists)"
  fi
done

# Generate keys for benchmark clients (C1 to C10000)
echo "Generating keys for $NUM_CLIENTS benchmark clients (C1 to C${NUM_CLIENTS})..."
echo "This may take a while..."

for i in $(seq 1 $NUM_CLIENTS); do
  client_id="C${i}"
  priv_key="keys/${client_id}.private"
  pub_key="keys/${client_id}.pub"

  # Only generate if key doesn't exist
  if [ ! -f "$priv_key" ]; then
    openssl genpkey -algorithm RSA \
      -out "$priv_key" \
      -pkeyopt rsa_keygen_bits:2048

    openssl pkey -in "$priv_key" -pubout -out "$pub_key"
  fi

  # Progress indicator every 1000 clients
  if [ $((i % 1000)) -eq 0 ]; then
    echo "  Generated keys for ${i} clients..."
  fi
done

echo "Successfully generated keys for all $NUM_CLIENTS benchmark clients!"
echo "Total files created:"
echo "  - $NUM_CLIENTS private keys (keys/C*.private)"
echo "  - $NUM_CLIENTS public keys (keys/C*.pub)"
echo "  - 7 server private keys (keys/localhost:5005*.private)"
echo "  - 7 server public keys (keys/localhost:5005*.pub)"

