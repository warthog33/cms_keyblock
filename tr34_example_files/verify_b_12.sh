grep -v -e ---- b.12.krd_random_number_token.pem | base64 -d > b.12.krd_random_number_token.der 
openssl asn1parse -in b.12.krd_random_number_token.der -inform der
