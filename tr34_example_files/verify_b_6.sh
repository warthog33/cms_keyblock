grep -v -e ---- b.6.kdh_1_with_crl.pem | base64 -d > b.6.kdh_1_with_crl.der 
openssl asn1parse -in b.6.kdh_1_with_crl.der -inform der
