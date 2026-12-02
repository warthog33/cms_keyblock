if [ -f mlkem768_sk.pem ]; then
	openssl genpkey -algorithm ML-KEM-768 -out mlkem768_sk.pem
	openssl genpkey -algorithm ML-DSA-65 -out server-mldsa65.key

	openssl req -new -x509 -key server-mldsa65.key -out server-mldsa65.crt -subj "/C=AU/ST=Victoria/L=Nunawading/O=Example Org/CN=example.com" -days 365 -addext "basicConstraints=critical,CA:false"

	openssl pkey -in mlkem768_sk.pem -pubout -out mlkem768_pk.pem

	openssl x509 -new -key server-mldsa65.key -force_pubkey mlkem768_pk.pem \
  		-out mlkem768_pk.crt \
  		-subj "/CN=PQ_KEM_Entity" \
  		-days 365 
fi

openssl asn1parse -genconf asn1.cnf -noout -out asn1.der
openssl cms -encrypt -in asn1.der -out enveloped_data.cms -recip mlkem768_pk.crt -outform der -binary
openssl asn1parse -in enveloped_data.cms -inform der -i -strparse 19 -out enveloped_data_no_header.cms -noout 

openssl cms -sign -in enveloped_data_no_header.cms -inform der -signer server-mldsa65.crt -inkey server-mldsa65.key -outform pem -md Sha256 -out signed_and_enveloped_data.cms -econtent_type 1.2.840.113549.1.7.3 -nodetach -binary

