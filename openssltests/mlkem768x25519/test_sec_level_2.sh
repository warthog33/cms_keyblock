#!/bin/sh -x
set -e

ROOT_CA_ALG=ML-DSA-87
ROOT_CA_CRT=root_ca.$ROOT_CA_ALG.crt
ROOT_CA_KEY=root_ca.$ROOT_CA_ALG.key
ROOT_CA_CRL=root_ca.$ROOT_CA_ALG.crl
#ROOT_CA_CRT_W_CRL=root.ca.$ROOT_CA_ALG.crt_w_crl

#ENCRYPTION=P-256
ENCRYPTION=ML-KEM-768
ENCRYPTION_CRT=encryption.$ENCRYPTION.crt
ENCRYPTION_CSR=encryption.$ENCRYPTION.csr
ENCRYPTION_KEY=encryption.$ENCRYPTION.key


SIGNATURE=ML-DSA-65
SIGNING_CRT=signing.$SIGNATURE.crt
SIGNING_CSR=signing.$SIGNATURE.csr
SIGNING_KEY=signing.$SIGNATURE.key
#SIGNING_CRT_W_CRL=signing.$SIGNATURE.crt_w_crl


cat > authority.cnf <<- EOF
	[ ca ]
	default_ca = CA_default

	[ CA_default ]
	crl_extensions  = crl_ext
	default_crl_days = 365
	database        = index.txt
	private_key = $ROOT_CA_KEY
	certificate = $ROOT_CA_CRT
	new_certs_dir = .
	default_md = Sha256
	policy = policy
	rand_serial = yes

	[ crl_ext ]
	# Extensions for CRLs (man x509v3_config)
	authorityKeyIdentifier = keyid:always

	[ policy ]
	
	
EOF

if [ ! -f $ROOT_CA_KEY ]; then
	openssl genpkey -algorithm $ROOT_CA_ALG -out $ROOT_CA_KEY
	openssl req -new -x509 -key $ROOT_CA_KEY -out $ROOT_CA_CRT -subj "/C=AU/ST=Victoria/L=Nunawading/O=Home/CN=home.com" -addext "basicConstraints=critical,CA:true" -days 365
fi


if [ ! -f $SIGNING_KEY ]; then
	openssl genpkey -algorithm $SIGNATURE -out $SIGNING_KEY
	openssl req -new -key $SIGNING_KEY -out $SIGNING_CSR -subj "/C=AU/ST=Victoria/L=Nunawading/O=Example Org/CN=example.com" -addext "basicConstraints=critical,CA:false"
	openssl ca -config authority.cnf -in $SIGNING_CSR -out $SIGNING_CRT -days 365 -batch
fi

#openssl x509 -new -key $SIGNING_KEY -out $SIGNING_CRT -subj "/CN=SigningCert" -days 365

#cat $ROOT_CA_CRL $SIGNING_CRT > $SIGNING_CRT_W_CRL
#cat $ROOT_CA_CRT $ROOT_CA_CRL > $ROOT_CA_CRT_W_CRL


if [ ! -f $ENCRYPTION_KEY ]; then
	if [ $ENCRYPTION = "P-256" ]; then
		openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:$ENCRYPTION -out $ENCRYPTION_KEY
	else
		openssl genpkey -algorithm $ENCRYPTION -out $ENCRYPTION_KEY
	fi

	openssl pkey -in $ENCRYPTION_KEY -pubout -out $ENCRYPTION.pub.pem
	openssl x509 -new -key $SIGNATURE.key -force_pubkey $ENCRYPTION.pub.pem \
  		-out $ENCRYPTION_CRT \
  		-subj "/CN=PQ_KEM_Entity" \
  		-days 365 
fi

openssl ca -config authority.cnf -gencrl -crldays 365 -crl_hold holdInstructionCallIssuer -out $ROOT_CA_CRL

cat >asn1.cnf <<- EOF
	asn1=SEQUENCE:seq_sect

	[seq_sect]
	version=INTEGER:1
	issuer_and_serial_number=SEQUENCE:issuer_and_serial_number
	clear_key=OCTETSTRING:1234567890ABCDEF1234567890ABCDEF
	attribute_header=OCTETSTRING:FFFFFFFF

	[issuer_and_serial_number]
	issuer=SEQUENCE:names
	serial=INTEGER:123456789012345678

	[names]
	first=SETWRAP,SEQUENCE:name1
	second=SETWRAP,SEQUENCE:name2
	third=SETWRAP,SEQUENCE:name3
	fourth=SETWRAP,SEQUENCE:name4

	[name1]
	oid=OID:countryName
	value=UTF8:US

	[name2]
	oid=OID:stateOrProvinceName
	value=UTF8:Utah

	[name3]
	oid=OID:organizationName
	value=UTF8:ACMI

	[name4]
	oid=OID:commonName
	value=UTF8:P-521 Test CA
	
	[serial_number]
	serial=INTEGER:12345678901234

	[attributes]
	oid=OID:countryName
	values=SET:attribute_values

	[attribute_values]
	first=OCTETSTRING: ABCDEF
EOF

openssl asn1parse -genconf asn1.cnf -noout -out asn1.der
openssl cms -encrypt -in asn1.der -out enveloped_data.cms -recip $ENCRYPTION_CRT -outform der -binary
openssl asn1parse -in enveloped_data.cms -inform der -i -strparse 19 -out enveloped_data_no_header.cms -noout 

#openssl cms -sign -in enveloped_data_no_header.cms -inform der -signer $SIGNING_CRT_W_CRL -inkey $SIGNING_KEY -outform der -md Sha256 -out signed_and_enveloped_data.cms -econtent_type 1.2.840.113549.1.7.3 -nodetach -binary -nocerts -nosmimecap
openssl cms -sign -in enveloped_data_no_header.cms -inform der -signer $SIGNING_CRT -inkey $SIGNING_KEY -outform der -md Sha256 -out signed_and_enveloped_data.cms -econtent_type 1.2.840.113549.1.7.3 -nodetach -binary -nocerts -nosmimecap

python3 py.py

openssl cms -cmsout -print -in signature_with_crl.cms -inform der | grep -A 1 crl 


openssl cms -verify -in signature_with_crl.cms -inform der -certfile $SIGNING_CRT -CAfile $ROOT_CA_CRT -crl_check -out enveloped_data2.cms
#openssl cms -data_out -in signature_with_crl.cms -out enveloped_data4.cms -outform der
# recreate cms data for decryption
#openssl cms -data_create -in enveloped_data2.cms -inform der -outform der -econtent_type 1.2.840.113549.1.7.3 | \

#put header back on
cat >header.cnf <<- EOF
	asn1 = SEQUENCE:wrapper

	[wrapper]
	object = OBJECT:pkcs7-envelopedData
	#content = EXPLICIT:0,SEQWRAP,FORMAT:HEX,OCTETSTRING:$(xxd -p -c 0 enveloped_data2.cms)
	content = EXPLICIT:0,SEQWRAP,SEQUENCE:$(xxd -p -c 0 enveloped_data2.cms)

EOF

openssl asn1parse -genconf header.cnf -noout -out enveloped_data.with_header.cms
openssl cms -decrypt -out enveloped_data.decrypted -inkey $ENCRYPTION_KEY -in enveloped_data.with_header.cms -inform der
