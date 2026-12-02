


krd2.crt.json: krd2.crt
	base64 < krd2.crt > krd2.crt.json

krd2.crt: krd2.pem cakrd2.pem
	openssl x509 -new -subj "/C=US/O=TR34 Samples/CN=TR34 Sample KRD 2" -out krd2.crt -CA cakrd2.crt -force_pubkey krd2.pub.pem -CAkey cakrd2.pem


krd3.crt.json: krd3.crt
	base64 < krd3.crt > krd3.crt.json

krd3.crt: krd3.pub.pem cakrd2.pem
	openssl x509 -new -subj "/C=US/O=TR34 Samples/CN=TR34 Sample KRD 3" -out krd3.crt -CA cakrd2.crt -force_pubkey krd3.pub.pem -CAkey cakrd2.pem

krd3.pub.pem:
	openssl rsa -in krd3.pem -outform PEM -pubout -out krd3.pub.pem
	

krd3.pem:
	openssl genrsa -des3 -out krd3.pem 3072


cakrd2.crt.json: cakrd2.crt
	base64 < cakrd2.crt > cakrd2.crt.json

cakrd2.crt: cakrd2.pem
	openssl x509 -new -subj "/C=US/O=TR34 Samples/CN=TR34 CA KRD 2" -out cakrd2.crt -key cakrd2.pem


cakrd2.pem: 
	openssl genrsa -des3 -out cakrd2.priv.pem 4096


