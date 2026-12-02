from asn1crypto import cms, pem

# 1. Load your signed CMS (created via 'openssl cms -sign')
with open('signed_and_enveloped_data.cms', 'rb') as f:
    file_content = f.read()
    # Handle PEM or DER format
    if pem.detect(file_content):
        _, _, content = pem.unarmor(file_content)
    else:
        content = file_content

# 2. Load the CRL file
with open('root_ca.ML-DSA-87.crl', 'rb') as f:
    crl_content = f.read()
    if pem.detect(crl_content):
        _, _, crl_data = pem.unarmor(crl_content)
    else:
        crl_data = crl_content

# 3. Parse the CMS structure
info = cms.ContentInfo.load(content)
signed_data = info['content']

# 4. Inject the CRL into the revocation_certificates field
# This is where OpenSSL -crlfile would normally place it
crl = cms.CertificateList.load(crl_data)
signed_data['crls'] = [cms.RevocationInfoChoice({'crl': crl})]

# 5. Save the modified CMS
with open('signature_with_crl.cms', 'wb') as f:
    f.write(info.dump())

print("CRL successfully injected into CMS structure.")
