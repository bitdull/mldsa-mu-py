# AWS KMS

Use AWS KMS to sign a message with an existing ML-DSA signing key, sending
only the 64-byte μ instead of the original message.

This example uses boto3, which is needed for AWS integration only.

```shell
pip install mldsa-mu boto3
```

## Sign and verify

Configure AWS credentials and a region with an existing ML-DSA key whose
usage is `SIGN_VERIFY`. The example makes real KMS requests and requires
`kms:GetPublicKey`, `kms:Sign` and `kms:Verify` permissions.

boto3 returns `PublicKey` as binary DER, so use `public_key_from_pkix`.
If retrieving the key's Base64-encoded `PublicKey` field via the AWS CLI,
use `public_key_from_pkix_b64` instead.

```python
import boto3
from mldsa_mu import generate, public_key_from_pkix

kms = boto3.client("kms")
key_id = "arn:aws:kms:REGION:ACCOUNT_ID:key/KEY_ID"

# Retrieve the public key and use the returned immutable key ARN.
response = kms.get_public_key(KeyId=key_id)
key_arn = response["KeyId"]
public_key = public_key_from_pkix(response["PublicKey"])

# Compute μ locally using the default (empty) context.
message = b"hello world"
mu = generate(public_key, message)

# Ask KMS to sign the 64-byte representative.
signature = kms.sign(
    KeyId=key_arn,
    Message=mu,
    MessageType="EXTERNAL_MU",
    SigningAlgorithm="ML_DSA_SHAKE_256",
)["Signature"]

# Verify against the original short message with the same key.
result = kms.verify(
    KeyId=key_arn,
    Message=message,
    MessageType="RAW",
    SigningAlgorithm="ML_DSA_SHAKE_256",
    Signature=signature,
)
print(result["SignatureValid"])
```

For messages larger than 4 KiB, or to avoid sending the original message
for verification, independently compute μ from the original message,
the trusted public key and the same context, then use
`MessageType="EXTERNAL_MU"` for verification too.

If you cache keys, bind the public key to the actual signing key ARN rather
than a mutable alias.

## Further reading

- [Using ML-DSA External μ with AWS KMS](https://nsmith.net/aws-kms-mldsa-external-mu).
- [AWS KMS offline operations](https://docs.aws.amazon.com/kms/latest/developerguide/offline-operations.html).
- [AWS KMS Sign API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html).
