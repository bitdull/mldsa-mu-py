# AWS KMS

AWS KMS supports external μ for ML-DSA signing and verification. With the
`EXTERNAL_MU` message type, the original message can remain in your
application, and only μ needs to be sent to KMS for signing.

This example uses boto3. Neither boto3 nor AWS credentials are required by
mldsa-mu itself; install boto3 only if you are integrating with AWS KMS.

```shell
pip install mldsa-mu boto3
```

## Sign and verify

Use an existing asymmetric ML-DSA KMS key with `SIGN_VERIFY` usage.
Configure your AWS credentials and region normally. The example requires
`kms:GetPublicKey`, `kms:Sign` and `kms:Verify` permissions for the key.
It makes real KMS requests.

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

For larger messages, compute μ from the original message and trusted key
on the verification side as well, and use `MessageType="EXTERNAL_MU"`.
For non-empty contexts, verification must account for the same context;
the example deliberately uses an empty one.

Always bind cached public keys to the actual signing key identity rather
than a mutable alias. Do not let a message sender choose an untrusted μ
in place of independently computing the value for the intended message.

## Further reading

- [Using ML-DSA External μ with AWS KMS](https://nsmith.net/aws-kms-mldsa-external-mu).
- [AWS KMS offline operations](https://docs.aws.amazon.com/kms/latest/developerguide/offline-operations.html).
- [AWS KMS Sign API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html).
