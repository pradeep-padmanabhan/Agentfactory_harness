{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "WriteTheTrustDocument",
      "Effect": "Allow",
      "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:GetParameterHistory"],
      "Resource": "${parameter_arn}"
    },
    {
      "Sid": "ReadSigningPublicKeys",
      "Effect": "Allow",
      "Action": ["kms:GetPublicKey", "kms:DescribeKey"],
      "Resource": ${signing_key_arns}
    },
    {
      "Sid": "AnSsmWriterNeverSigns",
      "Effect": "Deny",
      "Action": ["kms:Sign", "kms:CreateGrant", "kms:PutKeyPolicy"],
      "Resource": "*"
    }
  ]
}
