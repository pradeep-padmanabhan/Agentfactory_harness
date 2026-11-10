{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadTheTrustDocument",
      "Effect": "Allow",
      "Action": "ssm:GetParameter",
      "Resource": "${parameter_arn}"
    },
    {
      "Sid": "NeverWriteTrust",
      "Effect": "Deny",
      "Action": [
        "ssm:PutParameter",
        "ssm:DeleteParameter",
        "ssm:DeleteParameters",
        "ssm:LabelParameterVersion",
        "ssm:UnlabelParameterVersion",
        "ssm:AddTagsToResource",
        "ssm:RemoveTagsFromResource"
      ],
      "Resource": "*"
    },
    {
      "Sid": "NeverSign",
      "Effect": "Deny",
      "Action": ["kms:Sign", "kms:CreateKey", "kms:ScheduleKeyDeletion", "kms:DisableKey"],
      "Resource": "*"
    }
  ]
}
