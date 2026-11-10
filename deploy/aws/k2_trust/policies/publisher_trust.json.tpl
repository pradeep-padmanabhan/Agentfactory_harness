{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CustomerKeyAdministrationOnly",
      "Effect": "Allow",
      "Principal": {"AWS": ${publisher_principal_arns}},
      "Action": "sts:AssumeRole"
    }
  ]
}
