# D16F F7.2 (P1-7): evidence monitoring (terraform test, MOCKED provider; nothing applied).

mock_provider "aws" {}

variables {
  environment     = "nonprod"
  tenants         = ["synthetic-a", "synthetic-b"]
  alert_topic_arn = "arn:aws:sns:eu-west-2:222222222222:panasa-nonprod-trust-audit-alerts"
}

run "one_alarm_set_per_tenant_to_the_evidence_topic" {
  command = apply

  assert {
    condition     = length(output.alarm_names) == 6
    error_message = "Export lag, export failures and reconciliation alarms for each tenant."
  }
  assert {
    condition = alltrue([
      for a in concat(values(aws_cloudwatch_metric_alarm.export_lag), values(aws_cloudwatch_metric_alarm.export_failures), values(aws_cloudwatch_metric_alarm.reconciliation_findings)) :
      a.alarm_actions == toset([var.alert_topic_arn]) && a.namespace == "Panasa/EvidenceVerification"
    ])
    error_message = "Every alarm notifies the evidence alert topic, on the verifier namespace."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.export_lag["synthetic-a"].dimensions["Tenant"] == "synthetic-a" && aws_cloudwatch_metric_alarm.export_lag["synthetic-b"].dimensions["Tenant"] == "synthetic-b"
    error_message = "Alarms are tenant-scoped."
  }
}

run "a_silent_verifier_is_an_incident" {
  command = apply

  assert {
    condition     = alltrue([for a in values(aws_cloudwatch_metric_alarm.export_lag) : a.treat_missing_data == "breaching" && a.threshold == 900])
    error_message = "Missing export-lag data breaches (a stopped exporter or verifier alarms)."
  }
  assert {
    condition     = alltrue([for a in values(aws_cloudwatch_metric_alarm.reconciliation_findings) : a.threshold == 0 && a.comparison_operator == "GreaterThanThreshold"])
    error_message = "Any reconciliation finding alarms."
  }
}

run "refuses_bad_inputs" {
  command = plan
  variables {
    tenants = ["Bad Tenant"]
  }
  expect_failures = [var.tenants]
}

run "refuses_an_unbounded_lag" {
  command = plan
  variables {
    max_export_lag_seconds = 172800
  }
  expect_failures = [var.max_export_lag_seconds]
}
