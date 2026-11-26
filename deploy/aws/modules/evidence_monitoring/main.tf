# D16F F7.2 (P1-7, F72-D1): security-evidence monitoring in the LOGGING account. PREPARED, NOT
# APPLIED (mocked tests only). Owned by the customer's SECURITY-BOOTSTRAP role
# (modules/cicd_roles policies/apply_security_bootstrap.json.tpl); the logging-account pipeline
# role is DENIED these alarms (apply_logging.json.tpl) and the workload pipeline has no access to
# the logging account at all.
#
# What it watches (metrics published by the evidence VERIFIER in this account, namespace
# Panasa/EvidenceVerification, dimension Tenant; never content):
#
# - ExportLagSeconds (Maximum): age of the newest exported audit record relative to the
#   newest committed one. Over `max_export_lag_seconds` -> alarm. MISSING data is BREACHING: a
#   verifier or exporter that stopped reporting is itself an incident.
# - ExportFailures (Sum > 0): an export attempt the exporter could not complete (destination
#   misconfigured, retention below minimum, write refused). A duplicate export of the SAME
#   record is not a failure: the store is write-once (If-None-Match) and the exporter re-reads
#   and re-verifies the existing object (panasa_providers_aws.trust_audit_s3).
# - ReconciliationFindings (Sum > 0): the verifier's independent comparison of the exported
#   chain with the committed chain found a gap, an altered or unexpected object, a missing
#   lock, a non-customer key or a broken link (VerificationReport findings).
#
# Alarms notify the existing evidence alert topic (modules/audit_bucket output alert_topic_arn).

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "environment" {
  type = string
}

variable "tenants" {
  description = "Tenants whose evidence export is monitored (one set of alarms each)"
  type        = list(string)
  validation {
    condition     = length(var.tenants) > 0 && alltrue([for t in var.tenants : can(regex("^[a-z0-9][a-z0-9-]{0,62}$", t))])
    error_message = "tenants must be non-empty lower-case tenant ids."
  }
}

variable "alert_topic_arn" {
  description = "The evidence alert topic (logging account)"
  type        = string
  validation {
    condition     = can(regex("^arn:aws:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]+$", var.alert_topic_arn))
    error_message = "alert_topic_arn must be an SNS topic ARN."
  }
}

variable "max_export_lag_seconds" {
  description = "Largest acceptable export lag before an alarm (draft; set from the customer's evidence SLA)"
  type        = number
  default     = 900
  validation {
    condition     = var.max_export_lag_seconds >= 60 && var.max_export_lag_seconds <= 86400
    error_message = "max_export_lag_seconds must be between 60 s and 24 h."
  }
}

variable "evaluation_minutes" {
  type    = number
  default = 5
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  namespace = "Panasa/EvidenceVerification"
  prefix    = "panasa-${var.environment}-evidence"
  tenants   = toset(var.tenants)
}

resource "aws_cloudwatch_metric_alarm" "export_lag" {
  for_each            = local.tenants
  alarm_name          = "${local.prefix}-export-lag-${each.key}"
  alarm_description   = "Audit evidence export lag above ${var.max_export_lag_seconds} s, or the verifier stopped reporting (tenant ${each.key})"
  namespace           = local.namespace
  metric_name         = "ExportLagSeconds"
  dimensions          = { Tenant = each.key }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = var.evaluation_minutes
  threshold           = var.max_export_lag_seconds
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "breaching" # silence is an incident
  alarm_actions       = [var.alert_topic_arn]
  ok_actions          = [var.alert_topic_arn]
  tags                = var.tags
}

resource "aws_cloudwatch_metric_alarm" "export_failures" {
  for_each            = local.tenants
  alarm_name          = "${local.prefix}-export-failures-${each.key}"
  alarm_description   = "Audit evidence export failed (tenant ${each.key}); duplicates of an exported record are not failures"
  namespace           = local.namespace
  metric_name         = "ExportFailures"
  dimensions          = { Tenant = each.key }
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.alert_topic_arn]
  tags                = var.tags
}

resource "aws_cloudwatch_metric_alarm" "reconciliation_findings" {
  for_each            = local.tenants
  alarm_name          = "${local.prefix}-reconciliation-${each.key}"
  alarm_description   = "Exported evidence does not reconcile with the committed audit chain (tenant ${each.key})"
  namespace           = local.namespace
  metric_name         = "ReconciliationFindings"
  dimensions          = { Tenant = each.key }
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.alert_topic_arn]
  tags                = var.tags
}

output "alarm_names" {
  value = sort(concat(
    [for a in aws_cloudwatch_metric_alarm.export_lag : a.alarm_name],
    [for a in aws_cloudwatch_metric_alarm.export_failures : a.alarm_name],
    [for a in aws_cloudwatch_metric_alarm.reconciliation_findings : a.alarm_name],
  ))
}

output "metric_namespace" {
  value = local.namespace
}
