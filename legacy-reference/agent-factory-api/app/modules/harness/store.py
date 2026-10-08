"""Harness result store — DynamoDB CRUD.

Keyed by tenant_id (HASH) / created_at (RANGE, ISO 8601 — lexicographically
sortable, so "most recent report" is a plain Query with
ScanIndexForward=False and Limit=1). Same shape as app.modules.runs.store —
a dedicated table behind the API, never read directly by the UI (R46's own
"UI never touches customer infrastructure directly" principle, scoped here
to "UI only reads harness results via this Runtime's API").
"""

from __future__ import annotations

import asyncio
from typing import Any

from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

from app.config import Settings
from app.modules.harness.models import HarnessReportRecord
from app.shared.dynamodb_types import decimal_to_native, native_to_decimal


class HarnessResultStore:
    def __init__(self, dynamodb_resource: Any, settings: Settings) -> None:
        self._dynamodb = dynamodb_resource
        self._settings = settings
        self._table = dynamodb_resource.Table(settings.dynamodb_harness_results_table)

    async def ensure_table(self) -> None:
        def _create() -> None:
            try:
                table = self._dynamodb.create_table(
                    TableName=self._settings.dynamodb_harness_results_table,
                    KeySchema=[
                        {"AttributeName": "tenant_id", "KeyType": "HASH"},
                        {"AttributeName": "created_at", "KeyType": "RANGE"},
                    ],
                    AttributeDefinitions=[
                        {"AttributeName": "tenant_id", "AttributeType": "S"},
                        {"AttributeName": "created_at", "AttributeType": "S"},
                    ],
                    BillingMode="PAY_PER_REQUEST",
                )
                table.wait_until_exists()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceInUseException":
                    raise

        await asyncio.to_thread(_create)

    async def put_report(self, record: HarnessReportRecord) -> None:
        item = native_to_decimal(record.model_dump(mode="json"))
        await asyncio.to_thread(self._table.put_item, Item=item)

    async def get_latest_report(self, tenant_id: str) -> HarnessReportRecord | None:
        response = await asyncio.to_thread(
            self._table.query,
            KeyConditionExpression=Key("tenant_id").eq(tenant_id),
            ScanIndexForward=False,
            Limit=1,
        )
        items = response.get("Items", [])
        if not items:
            return None
        return HarnessReportRecord(**decimal_to_native(items[0]))
