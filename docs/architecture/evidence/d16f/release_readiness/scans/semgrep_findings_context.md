# Semgrep results with code context (release worktree f84e427)

## httpsconnection-detected — control-plane/src/panasa_factory_api/decision_authority_client.py:91

```python
   88  ) -> tuple[int, Any]:
   89      payload = json.dumps(dict(body))
   90      for attempt in (1, 2):
   91          connection = http.client.HTTPSConnection(
   92              settings.host, settings.port, context=settings.context(), timeout=TIMEOUT_SECONDS
   93          )
   94          try:
   95              connection.request(
   96                  "POST",
   97                  path,
   98                  payload,
   99                  {"Content-Type": "application/json", HEADER: assertion},
  100              )
  101              response = connection.getresponse()
  102              raw = response.read()
  103              try:
  104                  answer = json.loads(raw) if raw else None
  105              except ValueError:
```

## insecure-file-permissions — packages/providers-aws/src/panasa_providers_aws/secret_files.py:158

```python
  155          return
  156      try:
  157          os.mkdir(root, 0o700)
  158          os.chmod(root, 0o700)  # independent of the process umask
  159      except OSError:
  160          raise SecretDeliveryError("secret_root_not_creatable") from None
  161  
  162  
  163  def _value(response: Mapping[str, Any], json_key: str | None) -> bytes:
  164      if "SecretString" in response and isinstance(response["SecretString"], str):
  165          data = response["SecretString"].encode("utf-8")
  166      elif "SecretBinary" in response and isinstance(response["SecretBinary"], bytes | bytearray):
  167          data = bytes(response["SecretBinary"])
  168      else:
  169          raise SecretDeliveryError("secret_value_missing")
  170      if not data:
```

## sql-injection-db-cursor-execute — packages/providers-postgres/src/panasa_providers_postgres/business_operations.py:139

```python
  136                      or not review["current"]
  137                  ):
  138                      return False
  139                  await db.execute(
  140                      "INSERT INTO panasa.duplicate_approvals (tenant_id, agent_id, approval_id, "
  141                      "review_id, provider, tool_name, operation, business_reference, "
  142                      "arguments_digest, approved_by, approved_at, expires_at) VALUES ($1, $2, "
  143                      "$3, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT DO NOTHING",
  144                      tenant,
  145                      agent,
  146                      request.review_id,
  147                      request.provider,
  148                      call.tool_name,
  149                      request.operation,
  150                      request.business_reference,
  151                      request.arguments_digest,
  152                      review["decided_by"],
  153                      review["decided_at"],
  154                      review["expires_at"],
  155                  )
  156                  approval = await db.fetchrow(
  157                      "SELECT provider, tool_name, operation, business_reference, "
  158                      "arguments_digest, consumed_run_id, consumed_call_id, "
  159                      "expires_at > clock_timestamp() AS current FROM panasa.duplicate_approvals "
  160                      "WHERE tenant_id = $1 AND agent_id = $2 AND approval_id = $3 FOR UPDATE",
  161                      tenant,
  162                      agent,
  163                      request.review_id,
  164                  )
  165                  if approval is None or not _binding_matches(approval, request):
  166                      return False
  167                  consumed = (approval["consumed_run_id"], approval["consumed_call_id"])
```

## sql-injection-db-cursor-execute — packages/providers-postgres/src/panasa_providers_postgres/business_operations.py:186

```python
  183                      call.call_id,
  184                  ):
  185                      return False  # no longer the duplicate it was approved for
  186                  await db.execute(
  187                      "UPDATE panasa.duplicate_approvals SET consumed_run_id = $4, "
  188                      "consumed_call_id = $5, consumed_at = clock_timestamp() WHERE "
  189                      "tenant_id = $1 AND agent_id = $2 AND approval_id = $3 AND "
  190                      "consumed_run_id IS NULL",
  191                      tenant,
  192                      agent,
  193                      request.review_id,
  194                      request.run_id,
  195                      call.call_id,
  196                  )
  197                  await db.execute(
  198                      "INSERT INTO panasa.business_operations (tenant_id, scope_agent, "
  199                      "operation_class, reference, generation, agent_id, run_id, call_id, state, "
  200                      "claimed_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'claimed', "
  201                      "clock_timestamp(), clock_timestamp() + make_interval(secs => $9))",
  202                      tenant,
  203                      request.scope_agent,
  204                      request.operation_class,
  205                      request.business_reference,
  206                      request.review_id,
  207                      agent,
  208                      request.run_id,
```

## sql-injection-db-cursor-execute — packages/providers-postgres/src/panasa_providers_postgres/business_operations.py:197

```python
  194                      request.run_id,
  195                      call.call_id,
  196                  )
  197                  await db.execute(
  198                      "INSERT INTO panasa.business_operations (tenant_id, scope_agent, "
  199                      "operation_class, reference, generation, agent_id, run_id, call_id, state, "
  200                      "claimed_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'claimed', "
  201                      "clock_timestamp(), clock_timestamp() + make_interval(secs => $9))",
  202                      tenant,
  203                      request.scope_agent,
  204                      request.operation_class,
  205                      request.business_reference,
  206                      request.review_id,
  207                      agent,
  208                      request.run_id,
  209                      call.call_id,
  210                      float(request.window_s),
  211                  )
  212                  return True
  213  
  214          result: bool = await retry_ambiguous(once)
  215          return result
  216  
  217      async def settle(
  218          self,
  219          security_context: SecurityContext,
  220          *,
  221          run_id: str,
  222          call_id: str,
  223          state: Literal["executed", "not_executed", "unknown"],
```

## sql-injection-db-cursor-execute — packages/providers-postgres/src/panasa_providers_postgres/runtime_stores.py:433

```python
  430          expires: datetime,
  431      ) -> None:
  432          ctx = request.security_context
  433          await db.execute(
  434              "INSERT INTO panasa.reviews (tenant_id, agent_id, review_id, run_id, kind, "
  435              "tool_name, digest, status, requested_at, expires_at, agent_version, "
  436              "requested_by, requested_subject, requested_subject_source) VALUES ($1, $2, $3, "
  437              "$4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
  438              ctx.tenant_id,
  439              ctx.agent_id,
  440              review_id,
  441              request.run_id,
  442              request.kind.value,
  443              tool,
  444              digest,
  445              ReviewStatus.PENDING.value,
  446              _utc(now),
  447              _utc(expires),
  448              self._version,
  449              ctx.principal_id,  # D-1: the authenticated requester, never a body field
  450              *named_subject(ctx),  # E-1: the end user the caller named (not verified)
  451          )
  452  
  453      async def _effective(self, db: Any, tenant: str, agent: str, row: Any) -> ReviewDecision:
  454          status = ReviewStatus(str(row["status"]))
  455          decided = row["decided_at"]
  456          if status in (ReviewStatus.PENDING, ReviewStatus.APPROVED) and not row["claimed"]:
  457              now = self._clock()
  458              if is_expired(row["expires_at"], now):
  459                  status, decided = ReviewStatus.TIMED_OUT, now
  460                  await db.execute(  # latch: expiry never reverts
  461                      "UPDATE panasa.reviews SET status = $4, decided_at = $5 WHERE tenant_id = $1 "
  462                      "AND agent_id = $2 AND review_id = $3",
  463                      tenant,
```
