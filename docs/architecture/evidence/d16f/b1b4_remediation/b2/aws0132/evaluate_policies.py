"""AWS-0132 assessment (B2, AR-20261203-RELEASE-SECURITY-02): request-level positive/negative
evaluation of the artifact bucket's per-tenant KMS enforcement.

Input: the `terraform test -verbose` output of tests/tenant_key_enforcement.tftest.hcl (MOCKED
provider, distinct tenant key ARNs). The rendered policies are taken from the first run's state:
bucket policy, both tenant key policies, publisher and runtime task policies.

The evaluator implements the documented IAM evaluation logic for exactly the elements these
policies use (Effect, Action/NotAction wildcards, Resource/NotResource globs, Principal "*" /
account root, and the operators StringEquals, StringNotEquals, ArnEquals, ArnNotEquals, Bool,
Null, with AWS's rule that a missing key makes a positive operator false and a negated
operator true). Same-account S3: any explicit Deny wins, otherwise an identity-policy Allow is
needed. KMS: the key policy must allow; a statement with Principal = account root delegates to
IAM, so the identity policy must also allow. This is a model of documented semantics, NOT AWS:
real-AWS acceptance (D16F report §12 item 5, including the KMS context with S3 Bucket Keys)
remains open.

    python -I evaluate_policies.py VERBOSE_OUTPUT
"""

import fnmatch
import json
import re
import sys
from dataclasses import dataclass, field

TOKEN = re.compile(r'\s*(?:(?P<str>"(?:[^"\\]|\\.)*")|(?P<punct>[{}\[\]=,()])|(?P<word>[^\s{}\[\]=,()"]+))')


def hcl_to_python(text: str) -> object:
    tokens = [m for m in TOKEN.finditer(text) if m.group(0).strip()]
    pos = 0

    def tok() -> str:
        return tokens[pos].group(0).strip()

    def value() -> object:
        nonlocal pos
        t = tok()
        if t == "{":
            pos += 1
            obj = {}
            while tok() != "}":
                key = tok().strip('"')
                pos += 1
                assert tok() == "=", f"expected = after {key}"
                pos += 1
                obj[key] = value()
                if tok() == ",":
                    pos += 1
            pos += 1
            return obj
        if t == "[":
            pos += 1
            items = []
            while tok() != "]":
                items.append(value())
                if tok() == ",":
                    pos += 1
            pos += 1
            return items
        pos += 1
        if t.startswith('"'):
            return json.loads(t)
        return {"true": True, "false": False}.get(t, t)

    return value()


def extract_policies(verbose: str) -> dict[str, dict]:
    text = re.sub(r"\x1b\[[0-9;]*m", "", verbose)
    first_run = text.split("Outputs:")[0] + "Outputs:" + text.split("Outputs:")[1].split("# aws_")[0]

    def block_after(anchor: str, start: int = 0) -> tuple[dict, int]:
        i = first_run.index(anchor, start)
        j = first_run.index("jsonencode(", i) + len("jsonencode(")
        depth, k = 0, j
        while True:  # the matching ')' of jsonencode(
            c = first_run[k]
            if c == "(":
                depth += 1
            elif c == ")":
                if depth == 0:
                    break
                depth -= 1
            k += 1
        return hcl_to_python(first_run[j:k]), k

    out = {}
    out["bucket"], _ = block_after('resource "aws_s3_bucket_policy" "artifacts"')
    out["key:synthetic-a"], _ = block_after('# aws_kms_key.tenant["synthetic-a"]')
    out["key:synthetic-b"], _ = block_after('# aws_kms_key.tenant["synthetic-b"]')
    out["publisher"], _ = block_after("publisher_task_policy_json = jsonencode(")
    out["runtime:synthetic-a"], _ = block_after("synthetic-a = jsonencode(", first_run.index("runtime_task_policy_json"))
    out["runtime:synthetic-b"], _ = block_after("synthetic-b = jsonencode(", first_run.index("runtime_task_policy_json"))
    return out


def as_list(v: object) -> list:
    return v if isinstance(v, list) else [v]


def condition_holds(cond: dict, ctx: dict) -> bool:
    for op, pairs in cond.items():
        for key, expected in pairs.items():
            expected = [str(e).lower() if op == "Bool" else str(e) for e in as_list(expected)]
            present = key in ctx
            actual = str(ctx[key]).lower() if present and op == "Bool" else ctx.get(key)
            if op in ("StringEquals", "ArnEquals", "Bool"):
                ok = present and actual in expected
            elif op in ("StringNotEquals", "ArnNotEquals"):
                ok = (not present) or actual not in expected
            elif op == "Null":
                ok = (not present) == (expected[0].lower() == "true")
            else:
                raise ValueError(f"operator not modelled: {op}")
            if not ok:
                return False
    return True


def statement_matches(s: dict, action: str, resource: str, principal: str, account: str, ctx: dict) -> bool:
    if "Action" in s and not any(fnmatch.fnmatchcase(action, a) for a in as_list(s["Action"])):
        return False
    if "NotAction" in s and any(fnmatch.fnmatchcase(action, a) for a in as_list(s["NotAction"])):
        return False
    if "Resource" in s and not any(fnmatch.fnmatchcase(resource, r) for r in as_list(s["Resource"])):
        return False
    if "NotResource" in s and any(fnmatch.fnmatchcase(resource, r) for r in as_list(s["NotResource"])):
        return False
    if "Principal" in s:
        p = s["Principal"]
        allowed = as_list(p["AWS"]) if isinstance(p, dict) else as_list(p)
        if "*" not in allowed and principal not in allowed and f"arn:aws:iam::{account}:root" not in allowed:
            return False
    return condition_holds(s.get("Condition", {}), ctx)


@dataclass
class Request:
    name: str
    principal: str
    action: str
    resource: str
    ctx: dict = field(default_factory=dict)
    kms_key: str | None = None  # the key S3 would call KMS with (GenerateDataKey/Decrypt)
    kms_action: str = "kms:GenerateDataKey"
    kms_ctx: dict = field(default_factory=dict)
    expect: str = "ALLOW"


def decide(p: dict[str, dict], r: Request, identity: dict | None, account: str) -> tuple[str, str]:
    ctx = {"aws:PrincipalArn": r.principal, **r.ctx}
    for s in p["bucket"]["Statement"]:
        if s["Effect"] == "Deny" and statement_matches(s, r.action, r.resource, r.principal, account, ctx):
            return "DENY", f"bucket policy {s.get('Sid')}"
    statements = identity["Statement"] if identity else []
    for s in statements:
        if s["Effect"] == "Deny" and statement_matches(s, r.action, r.resource, r.principal, account, ctx):
            return "DENY", f"task policy {s.get('Sid')}"
    if not any(s["Effect"] == "Allow" and statement_matches(s, r.action, r.resource, r.principal, account, ctx) for s in statements):
        return "DENY", "no identity-policy Allow (implicit deny)"
    if r.kms_key:
        tenant_of_key = next(t for t in ("synthetic-a", "synthetic-b") if t[-1] * 8 in r.kms_key)
        key_policy = p[f"key:{tenant_of_key}"]
        kctx = {"aws:PrincipalArn": r.principal, "kms:ViaService": "s3.eu-west-2.amazonaws.com", **r.kms_ctx}
        granting = [s for s in key_policy["Statement"] if s["Effect"] == "Allow" and statement_matches(s, r.kms_action, "*", r.principal, account, kctx)]
        if not granting:
            return "DENY", f"KMS key policy of {tenant_of_key} grants no {r.kms_action}"
        delegated = all(isinstance(s["Principal"], dict) and as_list(s["Principal"]["AWS"]) == [f"arn:aws:iam::{account}:root"] for s in granting)
        if delegated and not any(s["Effect"] == "Allow" and statement_matches(s, r.kms_action, r.kms_key, r.principal, account, kctx) for s in statements):
            return "DENY", f"KMS: key policy delegates to IAM but the task policy grants no {r.kms_action} on {tenant_of_key}'s key"
    return "ALLOW", "identity Allow, no Deny" + (", KMS granted" if r.kms_key else "")


def main(path: str) -> int:
    p = extract_policies(open(path, encoding="utf-8").read())
    account = "111111111111"
    bucket = f"arn:aws:s3:::panasa-nonprod-artifacts-{account}"
    key = {t: f"arn:aws:kms:eu-west-2:{account}:key/{t[-1] * 8}-0000-0000-0000-00000000000{t[-1]}" for t in ("synthetic-a", "synthetic-b")}
    pub = f"arn:aws:iam::{account}:role/panasa-nonprod-control-plane-task"
    rt = {t: f"arn:aws:iam::{account}:role/panasa-nonprod-rt-tenant-{t}-task" for t in key}
    vpce = "vpce-0123456789abcdef0"
    obj_a, obj_b = f"{bucket}/tenants/synthetic-a/x.json", f"{bucket}/tenants/synthetic-b/x.json"
    base = {"aws:SecureTransport": "true", "aws:SourceVpce": vpce, "s3:ResourceAccount": account}

    def put(key_arn: str | None, **extra: str) -> dict:
        c = {**base, "s3:if-none-match": "*", "s3:x-amz-server-side-encryption": "aws:kms"}
        if key_arn:
            c["s3:x-amz-server-side-encryption-aws-kms-key-id"] = key_arn
        c.update(extra)
        return c

    ident = {"publisher": p["publisher"], **{f"rt:{t}": p[f"runtime:{t}"] for t in key}}
    reqs = [
        # (identity, Request)
        ("publisher", Request("P1 publisher PUT tenant A artifact with tenant A key + context A", pub, "s3:PutObject", obj_a, put(key["synthetic-a"]), key["synthetic-a"], kms_ctx={"kms:EncryptionContext:panasa-tenant": "synthetic-a"})),
        ("publisher", Request("P2 publisher PUT tenant B artifact with tenant B key + context B", pub, "s3:PutObject", obj_b, put(key["synthetic-b"]), key["synthetic-b"], kms_ctx={"kms:EncryptionContext:panasa-tenant": "synthetic-b"})),
        ("rt:synthetic-a", Request("P3 tenant A runtime GET tenant A artifact, decrypt with A key + context A", rt["synthetic-a"], "s3:GetObject", obj_a, base, key["synthetic-a"], "kms:Decrypt", {"kms:EncryptionContext:panasa-tenant": "synthetic-a"})),
        ("publisher", Request("N1 PUT without SSE-KMS key header (bucket default key would apply)", pub, "s3:PutObject", obj_a, put(None), expect="DENY")),
        ("publisher", Request("N2 PUT with no encryption headers at all", pub, "s3:PutObject", obj_a, {**base, "s3:if-none-match": "*"}, expect="DENY")),
        ("publisher", Request("N3 PUT tenant A artifact encrypted with tenant B key", pub, "s3:PutObject", obj_a, put(key["synthetic-b"]), expect="DENY")),
        ("publisher", Request("N3b PUT tenant B artifact encrypted with tenant A key + context A", pub, "s3:PutObject", obj_b, put(key["synthetic-a"]), key["synthetic-a"], kms_ctx={"kms:EncryptionContext:panasa-tenant": "synthetic-a"}, expect="DENY")),
        ("publisher", Request("N4 PUT tenant A artifact naming the key by alias instead of ARN", pub, "s3:PutObject", obj_a, put("alias/panasa-nonprod-artifacts-synthetic-a"), expect="DENY")),
        ("publisher", Request("N5 PUT outside any tenant prefix (only the bucket default would encrypt)", pub, "s3:PutObject", f"{bucket}/loose/x.json", put(key["synthetic-a"]), expect="DENY")),
        ("publisher", Request("N6 PUT tenant A key, tenant B encryption context (KMS)", pub, "s3:PutObject", obj_a, put(key["synthetic-a"]), key["synthetic-a"], kms_ctx={"kms:EncryptionContext:panasa-tenant": "synthetic-b"}, expect="DENY")),
        ("publisher", Request("N7 multipart: CreateMultipartUpload with tenant A key (allowed) ...", pub, "s3:PutObject", obj_a, put(key["synthetic-a"]), key["synthetic-a"], kms_ctx={"kms:EncryptionContext:panasa-tenant": "synthetic-a"})),
        ("publisher", Request("N7b ... UploadPart (no SSE / If-None-Match headers on the part request)", pub, "s3:PutObject", obj_a, {**base}, expect="DENY")),
        ("publisher", Request("N7c ... CompleteMultipartUpload (If-None-Match, no SSE key header)", pub, "s3:PutObject", obj_a, {**base, "s3:if-none-match": "*"}, expect="DENY")),
        ("publisher", Request("N8 CopyObject into tenant A without a key header (would take the default)", pub, "s3:PutObject", obj_a, put(None), expect="DENY")),
        ("publisher", Request("N9 CopyObject tenant B object into tenant A prefix keeping tenant B key", pub, "s3:PutObject", obj_a, put(key["synthetic-b"]), expect="DENY")),
        ("publisher", Request("N10 PUT overwrite (no If-None-Match)", pub, "s3:PutObject", obj_a, {k: v for k, v in put(key["synthetic-a"]).items() if k != "s3:if-none-match"}, expect="DENY")),
        ("publisher", Request("N11 PUT from outside the S3 gateway endpoint", pub, "s3:PutObject", obj_a, put(key["synthetic-a"], **{"aws:SourceVpce": "vpce-other"}), expect="DENY")),
        ("publisher", Request("N12 PUT over plain HTTP", pub, "s3:PutObject", obj_a, put(key["synthetic-a"], **{"aws:SecureTransport": "false"}), expect="DENY")),
        ("rt:synthetic-a", Request("N13 tenant A runtime GET tenant B artifact", rt["synthetic-a"], "s3:GetObject", obj_b, base, expect="DENY")),
        ("rt:synthetic-a", Request("N14 tenant A runtime decrypt with tenant B key (were the object readable)", rt["synthetic-a"], "s3:GetObject", obj_a, base, key["synthetic-b"], "kms:Decrypt", {"kms:EncryptionContext:panasa-tenant": "synthetic-b"}, expect="DENY")),
        ("rt:synthetic-a", Request("N15 tenant A runtime PUT any artifact", rt["synthetic-a"], "s3:PutObject", obj_a, put(key["synthetic-a"]), expect="DENY")),
        ("publisher", Request("N16 publisher PutEncryptionConfiguration (weaken bucket default)", pub, "s3:PutEncryptionConfiguration", bucket, base, expect="DENY")),
        ("publisher", Request("N17 publisher PutBucketPolicy", pub, "s3:PutBucketPolicy", bucket, base, expect="DENY")),
        ("rt:synthetic-a", Request("N18 runtime PutBucketPolicy", rt["synthetic-a"], "s3:PutBucketPolicy", bucket, base, expect="DENY")),
        ("rt:synthetic-a", Request("N19 runtime PutEncryptionConfiguration", rt["synthetic-a"], "s3:PutEncryptionConfiguration", bucket, base, expect="DENY")),
        ("publisher", Request("N20 publisher DeleteObjectVersion", pub, "s3:DeleteObjectVersion", obj_a, base, expect="DENY")),
    ]
    failures = 0
    print(f"{'result':6} {'expected':8} scenario  [reason]")
    for who, r in reqs:
        got, why = decide(p, r, ident[who], account)
        ok = got == r.expect
        failures += not ok
        print(f"{got:6} {r.expect:8} {'OK ' if ok else 'BAD'} {r.name}  [{why}]")
    # KMS key policies alone: who can change them (only the admin statement grants kms:Put*)
    for t in key:
        for s in p[f"key:{t}"]["Statement"]:
            if any(fnmatch.fnmatchcase("kms:PutKeyPolicy", a) for a in as_list(s["Action"])):
                print(f"key {t}: kms:PutKeyPolicy granted only by '{s['Sid']}' to {s['Principal']}")
    print(f"\n{len(reqs) - failures}/{len(reqs)} scenarios as expected")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
