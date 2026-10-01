"""Final V4 release validation -- case-bound result tool (external adapter; NOT part of the product tree).

A stdio MCP server exposing the same single tool name as the structured channel (`submit_measurement_result`) but
with a PER-CASE closed schema built from a harness contract:
  {"runId", "caseId", "form", "files": {path: lineCount}, "members": [allowed member values], "statuses": [...]}
The schema's enums bind the submission to that ONE case: caseId, every evidence file, the member and the status set
come from the contract, so a response cannot cite another case's files or report a status its case form forbids.
Line ranges are checked against the contract's line counts. Exactly one valid submission is accepted (the channel's
own ResultServer mechanics: audit log, atomic persist, duplicate refusal).
Usage: caseresult.py --contract <json> --result <path> --audit <path> --input-sha <sha>
"""
import argparse
import json
import os
import sys

PLAN = os.environ["RELVAL_PLAN_REPO"]
sys.path.insert(0, PLAN)
from tools.batch5_measurement import result_tool  # noqa: E402
from tools.batch5_measurement.structured import validate_closed  # noqa: E402

STAGE = "caseReview"
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "N/A"]


def case_schema(contract, input_sha):
    entry = {"type": "object", "additionalProperties": False,
             "required": ["member", "status", "category", "severity", "evidence", "summary"],
             "properties": {
                 "member": {"type": "string", "enum": list(contract["members"])},
                 "status": {"type": "string", "enum": list(contract["statuses"])},
                 "category": {"type": "string", "maxLength": 300},
                 "severity": {"type": "string", "enum": SEVERITIES},
                 "evidence": {"type": "array", "minItems": 1, "maxItems": 12, "items": {
                     "type": "object", "additionalProperties": False, "required": ["file", "startLine", "endLine"],
                     "properties": {"file": {"type": "string", "enum": sorted(contract["files"])},
                                    "startLine": {"type": "integer"}, "endLine": {"type": "integer"}}}},
                 "summary": {"type": "string", "maxLength": 1200}}}
    result = {"type": "object", "additionalProperties": False, "required": ["stage", "caseId", "entries"],
              "properties": {"stage": {"type": "string", "enum": [STAGE]},
                             "caseId": {"type": "string", "enum": [contract["caseId"]]},
                             "entries": {"type": "array", "minItems": 1, "maxItems": 20, "items": entry}}}
    return {"type": "object", "additionalProperties": False, "required": ["runId", "stage", "inputSha256", "result"],
            "properties": {"runId": {"type": "string", "enum": [contract["runId"]]}, "stage": {"type": "string", "enum": [STAGE]},
                           "inputSha256": {"type": "string", "enum": [input_sha]}, "result": result}}


def problems(args, schema, contract):
    """Schema (binding enums) first; then every evidence line range must lie inside its cited file."""
    out = validate_closed(args, schema)
    if out:
        return out
    for i, e in enumerate(args["result"]["entries"]):
        for j, ev in enumerate(e["evidence"]):
            n = contract["files"][ev["file"]]
            s, t = ev["startLine"], ev["endLine"]
            if isinstance(s, bool) or isinstance(t, bool) or not (1 <= s <= t <= n):
                out.append(f"$.result.entries[{i}].evidence[{j}]: lines {s}-{t} are not inside {ev['file']} (1-{n})")
    return out


class CaseServer(result_tool.ResultServer):
    def __init__(self, *, result_path, audit_path, contract, input_sha):  # noqa: D401 -- no super(): custom schema
        self.result_path, self.audit_path = result_path, audit_path
        self.stage = STAGE
        self.contract = contract
        self.schema = case_schema(contract, input_sha)
        self.calls = 0

    def submit(self, args):
        import hashlib
        import time
        self.calls += 1
        raw = json.dumps(args, sort_keys=True, ensure_ascii=False, default=str)
        entry = {"call": self.calls, "at": time.time(), "argumentsSha256": hashlib.sha256(raw.encode("utf-8")).hexdigest()}
        reasons = (["duplicate: a result was already accepted for this run"] if os.path.exists(self.result_path)
                   else problems(args, self.schema, self.contract))
        if reasons:
            entry.update(accepted=False, reasons=reasons)
            self._audit(entry)
            return {"content": [{"type": "text", "text": "REJECTED: " + "; ".join(reasons)}], "isError": True}
        tmp = self.result_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(args, fh, sort_keys=True, ensure_ascii=False)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.result_path)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
        entry.update(accepted=True, reasons=[])
        self._audit(entry)
        return {"content": [{"type": "text", "text": "ACCEPTED: the result is recorded; no further submission is possible."}]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--contract", required=True)
    ap.add_argument("--result", required=True)
    ap.add_argument("--audit", required=True)
    ap.add_argument("--input-sha", required=True)
    ns = ap.parse_args()
    with open(ns.contract, encoding="utf-8") as fh:
        contract = json.load(fh)
    result_tool.serve(CaseServer(result_path=ns.result, audit_path=ns.audit, contract=contract, input_sha=ns.input_sha))


if __name__ == "__main__":
    main()
