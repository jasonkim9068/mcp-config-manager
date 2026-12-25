"""Offline inventory, validation and conflict-safe merge for MCP JSON profiles."""
import argparse
import json
import sys
import re
import math
from urllib.parse import urlsplit
from pathlib import Path


def unique(pairs):
    out = {}
    for key, val in pairs:
        if key in out:
            raise ValueError("Duplicate JSON property")
        out[key] = val
    return out


def reject(_):
    raise ValueError("Invalid JSON number")


def finite(raw):
    value = float(raw)
    if not math.isfinite(value):
        reject(raw)
    return value


def parse(text):
    obj = json.loads(text, object_pairs_hook=unique, parse_constant=reject, parse_float=finite)
    if not isinstance(obj,dict) or ("servers" in obj)==("mcpServers" in obj):
        raise ValueError("Provide exactly one of servers or mcpServers")
    root = "servers" if "servers" in obj else "mcpServers"
    if not isinstance(obj[root],dict):
        raise ValueError("Expected a server object")
    return obj,root


REFERENCE = re.compile(r"\$\{(?:env:|input:)?([A-Za-z_][\w.-]*)\}")
SECRET_FLAG = re.compile(r"^--?(?:api[-_]?key|password|token|secret|authorization|access[-_]?token)(?:=|$)",re.I)
SECRET_KEY = re.compile(r"^(?:api[-_]?key|password|token|secret|client[-_]?secret|authorization|access[-_]?token)$",re.I)


def inspect(obj,root):
    problems,inventory=[],[]
    inputs = obj.get("inputs", [])
    declared = set()
    if not isinstance(inputs,list):
        problems.append("Expected an array of inputs")
        inputs = []
    for item in inputs:
        key = item.get("id") if isinstance(item,dict) else None
        if not isinstance(key,str) or not key.strip() or key in declared:
            problems.append("Missing or duplicate input ID")
        else:
            declared.add(key)
    for i,(name,server) in enumerate(obj[root].items(),1):
        def issue(message):
            problems.append(f"Entry {i}: {message}")
        if not name.strip() or name != name.strip() or not isinstance(server,dict):
            issue("Invalid name or server")
            continue
        kind=server.get("type","stdio" if "command" in server else "http")
        if kind not in ("stdio","http","sse"):
            issue("Unsupported transport")
            continue
        inventory.append({"entry":i,"transport":kind})
        def check_reference(value):
            for match in REFERENCE.finditer(value):
                if match[0].startswith("$"+"{input:") and match[1] not in declared:
                    issue("Undefined input reference")
        if kind=="stdio":
            if "url" in server or not isinstance(server.get("command"),str) or not server["command"].strip():
                issue("Expected command without url")
            args=server.get("args",[])
            if not isinstance(args,list) or not all(isinstance(x,str) for x in args):
                issue("Expected string arguments")
            else:
                for index,arg in enumerate(args):
                    check_reference(arg)
                    if SECRET_FLAG.match(arg):
                        value = arg.split("=",1)[1] if "=" in arg else (args[index+1] if index+1<len(args) else "")
                        if not REFERENCE.fullmatch(value):
                            issue("Review credential flag in arguments")
            if "headers" in server:
                issue("HTTP headers do not belong on a stdio transport")
        else:
            if "args" in server or "env" in server:
                issue("Review local process settings on remote transport")
            try:
                url=server.get("url")
                if not isinstance(url,str) or re.search(r'[\s\\<>"\x00-\x1f\x7f]',url) or "command" in server:
                    raise ValueError
                check_reference(url)
                u=urlsplit(url)
                if not u.hostname or u.username is not None or u.password is not None or u.scheme not in ("https","http") or u.port==0:
                    raise ValueError
                if u.scheme=="http" and u.hostname not in ("localhost","127.0.0.1","::1"):
                    issue("Review non-local HTTP")
                if u.query:
                    issue("Review URL query for credentials")
                if u.fragment:
                    issue("URL fragments are not sent to the server")
            except ValueError:
                issue("Invalid HTTP URL or conflicting command")
        for key in ("env","headers"):
            values=server.get(key,{})
            if not isinstance(values,dict) or not all(isinstance(v,str) for v in values.values()):
                issue("Expected a string map for "+key)
            else:
                for v in values.values():
                    check_reference(v)
                    raw = re.sub(r"^bearer\s+", "", v, flags=re.I) if key=="headers" else v
                    if v and not REFERENCE.fullmatch(raw):
                        issue("Review literal values in "+key)
        for field, value in server.items():
            if field in ("env", "headers") or not SECRET_KEY.match(field):
                continue
            if isinstance(value, str):
                check_reference(value)
                if value and not REFERENCE.fullmatch(value):
                    issue("Review literal credential field on server")
            elif value is not None:
                issue("Review non-string credential field on server")
    return {"servers":inventory,"findings":problems}


def merge(profiles):
    first,root=profiles[0]
    result={**first,root:dict(first[root])}
    for obj,key in profiles[1:]:
        if key!=root or set(obj)!={root}:
            raise ValueError("Use matching profiles with server-only overlays")
        if result[root].keys() & obj[key].keys():
            raise ValueError("Server name conflict. Rename explicitly before merging")
        result[root].update(obj[key])
    return result,root


def format_summary(report, entry_count):
    counts = dict.fromkeys(("stdio", "http", "sse"), 0)
    for entry in report["servers"]:
        counts[entry["transport"]] += 1
    unclassified = entry_count - sum(counts.values())
    findings = len(report["findings"])
    status = "FAIL" if findings else "PASS"
    return (f"{status} entries={entry_count} stdio={counts['stdio']} "
            f"http={counts['http']} sse={counts['sse']} "
            f"unclassified={unclassified} findings={findings}")


def main(argv=None):
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("files",nargs="+")
    cli.add_argument("--write-new",help="Save reviewed configurations to a new private file")
    cli.add_argument("--summary",action="store_true",help="Print a compact report with counts only")
    args=cli.parse_args(argv)
    try:
        obj,key=merge([parse(Path(f).read_text(encoding="utf-8-sig")) for f in args.files])
        report=inspect(obj,key)
        if not args.summary:
            print(json.dumps(report,indent=2))
        if report["findings"]:
            if args.summary:
                print(format_summary(report,len(obj[key])))
            return 1
        if args.write_new:
            import os
            with os.fdopen(os.open(args.write_new,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"w",encoding="utf8") as fh:
                json.dump(obj,fh,indent=2)
        if args.summary:
            print(format_summary(report,len(obj[key])))
        return 0
    except (OSError,ValueError,RecursionError) as err:
        cli.error("File operation failed; check input and choose an unused output path" if isinstance(err,OSError) else str(err))


if __name__=="__main__":
    raise SystemExit(main())
