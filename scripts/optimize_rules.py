#!/usr/bin/env python3
"""Conservative OpenClash rule organizer. Every provider file is an isolated unit."""
import argparse, re, sys
from collections import defaultdict
from pathlib import Path
import yaml

HEADER = re.compile(r"^\s*#\s*>\s*(.*?)\s*$")
ITEM = re.compile(r"^\s*-\s*(.+?)\s*$")
KINDS = {"DOMAIN","DOMAIN-SUFFIX","DOMAIN-KEYWORD","DOMAIN-WILDCARD","IP-CIDR","IP-CIDR6","IP-ASN","GEOIP","GEOSITE","PROCESS-NAME","PROCESS-PATH","PROCESS-PATH-REGEX","SRC-IP-CIDR","SRC-PORT","SRC-PORT-RANGE","DST-PORT","DST-PORT-RANGE","NETWORK","RULE-SET","MATCH","AND","OR","NOT"}
def unquote(s):
 s=s.strip()
 return s[1:-1] if len(s) > 1 and s[0] == s[-1] and s[0] in ("'", '"') else s

def parse(text,path):
 try:
  data=yaml.safe_load(text)
 except yaml.YAMLError as e:
  raise ValueError(f"{path}: invalid YAML: {e}")
 if not isinstance(data,dict) or "payload" not in data:
  raise ValueError(f"{path}: top-level mapping or payload key missing")
 payload=data["payload"]
 # An intentionally empty provider (for example NoPass.yaml) is valid.
 if payload is None or payload == []:
  return None
 if not isinstance(payload,list):
  raise ValueError(f"{path}: payload must be a list or empty")
 if not all(isinstance(item,str) for item in payload):
  raise ValueError(f"{path}: payload contains a non-string item")
 return payload

def build_plan(path):
 original=path.read_text(encoding="utf-8-sig")
 payload=parse(original,path)
 if payload is None:
  return {"path":str(path),"status":"skip-empty","content":None}
 lines=original.splitlines()
 start=next((i for i,l in enumerate(lines) if re.match(r"^payload\s*:",l)),None)
 if start is None:
  return {"path":str(path),"status":"skipped-unsupported","content":None}
 out=lines[:start+1]
 current_category=""
 seen_by_category=defaultdict(set)
 duplicate=0
 parsed_lines=[]
 expected=[]
 categories=[]
 for line in lines[start+1:]:
  if not line.strip():
   continue
  h=HEADER.match(line)
  if h:
   current_category=h.group(1).strip().casefold()
   categories.append(h.group(1).strip() or "Other")
   out.append(line)
   continue
  # Do not relocate free-form comments, directives, nested YAML, or unknown lines.
  # Skipping the whole file is safer than detaching comments from their rules.
  if line.lstrip().startswith("#"):
   return {"path":str(path),"status":"skipped-comments","content":None}
  m=ITEM.match(line)
  if not m:
   return {"path":str(path),"status":"skipped-unsupported","content":None}
  body=m.group(1).strip()
  try:
   parsed=yaml.safe_load("- "+body)
  except yaml.YAMLError:
   return {"path":str(path),"status":"skipped-unsupported","content":None}
  if not isinstance(parsed,list) or len(parsed)!=1 or not isinstance(parsed[0],str):
   return {"path":str(path),"status":"skipped-unsupported","content":None}
  parsed_lines.append(parsed[0])
  # Only recognized Clash rules are eligible for deduplication.
  unquoted=unquote(body)
  if body.startswith(("'",'"')) or unquoted.split(",",1)[0].upper() not in KINDS:
   return {"path":str(path),"status":"skipped-unsupported","content":None}
  key=re.sub(r"\s+","",parsed[0]).lower()
  if key in seen_by_category[current_category]:
   duplicate+=1
   continue
  seen_by_category[current_category].add(key)
  expected.append(parsed[0])
  out.append(line)
 if parsed_lines != payload:
  raise ValueError(f"{path}: source-line/payload mismatch; refusing to rewrite")
 result="\n".join(out).rstrip()+"\n"
 after=parse(result,path)
 if after != expected:
  raise ValueError(f"{path}: semantic payload validation failed")
 return {"path":str(path),"status":"updated" if result!=original else "unchanged",
         "content":result,"before":len(payload),"duplicates":duplicate,"after":len(after),
         "unclassified":0,"categories":categories}

def optimize_all(root):
 files=sorted(list(root.rglob("*.yaml"))+list(root.rglob("*.yml")))
 if not files:
  raise ValueError("No YAML provider files found")
 plans=[]; errors=[]
 # Full preflight: build and validate every plan before the first write.
 for path in files:
  try:
   plans.append(build_plan(path))
  except Exception as e:
   errors.append(str(e))
 if errors:
  raise ValueError("Preflight failed; no provider files were modified:\n- "+"\n- ".join(errors))
 for plan in plans:
  if plan["content"] is not None and plan["status"]=="updated":
   Path(plan["path"]).write_text(plan["content"],encoding="utf-8",newline="\n")
 return plans

def main():
 p=argparse.ArgumentParser(); p.add_argument("--root",default="rule-provider"); p.add_argument("--report",default="reports/rule-optimization.md"); a=p.parse_args()
 root=Path(a.root)
 if not root.exists(): raise SystemExit(f"Rule directory missing: {root}")
 try:
  results=optimize_all(root)
 except Exception as e:
  print("ERROR:",e,file=sys.stderr); return 1
 report=["# OpenClash 规则整理报告","",f"- 扫描文件：{len(results)}",f"- 更新文件：{sum(x['status']=='updated' for x in results)}",f"- 去重数量：{sum(x.get('duplicates',0) for x in results)}",f"- 空 payload 跳过：{sum(x['status']=='skip-empty' for x in results)}","","## 文件隔离与安全原则","","- 所有 provider 在完整预检通过后才写入；任一 YAML/结构错误则零文件写入。","- 每个文件独立分类和去重；绝不跨文件移动、复制、合并、拆分或删除规则。","- 含普通注释、复杂结构或无法可靠识别的文件保持原样并跳过。","- 空 payload（包括 NoPass.yaml）合法，原样保留。","","| 文件 | 状态 | 整理前 | 去重 | 整理后 | 未分类 |","|---|---|---:|---:|---:|---:|"]
 for x in results:
  report.append(f"| {x['path']} | {x['status']} | {x.get('before',0)} | {x.get('duplicates',0)} | {x.get('after',0)} | {x.get('unclassified',0)} |")
 report += ["","## 分类详情",""]
 for x in results:
  if x.get("categories"): report += [f"### {x['path']}",", ".join(x["categories"]),""] 
 rp=Path(a.report); rp.parent.mkdir(parents=True,exist_ok=True); rp.write_text("\n".join(report).rstrip()+"\n",encoding="utf-8"); print("\n".join(report)); return 0
if __name__=="__main__": raise SystemExit(main())
