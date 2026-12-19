#!/usr/bin/env python3
"""Conservative OpenClash rule organizer. Every provider file is an isolated unit."""
import argparse, re, sys
from collections import defaultdict
from pathlib import Path
import yaml

HEADER = re.compile(r"^\s*#\s*>\s*(.*?)\s*$")
ITEM = re.compile(r"^\s*-\s*(.+?)\s*$")
KINDS = {"DOMAIN","DOMAIN-SUFFIX","DOMAIN-KEYWORD","DOMAIN-WILDCARD","IP-CIDR","IP-CIDR6","IP-ASN","GEOIP","GEOSITE","PROCESS-NAME","PROCESS-PATH","PROCESS-PATH-REGEX","SRC-IP-CIDR","SRC-PORT","SRC-PORT-RANGE","DST-PORT","DST-PORT-RANGE","NETWORK","RULE-SET","MATCH","AND","OR","NOT"}
SUFFIXES = {
"Google":"google.com googleapis.com googleusercontent.com gstatic.com googlevideo.com ggpht.com 1e100.net youtube.com youtu.be ytimg.com youtube-nocookie.com android.com androidify.com ampproject.org chromium.org chrome.com blogger.com blogspot.com googledrive.com googlecloud.com withgoogle.com",
"Microsoft":"microsoft.com microsoftonline.com microsoftonline-p.com live.com outlook.com office.com office.net office365.com windows.com windows.net windowsupdate.com azure.com azureedge.net sharepoint.com onedrive.com skype.com xbox.com visualstudio.com",
"Apple":"apple.com icloud.com mzstatic.com itunes.com appsto.re apple-dns.net",
"Amazon":"amazon.com amazonaws.com amazon.de amazon.co.uk amazontrust.com cloudfront.net a2z.com awsstatic.com",
"Meta":"facebook.com fb.com fbcdn.net instagram.com cdninstagram.com whatsapp.com whatsapp.net threads.net messenger.com",
"Cloudflare":"cloudflare.com cloudflare-dns.com cloudflareinsights.com",
"Netflix":"netflix.com nflxvideo.net nflximg.net nflxso.net netflix.net",
"Telegram":"telegram.org t.me telegram.me telegra.ph",
"Discord":"discord.com discord.gg discordapp.com discord.media",
"Twitter / X":"twitter.com x.com twimg.com t.co twitterusercontent.com",
"TikTok":"tiktok.com tiktokcdn.com tiktokv.com byteoversea.com ibytedtos.com",
"Adobe":"adobe.com adobe.io adobe.net adobedc.net adobelogin.com",
"Akamai":"akamai.net akamaihd.net akamaized.net akamaistream.net",
"Steam":"steampowered.com steamcommunity.com steamstatic.com steamcontent.com",
"Epic Games":"epicgames.com epicgames.dev unrealengine.com",
"Spotify":"spotify.com scdn.co spotifycdn.com",
"Dropbox":"dropbox.com dropboxapi.com dropboxusercontent.com",
"Cloud Storage":"mega.nz box.com pcloud.com terabox.com",
"DNS":"dns.google dns.sb quad9.net opendns.com nextdns.io",
"AdGuard":"adguard.com adguard.org adguard.info agrd.io"}
SUFFIXES={k:sorted(v.split(),key=len,reverse=True) for k,v in SUFFIXES.items()}
KEYWORDS={"google":"Google","youtube":"Google","gmail":"Google","googleapis":"Google","microsoft":"Microsoft","onedrive":"Microsoft","office":"Microsoft","apple":"Apple","icloud":"Apple","amazon":"Amazon","aws":"Amazon","facebook":"Meta","instagram":"Meta","whatsapp":"Meta","netflix":"Netflix","telegram":"Telegram","discord":"Discord","twitter":"Twitter / X","tiktok":"TikTok","adobe":"Adobe","steam":"Steam","spotify":"Spotify","dropbox":"Dropbox"}

def unquote(s):
 s=s.strip()
 return s[1:-1] if len(s) > 1 and s[0] == s[-1] and s[0] in ("'", '"') else s

def category(body, previous):
 fields=[x.strip() for x in body.split(",")]
 if len(fields)>=2 and fields[0].upper() in {"DOMAIN","DOMAIN-SUFFIX","DOMAIN-KEYWORD","DOMAIN-WILDCARD"}:
  kind,value=fields[0].upper(),unquote(fields[1]).lower().rstrip(".")
  if kind=="DOMAIN-KEYWORD": return KEYWORDS.get(value,previous or "Other")
  value=value.lstrip("*.")
  for vendor,domains in SUFFIXES.items():
   if any(value==d or value.endswith("."+d) for d in domains): return vendor
  if any(t in value for t in ("tracker","adservice","doubleclick","adsystem")): return "Advertising"
 return previous or "Other"

def parse(text,path):
 try: data=yaml.safe_load(text)
 except yaml.YAMLError as e: raise ValueError(f"{path}: invalid YAML: {e}")
 if not isinstance(data,dict) or not isinstance(data.get("payload"),list): raise ValueError(f"{path}: expected payload list")
 return data["payload"]

def optimize(path):
 # Isolation invariant: all state below is created inside this call for this one file.
 original=path.read_text(encoding="utf-8-sig"); payload=parse(original,path); lines=original.splitlines()
 start=next((i for i,l in enumerate(lines) if re.match(r"^\s*payload\s*:",l)),None)
 if start is None: return {"path":str(path),"status":"skipped"}
 groups=defaultdict(list); seen=set(); previous=""; duplicate=0; count=0; tail=[]
 for line in lines[start+1:]:
  h=HEADER.match(line)
  if h: previous=h.group(1).strip() or "Other"; continue
  m=ITEM.match(line)
  if m:
   body=m.group(1).strip()
   if not (body.startswith("'") or body.startswith('"') or body.split(",",1)[0].upper() in KINDS):
    groups[previous or "Other"].append(line); continue
   count+=1; key=re.sub(r"\s+","",body).lower()
   if key in seen: duplicate+=1; continue
   seen.add(key); groups[category(body,previous)].append(line)
  elif line.strip(): tail.append(line)
 out=lines[:start+1]
 cats=sorted(groups,key=lambda x:(x=="Other",x.casefold()))
 for cat in cats: out.append("# > "+cat); out.extend(groups[cat])
 out.extend(tail); result="\n".join(out).rstrip()+"\n"
 after=parse(result,path)
 if len(after)!=len(payload)-duplicate: raise ValueError(f"{path}: payload count validation failed")
 changed=result!=original
 if changed: path.write_text(result,encoding="utf-8",newline="\n")
 return {"path":str(path),"status":"updated" if changed else "unchanged","before":len(payload),"duplicates":duplicate,"after":len(after),"unclassified":len(groups.get("Other",[])),"categories":cats}

def main():
 p=argparse.ArgumentParser(); p.add_argument("--root",default="rule-provider"); p.add_argument("--report",default="reports/rule-optimization.md"); a=p.parse_args()
 root=Path(a.root)
 if not root.exists(): raise SystemExit(f"Rule directory missing: {root}")
 files=sorted(list(root.rglob("*.yaml"))+list(root.rglob("*.yml")))
 if not files: raise SystemExit("No YAML provider files found")
 results=[]
 for f in files:
  try: results.append(optimize(f))
  except Exception as e: print("ERROR:",e,file=sys.stderr); return 1
 report=["# OpenClash 规则整理报告","",f"- 扫描文件：{len(results)}",f"- 更新文件：{sum(x['status']=='updated' for x in results)}",f"- 去重数量：{sum(x.get('duplicates',0) for x in results)}","","## 文件隔离原则","","- 每个 YAML 文件独立处理，分类状态、去重集合和计数均不跨文件共享。","- 绝不在文件之间移动、复制、合并或拆分规则；每条规则只可能留在原文件。","","| 文件 | 状态 | 整理前 | 去重 | 整理后 | 未分类 |","|---|---:|---:|---:|---:|---:|"]
 for x in results: report.append(f"| {x['path']} | {x['status']} | {x.get('before',0)} | {x.get('duplicates',0)} | {x.get('after',0)} | {x.get('unclassified',0)} |")
 report += ["","## 其他安全边界","","- 厂商/服务分类仅在当前文件内调整；不确定归属保留在原分类或 Other。","- 保留分类内规则顺序；不合并 CIDR、不删除父子域名、不更改策略参数。","- YAML 解析及每个文件 payload 数量校验通过后才写回。","","## 分类详情",""]
 for x in results:
  if x.get("categories"): report += [f"### {x['path']}",", ".join(x["categories"]),""] 
 rp=Path(a.report); rp.parent.mkdir(parents=True,exist_ok=True); rp.write_text("\n".join(report).rstrip()+"\n",encoding="utf-8"); print("\n".join(report)); return 0
if __name__=="__main__": raise SystemExit(main())
