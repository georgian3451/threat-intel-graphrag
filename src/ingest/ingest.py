import json,time,requests
from datetime import datetime,timedelta,timezone
from pathlib import Path

NVD="https://services.nvd.nist.gov/rest/json/cves/2.0"
ATTACK="https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CAPEC="https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json"
OUT=Path("data/processed")

def get(url,params=None):
    for i in range(5):
        try:
            r=requests.get(url,params=params,timeout=120)
            if r.status_code==200:
                return r.json()
        except requests.RequestException as e:
            print(e)
        time.sleep(10*(i+1))
    raise RuntimeError(f"failed: {url}")

def save(name,data):
    OUT.mkdir(parents=True,exist_ok=True)
    (OUT/f"{name}.json").write_text(json.dumps(data),encoding="utf-8")
    print(name,len(data))

def parse_cve(c):
    cwes={d["value"] for w in c.get("weaknesses",[]) for d in w["description"] if d["value"].startswith("CWE-")}
    products={":".join(m["criteria"].split(":")[3:5])
              for cfg in c.get("configurations",[])
              for n in cfg["nodes"] for m in n["cpeMatch"] if m["vulnerable"]}
    metrics=c.get("metrics",{})
    score=None
    for key in ("cvssMetricV40","cvssMetricV31","cvssMetricV30"):
        if key in metrics:
            score=metrics[key][0]["cvssData"]["baseScore"]
            break
    desc=next((d["value"] for d in c["descriptions"] if d["lang"]=="en"),"")
    return {"id":c["id"],"description":desc,"score":score,"cwes":sorted(cwes),"products":sorted(products)}

def fetch_cves(days=730):
    cves={}
    now=datetime.now(timezone.utc)
    start=now-timedelta(days=days)
    while start<now:
        end=min(start+timedelta(days=120),now)
        index,total=0,1
        while index<total:
            data=get(NVD,{"pubStartDate":start.isoformat(),"pubEndDate":end.isoformat(),"startIndex":index,"resultsPerPage":2000})
            total=data["totalResults"]
            for v in data["vulnerabilities"]:
                c=v["cve"]
                if c.get("vulnStatus")!="Rejected":
                    cves[c["id"]]=parse_cve(c)
            index+=2000
            time.sleep(6)
        start=end
    save("cves",list(cves.values()))

def active(url):
    return [o for o in get(url)["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")]

def ext_ids(o,source):
    return [r["external_id"] for r in o.get("external_references",[]) if r["source_name"]==source and "external_id" in r]

def fetch_capec():
    rows=[{"id":ext_ids(o,"capec")[0],"name":o["name"],"cwes":ext_ids(o,"cwe"),"techniques":ext_ids(o,"ATTACK")}
          for o in active(CAPEC) if o["type"]=="attack-pattern" and ext_ids(o,"capec")]
    save("capec",rows)

def fetch_attack():
    objs=active(ATTACK)
    types={"attack-pattern":"techniques","intrusion-set":"groups","course-of-action":"mitigations"}
    ids={}
    for stix_type,name in types.items():
        rows=[]
        for o in objs:
            if o["type"]==stix_type and ext_ids(o,"mitre-attack"):
                ids[o["id"]]=ext_ids(o,"mitre-attack")[0]
                rows.append({"id":ids[o["id"]],"name":o["name"],"description":o.get("description","")})
        save(name,rows)
    rels=[{"source":ids[o["source_ref"]],"type":o["relationship_type"],"target":ids[o["target_ref"]]}
          for o in objs if o["type"]=="relationship" and o["relationship_type"] in ("uses","mitigates")
          and o["source_ref"] in ids and o["target_ref"] in ids]
    save("relationships",rels)

if __name__=="__main__":
    fetch_capec()
    fetch_attack()
    fetch_cves()