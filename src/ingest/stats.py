import json

def load(name):
    with open(f"data/processed/{name}.json",encoding="utf-8") as f:
        return json.load(f)

cves=load("cves")
mapped={c for p in load("capec") if p["techniques"] for c in p["cwes"]}
with_cwe=[c for c in cves if c["cwes"]]
linked=[c for c in with_cwe if mapped&set(c["cwes"])]
total=max(len(cves),1)

print("CVEs:",len(cves))
print(f"with CWE: {len(with_cwe)/total:.1%}")
print(f"reach a Technique: {len(linked)/total:.1%}")