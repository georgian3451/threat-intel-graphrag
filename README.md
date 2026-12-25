# Threat Intel GraphRAG

GraphRAG system that answers cybersecurity questions using CVE, CWE, CAPEC and MITRE ATT&CK data.

## Week 1: Data Ingestion
- Fetches CVEs from NVD API 2.0 (last 2 years)
- Fetches ATT&CK and CAPEC data (STIX JSON)
- Maps CVE → CWE → CAPEC → Technique

## Run
pip install -r requirements.txt
python src/ingest/ingest.py
python src/ingest/stats.py

## Results
- CVEs: [count]
- With CWE: [%]
- Reach a Technique: [%]

## Next
Neo4j knowledge graph