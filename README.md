## Stackguard IAM Scanning POC v2

### Quick Start

1. Setup `uv` and `docker` on your local machine
2. Run the following commands from project root:

```bash
uv sync
source .venv/bin/activate.fish
```

3. To run the project, first make sure the postgres Docker instance is running:

```bash
docker compose up -d
uvicorn app.main:app --reload # (for dev purposes)
```

4. To access the visualisation, after installing the `chromaviz` library, make sure to remove the `n_iters` extra param from the file `.venv/lib/python3.11/site-packages/chromaviz/visualise.py` on **line 65**.

### Scripts

There are multiple scripts to check the state of ChromaDB and the RAG pipeline, you can run them from the project root as follows:

```bash
source .venv/bin/activate.fish
python -m app.scripts.checkDB # (to check ChromaDB state)
python -m app.scripts.visualiseChroma # (to visualise the saved RAG info)
python -m app.scripts.checkRAG # (to check if RAG lookups on ChromaDB are working)
```

## AWS Scanning

1. To trigger a scan:

```bash
curl -X POST http://localhost:8000/scans/trigger -H "Content-Type: application/json" -d '{"scan_name": "Comprehensive AWS IAM Scan"}'
```

The above will return a 202 and the following body if the scan was successfully queued:

```json
{
  "scan_id": "7a09009d-1786-469a-8c46-63ea8856ea3c",
  "status": "PENDING",
  "message": "Scan is queued and will be processed shortly.",
  "findings_count": 0
}
```

2. To view scan details and result:

```bash
curl http://localhost:8000/scans/{scan_id}/status
curl http://localhost:8000/scans/{scan_id}/results
```
