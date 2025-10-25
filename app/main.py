# app/main.py
import asyncio
import uuid
import logging
from typing import Dict

from fastapi import FastAPI, BackgroundTasks, HTTPException
from contextlib import asynccontextmanager

from .scraper import KnowledgeBaseScraper
from .aws_adapter import AWSAdapter
from .analysis_engine import AnalysisEngine # This will use Gemini now
from .models import ScanTriggerRequest, ScanStatus, ScanStatusResponse, ScanResultResponse, Finding # Import Finding

# --- In-Memory Queue and State Management (for POC) ---
MAX_QUEUE_SIZE = 5
SCAN_QUEUE = asyncio.Queue(maxsize=MAX_QUEUE_SIZE)
SCAN_RESULTS: Dict[str, ScanResultResponse] = {}

# --- Initialize Core Components ---
scraper = KnowledgeBaseScraper()
analysis_engine: AnalysisEngine = None # Will be initialized in worker

async def scan_worker():
    """A worker that processes scans from the queue sequentially."""
    global analysis_engine
    # Initialize the analysis engine once the scraper is done and the collection exists.
    # This ensures ChromaDB is ready.
    if analysis_engine is None: # Ensure it's only initialized once
        analysis_engine = AnalysisEngine(chroma_collection=scraper.collection)
    
    logger.info("Scan worker started, waiting for scans...")
    while True:
        scan_id, request = await SCAN_QUEUE.get()
        logger.info(f"Worker picked up scan: {scan_id}")
        
        # Update initial status
        if scan_id not in SCAN_RESULTS: # In case the item was re-queued etc.
             SCAN_RESULTS[scan_id] = ScanResultResponse(
                scan_id=scan_id,
                status=ScanStatus.PENDING,
                message="Initializing scan...",
                findings_count=0,
                findings=[]
            )

        SCAN_RESULTS[scan_id].status = ScanStatus.RUNNING
        SCAN_RESULTS[scan_id].message = "Fetching IAM policies from AWS..."
        SCAN_RESULTS[scan_id].findings = [] # Clear previous findings if any

        try:
            # 1. Fetch AWS Data
            aws_adapter = AWSAdapter()
            policies_to_analyze = aws_adapter.get_all_iam_entities()
            
            if not policies_to_analyze:
                SCAN_RESULTS[scan_id].message = "No IAM policies found for analysis."
                SCAN_RESULTS[scan_id].status = ScanStatus.COMPLETED
                logger.info(f"Scan {scan_id} completed: No policies found.")
                continue # Go to next queue item

            # 2. Analyze each policy
            found_findings: List[Finding] = []
            for i, (policy_doc, context) in enumerate(policies_to_analyze):
                SCAN_RESULTS[scan_id].message = f"Analyzing policy {i+1}/{len(policies_to_analyze)} for {context.resource_arn}..."
                logger.info(f"Scan {scan_id}: Analyzing {context.resource_type} - {context.resource_arn}")
                finding = analysis_engine.analyze_policy(policy_doc, context)
                
                # Only add findings that are not informational (or customize as needed)
                if finding.severity != FindingSeverity.INFORMATIONAL and "Error" not in finding.title:
                    found_findings.append(finding)
                
                # Update progress in real-time (for API polling)
                SCAN_RESULTS[scan_id].findings_count = len(found_findings)
                SCAN_RESULTS[scan_id].findings = found_findings # Keep adding to results

            # 3. Update final results
            SCAN_RESULTS[scan_id].status = ScanStatus.COMPLETED
            SCAN_RESULTS[scan_id].message = "Scan completed successfully."
            SCAN_RESULTS[scan_id].findings = found_findings
            SCAN_RESULTS[scan_id].findings_count = len(found_findings)
            logger.info(f"Scan {scan_id} completed with {len(found_findings)} findings.")

        except Exception as e:
            logger.error(f"Scan {scan_id} failed: {e}", exc_info=True)
            SCAN_RESULTS[scan_id].status = ScanStatus.FAILED
            SCAN_RESULTS[scan_id].message = f"Scan failed with error: {str(e)}"
        
        SCAN_QUEUE.task_done()

@asynccontextmanager
async def lifespan(app: FastAPI):
    """On startup, run scraper and start the background scan worker."""
    print("--- Application Startup ---")
    await scraper.scrape_and_ingest()
    # Start the single scan worker task
    asyncio.create_task(scan_worker())
    yield
    print("--- Application Shutdown ---")

app = FastAPI(
    title="IAM Security Scanner",
    lifespan=lifespan
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# --- API Endpoints ---
@app.post("/scans/trigger", status_code=202)
async def trigger_scan(request: ScanTriggerRequest):
    """Triggers a new IAM scan if the queue is not full."""
    if SCAN_QUEUE.full():
        raise HTTPException(status_code=429, detail=f"Scan queue is full (max: {MAX_QUEUE_SIZE}). Please try again later.")

    scan_id = str(uuid.uuid4())
    
    # Initialize basic status for immediate response
    initial_response = ScanStatusResponse(
        scan_id=scan_id,
        status=ScanStatus.PENDING,
        message="Scan is queued and will be processed shortly."
    )
    SCAN_RESULTS[scan_id] = ScanResultResponse( # Use ScanResultResponse for full object storage
        scan_id=scan_id,
        status=ScanStatus.PENDING,
        message="Scan is queued and will be processed shortly.",
        findings=[],
        findings_count=0
    )

    await SCAN_QUEUE.put((scan_id, request))
    
    logger.info(f"Scan {scan_id} for '{request.scan_name}' has been queued.")
    return initial_response

@app.get("/scans/{scan_id}/status", response_model=ScanStatusResponse)
async def get_scan_status(scan_id: str):
    """Checks the status of a queued, running, or completed scan."""
    if scan_id not in SCAN_RESULTS:
        raise HTTPException(status_code=404, detail="Scan ID not found.")
    
    # Return a ScanStatusResponse, not the full ScanResultResponse
    result = SCAN_RESULTS[scan_id]
    return ScanStatusResponse(
        scan_id=result.scan_id,
        status=result.status,
        message=result.message,
        findings_count=result.findings_count
    )

@app.get("/scans/{scan_id}/results", response_model=ScanResultResponse)
async def get_scan_results(scan_id: str):
    """Retrieves the full results of a completed or failed scan."""
    if scan_id not in SCAN_RESULTS:
        raise HTTPException(status_code=404, detail="Scan ID not found.")
    
    result = SCAN_RESULTS[scan_id]
    if result.status != ScanStatus.COMPLETED and result.status != ScanStatus.FAILED:
        raise HTTPException(status_code=409, detail=f"Scan {scan_id} is {result.status.value}. Results are only available for COMPLETED or FAILED scans.")
    
    return result