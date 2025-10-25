# app/scraper.py
import asyncio
import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime, timezone
from urllib.parse import urlparse
import logging # Import logging

import aiohttp
from bs4 import BeautifulSoup
import chromadb
from sentence_transformers import SentenceTransformer
from langchain_text_splitters import RecursiveCharacterTextSplitter

from .config import settings

logger = logging.getLogger(__name__) # Initialize logger for this module

# --- Define ALL Sources to Scrape based on your provided list ---
SOURCES = [
    # CIS (Center for Internet Security)
    "https://www.cisecurity.org/benchmark/amazon_web_services",
    "https://www.cisecurity.org/controls/",

    # NIST (National Institute of Standards and Technology)
    "https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final",
    "https://csrc.nist.gov/publications/detail/sp/800-53a/rev-5/final",

    # SOC2 (Service Organization Control 2)
    "https://www.aicpa.org/interestareas/frc/assuranceadvisoryservices/aicpasoc2report.html",

    # HIPAA (Health Insurance Portability and Accountability Act)
    "https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html",
    "https://www.hhs.gov/hipaa/for-professionals/security/guidance/index.html",

    # PCI-DSS (Payment Card Industry Data Security Standard)
    "https://www.pcisecuritystandards.org/document_library/",

    # AWS Security Documentation
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_examples.html",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed.html",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html",

    # Additional Resources
    "https://owasp.org/www-project-cloud-security/",
    "https://cloudsecurityalliance.org/",
    
    # Note: Trend Micro sources were simplified to avoid specific brand names as per earlier instructions
    # We will generalize "Trend Micro" as "Cloud Security Provider" in metadata extraction for consistency
    "https://www.trendmicro.com/cloudoneconformity/knowledge-base/aws/IAM/iam-policy-allows-full-administrative-privileges.html",
    "https://www.trendmicro.com/cloudoneconformity/knowledge-base/aws/IAM/iam-role-with-trust-relationship-to-all-principals.html",
]

class KnowledgeBaseScraper:
    """Scrapes web pages, creates embeddings, and stores them in ChromaDB."""

    def __init__(self):
        print("Initializing Scraper and connecting to services...")
        self.chroma_client = chromadb.PersistentClient(path=settings.CHROMA_DB_PATH)
        self.collection = self.chroma_client.get_or_create_collection(
            name=settings.CHROMADB_COLLECTION
        )
        self.embedding_model = SentenceTransformer(settings.EMBEDDING_MODEL)
        self.text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=settings.CHUNK_SIZE,
            chunk_overlap=settings.CHUNK_OVERLAP,
        )
        self.scraped_data_dir = Path(settings.SCRAPED_DATA_DIR)
        self.scraped_data_dir.mkdir(parents=True, exist_ok=True)
        print("Initialization complete. ChromaDB path:", settings.CHROMA_DB_PATH)
        print("Scraped data will be saved to:", self.scraped_data_dir.resolve())

    async def scrape_and_ingest(self):
        """Main function to scrape all sources and ingest their content."""
        print(f"\nStarting scrape for {len(SOURCES)} sources...")
        async with aiohttp.ClientSession() as session:
            tasks = [self._process_url(session, url) for url in SOURCES]
            await asyncio.gather(*tasks)
        print("\nScraping and ingestion process finished.")

    async def _process_url(self, session: aiohttp.ClientSession, url: str):
        """Fetches, cleans, chunks, extracts metadata, saves locally, and stores in ChromaDB."""
        try:
            print(f"-> Scraping: {url}")
            async with session.get(url, timeout=30) as response:
                response.raise_for_status()
                html = await response.text()

            soup = BeautifulSoup(html, "html.parser")
            # Cleaning: Remove script, style, nav, footer, header elements
            for element in soup(["script", "style", "nav", "footer", "header"]):
                element.decompose()
            full_content = soup.get_text(separator="\n", strip=True)

            if not full_content:
                print(f"[Warning] No content found for {url}")
                return

            # --- Extract Metadata based on the new spec ---
            # Pass full_content as an argument for metadata extraction
            extracted_metadata = self._extract_metadata(url, full_content) 
            
            # Use the rule_id for consistency and filename
            rule_id = extracted_metadata.get("id", hashlib.md5(url.encode()).hexdigest()) # Use 'id' as primary key
            rule_name_sanitized = self._sanitize_filename(extracted_metadata.get("rule_name", rule_id))
            
            # --- Save to Local Markdown File ---
            self._save_to_markdown(rule_id, rule_name_sanitized, extracted_metadata, full_content)

            # --- Prepare and Ingest into ChromaDB ---
            chunks = self.text_splitter.split_text(full_content)
            if not chunks:
                print(f"[Warning] Could not split content into chunks for {url}")
                return

            ids = [hashlib.md5((rule_id + chunk).encode()).hexdigest() for chunk in chunks]
            embeddings = self.embedding_model.encode(chunks).tolist()
            
            # Prepare metadata for ChromaDB, ensuring lists/dicts are JSON strings
            chroma_metadatas = []
            for _ in chunks:
                chunk_metadata = extracted_metadata.copy()
                # Ensure values are stringified if they are complex types, as ChromaDB prefers flat metadata
                chunk_metadata['compliance_frameworks'] = json.dumps(chunk_metadata.get('compliance_frameworks', []))
                chunk_metadata['compliance_controls'] = json.dumps(chunk_metadata.get('compliance_controls', {}))
                chunk_metadata['focus_areas'] = json.dumps(chunk_metadata.get('focus_areas', []))
                
                chroma_metadatas.append(chunk_metadata)


            self.collection.add(ids=ids, embeddings=embeddings, documents=chunks, metadatas=chroma_metadatas)
            print(f"✅ Ingested {len(chunks)} chunks from {url} into ChromaDB")

        except Exception as e:
            # FIX: Use logger.error for exc_info
            logger.error(f"❌ Failed to process {url}: {e}", exc_info=True)

    def _extract_metadata(self, url: str, content: str) -> Dict:
        """Extracts structured metadata from URL and content matching the JSON spec."""
        parsed_url = urlparse(url)
        path_parts = [p for p in parsed_url.path.split('/') if p]
        
        # --- Default Values & Initial Extraction ---
        cloud_type = "general"
        service = "general"
        source_type = "web"
        source_category = "General Security"
        
        # Prefer title from content if strong heading, else from URL path
        rule_name = self._extract_title_from_content(content) or self._sanitize_filename(path_parts[-1] if path_parts else url)
        rule_id = hashlib.md5(url.encode()).hexdigest() # Unique ID for the document/rule

        url_lower = url.lower()
        content_lower = content.lower()
        now_utc = datetime.now(timezone.utc).isoformat(timespec='seconds') + 'Z'

        # --- Cloud Provider / Service Specific Logic ---
        if "aws.amazon.com" in url_lower:
            cloud_type = "aws"
            source_category = "AWS Cloud Security"
            if "iam" in url_lower or "iam" in content_lower:
                service = "iam"
            elif "s3" in url_lower or "s3" in content_lower:
                service = "s3"
        elif "cisecurity.org" in url_lower:
            cloud_type = "aws" # CIS has AWS benchmarks
            service = "iam" # CIS often covers IAM relevant controls
            source_category = "CIS Benchmarks"
            source_type = "compliance_framework"
        elif "csrc.nist.gov" in url_lower:
            cloud_type = "general" # NIST is cloud-agnostic
            service = "general"
            source_category = "NIST Framework"
            source_type = "compliance_framework"
        elif "aicpa.org" in url_lower:
            cloud_type = "general"
            service = "general"
            source_category = "SOC2 Framework"
            source_type = "compliance_framework"
        elif "hhs.gov" in url_lower:
            cloud_type = "general"
            service = "general"
            source_category = "HIPAA Compliance"
            source_type = "compliance_framework"
        elif "pcisecuritystandards.org" in url_lower:
            cloud_type = "general"
            service = "general"
            source_category = "PCI-DSS Compliance"
            source_type = "compliance_framework"
        elif "owasp.org" in url_lower:
            cloud_type = "general"
            service = "general"
            source_category = "OWASP Security"
            source_type = "security_guidelines"
        elif "cloudsecurityalliance.org" in url_lower:
            cloud_type = "general"
            service = "general"
            source_category = "Cloud Security Alliance"
            source_type = "security_research"
        elif "trendmicro.com/cloudoneconformity" in url_lower:
            # Generalize Trend Micro specific info as "Cloud Security Provider"
            source_category = "Cloud Security Provider Checks"
            source_type = "compliance_framework"
            if "/aws/" in url_lower:
                cloud_type = "aws"
                if "/iam/" in url_lower: service = "iam"
                elif "/s3/" in url_lower: service = "s3"
            elif "/azure/" in url_lower: cloud_type = "azure"
            elif "/gcp/" in url_lower: cloud_type = "gcp"

        # --- Compliance Frameworks and Controls Extraction ---
        compliance_frameworks = []
        compliance_controls = {}

        if "cis" in content_lower or "cisecurity.org" in url_lower:
            compliance_frameworks.append("CIS")
            cis_matches = re.findall(r'cis\s*(\d+\.\d+)', content_lower)
            if cis_matches: compliance_controls["CIS"] = sorted(list(set(cis_matches)))
        if "nist" in content_lower or "csrc.nist.gov" in url_lower:
            compliance_frameworks.append("NIST")
            nist_matches = re.findall(r'(nist\s+sp\s+\d+-\d+(?:r\d+)?|ac-\d+)', content_lower)
            if nist_matches: compliance_controls["NIST"] = sorted(list(set(nist_matches)))
        if "soc2" in content_lower or "aicpa.org" in url_lower:
            compliance_frameworks.append("SOC2")
        if "hipaa" in content_lower or "hhs.gov" in url_lower:
            compliance_frameworks.append("HIPAA")
        if "pci" in content_lower or "pcisecuritystandards.org" in url_lower:
            compliance_frameworks.append("PCI-DSS")
        if "aws" in cloud_type.lower() and "aws.amazon.com" in url_lower:
            compliance_frameworks.append("AWS Best Practices")
            
        if not compliance_frameworks: # Default if none specific found
            compliance_frameworks.append("General Security Best Practices")

        # --- Focus Areas Extraction ---
        focus_areas = []
        if any(kw in content_lower for kw in ["least privilege", "minimal permissions", "principle of least privilege", "restrict access"]):
            focus_areas.append("least_privilege_violations")
        if any(kw in content_lower for kw in ["privilege escalation", "escalation risk", "assume role"]):
            focus_areas.append("privilege_escalation_risks")
        if any(kw in content_lower for kw in ["compliance violation", "non-compliant", "audit", "standard", "guideline"]):
            focus_areas.append("compliance_violations")
        if any(kw in content_lower for kw in ["wildcard", "*", "any action", "all resources", "broad access"]):
            focus_areas.append("resource_wildcards")
        
        if not focus_areas:
            focus_areas.append("general_security_practices")

        # --- Certification and Analysis (heuristic extraction from common headers) ---
        certification = self._extract_section(content, ["certification", "certified", "standard compliance"]) or "No specific certification mentioned."
        analysis = self._extract_section(content, ["analysis", "assessment", "evaluation", "recommendations"]) or "No in-depth analysis provided."
        
        # Final metadata dict matching your specified structure
        return {
            "id": rule_id,
            "cloud_type": cloud_type,
            "service": service,
            "rule_name": rule_name,
            "rule_id": rule_id,
            "content": content, # FIX: Reference the 'content' parameter here
            "source_url": url,
            "source_type": source_type,
            "source_category": source_category,
            "compliance_frameworks": compliance_frameworks,
            "compliance_controls": compliance_controls,
            "focus_areas": focus_areas,
            "certification": certification,
            "analysis": analysis,
            "vector_id": hashlib.md5(f"{rule_id}_vector".encode()).hexdigest(), # Base vector ID for the whole doc
            "created_at": now_utc,
            "updated_at": now_utc,
        }

    def _extract_title_from_content(self, content: str) -> Optional[str]:
        """Attempts to extract a title from the first heading in content."""
        # Look for H1 or H2 markdown style
        match = re.search(r'^\s*#+\s*(.+)', content, re.MULTILINE)
        if match:
            return match.group(1).strip()
        # Fallback to the first non-empty, non-short line
        for line in content.split('\n'):
            stripped = line.strip()
            if stripped and len(stripped) > 20 and not stripped.startswith(('---', '***', '===', '---')):
                return stripped
        return None

    def _extract_section(self, content: str, keywords: List[str]) -> Optional[str]:
        """
        Extracts content from a section identified by keywords,
        stopping at the next heading or end of document.
        """
        # Create a regex pattern to find a heading containing any of the keywords
        # and then capture everything until the next heading (##) or end of string (Z)
        keywords_pattern = "|".join(re.escape(k) for k in keywords)
        pattern = rf"(?:^|\n)##+\s*(?:{keywords_pattern}[^\n]*)\s*\n(.*?)(?=\n##+|$)"
        
        match = re.search(pattern, content, re.IGNORECASE | re.DOTALL | re.MULTILINE)
        if match:
            return match.group(1).strip()
        return None

    def _sanitize_filename(self, filename: str) -> str:
        """Sanitizes a string to be a valid filename."""
        filename = re.sub(r'[<>:"/\\|?*]', '', filename) # Remove invalid chars
        filename = re.sub(r'\s+', '_', filename) # Replace spaces with underscores
        return filename[:200] # Limit length

    def _save_to_markdown(self, rule_id: str, rule_name_sanitized: str, metadata: Dict, full_content: str):
        """Saves the scraped data and metadata to a structured markdown file."""
        
        # Create directories based on cloud_type and service
        save_path = self.scraped_data_dir / metadata.get('cloud_type', 'general') / metadata.get('service', 'general')
        save_path.mkdir(parents=True, exist_ok=True)
        
        # Filename based on rule_name (sanitized)
        file_name = f"{rule_name_sanitized}.md"
        file_path = save_path / file_name

        # Prepare metadata for YAML front matter, ensuring complex types are JSON strings
        front_matter_metadata = metadata.copy()
        # Ensure values are JSON-serializable strings for YAML front matter
        for key in ['compliance_frameworks', 'compliance_controls', 'focus_areas', 'certification', 'analysis', 'content']:
            if key in front_matter_metadata:
                front_matter_metadata[key] = json.dumps(front_matter_metadata[key], ensure_ascii=False)
        
        # Remove 'content' from front matter as it's the main body of the MD file
        full_content_for_md = front_matter_metadata.pop('content', full_content)

        # Create YAML front matter
        front_matter = "---\n"
        for key, value in front_matter_metadata.items():
            # Use safe_dump for proper YAML formatting if available, or manual string conversion
            front_matter += f"{key}: {value}\n"
        front_matter += "---\n\n"

        md_content = f"{front_matter}# {metadata.get('rule_name', rule_id)}\n\n{full_content_for_md}"
        
        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(md_content)
            print(f"📄 Saved structured markdown to: {file_path}")
        except Exception as e:
            logger.error(f"❌ Failed to save markdown file {file_path}: {e}", exc_info=True) # Use logger