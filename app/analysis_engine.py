# app/analysis_engine.py
import google.generativeai as genai
import logging
import json
from typing import Dict, List

from .config import settings
from .models import Finding, PolicyContext, FindingSeverity

logger = logging.getLogger(__name__)

class AnalysisEngine:
    # --- HARDCODED FOCUS AREAS ---
    HARDCODED_FOCUS_AREAS: List[str] = [
        "least_privilege_violations",
        "privilege_escalation_risks",
        "compliance_violations",
        "resource_wildcards"
    ]
    # --- END HARDCODED FOCUS AREAS ---

    def __init__(self, chroma_collection):
        genai.configure(api_key=settings.GEMINI_API_KEY)
        self.model = genai.GenerativeModel('gemini-1.5-flash-latest') # Or your preferred model
        self.collection = chroma_collection
        logger.info("Analysis Engine initialized with Gemini.")

    def get_rag_context(self, policy_document: Dict, k: int = 5) -> str:
        """Retrieves relevant context from ChromaDB based on the policy."""
        try:
            query_text = json.dumps(policy_document, ensure_ascii=False) # Ensure non-ASCII chars are handled
            results = self.collection.query(query_texts=[query_text], n_results=k)
            
            context_str = ""
            if results and results['documents'] and results['documents'][0]:
                context_str = "\n\n---\n\n".join(results['documents'][0])
            return context_str
        except Exception as e:
            logger.error(f"Failed to retrieve RAG context: {e}")
            return "No RAG context available."

    def construct_prompt(self, policy_document: Dict, context: PolicyContext, rag_context: str) -> str:
        """Constructs a detailed prompt for the LLM."""
        policy_doc_clean = json.dumps(policy_document, indent=2, ensure_ascii=False)

        business_context = f"This policy is attached to a resource of type '{context.resource_type}' with ARN '{context.resource_arn}'. Associated tags: {json.dumps(context.tags, ensure_ascii=False)}."
        focus_areas_str = ", ".join(self.HARDCODED_FOCUS_AREAS) # Use hardcoded areas

        prompt = f"""
        You are an expert AWS Security Analyst. Your task is to analyze the following IAM policy for security vulnerabilities.
        You MUST output your response as a JSON object strictly adhering to the following Pydantic schema (including allowed enum values for severity):

        ```json
        {{
            "resource_arn": "string",
            "title": "string",
            "description": "string",
            "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFORMATIONAL",
            "remediation_plan": "string",
            "remediation_cli": "string | null"
        }}
        ```

        **Business Context:**
        {business_context}

        **Analysis Focus Areas:**
        Please pay special attention to these potential issues: {focus_areas_str}.

        **Relevant Security Knowledge (from Knowledge Base):**
        {rag_context if rag_context else "No specific security knowledge from RAG available."}

        **IAM Policy to Analyze:**
        ```json
        {policy_doc_clean}
        ```

        Based on all the information above, please identify and report a single, most critical security finding.
        If you find no critical issues, default to the highest severity non-informational finding you identify, or 'INFORMATIONAL' if the policy is generally secure.
        Ensure 'resource_arn' in your JSON output matches the provided ARN exactly: '{context.resource_arn}'.
        """
        return prompt

    def analyze_policy(self, policy_document: Dict, context: PolicyContext) -> Finding:
        """Analyzes a single policy and returns a structured finding."""
        rag_context = self.get_rag_context(policy_document)
        prompt = self.construct_prompt(policy_document, context, rag_context)

        try:
            response = self.model.generate_content(prompt)
            response_text = response.text.strip()
            
            # Extract JSON from potential markdown code block
            if response_text.startswith("```json"):
                response_text = response_text.lstrip("```json").rstrip("```")
            
            finding_data = json.loads(response_text)
            
            # Validate with Pydantic model
            finding = Finding(**finding_data)
            
            # Ensure resource_arn is correct, as LLM might sometimes hallucinate
            finding.resource_arn = context.resource_arn
            
            return finding
        except Exception as e:
            logger.error(f"LLM analysis failed for {context.resource_arn} using Gemini: {e}", exc_info=True)
            return Finding(
                resource_arn=context.resource_arn,
                title="Analysis Error (Gemini)",
                description=f"The AI analysis using Gemini failed to complete. Error: {e}",
                severity=FindingSeverity.HIGH,
                remediation_plan="Review the policy manually and check the application logs for LLM errors."
            )