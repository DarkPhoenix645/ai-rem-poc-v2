import chromadb
from sentence_transformers import SentenceTransformer
import json
from typing import List, Dict

from app.config import settings # Assuming settings from app/config.py

def test_rag_lookup(query_text: str, k: int = 5, print_full_content: bool = False):
    """
    Performs a similarity search on the ChromaDB knowledge base.

    Args:
        query_text (str): The text to query the knowledge base with.
        k (int): The number of top-k results to retrieve.
        print_full_content (bool): If True, prints the full document content; otherwise, prints a snippet.
    """
    print(f"\n--- Testing RAG Lookup for Query: '{query_text}' (Top {k} results) ---")
    try:
        # 1. Initialize ChromaDB Client
        client = chromadb.PersistentClient(path=settings.CHROMA_DB_PATH)
        collection = client.get_or_create_collection(name=settings.CHROMADB_COLLECTION)
        
        # 2. Check if collection is empty
        if collection.count() == 0:
            print(f"Collection '{settings.CHROMADB_COLLECTION}' is empty. Please run the scraper first.")
            return

        # 3. Initialize Embedding Model
        embedding_model = SentenceTransformer(settings.EMBEDDING_MODEL)

        # 4. Generate Query Embedding
        query_embedding = embedding_model.encode([query_text]).tolist()[0]

        # 5. Perform the Query
        results = collection.query(
            query_embeddings=[query_embedding],
            n_results=k,
            include=['documents', 'metadatas', 'distances'] # Include distances to see relevance score
        )
        
        # 6. Process and Print Results
        if results and results['documents']:
            print(f"\nFound {len(results['documents'][0])} results:")
            for i in range(len(results['documents'][0])):
                doc_id = results['ids'][0][i]
                document = results['documents'][0][i]
                metadata = results['metadatas'][0][i]
                distance = results['distances'][0][i] # Lower distance = more similar

                print(f"\n--- Result {i+1} (Distance: {distance:.4f}) ---")
                print(f"ID: {doc_id}")
                
                # Metadata might be stringified JSON from scraper.py, parse it back.
                parsed_metadata = {}
                for key, value in metadata.items():
                    try:
                        parsed_value = json.loads(value)
                        parsed_metadata[key] = parsed_value
                    except (json.JSONDecodeError, TypeError):
                        parsed_metadata[key] = value # Keep as string if not JSON

                print(f"Metadata:")
                for k_meta, v_meta in parsed_metadata.items():
                    # Pretty print lists/dicts in metadata if they were JSON strings
                    if isinstance(v_meta, (list, dict)):
                        print(f"  {k_meta}: {json.dumps(v_meta, indent=2)}")
                    else:
                        print(f"  {k_meta}: {v_meta}")
                
                print(f"Document:")
                if print_full_content:
                    print(document)
                else:
                    print(f"{document[:200]}...") # Print first 200 chars

        else:
            print("No relevant documents found for the query.")

    except Exception as e:
        print(f"Error during RAG lookup: {e}")

if __name__ == "__main__":
    # Example queries for IAM scanner context
    example_queries = [
        "How to prevent privilege escalation in AWS IAM roles?",
        "Best practices for S3 bucket policy security.",
        "What are CIS benchmarks for IAM?",
        "IAM policies with wildcard resource access are risky?",
        "How to grant minimal permissions?",
    ]

    for query in example_queries:
        test_rag_lookup(query, k=3)
        print("\n" + "="*80 + "\n")
    
    # You can also test with full content
    # test_rag_lookup("What are the AWS IAM best practices for root user?", k=1, print_full_content=True)
