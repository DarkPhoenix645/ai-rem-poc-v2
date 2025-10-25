import chromadb
from app.config import settings
import json

def check_chroma_data():
    """Connects to ChromaDB and prints a summary of its contents."""
    print(f"\n--- Checking ChromaDB Collection: {settings.CHROMADB_COLLECTION} ---")
    try:
        client = chromadb.PersistentClient(path=settings.CHROMA_DB_PATH)
        collection = client.get_or_create_collection(name=settings.CHROMADB_COLLECTION)

        count = collection.count()
        print(f"Total documents in collection: {count}")

        if count > 0:
            print("\n--- Sample of 5 documents (IDs, Metadatas, and first 100 chars of content) ---")
            # Fetch a sample to avoid loading everything for large collections
            results = collection.get(limit=5, include=['metadatas', 'documents'])
            
            for i, doc_id in enumerate(results['ids']):
                metadata = results['metadatas'][i]
                document = results['documents'][i]
                print(f"  ID: {doc_id}")
                print(f"  Metadata: {json.dumps(metadata, indent=2)}")
                print(f"  Document (first 100 chars): {document[:100]}...")
                print("-" * 20)
        else:
            print("Collection is empty.")

    except Exception as e:
        print(f"Error checking ChromaDB: {e}")

if __name__ == "__main__":
    check_chroma_data()