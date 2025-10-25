# app/scripts/visualize_chroma.py
import chromadb
from chromaviz import visualize_collection
import sys

# We need to explicitly add the parent directory to sys.path
# so we can import 'app.config'
sys.path.append(".") 
from app.config import settings

def run_visualization():
    """
    Initializes ChromaDB client and launches the ChromaViz server.
    """
    print(f"\n--- Starting ChromaViz Visualization ---")
    try:
        # 1. Initialize ChromaDB Client
        client = chromadb.PersistentClient(path=settings.CHROMA_DB_PATH)
        collection = client.get_or_create_collection(name=settings.CHROMADB_COLLECTION)
        
        if collection.count() == 0:
            print(f"Collection '{settings.CHROMADB_COLLECTION}' is empty. Please run the scraper first.")
            print("ChromaViz needs data to visualize. Exiting.")
            return

        print(f"ChromaViz will visualize collection: '{collection.name}' from path: '{settings.CHROMA_DB_PATH}'")
        print("Opening visualization in your browser at http://127.0.0.1:5001 (usually)")
        print("Press Ctrl+C in this terminal to stop the ChromaViz server.")

        # 2. Launch ChromaViz (this call is blocking)
        visualize_collection(collection)

    except Exception as e:
        print(f"Error starting ChromaViz: {e}")
        print("Ensure your ChromaDB is running and contains data.")

if __name__ == "__main__":
    run_visualization()