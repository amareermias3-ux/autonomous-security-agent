import chromadb
import requests
import os

DB_PATH = "logs/chroma_db"
os.makedirs(DB_PATH, exist_ok=True)

class OllamaEmbeddingFunction(chromadb.EmbeddingFunction):
    def __call__(self, input_texts):
        embeddings = []
        for text in input_texts:
            try:
                # Use local Ollama for embeddings
                response = requests.post("http://localhost:11434/api/embeddings", json={
                    "model": "nomic-embed-text",
                    "prompt": text
                }, timeout=10)
                embeddings.append(response.json()["embedding"])
            except Exception as e:
                # Fallback if Ollama fails
                embeddings.append([0.0] * 768)
        return embeddings

try:
    client = chromadb.PersistentClient(path=DB_PATH)
    collection = client.get_or_create_collection(
        name="cyber_threats", 
        embedding_function=OllamaEmbeddingFunction()
    )
except Exception as e:
    print(f"[!] ChromaDB Init Error: {e}")
    collection = None

def store_threat(threat_id, description):
    if collection is None: return False
    try:
        existing = collection.get(ids=[str(threat_id)])
        if not existing['ids']:
            collection.add(
                documents=[description],
                metadatas=[{"id": threat_id}],
                ids=[str(threat_id)]
            )
            return True
        return False
    except Exception as e:
        return False

def query_relevant_threats(query_text, n_results=3):
    if collection is None: return []
    try:
        results = collection.query(query_texts=[query_text], n_results=n_results)
        if results and results['documents'] and len(results['documents'][0]) > 0:
            return results['documents'][0]
    except Exception:
        pass
    return []
