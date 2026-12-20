from pathlib import Path
from functools import lru_cache
import json
import numpy as np

@lru_cache(maxsize=1)
def load_knowledge():
    import faiss
    from sentence_transformers import SentenceTransformer
    knowledge_base = json.loads((Path(__file__).resolve().parent / 'data' / 'knowledge_base.json').read_text(encoding='utf8'))
    embedding_model = SentenceTransformer('sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2')
    documents = [d['title'] + '\n' + d['content'] for d in knowledge_base]
    embeddings = np.asarray(embedding_model.encode(documents, normalize_embeddings=True, convert_to_numpy=True), dtype='float32')
    vector_index = faiss.IndexFlatIP(embeddings.shape[1])
    vector_index.add(embeddings)
    return knowledge_base, embedding_model, vector_index

def retrieve_knowledge(query, top_k=3):

    if not query.strip():
        return []

    knowledge_base, embedding_model, vector_index = load_knowledge()
    query_embedding = embedding_model.encode(
        [query],
        convert_to_numpy=True,
        normalize_embeddings=True
    )

    query_embedding = np.asarray(
        query_embedding,
        dtype="float32"
    )

    scores, indices = vector_index.search(
        query_embedding,
        min(top_k, len(knowledge_base))
    )

    retrieved_documents = []

    for score, index in zip(scores[0], indices[0]):

        if index < 0:
            continue

        document = knowledge_base[index].copy()

        document["similarity_score"] = round(
            float(score), 4
        )

        retrieved_documents.append(document)

    return retrieved_documents
