import os
from pathlib import Path
from functools import lru_cache
from dotenv import load_dotenv
from google import genai
load_dotenv(Path(__file__).resolve().parent / '.env')
MODEL_NAME = os.getenv('GEMINI_MODEL', 'gemini-3.1-flash-lite')
@lru_cache(maxsize=1)
def get_client():
    key = os.getenv('GEMINI_API_KEY')
    if not key:
        raise RuntimeError('GEMINI_API_KEY is missing')
    return genai.Client(api_key=key)

