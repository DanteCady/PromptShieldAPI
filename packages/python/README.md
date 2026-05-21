# PromptShield Python SDK

```bash
pip install httpx
```

```python
from promptshield_client import PromptShieldClient

client = PromptShieldClient("https://your-api.example.com", api_key="...")
result = client.scan("User input here", redact=True)
if client.should_block(result):
    raise ValueError("Blocked by PromptShield")
```
