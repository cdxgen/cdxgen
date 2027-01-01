from google.genai import types
from huggingface_hub import hf_hub_download

hf_hub_download(repo_id="org/data", filename="a.pdf", repo_type="dataset")
part = types.Content(role="user", parts=[])
server = start(model="tgi")
