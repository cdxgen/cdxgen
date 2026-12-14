from anthropic import (
    Anthropic as Claude,
)
from transformers import AutoModelForCausalLM as Causal

cl = Claude()
cl.messages.create(model="claude-3-haiku-20240307")
m = Causal.from_pretrained("microsoft/phi-2")
