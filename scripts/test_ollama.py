import ollama

client = ollama.Client(
    host="http://127.0.0.1:11434"
)

response = client.chat(
    model="qwen2.5-coder:3b",
    messages=[
        {
            "role": "system",
            "content": "You are a Cloud Security Engineer."
        },
        {
            "role": "user",
            "content": (
                "Explain why AWS IAM Action='*' "
                "and Resource='*' is risky."
            )
        }
    ],
    options={
        "temperature": 0.1,
        "num_ctx": 4096,
        "num_predict": 256
    }
)

print(response.message.content)
