- Claude on Azure AI Foundry gets the notice. Its Messages API is at
  `https://<resource>.services.ai.azure.com/anthropic/v1/messages`, and a
  request that had no `system` field came back with the notice as a
  `{"role": "system", ...}` message, which that API does not accept, so the
  request failed only because keyfence had removed a secret from it. A
  request path that ends in `/v1/messages` or `/v1/messages/count_tokens` is
  now read as an Anthropic body on any host, and the notice goes in the
  top-level `system`. The OpenAI-compatible endpoints of the same host still
  get a system message (issue #297).
