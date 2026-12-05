**Two more error checks recognize llama.cpp's context-overflow error, and job error clusters stop filing token counts and job ids under `auth` or `rate_limit`.**

### Fixed
- `gbrain skillopt` now reports a reflect call that a llama.cpp-served optimizer (llama-server, or Ollama on its llama.cpp runner) refuses with "request (N tokens) exceeds the available context size (M tokens)" as a context overflow, so the run's fix says to lower the output cap or use a larger-window optimizer instead of saying the provider call failed. `src/core/ai/errors.ts` already recognizes that wording for other calls (#9764).
- `gbrain jobs stats --cluster-errors` and `gbrain jobs watch` now group that error under `prompt_too_long`. Before, the token count in it ("40101 tokens") made it an `auth` failure.
- The same two views match the status codes 401 and 429 only as whole numbers, so a job id, row count or token count that holds those digits no longer reads as an auth or rate-limit failure. A tokens-per-minute 429 ("too many tokens per minute") stays a rate limit.
