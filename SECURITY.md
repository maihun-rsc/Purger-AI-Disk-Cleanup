# Security Policy

## Local Attack Surface & Trust Boundaries

- **Loopback Isolation:** FastAPI binds strictly to `127.0.0.1` and enforces a per-launch random `X-Purger-Token` header on every API route (`hmac.compare_digest`).
- **Path Traversal & Symlink Defense:** `PathGuard` resolves canonical paths, inspects every ancestor directory for symlinks/NTFS junctions, blocks UNC paths and null bytes, and rejects deletions targeting OS roots, system libraries, cloud sync roots, shell folders, credentials, or `.git`/`pyvenv.cfg`/`.sqlite` workspaces.
- **Privacy in AI Mode:** `src/ai/tools.py` inspects only shallow filesystem metadata (`name`, `size_bytes`, `suffix`, `mtime`) and never reads file contents into LLM prompts. Ollama calls explicitly disable ambient system proxy inheritance (`trust_env=False`).

## Reporting a Vulnerability

If you discover a path-guard bypass, privilege-escalation bug, or token leak, please open a private security advisory on GitHub instead of posting exploit details publicly until a patch is released.
