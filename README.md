# Zero-Trust Ingress & DevSecOps Guardrails

> **Case Study:** [https://irongatelab.com/blog/zero-trust-ingress-devsecops-traefik-authelia/](https://irongatelab.com/blog/zero-trust-ingress-devsecops-traefik-authelia/)  
> **Author:** Michael Samuelson ([linkedin.com/in/mikeyitguy](https://www.linkedin.com/in/mikeyitguy/))

Traefik TLS + Authelia OIDC ForwardAuth + Shift-Left Pre-Commit Scanner

![Architecture Diagram](docs/architecture.png)

## Repository Layout
- `src/guardrails.py` — Core sanitized reference implementation
- `docs/architecture.png` — High-level architecture diagram
- `tests/` — Unit tests executed in GitHub Actions CI
- `.github/workflows/ci.yml` — Automated verification pipeline

## Run Tests
```bash
python -m unittest discover -s tests -v
```
