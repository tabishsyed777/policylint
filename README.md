# PolicyLint

PolicyLint is a local-first defensive review tool for IAM-style JSON. It finds public principals, wildcard actions, wildcard resources, control-plane privileges, and broad grants without condition boundaries. It never connects to a cloud account and does not validate or apply a policy.

## Browser dashboard and GitHub Pages

Open `index.html` locally or publish this directory as its own GitHub Pages repository. The included `.github/workflows/pages.yml` deploys the static dashboard from the `main` branch when Pages is configured to use GitHub Actions.

1. Paste an authorized policy or load the synthetic sample.
2. Select **Lint policy**.
3. Review each explainable finding and its remediation hint.
4. Export the JSON report for a review or pull request.

## Docker CLI

```sh
docker build -t policylint .
mkdir -p reports
docker run --rm \
  -v "$PWD/samples:/data:ro" \
  -v "$PWD/reports:/reports" \
  policylint /data/policy.json --output /reports/report.json
```

The sample is synthetic. Review only policies you are authorized to inspect. Findings are provider-agnostic heuristics and should be validated against the exact IAM engine and workload design before deployment.

## Rules and score

Critical findings include public principals and control-plane privileges. High findings include wildcard actions or resources. Review findings cover broad grants without conditions. The score starts at 100 and deducts 25 per critical finding, 15 per high finding, and 7 per review finding.

## License

MIT. See [LICENSE](LICENSE).

---

## Architecture & Repository Map

```mermaid
flowchart TD
    root["policylint"]
    root --> n0[".github/ (1 files): GitHub Actions workflows"]
    root --> n1["reports/ (1 files): Evaluation"]
    root --> n2["samples/ (1 files): Project file"]
    root --> n3[".dockerignore: Project file"]
    root --> n4[".nojekyll: Project file"]
    root --> n5["app.js: JavaScript module"]
    root --> ci[".github Workflows (CI)"]
```

## Project Overview

| Attribute | Details |
| --- | --- |
| **Repository** | `policylint` |
| **Status** | Active repository |
| **Files (tracked scope)** | 13 |
| **Primary Languages** | HTML (1), CSS (1), Python (1), JavaScript (1) |
| **Tests** | None detected |
| **CI / Workflows** | GitHub Actions |
| **License** | Present (`LICENSE`) |

## Repository Structure

| Path | Type | Files | Purpose |
| --- | --- | ---: | --- |
| `.github/` | Directory | 1 | GitHub Actions workflows and templates |
| `reports/` | Directory | 1 | Evaluation and audit reports |
| `samples/` | Directory | 1 | Project directory |
| `.dockerignore` | File | 1 | Project file |
| `.gitignore` | File | 1 | Git ignore rules |
| `.nojekyll` | File | 1 | Project file |
| `app.js` | File | 1 | JavaScript module |
| `Dockerfile` | File | 1 | Container image definition |
| `index.html` | File | 1 | Web application entry page |
| `LICENSE` | File | 1 | License terms |
| `policylint.py` | File | 1 | Python source module |
| `README.md` | File | 1 | Project documentation |
| `styles.css` | File | 1 | Stylesheet |

## Quick Reference Commands

| Task | Command |
| --- | --- |
| **Local preview** | `python3 -m http.server 8000` |
