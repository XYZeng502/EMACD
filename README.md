# EMACD

EMACD combines call-site indexing, behavior hypotheses, adaptive static forensics, incremental evidence auditing and a final binary Android-malware decision.

## Install

Use Python 3.11 or later and a JDK containing java and javac.

~~~sh
python -m pip install -e ".[web]"
python -m playwright install chromium
~~~

Prepare the dependency layout described in [external/tools/README.md](external/tools/README.md). API credentials are read from process environment variables.

~~~sh
export EMACD_LLM_API_KEY="YOUR_API_KEY"
export EMACD_LLM_BASE_URL="https://api.minimax.chat/v1"
export EMACD_LLM_MODEL="MiniMax-M3"
~~~

PowerShell uses the corresponding $env: variables. The .env.example file documents the names and is not loaded automatically.

## Prepare data

Place evaluation APKs in benign and malware subdirectories, then build a verified manifest.

~~~sh
emacd freeze --apk-root data/apks --dataset-name example --output data/manifest.json
~~~

The manifest contains relative paths, SHA-256, size and optional offline labels. Conflicting labels for duplicate APK content are rejected. Labels are not supplied to agent interfaces. Unlabelled applications can also be analyzed.

## Run

~~~sh
emacd run --manifest data/manifest.json --apk-root data/apks \
  --tools external/tools --config configs/default.json --output results/example
~~~

This entry uses the final V5.2 incremental controller and the Context final packet. All roles use the same configured model with role-specific prompts and interfaces. Paths resolve from the working directory. Configure --java if the JDK is not on PATH.

Use --no-remote-web for static-only analysis. An installed browser can be selected through remote_web.browser_executable_path in a private configuration.

~~~sh
emacd run --manifest data/manifest.json --apk-root data/apks \
  --tools external/tools --output results/paired --packet paired
~~~

The paired setting runs Context and Compact on one frozen acquisition per APK. Evidence IDs and facts are shared. Use --resume with the original configuration to reuse successful results and verified frozen evidence.

~~~sh
emacd run --manifest data/manifest.json --apk-root data/apks \
  --tools external/tools --output results/paired --packet paired --resume
emacd summarize --run results/paired
~~~

## Outputs

Each run records protocol.json, manifest.json, tool_configuration.json, summary.json, physical_cost.json, progress.json, completion.json and report.md. The cases directory contains acquisition logs, frozen evidence, final packets and every judgment attempt.

Logs preserve model requests, responses, raw streaming frames, usage, stage timing, tools, evidence and audits. Invalid judgments remain runtime failures. Valid business labels are MALICIOUS and BENIGN.

Missing token usage remains unknown. Known totals are lower bounds when usage is incomplete. SUPPORTED measures reference support separately from classification correctness. Invalid malicious judgments remain in the recall denominator. Running reports are provisional.

Logical per-packet costs include acquisition once. Do not add Context and Compact logical costs to infer physical paired expenditure.

## Modules

| Module | Responsibility |
|---|---|
| incremental.py | Incremental audit and collaboration control |
| adaptive.py | Candidate discovery and forensic planning |
| orchestrator.py | Shared tools and final validation |
| android.py and java/MardWorker.java | Static analysis |
| remote_web.py and remote_web_render.py | Optional current webpage observations |
| pipeline.py | Evidence freezing and final projection |
| experiments.py | Configurable cohort execution |
| cli.py | Manifest, execution and reporting commands |

The role prompts retain the original internal system name for consistency with recorded experiments. The public package and command are named emacd.

## Checks

~~~sh
python -m unittest discover -s tests -v
python scripts/check_source.py
~~~

Unit tests do not call a model or execute an APK. Provide APKs, credentials and binary tool dependencies separately.

Pin the manifest, backend route, dependencies, source and prompts for comparisons. Current webpage observations do not establish historical contents or APK execution. Static coverage limits remain explicit.

License selection is left to the maintainers.
