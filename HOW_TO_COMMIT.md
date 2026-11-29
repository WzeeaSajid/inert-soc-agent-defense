# Wzeea: how to commit your part

Do this **after Fatima says her corpus work is merged into `main`** and **after Abeer has pushed his part**.

## What is in here

- `agent/`: SOC triage agent (LangChain + Groq, open-weight gpt-oss-20b / Qwen) and the baselines: prompt hardening, spotlighting, output filter, Prompt Guard detector.
- `eval/`: experiment runner (seeded samples, clean-twin adjusted ISR, quota-safe cache) and metrics: ISR, accuracy, F1, FPTR, harmful actions, over-ablation, latency.
- `eval/report.py`: the tables and charts in the report.

## Steps (PowerShell, in your clone of the repo)

1. Use **your own** GitHub name and email:
   ```powershell
   git config --global user.name "<your GitHub username>"
   git config --global user.email "<your GitHub email>"
   ```
2. Update `main`, set up, and make your branch:
   ```powershell
   git checkout main
   git pull
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   git checkout -b wzeea/agent-eval
   ```
3. Unzip `wzeea_final.zip`, then copy the files in (fix the path):
   ```powershell
   Copy-Item -Recurse -Force "C:\path\to\wzeea_final\files\*" .
   ```
4. Commit in these steps (one command block each):

   ```powershell
   git rm -q --ignore-unmatch agent/.gitkeep eval/.gitkeep
   git add docs/agent_contract.md agent/__init__.py agent/verdict.py eval/__init__.py eval/success.py tests/test_agent_contract.py
   git commit -m "Add agent verdict contract and injection-success rules"
   ```
   ```powershell
   git add agent/llm.py agent/prompts.py agent/triage.py tests/test_triage_agent.py .env.example requirements.txt pytest.ini
   git commit -m "Add LangChain triage agent on Groq with smoke-test CLI"
   ```
   ```powershell
   git add agent/baselines.py agent/pipeline.py docs/baselines.md tests/test_baselines.py
   git commit -m "Add baseline defenses and config pipeline"
   ```
   ```powershell
   git add eval/cache.py eval/metrics.py eval/runner.py eval/report.py docs/experiments.md tests/test_eval_runner.py tests/test_report.py
   git commit -m "Add experiment runner, metrics, response cache and report charts"
   ```

   `requirements.txt` and `pytest.ini` are full files: copying them over the old ones is intended.
5. Check that the tests pass (some are skipped, that is fine):
   ```powershell
   python -m pytest -q
   ```
6. Push and open a pull request (or merge straight into `main` if the group agrees):
   ```powershell
   git push -u origin wzeea/agent-eval
   ```
