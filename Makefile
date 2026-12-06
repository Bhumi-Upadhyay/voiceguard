PY ?= python3

.PHONY: run quick test clean

run:            ## full evaluation (~1 min on 1 core): benchmark + held-out eval + out/report.html
	PYTHONPATH=src $(PY) -m voiceguard

quick:          ## ~5 s smoke run
	PYTHONPATH=src $(PY) -m voiceguard --quick

test:           ## unit + invariant + adversarial tests (needs pytest==8.3.4)
	$(PY) -m pytest -q

clean:
	rm -rf out .pytest_cache