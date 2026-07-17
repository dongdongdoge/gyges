CXX ?= c++
CXXFLAGS ?= -std=c++17 -O3 -march=native -DNDEBUG -Wall -Wextra -pedantic
LDFLAGS ?=

BUILD_DIR := build
CORE := $(BUILD_DIR)/gyges_core
SRC := cpp/gyges_core.cpp

.PHONY: all clean clean-artifacts distclean scenario network-scenario bench gpu-probe gpu-run malicious-scenario test

all: $(CORE)

$(CORE): $(SRC)
	mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(SRC) -o $(CORE) $(LDFLAGS)

scenario: $(CORE)
	PYTHONPATH=src python3 -m gyges.cli flow --name quick-flow --clients 2048 --message-bytes 32 --threads 4 --trace-row 7 --reports 5 --threshold 3

network-scenario: $(CORE)
	PYTHONPATH=src python3 -m gyges.cli cluster --name quick-network --clients 128 --message-bytes 32 --threads 4 --trace-row 7 --reports 5 --threshold 3

bench: $(CORE)
	$(CORE) bench --n 100000 --message-bytes 8 --threads 12 --bench-trials 1 --bench-block-rows 2048

gpu-probe:
	PYTHONPATH=src python3 -m gyges.cli gpu-probe

gpu-run:
	PYTHONPATH=src python3 -m gyges.cli gpu-run

malicious-scenario:
	PYTHONPATH=src python3 -m gyges.cli malicious --name quick-malicious --clients 8 --message-bytes 32

test: $(CORE)
	$(CORE) selftest
	PYTHONPATH=src python3 -m gyges.cli flow --name test-flow --clients 128 --message-bytes 16 --threads 2 --trace-row 9 --reports 3 --threshold 2
	PYTHONPATH=src python3 -m gyges.cli cluster --name test-network --clients 32 --message-bytes 16 --threads 2 --trace-row 5 --reports 3 --threshold 2
	PYTHONPATH=src python3 -m gyges.cli tdx-probe
	PYTHONPATH=src python3 -m gyges.cli gpu-probe --output artifacts/gpu/test-probe.json
	PYTHONPATH=src python3 -m gyges.cli malicious --name test-malicious --clients 8 --message-bytes 16
	python3 experiments/validate_results.py --skip-csv
	PYTHONPATH=src python3 -m unittest tests/test_artifact.py

clean:
	rm -rf $(BUILD_DIR)

clean-artifacts:
	rm -rf artifacts/flows artifacts/network artifacts/gpu artifacts/malicious
	rm -f artifacts/results/*.csv artifacts/tables/*.md

distclean: clean clean-artifacts
	find . -name .DS_Store -delete
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
