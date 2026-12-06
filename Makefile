.PHONY: run test docker-build docker-run

PYTHON ?= python
IMAGE_NAME ?= yubi-voice-guardrails:latest

run:
	$(PYTHON) -m src.main

test:
	$(PYTHON) -m pytest -v

docker-build:
	docker build -t $(IMAGE_NAME) .

docker-run:
	docker run --rm $(IMAGE_NAME)
