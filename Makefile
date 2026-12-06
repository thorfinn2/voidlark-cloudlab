SHELL := /usr/bin/env bash
export PATH := $(HOME)/.local/bin:$(PATH)
export AWS_ACCESS_KEY_ID ?= test
export AWS_SECRET_ACCESS_KEY ?= test
export AWS_DEFAULT_REGION ?= eu-west-3
export TF_IN_AUTOMATION ?= 1
export DISABLE_DEPRECATION_NOTICE ?= 1
export TF_VAR_enable_cloudtrail ?= false

.PHONY: up down fmt fmt-check validate lint test-unit test-integration apply plan ci

up:
	./scripts/localstack.sh up

down:
	./scripts/localstack.sh down

fmt:
	terraform fmt -recursive

fmt-check:
	terraform fmt -check -recursive

validate:
	terraform -chdir=terraform init -input=false -backend=false
	terraform -chdir=terraform validate

lint: fmt-check
	tflint --init
	tflint --recursive --minimum-failure-severity=warning
	checkov -d terraform --framework terraform --compact

test-unit:
	pytest -q lambda/tests -m "not integration"

test-integration:
	LOCALSTACK_ENDPOINT=$${LOCALSTACK_ENDPOINT:-http://localhost:4566} pytest -q lambda/tests -m integration

apply:
	cd terraform && tflocal init -input=false
	cd terraform && tflocal validate
	cd terraform && tflocal apply -input=false -auto-approve

plan:
	cd terraform && tflocal plan -input=false -detailed-exitcode

ci: fmt-check lint test-unit up apply plan test-integration plan
