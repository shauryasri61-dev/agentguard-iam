.PHONY: help install dev test lint format security docker-up docker-down

help: ## Show available developer commands
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install: ## Install backend + dev dependencies locally
	cd backend && pip install -e ".[dev]"

dev: ## Run FastAPI gateway locally with auto-reload
	cd backend && uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

test: ## Run automated pytest test suite
	cd backend && pytest -v

lint: ## Check code quality and formatting with ruff
	cd backend && ruff check app tests && ruff format --check app tests

format: ## Auto-format code with ruff
	cd backend && ruff check --fix app tests && ruff format app tests

security: ## Run Bandit static security scan (SAST)
	cd backend && bandit -r app -c pyproject.toml

docker-up: ## Start AgentGuard IAM local stack via Docker Compose
	docker compose up --build -d

docker-down: ## Stop local Docker Compose stack
	docker compose down
