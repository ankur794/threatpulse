.PHONY: install generate train detect dashboard test clean

install:
	pip install -e ".[dev]"

generate:
	python scripts/generate_sample_data.py

train:
	python scripts/train_models.py

detect:
	python scripts/run_detection.py

dashboard:
	streamlit run dashboard/app.py --server.port 8501

test:
	pytest tests/ -v --tb=short

clean:
	rm -rf data/processed/* data/cache/*.db models/*.joblib __pycache__ .pytest_cache
